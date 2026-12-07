"""ComfyUI-DS-Vault: In-memory AES-256-GCM prompt decryption and encrypted Google Drive image archival."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

import numpy as np
from PIL import Image
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"DSV1"
UPLOAD_API = "https://www.googleapis.com/upload/drive/v3/files"
CHUNK_SIZE = 16 * 1024 * 1024


def _decode_key(key_b64: str) -> bytes:
    raw = base64.b64decode(key_b64.strip())
    if len(raw) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    return raw


def encrypt_bytes(plaintext: bytes, key: bytes) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, MAGIC)
    return MAGIC + nonce + ct


def decrypt_bytes(blob: bytes, key: bytes) -> bytes:
    if len(blob) < 4 + 12 + 16 or blob[:4] != MAGIC:
        raise ValueError("Invalid DSV1 encrypted payload")
    nonce = blob[4:16]
    ct = blob[16:]
    return AESGCM(key).decrypt(nonce, ct, MAGIC)


def _drive_req(method: str, url: str, token: str, data: bytes | None = None, headers: dict[str, str] | None = None, timeout: int = 180):
    hdrs = {"Authorization": f"Bearer {token}"}
    if headers:
        hdrs.update(headers)
    for attempt in range(4):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read()
            if exc.code == 308:
                return exc.code, dict(exc.headers), body
            if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError(f"Drive upload HTTP {exc.code}") from None
        except Exception:
            if attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError("Drive upload network failure") from None


def upload_bytes_to_drive(data: bytes, filename: str, folder_id: str, token: str) -> dict[str, Any]:
    total = len(data)
    meta = json.dumps({"name": filename, "parents": [folder_id]}).encode("utf-8")
    _, hdrs, _ = _drive_req(
        "POST",
        f"{UPLOAD_API}?uploadType=resumable&fields=id,name,size",
        token,
        data=meta,
        headers={
            "Content-Type": "application/json; charset=UTF-8",
            "X-Upload-Content-Type": "application/octet-stream",
            "X-Upload-Content-Length": str(total),
        },
    )
    session_url = hdrs.get("Location") or hdrs.get("location")
    if not session_url:
        raise RuntimeError("Missing Drive resumable upload session URL")

    offset = 0
    while offset < total:
        chunk = data[offset : offset + CHUNK_SIZE]
        end = offset + len(chunk) - 1
        status, _, body = _drive_req(
            "PUT",
            session_url,
            token,
            data=chunk,
            headers={
                "Content-Length": str(len(chunk)),
                "Content-Range": f"bytes {offset}-{end}/{total}",
            },
            timeout=240,
        )
        if status in (200, 201):
            return json.loads(body.decode("utf-8"))
        if status != 308:
            raise RuntimeError(f"Unexpected Drive resumable status {status}")
        offset += len(chunk)
    raise RuntimeError("Drive resumable upload ended without completion")


class DSVaultPromptDecrypt:
    """Decrypt an AES-256-GCM encrypted prompt in memory and output STRING."""

    @classmethod
    def INPUT_TYPES(cls):
        return {
            "required": {
                "encrypted_text": ("STRING", {"multiline": True, "default": ""}),
                "key_b64": ("STRING", {"multiline": False, "default": ""}),
            }
        }

    RETURN_TYPES = ("STRING",)
    RETURN_NAMES = ("text",)
    FUNCTION = "decrypt"
    CATEGORY = "DSVault"

    def decrypt(self, encrypted_text: str, key_b64: str):
        if not encrypted_text.strip():
            return ("",)
        key = _decode_key(key_b64)
        blob = base64.b64decode(encrypted_text.strip())
        plaintext = decrypt_bytes(blob, key).decode("utf-8")
        return (plaintext,)


class DSVaultSaveToDrive:
    """Encode images without metadata, AES-256-GCM encrypt in RAM, and upload directly to Google Drive."""

    @classmethod
    def INPUT_TYPES(cls):
        return {
            "required": {
                "images": ("IMAGE",),
                "key_b64": ("STRING", {"multiline": False, "default": ""}),
                "drive_token": ("STRING", {"multiline": False, "default": ""}),
                "drive_folder_id": ("STRING", {"multiline": False, "default": ""}),
                "filename_prefix": ("STRING", {"multiline": False, "default": "vault_img"}),
            }
        }

    RETURN_TYPES = ()
    FUNCTION = "save_encrypted"
    OUTPUT_NODE = True
    CATEGORY = "DSVault"

    def save_encrypted(self, images, key_b64: str, drive_token: str, drive_folder_id: str, filename_prefix: str):
        key = _decode_key(key_b64)
        token = drive_token.strip()
        folder_id = drive_folder_id.strip()
        if not token or not folder_id:
            raise ValueError("drive_token and drive_folder_id are required")

        uploaded = []
        for idx, img_tensor in enumerate(images):
            arr = img_tensor.cpu().numpy() if hasattr(img_tensor, "cpu") else np.asarray(img_tensor)
            arr = np.clip(arr * 255.0, 0, 255).astype(np.uint8)
            pil_img = Image.fromarray(arr)
            buf = io.BytesIO()
            # Explicitly save PNG without any tEXt/iTXt metadata
            pil_img.save(buf, format="PNG", compress_level=4)
            png_bytes = buf.getvalue()
            enc_blob = encrypt_bytes(png_bytes, key)
            sha256 = hashlib.sha256(enc_blob).hexdigest()
            remote_name = f"{filename_prefix}_{idx:02d}.enc"
            res = upload_bytes_to_drive(enc_blob, remote_name, folder_id, token)
            uploaded.append({
                "id": res.get("id"),
                "name": res.get("name", remote_name),
                "size": int(res.get("size") or len(enc_blob)),
                "sha256": sha256,
                "width": pil_img.width,
                "height": pil_img.height,
            })

        return {"ui": {"vault_files": uploaded}}


NODE_CLASS_MAPPINGS = {
    "DSVaultPromptDecrypt": DSVaultPromptDecrypt,
    "DSVaultSaveToDrive": DSVaultSaveToDrive,
}

NODE_DISPLAY_NAME_MAPPINGS = {
    "DSVaultPromptDecrypt": "DS Vault Prompt Decrypt",
    "DSVaultSaveToDrive": "DS Vault Save Encrypted to Drive",
}
