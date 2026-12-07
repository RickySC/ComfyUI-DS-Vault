# ComfyUI-DS-Vault

Lightweight ComfyUI custom nodes for in-memory AES-256-GCM prompt decryption and encrypted direct-to-Google-Drive image archival (zero plaintext on cloud disk, zero PNG metadata).

## Nodes

- **DSVaultPromptDecrypt**: Decrypts a `DSV1` AES-256-GCM Base64 prompt in memory and outputs `STRING` directly to `CLIPTextEncode`.
- **DSVaultSaveToDrive**: Encodes output images as metadata-free PNGs in memory, encrypts with `DSV1` AES-256-GCM, and uploads `.enc` blobs directly to a target Google Drive folder via resumable upload.

## Encryption Format (`DSV1`)

`MAGIC (4 bytes: b"DSV1") || NONCE (12 bytes) || AES-256-GCM CIPHERTEXT + TAG (16 bytes)` with AAD=`b"DSV1"`.
