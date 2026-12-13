# Security Policy & Disclaimer

## Cryptographic Design

HelloBridge follows a **Zero-Trust Envelope Encryption** model:

1. **No Unlock Key on PC Disk**: Windows credentials are encrypted with a random 256-bit `K_unlock` (`AES-256-GCM`). `K_unlock` is transferred to the paired Android phone over an authenticated X25519 ECDH channel and then zeroized from PC memory — it is **never** written to PC storage.
2. **Hardware-Backed Android Keystore (TEE)**: On Android, `K_unlock` is wrapped using an AES-256-GCM key inside `AndroidKeyStore`. On devices with `BIOMETRIC_STRONG`, key release is hardware-gated via `BiometricPrompt.CryptoObject`.
3. **Replay Protection**: Every unlock attempt generates a fresh 32-byte random `Nonce` and an ephemeral X25519 keypair. The `AES-256-GCM` response binds `AAD = SHA-256(session_id || nonce)`.
4. **One-Time QR Pairing**: Pairing QR codes carry an ephemeral X25519 public key and a 6-digit one-time token that expires after 120 seconds or immediately after a single successful pairing.
5. **Memory Zeroization**: Plaintext passwords and session keys are zeroized immediately after serialization using `zeroize` (Rust) and `SecureZeroMemory` (C++).

## Important Disclaimer & Limitation of Liability

> [!CAUTION]
> **USE AT YOUR OWN RISK.**
>
> HelloBridge integrates with the Windows authentication subsystem (`Winlogon` / `LogonUI.exe` via `ICredentialProvider`).
>
> - This software is provided **"AS IS"**, without warranty of any kind, express or implied.
> - **The author / developer assumes NO responsibility and NO liability** for any system lockout, authentication failure, data loss, credential compromise, hardware/software damage, or any other direct or indirect consequences resulting from the installation, configuration, or use of this software.
> - Always keep your native Windows Password / PIN login enabled as a fallback. HelloBridge never disables Windows' built-in credential providers.
> - Do not install unaudited binaries in high-security or enterprise-managed environments without reviewing and compiling the source code yourself.
