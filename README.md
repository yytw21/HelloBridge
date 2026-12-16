# HelloBridge

**Zero-Trust Cross-Device Biometric Boot & Lock-Screen Unlock for Windows + Android**

Unlock your Windows 10/11 PC right at the **boot screen or lock screen** using your Android phone's **Face Unlock or Fingerprint** — with **zero keyboard typing**, **zero Wi-Fi/hotspot requirement**, and **zero Windows Test Mode hacks**.

---

## Why HelloBridge? (Core Advantages)

- **100% Offline Pure Bluetooth LE (BLE GATT) + LAN Dual-Channel**: Works even when your PC and phone are on completely different networks, under campus/corporate AP isolation, or **completely offline with no Wi-Fi and no hotspot** — including before user login at Windows Boot!
- **True Zero-Trust Hardware Envelope Encryption**: Your Windows password is encrypted on disk with a random 256-bit key (`K_unlock`), and **`K_unlock` is NEVER stored on the PC**. It lives exclusively inside your phone's **Android Keystore TEE** (`HelloBridgeBioKey`). Even if an attacker steals your PC's hard drive, the ciphertext cannot be decrypted without your phone's biometric verification.
- **Native Windows Credential Provider V2 (`HelloBridgeCP.dll`)**: Built on Microsoft's official `Winlogon` / `ICredentialProvider` + `ICredentialProviderCredential2` COM architecture (the same mechanism used by enterprise hardware keys like YubiKey). **No kernel driver hacks, no Windows Test Mode watermark, no anti-cheat conflicts**, and native Password/PIN login always remains available as a safe fallback.
- **One-Time 120-Second QR Code Pairing**: No manual IP editing or config files. Generate a single-use QR code in the native Windows GUI (valid for 120s and auto-invalidated after 1 scan), scan it with the Android app, and establish an **X25519 ECDH + HKDF-SHA256 + 6-digit SAS** trust channel over LAN or pure BLE GATT.
- **Replay-Proof Per-Session Crypto**: Every unlock session uses a fresh 32-byte `Nonce`, ephemeral X25519 key agreement, and `AES-256-GCM` with `AAD = SHA-256(session_id || nonce)`. Plaintext secrets are immediately scrubbed via `zeroize` / `SecureZeroMemory`.

---

> **v0.1.1 – faster & screen-off-proof wake-up**: the phone now keeps one persistent BLE link to the PC and the PC pushes a GATT notification on every unlock request, so the popup appears in ~0.2–0.6 s even when the phone screen has been off for minutes (Android/HyperOS suspend BLE *scans* when the screen is off, but not an established link). The Unlock GATT service is also pre-created at service start, which removes the 6–22 s delay of the first unlock after boot. Scan/LAN paths remain as fallback. Requires updating **both** the Windows service and the Android app.

## Architecture

```mermaid
flowchart LR
    subgraph Windows["Windows PC (Boot / Lock Screen)"]
        L["LogonUI.exe + HelloBridgeCP.dll (C++20 COM V2)"]
        S["HelloBridgeService.exe (Rust, Session 0 LocalSystem)"]
        G["hellobridge-gui.exe (Native GUI + One-Time QR)"]
        L <-->|"Named Pipe (SDDL-protected)"| S
    end

    subgraph Transport["Dual-Channel Transport"]
        BLE["Pure BLE GATT Server/Client (Offline, Zero Wi-Fi)"]
        LAN["LAN UDP Wake + TCP Challenge (Optional Fast Path)"]
    end

    subgraph Android["Android Companion (io.github.yytw21.hellobridge)"]
        SVC["BridgeForegroundService + BLE ScanFilter"]
        BIO["UnlockActivity (FullScreenIntent + BiometricPrompt)"]
        TEE["Android Keystore TEE (Holds K_unlock)"]
        SVC --> BIO <--> TEE
    end

    S <--> BLE <--> SVC
    S <--> LAN <--> SVC
```

---

## First-Time Setup Guide

### Prerequisites
- **Windows 10 / 11 (x64)** with Bluetooth LE (BLE 4.2/5.x) enabled.
- **Android 13+ (API 33+)** phone with Face Unlock or Fingerprint enrolled and Bluetooth enabled.
- A **Windows account password** (required by Windows `LogonUI` / `Negotiate` interactive logon).

### Step 1: Install on Windows
1. Download **`HelloBridge-Setup-v0.1.0-x64.exe`** from [GitHub Releases](https://github.com/yytw21/HelloBridge/releases).
2. Double-click the installer and follow the standard setup wizard (Next → Install).
   - It automatically installs `HelloBridgeService` (auto-start at boot before login), registers `HelloBridgeCP.dll` alongside Windows' native Password/PIN providers, configures firewall rules, and creates a Desktop shortcut.
   - *(Advanced / Portable)*: If you prefer manual installation, you can alternatively extract `HelloBridge-v0.1.0-windows-x64.zip` and run `.\scripts\install-service-and-cp.ps1` as Administrator.

### Step 2: Install on Android
1. Download and install `HelloBridge-v0.1.0-android.apk` (`io.github.yytw21.hellobridge`) on your phone.
2. Open **HelloBridge** and grant the requested permissions:
   - **Camera** (for scanning the one-time pairing QR code)
   - **Nearby Devices / Bluetooth** (`BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`)
   - **Notifications** (`POST_NOTIFICATIONS`, for lock-screen wake alerts)

### Step 3: Pair via One-Time QR Code
1. Launch **`hellobridge-gui.exe`** on Windows.
2. Enter your Windows **Username** and **Login Password** (Domain `.` for local accounts).
3. Click **Generate One-Time QR Code** (valid for 120 seconds, single-use).
4. In the Android app, tap **Scan One-Time QR Code** and scan the QR code on your PC screen.
   - If PC and phone are on the same LAN, pairing completes over LAN TCP in < 1s.
   - If PC and phone are on different networks or offline, the phone **automatically falls back to Pure BLE GATT Pairing**.
5. Once paired, the QR code disappears immediately and both devices display a matching **6-digit SAS verification code**.

### Step 4: Verify Safely Before Locking
1. In `hellobridge-gui.exe`, click **Test Phone Biometric Unlock** — your phone should wake up and prompt Face/Fingerprint verification, returning a verified status on PC.
2. Click **Preview Windows Login Tile (CredUI)** to verify `HelloBridgeCP.dll` renders cleanly in Windows' credential UI.
3. Press **`Win + L`** (or reboot) and select the **HelloBridge** sign-in option to unlock hands-free!

---

## Important Notes & Android Background Keep-Alive Guide

Aggressive OEM battery optimizers on Android (especially Xiaomi HyperOS/MIUI, OPPO ColorOS, OnePlus, vivo OriginOS, Samsung OneUI) can terminate background services when the screen stays off overnight, preventing BLE wakeups.

**Follow these settings on your phone for 100% reliable wakeups:**

1. **Disable Battery Optimization (Unrestricted)**
   - Go to **Settings -> Apps -> HelloBridge -> Battery** -> select **Unrestricted** / **No restrictions**.
2. **Enable Auto-Start & Background Running**
   - **Xiaomi (HyperOS / MIUI)**: *Settings -> Apps -> Permissions -> Background autostart -> Enable HelloBridge*.
   - **OPPO / OnePlus / Realme (ColorOS)**: *Settings -> Apps -> App management -> HelloBridge -> Battery usage -> Allow foreground activity, Allow background activity, Allow auto-launch*.
   - **Samsung (OneUI)**: *Settings -> Battery -> Background usage limits -> Never sleeping apps -> Add HelloBridge*.
3. **Lock HelloBridge in Recent Apps**
   - Open Recents (Overview), long-press or swipe down on the **HelloBridge** card, and tap the **Lock** icon so "Clear All" does not kill it.
4. **Allow Lock-Screen Display & Full-Screen Notifications**
   - **Xiaomi / OPPO**: *App Info -> Other Permissions -> Enable "Show on Lock screen", "Display pop-up windows while running in the background", and "Start in background"*.
   - Ensure **Full-Screen Intent / High-Priority Notifications** are enabled for the `PC Unlock Requests` notification channel.
5. **Keep Bluetooth Enabled**
   - BLE scanning uses negligible battery (< 1% per day) via hardware `ScanFilter`, and works even when Wi-Fi is completely off.

---

## Uninstall & Emergency Recovery

HelloBridge **never disables** Windows' built-in Password or PIN providers, so you can always click **Sign-in options** on the lock screen to use your normal password/PIN.

To completely remove HelloBridge from Windows, run PowerShell as Administrator:
```powershell
.\scripts\uninstall-service-and-cp.ps1
```

---

## Building from Source

- **Rust workspace** (`hellobridge-proto`, `hellobridge-service`, `hellobridge-cli`, `hellobridge-gui`):
  ```powershell
  cargo test
  cargo build --release
  ```
- **Windows Credential Provider V2 DLL** (requires Visual Studio 2022 C++ x64 toolset):
  ```powershell
  .\native\HelloBridgeCP\build.ps1
  ```
- **Android Companion App** (Android SDK 34, JDK 17):
  ```powershell
  cd android
  .\gradlew assembleDebug
  ```

---

## Security Disclaimer & Limitation of Liability

> [!CAUTION]
> **PLEASE READ CAREFULLY BEFORE INSTALLING OR USING THIS SOFTWARE.**
>
> HelloBridge registers a custom Windows Credential Provider (`HelloBridgeCP.dll`) inside `Winlogon` / `LogonUI.exe` and handles authentication credentials.
>
> - This project is open-source and provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to merchantability, fitness for a particular purpose, or non-infringement.
> - **The developer (`yytw21`) assumes NO responsibility and NO liability whatsoever** for any system lockout, inability to log into Windows, credential exposure, data loss, hardware/software damage, or any other direct, indirect, incidental, or consequential damages arising from the use or misuse of this software.
> - **You are solely responsible** for testing in a safe environment, keeping your native Windows Password/PIN recovery options available, and auditing the code before deploying on personal or production machines.

---

## License

MIT License — see [LICENSE](LICENSE).

Third-party open-source components and their licenses are listed in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) (regenerate with `licenses/generate.ps1`).
