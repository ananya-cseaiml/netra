# NETRA — Android APK Build & Deployment Guide

This guide covers building the installable **NETRA** Android APK (`com.netra.networkmonitor`) using **Capacitor v7** while keeping the existing React + TypeScript + Vite web app and Python FastAPI + Scikit-learn backend intact.

---

## Architecture Overview

```text
┌────────────────────────────────────┐       HTTPS (TLS 1.2+)       ┌──────────────────────────────────────┐
│   Android APK (NETRA)              │  ─────────────────────────►  │  Hosted FastAPI + Scikit-learn API   │
│   App ID: com.netra.networkmonitor │  ◄─────────────────────────  │  (Docker / Cloud Run / Render / VPS) │
│   Capacitor WebView + dist/        │     JSON REST + SSE Stream   │  SQLite + Joblib ML Models           │
└────────────────────────────────────┘                              └──────────────────────────────────────┘
```

- **Frontend**: Existing React + TypeScript + Vite app packaged into `android/app/src/main/assets/public/` via Capacitor.
- **Backend**: Runs separately over **HTTPS**. `localhost` is blocked inside Android builds because it resolves to the phone itself, not your computer or cloud server.
- **API URL Configuration**:
  - **Build-time**: set `VITE_API_BASE_URL="https://netra-api.yourdomain.com"` before `npm run build`.
  - **Runtime (in-app)**: open **Settings → Backend Connection (HTTPS API)** inside the APK to test, save, or reset your HTTPS backend URL (stored in device `localStorage`).
- **CORS Requirement**: Your FastAPI server must allow Capacitor origins (`https://localhost` and `capacitor://localhost`). Both are already included in `backend/app/core/config.py`'s default `NETRA_CORS_ORIGINS`.

---

## Prerequisites (Windows)

1. **Node.js 20 or 22 LTS** and **npm**
2. **Android Studio** (Koala / Ladybug or newer) with:
   - Android SDK Platform **35** (`compileSdkVersion = 35`, `targetSdkVersion = 35`)
   - Android SDK Build-Tools
   - **JDK 17** or **JDK 21** (bundled with Android Studio)
3. A **hosted HTTPS FastAPI backend** (see `backend/Dockerfile` and `docker-compose.yml`).

---

## Exact Windows PowerShell Commands

### 1. Install Dependencies
```powershell
npm install
```

### 2. Build the React Frontend
Replace the example URL with your real hosted HTTPS FastAPI backend URL:
```powershell
$env:VITE_API_BASE_URL="https://netra-api.yourdomain.com"
npm run build
```

> Tip: You can also leave `VITE_API_BASE_URL` unset during build and enter the HTTPS URL inside the app under **Settings → Backend Connection (HTTPS API)**.

### 3. Synchronize Capacitor Android Project
```powershell
npx cap sync android
```

### 4. Open the Android Project in Android Studio
```powershell
npx cap open android
```
Wait for Gradle sync to finish inside Android Studio.

### 5. Generate a Debug APK
From the project root in PowerShell:
```powershell
cd android
.\gradlew.bat assembleDebug
cd ..
```
Output APK location:
```text
android\app\build\outputs\apk\debug\app-debug.apk
```
Install on a connected Android phone (USB debugging enabled):
```powershell
adb install android\app\build\outputs\apk\debug\app-debug.apk
```

### 6. Generate a Signed Release APK

1. Generate your own private release keystore (**never commit `.jks` files or passwords to Git**):
   ```powershell
   keytool -genkeypair -v -keystore android\netra-release-key.jks -alias netra -keyalg RSA -keysize 2048 -validity 10000
   ```
2. Copy the example signing config and fill in your real passwords:
   ```powershell
   Copy-Item android\keystore.properties.example android\keystore.properties
   notepad android\keystore.properties
   ```
   Contents:
   ```properties
   storeFile=netra-release-key.jks
   storePassword=YOUR_STORE_PASSWORD
   keyAlias=netra
   keyPassword=YOUR_KEY_PASSWORD
   ```
3. Build the signed release APK:
   ```powershell
   cd android
   .\gradlew.bat assembleRelease
   cd ..
   ```
Output APK location:
```text
android\app\build\outputs\apk\release\app-release.apk
```

---

## Android Live Network Monitoring & `VpnService` Limitations

**Important — Honest Capability Scope:**

1. **Desktop Scapy/Npcap does NOT run on Android.** Standard Android apps run unprivileged without `CAP_NET_RAW` or packet-capture drivers.
2. **Current APK behavior**: The **Live Network Monitor** screen displays live telemetry streamed over HTTPS SSE from your **connected FastAPI backend** (Scapy on a Windows/Linux server, or OS interface counters). It does **not** claim to intercept or inspect traffic on the Android phone itself.
3. **What true on-device Android monitoring requires**:
   - A native Kotlin/Java subclass of `android.net.VpnService` implementing a local TUN interface (`Builder().addAddress(...)`, `establish()`).
   - Explicit Android system user consent dialog via `VpnService.prepare(context)`.
   - `android.permission.BIND_VPN_SERVICE` on the service declaration and `android.permission.FOREGROUND_SERVICE` with a persistent notification.
   - Custom IP/TCP/UDP header parser in Kotlin or native C/C++ (header-only — encrypted HTTPS/TLS payloads remain opaque without MITM root certificates, which NETRA does not install).
   - Only one VPN service can run on Android at a time; starting a capture VPN disconnects any active corporate/personal VPN.
   - Because this container has no Android SDK or physical device, no native `VpnService` is claimed or bundled here.

---

## Feature Compatibility Matrix

| Feature | Web (Express + Python) | Android APK (Capacitor + Hosted HTTPS FastAPI) |
| :--- | :--- | :--- |
| All 12 Dashboard Modules & Navigation | Full support | Full support (mobile bottom nav + drawer) |
| Overview, Risk, Flows, Recommendations, Reports | Full support | Full support (requires HTTPS backend) |
| Dataset Upload (CSV/PCAP/PCAPNG) | Full support | Full support (requires HTTPS backend) |
| ML Training & Evaluation (RF, Isolation Forest, Regressor) | Full support | Runs on hosted FastAPI backend |
| Live Monitor (Server/Desktop Traffic via SSE) | Full support | Full support (streams from hosted backend) |
| Live Capture of **Android Phone's Own Traffic** | N/A | Requires native Kotlin `VpnService` (not bundled) |
| Offline Connectivity Detection | Browser `online`/`offline` | Native `@capacitor/network` plugin |
| Dark Splash Screen & Status Bar | N/A | Native `@capacitor/splash-screen` & `@capacitor/status-bar` |
| Cleartext HTTP Blocking | Configurable | Enforced HTTPS (`network_security_config.xml`) |
