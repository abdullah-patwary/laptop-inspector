# Second-Hand Laptop A–Z Inspector

Portable diagnostic tool to inspect a second-hand laptop's hardware, battery, SSD health, corporate/MDM locks, thermals, display, keyboard, trackpad, audio, webcam, and USB/HDMI ports — then generate a clear HTML/PDF Report Card.

## Quick Usage (Put this whole folder on a USB Pendrive!)

### 1. Windows 10 / 11 (Zero Dependencies — No Python needed!)
Double-click **`Run_Windows_Portable.bat`**.
It uses built-in Windows PowerShell + your default browser to launch the interactive A–Z dashboard.

### 2. Linux / macOS (or Windows with Python 3)
Run:
```bash
chmod +x run_linux_mac.sh
./run_linux_mac.sh
```
Or directly:
```bash
python3 laptop_inspector.py
```
CLI-only JSON audit mode:
```bash
python3 laptop_inspector.py --cli
```

## What It Checks
- **Auto System Audit:** Model, Serial Number, CPU, RAM slots/speed, SSD SMART health/wear/hours, Battery Design vs Full Capacity & Cycle Count, Secure Boot, TPM 2.0, Windows Activation, MDM/Domain/Azure AD Lock, Device Manager errors & crash logs, Wi-Fi/Bluetooth/Internet, Display resolution/refresh rate.
- **CPU Stress Test:** Multi-core 100% load test (15s / 30s / 60s) with temperature monitoring.
- **Interactive Hardware Tests:**
  - Fullscreen Display dead-pixel & backlight bleed test
  - Full Visual Keyboard key-by-key test
  - Trackpad movement, left/right click & scroll test
  - Left / Right Stereo Speaker tone test
  - Live Webcam & Microphone meter test
  - Real-time USB / Removable Drive / External Display port plug-in detector
- **Final Report Card:** Overall score (0–100), buy recommendation, HTML export (`reports/`), and Print-to-PDF.
