
# ⚡ ESP32-C6 Dual-Mode Smart Home System & Dual-Channel Energy Meter

> **Design and Development of a Dual-Mode Smart Home System Integrating Local Wi-Fi Appliance Control and Manual Override with Per-Appliance and IoT-Based Central Energy Monitoring**

[![Platform](https://shields.io)]()
[![Architecture](https://shields.io)]()
[![License](https://shields.io)]()

---

## 📖 Overview
This repository contains the embedded firmware, hardware wiring architecture, and validation documentation for a **100% offline, standalone Dual-Mode Smart Home System & Dual-Channel Energy Meter** developed by Senior High School STEM researchers at **Santo Tomas National High School (Isabela, Philippines)**.

Unlike conventional smart plugs that rely on cloud servers (e.g., Blynk, Tuya, Firebase) and automatically re-energize appliances after a power outage, this system embeds a complete **FreeRTOS web server, DNS Captive Portal, MAC-based device authorization, Post-Brownout Restart Interlock, and DS3231 RTC monthly Peso billing engine** directly inside the microcontroller.

---

## ✨ Key Engineering & Safety Features
* **100% Air-Gapped Local IoT (`192.168.4.1`):** Self-hosted Wi-Fi SoftAP with automatic DNS Captive Portal redirection—requires zero internet, mobile data, or external apps.
* **Dual-Mode Appliance Control:** Independent mobile web dashboard switching synchronized in real time with physical rocker switch manual overrides (`SW1` & `SW2`), plus an emergency `TURN OFF ALL` button.
* **Post-Brownout Restart Interlock (`OFF → ON` Cycle):** Forces relays to remain in a fail-safe `OFF` state upon power restoration after a blackout until the user performs a deliberate `OFF → ON` physical switch reset—protecting appliances from post-outage voltage surges.
* **Dual-Layer Overload Protection:** Programmable per-channel **Max Wattage (`W`)** and **Max Ampere (`A`)** two-sample inrush-immune software cutoff paired with a **built-in 10A / Bussmann BS 1362 ceramic main fuse**.
* **Per-Appliance & Central Power Quality Telemetry:** Real-time measurement of **8 metrics per outlet** (`Voltage`, `Ampere`, `Wattage`, `kWh`, `Power Factor`, `Frequency`, `Channel Cost in ₱`, and `Apparent Power VA`) plus **True Overall System Power Factor** (`Total W / Total VA`).
* **ISELCO II-Calibrated Peso Billing & Automated Monthly Reset:** Editable utility tariff (`₱12.9579/kWh` + `₱5.00` fixed metering charge) integrated with a **MINI DS3231 RTC** module to automatically reset `kWh` on the monthly reading day (19th) while saving a **Previous Month Bill History** snapshot in NVS flash memory.
* **Two-Tier Local Security:** Persistent hardware **MAC address authorization** stored in NVS flash memory (one-time login) with **Owner Master Password** recovery and session wipe (`Clear All Devices`).
* **Live Accuracy Validation:** Built-in commercial **DIN-rail KWS-302WF** reference meter mounted inside the enclosure for real-time calibration comparison.

---

## 🔌 Hardware Pinout (`ESP32-C6-N4`)

| Module / Component | ESP32-C6-N4 GPIO | Protocol / Notes |
| :--- | :--- | :--- |
| **PZEM-004T v3.0 #1 (Ch1: Light Bulb)** | `RX: GPIO 17`, `TX: GPIO 16` | `UART0` (`9600 bps`) + Non-invasive CT Coil |
| **PZEM-004T v3.0 #2 (Ch2: Electric Fan)** | `RX: GPIO 3`, `TX: GPIO 2` | `UART1` (`9600 bps`) + Non-invasive CT Coil |
| **2-Channel Relay Module** | `Ch1: GPIO 5`, `Ch2: GPIO 18` | Active-LOW with separated `JD-VCC` 5V optocoupler isolation |
| **Physical Rocker Switches** | `SW1: GPIO 20`, `SW2: GPIO 21` | `INPUT_PULLUP` dual-mode manual override |
| **16x2 I2C LCD Display** | `SDA: GPIO 6`, `SCL: GPIO 7` | Shared `I2C` bus (`0x27`), 4-screen auto-rotation + self-healing |
| **MINI DS3231 RTC Module** | `SDA: GPIO 6`, `SCL: GPIO 7` | Shared `I2C` bus (`0x68`), CR2032 coin-battery backed |

---

## 👥 Researchers & Authors
* **Alfie L. Tuliao** — Lead Hardware, Embedded Firmware & Systems Integration
* **Michaela B. Bucad** — Research Documentation, Tariff Calibration & Data Validation
* **Kim Andrea L. Malenab** — Captive Portal UI Testing & Manuscript Development
* **Jandi T. Pintucan** — Electrical Safety Testing & Quality Assurance

**Institution:** Santo Tomas National High School (STEM Strand), Santo Tomas, Isabela, Philippines

---

## 📚 How to Cite This Work
```bibtex
@misc{tuliao2026smartenergymeter,
  author       = {Tuliao, Alfie L. and Bucad, Michaela B. and Malenab, Kim Andrea L. and Pintucan, Jandi T.},
  title        = {Design and Development of a Dual-Mode Smart Home System Integrating Local Wi-Fi Appliance Control and Manual Override with Per-Appliance and IoT-Based Central Energy Monitoring},
  year         = {2026},
  publisher    = {GitHub},
  journal      = {GitHub repository},
  howpublished = {\url{https://github.com}}
}
'''
