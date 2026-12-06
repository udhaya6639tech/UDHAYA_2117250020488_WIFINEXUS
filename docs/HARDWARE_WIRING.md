# WIFINEXUS Hardware Wiring Documentation (ESP32-WROOM-32 DevKit V1)

This wiring guide matches the exact GPIO configuration compiled into `/home/udhayavasu/Desktop/WIFINEXUS_ESP32/main/wifinexus_config.h` and `main/hello_world_main.c`.

> **Hardware Configuration:** This project uses **only two status LEDs (Green and Red) and an I2C SSD1306 OLED display**. There is **no buzzer** connected or configured in the firmware.

## 1. GPIO Pin Mapping

| Component | ESP32 DevKit V1 Pin | Macro in Firmware | Direction / Bus | Behavior |
|---|---|---|---|---|
| **Green Status LED** (+ 220 Ω resistor) | **GPIO 18** (`D18`) | `GREEN_LED` | Digital Output | ON when `SAFE` received (normal state); OFF during `ALERT` or disconnect |
| **Red Alert LED** (+ 220 Ω resistor) | **GPIO 19** (`D19`) | `RED_LED` | Digital Output | ON when `ALERT` received; OFF during `SAFE` or disconnect |
| **SSD1306 OLED (128x64) SDA** | **GPIO 21** (`D21`) | `OLED_SDA` | I2C Data (`0x3C`) | Displays Wi-Fi, Server, and Security status |
| **SSD1306 OLED (128x64) SCL** | **GPIO 22** (`D22`) | `OLED_SCL` | I2C Clock (`0x3C`) | I2C clock line for OLED |
| **OLED VCC** | **3.3V** (`3V3`) | — | Power | 3.3V power rail |
| **Common Ground** | **GND** | — | Ground | Shared GND for both LEDs and the OLED display |

## 2. Wiring Diagram

```text
                  ESP32-WROOM-32 DevKit V1
                +--------------------------+
                |                          |
  Green LED ---[220Ω]--- GPIO 18           |
  Red LED   ---[220Ω]--- GPIO 19           |
  OLED SDA (0x3C)   ---- GPIO 21           |
  OLED SCL (0x3C)   ---- GPIO 22           |
  OLED VCC          ---- 3V3               |
  LEDs & OLED GND   ---- GND               |
                +--------------------------+
```

## 3. ESP32 TCP Protocol (Port 5000)

| Direction | Message | Meaning |
|---|---|---|
| Java -> ESP32 | `SAFE\n` | Green LED ON, Red LED OFF, OLED shows `STATUS: SAFE` |
| Java -> ESP32 | `ALERT\n` | Red LED ON, Green LED OFF, OLED shows `STATUS: ALERT` |
| Java -> ESP32 | `STATUS\n` | Requests current status line from ESP32 |
| ESP32 -> Java | `PING\n` | Heartbeat sent every 5 seconds |
| Java -> ESP32 | `PONG\n` | Heartbeat acknowledgement (15s timeout before controlled reconnect) |
| ESP32 -> Java | `ACK:SAFE\n` / `ACK:ALERT\n` | Command acknowledgement displayed in Dashboard ESP32 Console |
| ESP32 -> Java | `STATUS:WIFI=1,ALERT=0\n` | Telemetry response to `STATUS` command |
