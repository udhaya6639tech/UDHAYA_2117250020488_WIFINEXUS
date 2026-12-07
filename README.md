# WIFINEXUS – AI-Powered Corporate Wi-Fi Security System

> **Live Web Interface (GitHub Pages):** **https://udhaya6639tech.github.io/UDHAYA_2117250020488_WIFINEXUS/**
>
> **GitHub Repository:** https://github.com/udhaya6639tech/UDHAYA_2117250020488_WIFINEXUS
>
> **Latest Stable Desktop JAR Release:** https://github.com/udhaya6639tech/UDHAYA_2117250020488_WIFINEXUS/releases/tag/v2.5.0
>
> **Direct JAR Download:** https://github.com/udhaya6639tech/UDHAYA_2117250020488_WIFINEXUS/releases/download/v2.5.0/WIFINEXUS.jar

---

## 1. Project Overview

**WIFINEXUS** is a Java 21 Corporate Wi-Fi Security Operations Center (SOC) platform that combines a Java Swing + Java2D desktop monitoring application, persistent MySQL storage, an ESP32-WROOM-32 physical hardware alert controller, an Android Hotspot Companion application, and a live cloud-connected web dashboard hosted on GitHub Pages.

It monitors corporate Wi-Fi devices, calculates real-time weighted **Network Safety %** and **Network Risk %** scores, evaluates per-device risk and trust, detects anomalous connection behaviour using transparent statistical and rule-based analysis, tracks hotspot connected devices with automatic MySQL registration verification, and synchronizes physical security alerts to ESP32 hardware over TCP.

---

## 2. Verified Features

All features listed below are implemented and verified in the actual WIFINEXUS Java 21 codebase:

### Core Java 21 Desktop SOC Application (`com.wifinexus.*`)
- **Administrator Authentication & Role Security:** PBKDF2-SHA256 salted password hashing (`AdminPasswordUtil`, `AdminManager`), first-time administrator setup (`AdminSetup`), and login console (`AdminLogin`).
- **Wi-Fi Device Registry & Lifecycle Management:** Register, edit, authorize, suspend, block, mark unauthorized, and delete devices with IPv4/MAC validation (`DeviceDAO`, `DeviceValidator`) and corporate employee directory (`EmployeeDAO`).
- **Dynamic Network Discovery:** Automatic Linux interface, IPv4, default gateway, and subnet detection supporting college Wi-Fi routers and mobile hotspots without hardcoded IPs (`NetworkDeviceScanner`).
- **Network Security Intelligence & Risk Scoring (`com.wifinexus.intelligence`):**
  - Weighted 6-indicator `0–100%` risk model (`NetworkRiskEngine`): Unauthorized Devices (`30%`), Critical Threats (`25%`), Suspicious Behaviour (`15%`), Authentication Failures (`10%`), Abnormal Connection Patterns (`10%`), and System Security Health (`10%`), with configurable normalized weights and honest `INSUFFICIENT DATA` reporting when telemetry is unavailable.
  - `NetworkSafetyCalculator`: Enforces `Safety % = 100 - Risk %`, classification (`SAFE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), data confidence, previous reading comparison, and trend (`IMPROVING` / `STABLE` / `DEGRADING`).
  - `DeviceRiskEvaluator`: Per-device Risk % & Trust %, authorization status, employee association, incident history, and honest note that IP/MAC alone cannot cryptographically verify identity.
  - `NetworkBehaviourAnalyzer`: Deterministic rule-based and statistical analysis (mean + `2σ` outlier detection, connection bursts, 7-day baseline deltas, off-hours access, repeated unauthorized attempts) — explicitly documented as rule-based/statistical rather than machine learning.
  - `ThreatImpactCalculator`, `RiskAlertManager` (configurable `>20 / >40 / >60 / >80` thresholds with deduplication), `SecurityRecommendationEngine` (evidence-backed recommendations), `AutomaticDefenseEngine`, `NetworkSecurityHistory` (Hourly/Daily/Weekly/Monthly MySQL analytics), and `NetworkSecurityMonitor`.
  - Custom antialiased **Java2D** visualizations (`NetworkIntelligencePanel`): radial Safety % & Risk % gauges, 6-indicator weighted risk bar chart, and historical trend chart.
- **Live Hotspot Connected Device Monitoring (`com.wifinexus.hotspot`):**
  - Pluggable authorized `HotspotClientDataSource` adapters (`HotspotDeviceDiscoveryService`): HMAC-SHA256 paired WIFINEXUS Android Hotspot Companion (`AndroidCompanionHotspotDataSource`) and authorized USB/ADB tether interface reader (`AuthorizedAdbTetherDataSource`).
  - Clear distinction between **`LIVE`**, **`OFFLINE`**, **`HISTORICAL`**, and **`UNKNOWN`** records (`HotspotClientRepository`) — never fabricates live clients from prior database rows or ordinary LAN scans.
  - Automatic 5-state MySQL verification (`DeviceAuthorizationMatcher`): `SAFE`, `UNAUTHORIZED`, `SUSPENDED`, `BLOCKED`, `UNKNOWN`.
  - 12-step automated unauthorized response (`UnauthorizedDeviceResponseService`), persistent connection/disconnection/reconnection history (`DeviceConnectionHistoryDAO`), 7 live counters, and Swing UI (`HotspotDeviceMonitoringPanel`).
- **Modular Access Point Enforcement Architecture (`com.wifinexus.access`):**
  - Supports OpenWrt/router MAC filter (`RouterMacFilterAdapter`), FreeRADIUS/CoA (`RadiusAccessControlAdapter`), paired Android Companion (`AndroidHotspotCompanionAdapter`), and honest Monitoring Only reporting for Samsung Galaxy A16 5G hotspots (`SamsungHotspotMonitoringAdapter`) — never claims physical blocking succeeded unless confirmed by a supported AP.
- **ESP32 Real-Time TCP Controller (`WifinexusTcpServer`):**
  - Persistent TCP server on port `5000` with `SAFE`, `ALERT`, `STATUS`, `PING`/`PONG` heartbeat protocol and global security state enforcement (never sends `SAFE` while unauthorized devices or unresolved alerts remain).
- **Cloud REST API & Optional Laptop Bridge (`WifinexusWebApiServer`, `WifinexusBridgeAgent`):**
  - Headless `--api-only` Java 21 REST backend running in Docker on Render (`Dockerfile`, `render.yaml`) connected to persistent TiDB Cloud Serverless MySQL.
  - Optional `--bridge` mode to relay local laptop ESP32 and Nmap telemetry to the cloud backend.

---

## 3. System Architecture

```text
+-------------------------------------------------------------------+
|               GitHub Pages Public Web Interface                   |
|  https://udhaya6639tech.github.io/UDHAYA_2117250020488_WIFINEXUS/ |
|              (Static HTML / CSS / JS from web/)                   |
+---------------------------------+---------------------------------+
                                  | HTTPS REST API (CORS verified)
                                  v
+-------------------------------------------------------------------+
|          Render Docker Backend (Java 21 --api-only)               |
|            https://wifinexus-backend.onrender.com                 |
|    WifinexusWebApiServer + JDBC Pool + PBKDF2 Auth + Risk Engine  |
+---------------------------------+---------------------------------+
                                  | MySQL over TLS (Port 4000)
                                  v
+-------------------------------------------------------------------+
|           TiDB Cloud Serverless MySQL (`wifinexus`)               |
|    devices | security_alerts | server_security_logs | admins |    |
|    employees | enforcement_audit_logs | network_risk_history |    |
|    device_risk_history | risk_contributors | risk_alert_history | |
|    hotspot_client_sessions | hotspot_connection_events            |
+-------------------------------------------------------------------+

+-------------------------------------------------------------------+
|       Local Desktop Deployment (WIFINEXUS.jar — Java 21)          |
|  Java Swing + Java2D SOC Dashboard  <--->  Local MySQL 8.x        |
|        |                                                          |
|        +---> TCP Port 5000 (SAFE/ALERT/PING/PONG) ---> ESP32 DevKit
|        +---> HMAC-SHA256 Companion API --------------> Android APK
|        +---> Optional `--bridge` HTTPS Relay --------> Render API
+-------------------------------------------------------------------+
```

---

## 4. Repository Structure & Java Packages

| Path | Description |
|---|---|
| `src/com/wifinexus/Main.java` | Main entry point supporting Desktop Swing, `--api-only` cloud mode, and `--bridge` relay mode |
| `src/com/wifinexus/ui/` | Java Swing & Java2D UI (`AdminLogin`, `AdminSetup`, `Dashboard`, `NetworkIntelligencePanel`, `HotspotDeviceMonitoringPanel`) |
| `src/com/wifinexus/intelligence/` | Weighted risk scoring, safety calculator, device risk evaluator, rule-based/statistical behaviour analyzer, threat impact, auto-defense, alert manager, history, recommendations, and background monitor |
| `src/com/wifinexus/hotspot/` | Pluggable hotspot discovery adapters, authorization matcher, client lifecycle repository, unauthorized response service, connection history DAO, and live manager |
| `src/com/wifinexus/access/` | Bidirectional AP enforcement adapters (`SamsungHotspotMonitoringAdapter`, `AndroidHotspotCompanionAdapter`, `RouterMacFilterAdapter`, `RadiusAccessControlAdapter`) |
| `src/com/wifinexus/database/` | JDBC connection pooling (`DatabaseConnection`), DAOs, PBKDF2 admin auth, alerts, and audit logging |
| `src/com/wifinexus/network/` | `WifinexusTcpServer` (port 5000), `WifinexusWebApiServer`, `NetworkDeviceScanner`, and `WifinexusBridgeAgent` |
| `src/com/wifinexus/soc/` | Pure-Java server-side rendered SOC dashboard components |
| `web/` | Static frontend deployed to GitHub Pages (`index.html`, `style.css`, `app.js`, `assets/`, `backend-config.json`) |
| `firmware/esp32/` | ESP-IDF C firmware source (`hello_world_main.c`, `wifinexus_config.h.example`, `CMakeLists.txt`) |
| `android-companion/` | Android Hotspot Controller companion source (`src/`, `build-apk.sh`, `AndroidManifest.xml`) |
| `sql/wifinexus_init.sql` | Base MySQL schema initialization script |
| `docs/` | Hardware wiring guide ([HARDWARE_WIRING.md](docs/HARDWARE_WIRING.md)), Android companion guide ([ANDROID_COMPANION.md](docs/ANDROID_COMPANION.md)), and testing report ([TESTING_REPORT.md](docs/TESTING_REPORT.md)) |
| `Dockerfile` & `render.yaml` | Production multi-stage Java 21 Docker image and Render Blueprint |
| `.github/workflows/deploy.yml` | GitHub Actions workflow deploying `web/` to GitHub Pages |

---

## 5. Hardware & ESP32 Information

The physical IoT alert node uses an **ESP32-WROOM-32 DevKit V1** communicating with the Java desktop application over TCP port `5000`:

| Component | ESP32 GPIO | Function |
|---|---|---|
| **Green Status LED** (+ 220 Ω resistor) | **GPIO 18** | ON when `SAFE` received; OFF during `ALERT` or disconnect |
| **Red Alert LED** (+ 220 Ω resistor) | **GPIO 19** | ON when `ALERT` received; OFF during `SAFE` or disconnect |
| **SSD1306 I2C OLED (128x64)** | **GPIO 21 (SDA), GPIO 22 (SCL)** | Displays Wi-Fi, TCP Server, and Security status (`0x3C`) |
| **Active Buzzer** (local ESP-IDF build) | **GPIO 23 (+), GND (−)** | Sounds immediately on `ALERT`/threat; turns OFF on `SAFE` |

See [docs/HARDWARE_WIRING.md](docs/HARDWARE_WIRING.md) for wiring diagrams and TCP protocol commands (`SAFE`, `ALERT`, `STATUS`, `PING`, `PONG`). Copy `firmware/esp32/main/wifinexus_config.h.example` to `wifinexus_config.h` locally before building with ESP-IDF (never commit real Wi-Fi passwords).

---

## 6. Android Companion Application

The `android-companion/` directory contains the native Android Hotspot Controller companion source code communicating with the Java desktop app over HMAC-SHA256 signed requests.

- **Important Samsung Galaxy A16 5G Platform Limitation:** Stock Android / Samsung One UI restricts `TETHER_PRIVILEGED` to system apps and does not expose a public client-blocking or client-enumeration API to connected Wi-Fi laptops. WIFINEXUS reports this honestly (`MONITORING_ONLY` / `BLOCKING UNAVAILABLE`) rather than faking client blocking or fabricating live clients. See [docs/ANDROID_COMPANION.md](docs/ANDROID_COMPANION.md) for details.

---

## 7. Database Information

WIFINEXUS uses **MySQL 8.x** (local MySQL for desktop mode; TiDB Cloud Serverless MySQL-compatible cluster for cloud mode). `DatabaseConnection.ensureSchemaReady()` verifies and creates all required tables non-destructively on startup:

- **Core Tables:** `admins` (view `admin_users`), `devices`, `employees`, `security_alerts`, `server_security_logs` (view `connection_logs`), `access_point_config`, `enforcement_audit_logs`
- **Risk Intelligence Tables:** `network_risk_history`, `device_risk_history`, `risk_contributors`, `security_recommendations`, `risk_alert_history`
- **Hotspot Monitoring Tables:** `hotspot_client_sessions`, `hotspot_connection_events`

---

## 8. Requirements

### Software Requirements
- **Java Development Kit (JDK) 21** (OpenJDK 21 / Eclipse Temurin 21)
- **MySQL 8.0+** (or MySQL-compatible TiDB Cloud Serverless for cloud deployment)
- **Linux (`iproute2`, optional `nmap`)** for local subnet scanning and ARP correlation
- **Optional:** Eclipse IDE (configured via `.project`, `.classpath`, and `WIFINEXUS.launch`), Docker, ESP-IDF (for flashing ESP32)

### Hardware Requirements (Optional for Full IoT Mode)
- ESP32-WROOM-32 DevKit V1, SSD1306 128x64 I2C OLED, Green & Red LEDs with 220 Ω resistors, Active Buzzer (GPIO 23), breadboard & jumper wires
- Wi-Fi Router (OpenWrt/RADIUS for active AP blocking) or Mobile Hotspot (Samsung Galaxy A16 5G in Monitoring Only mode)

---

## 9. Installation & Running the Desktop Application

### Option A: Run the Prebuilt Verified JAR (Recommended)
1. Download `WIFINEXUS.jar` from the [Latest Stable Release](https://github.com/udhaya6639tech/UDHAYA_2117250020488_WIFINEXUS/releases/tag/v2.5.0).
2. Verify the SHA-256 checksum:
   ```bash
   sha256sum WIFINEXUS.jar
   # Expected: a0ba028879adeeb582fcb5e8f08b580cc1416967037e00dd1be0012c3d5e994d
   ```
3. Copy `config.properties.example` to `config.properties` next to `WIFINEXUS.jar` and set your local MySQL credentials (or export `WIFINEXUS_DB_URL`, `WIFINEXUS_DB_USER`, `WIFINEXUS_DB_PASSWORD`).
4. Initialize your MySQL database (`CREATE DATABASE IF NOT EXISTS wifinexus;`) or import `sql/wifinexus_init.sql`.
5. Launch the Java 21 Swing desktop application:
   ```bash
   java -jar WIFINEXUS.jar
   ```

### Option B: Build from Source or Run in Eclipse IDE
```bash
git clone https://github.com/udhaya6639tech/UDHAYA_2117250020488_WIFINEXUS.git
cd UDHAYA_2117250020488_WIFINEXUS
cp config.properties.example config.properties
# Edit config.properties with your local MySQL credentials
./build-jar.sh
java -jar WIFINEXUS.jar
```
To develop in **Eclipse IDE**, import the folder as an existing Java project (`File -> Import -> Existing Projects into Workspace`) and run `WIFINEXUS.launch` (`com.wifinexus.Main`).

---

## 10. Deployed Website & Backend Configuration

- **Public Website:** **https://udhaya6639tech.github.io/UDHAYA_2117250020488_WIFINEXUS/**
- **Live Cloud Backend:** `https://wifinexus-backend.onrender.com` (Docker Java 21 `--api-only` + TiDB Cloud Serverless MySQL)

### Important Note on GitHub Pages & Backend Architecture
GitHub Pages hosts **static frontend files only** (`web/`). It cannot directly execute Java 21 code, open local TCP port `5000` for an ESP32, or connect to a local laptop MySQL database.

To keep the public `.github.io` website genuinely functional without fake demo data:
- The static frontend loads `web/backend-config.json` and communicates over HTTPS with the separate **Java 21 Docker backend on Render** backed by **TiDB Cloud Serverless MySQL**.
- On the Render Free tier, the first request after ~15 minutes of inactivity may take 30–60 seconds while the container wakes up.
- Hardware-bound features (local ESP32 TCP port `5000` LED/buzzer control and local subnet Nmap discovery) run on your local Java 21 desktop application (`WIFINEXUS.jar`), or can optionally relay telemetry to the cloud API via `./start-laptop-bridge.sh` (`--bridge` mode).

### Running the Backend Locally via Docker
```bash
cp .env.docker.example .env
# Populate database credentials in .env (never commit .env)
docker compose up --build
```

---

## 11. Security Hygiene

- All secrets, local credentials (`config.properties`, `.env`, `wifinexus_config.h`), signing keystores (`*.keystore`, `*.jks`), and build artifacts are excluded via `.gitignore`.
- Never commit database passwords, API tokens, or Wi-Fi passwords into the repository.
