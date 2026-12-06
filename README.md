# WIFINEXUS – AI-Powered Corporate Wi-Fi Security System

**Live Web Dashboard (GitHub Pages):** [https://udhaya6639tech.github.io/WIFINEXUS/](https://udhaya6639tech.github.io/WIFINEXUS/)  
**GitHub Repository:** [https://github.com/udhaya6639tech/WIFINEXUS](https://github.com/udhaya6639tech/WIFINEXUS)

A desktop, IoT, Android, and browser cybersecurity monitoring and alert system built with **Java Swing**, **MySQL 8.4**, **Nmap**, **ESP32-WROOM-32 (ESP-IDF 6.1.1)**, and **Android**.

---

## 1. Architecture & Project Structure

```text
/home/udhayavasu/eclipse-workspace/WIFINEXUS/
├── .project & .classpath          # Portable Eclipse Java project metadata
├── build-jar.sh                   # One-command fat JAR build script
├── config.properties.example      # Configuration template (copy to config.properties)
├── lib/
│   └── mysql-connector-j-26.10.0.jar
├── resources/
│   └── default-config.properties  # Non-sensitive defaults bundled in JAR
├── sql/
│   └── wifinexus_init.sql         # Fresh MySQL installation & non-destructive schema script
├── docs/
│   ├── HARDWARE_WIRING.md         # ESP32 DevKit V1 GPIO & OLED wiring guide
│   └── TESTING_REPORT.md          # Real verification & test results
├── deliverables/
│   ├── runnable-jar/              # Standalone WIFINEXUS.jar + config template + launcher
│   ├── sql/                       # Database initialization script copy
│   ├── esp32-firmware/            # Sanitized ESP32 ESP-IDF firmware source
│   └── docs/                      # Documentation & testing report
└── src/com/wifinexus/
    ├── Main.java                  # Application entry point & shutdown hook
    ├── access/
    │   ├── AccessControlMode.java # MONITORING_ONLY, ROUTER_MAC_FILTER, WPA2_ENTERPRISE_RADIUS
    │   ├── EnforcementState.java  # ENFORCEMENT_PENDING, ENFORCED_BLOCK, ENFORCED_ALLOW, ENFORCEMENT_FAILED, MONITORING_ONLY
    │   ├── DeviceTarget.java      # Target device descriptor (ID, name, IP, MAC, type)
    │   ├── EnforcementResult.java # Verified AP enforcement outcome & error details
    │   ├── NetworkAccessController.java # Modular bidirectional AP enforcement interface
    │   ├── SamsungHotspotMonitoringAdapter.java # Honest monitoring-only mode for Samsung Galaxy hotspot
    │   ├── RouterMacFilterAdapter.java # Real bidirectional OpenWrt/hostapd MAC filter + deauth (ubus HTTP / SSH)
    │   ├── RadiusAccessControlAdapter.java # WPA2-Enterprise FreeRADIUS radcheck + RFC 5176 CoA Disconnect
    │   ├── AccessControllerFactory.java # Automatic AP enforcement mode detection
    │   └── AccessControlService.java # Orchestrator: DB + AP + self-protection + global ESP32 state
    ├── config/
    │   ├── AppConfig.java         # External config.properties & env var loader
    │   └── AppLogger.java         # Thread-safe in-app log buffer (password-redacted)
    ├── database/
    │   ├── DatabaseConnection.java # JDBC connection, health check & non-destructive schema migration
    │   ├── AdminManager.java      # PBKDF2 admin registration & login
    │   ├── AdminPasswordUtil.java # PBKDF2WithHmacSHA256 (210,000 iterations)
    │   ├── DeviceDAO.java         # Device CRUD, IPv4 & duplicate validation
    │   ├── DeviceValidator.java   # Strict Authorized vs Blocked vs Offline validation
    │   ├── DeviceStatusUpdater.java # Updates live Online/Offline without altering Authorization
    │   ├── SecurityAlertManager.java # Alert creation, deduplication & resolution
    │   ├── SecurityAlertLogger.java  # Admin action audit logging
    │   ├── ServerSecurityMonitor.java # TCP connection audit logs
    │   └── EmployeeDAO.java       # Corporate employee management DAO
    ├── network/
    │   ├── NetworkDeviceScanner.java # Dynamic subnet/gateway Nmap scanner
    │   └── WifinexusTcpServer.java   # Multi-threaded ESP32 TCP server (Port 5000)
    └── ui/
        ├── AdminLogin.java        # Dark-themed login & initial setup access
        ├── AdminSetup.java        # Initial & additional administrator registration
        ├── Dashboard.java         # Complete dark cybersecurity SOC dashboard
        ├── DashboardFrame.java    # Legacy frame (preserved)
        ├── DevicePanel.java       # Reusable device panel (preserved)
        └── EmployeePanel.java     # Corporate employee management panel
```

ESP32 firmware source lives at:
- `/home/udhayavasu/Desktop/WIFINEXUS_ESP32` (live ESP-IDF v6.1.1 project)

---

## 2. System Requirements

1. **Ubuntu Linux** (desktop session for Swing GUI)
2. **Java 21 or newer** (`openjdk-21-jdk` or Eclipse bundled JRE 25)
3. **MySQL Server 8.x** (`sudo apt install mysql-server`)
4. **Nmap** (`sudo apt install nmap`) – required for subnet host discovery
5. **ESP-IDF v6.1.1** (for compiling/flashing the ESP32-WROOM-32 DevKit V1)

---

## 3. MySQL Database Setup (Fresh Installation)

If you are setting up on a fresh machine, run the SQL script:

```bash
sudo systemctl start mysql
sudo mysql < sql/wifinexus_init.sql
```

Create a local database user (replace `YOUR_STRONG_PASSWORD`):

```sql
CREATE USER IF NOT EXISTS 'wifinexus_user'@'localhost' IDENTIFIED BY 'YOUR_STRONG_PASSWORD';
GRANT ALL PRIVILEGES ON wifinexus.* TO 'wifinexus_user'@'localhost';
FLUSH PRIVILEGES;
```

> **Preserving Existing Data:** `sql/wifinexus_init.sql` uses `CREATE TABLE IF NOT EXISTS`, and `DatabaseConnection.ensureSchemaReady()` runs non-destructive column checks (`authorization_status`, `connection_status`, `resolved_at`, `resolved_by`) plus compatibility views (`admin_users` -> `admins`, `connection_logs` -> `server_security_logs`). Existing user data is never deleted or reset.

---

## 4. Configuration (No Hardcoded Passwords)

Copy `config.properties.example` to `config.properties` (either in the project root or next to `WIFINEXUS.jar`):

```bash
cp config.properties.example config.properties
```

Edit `config.properties` with your local MySQL credentials:

```properties
db.url=jdbc:mysql://localhost:3306/wifinexus?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&connectTimeout=5000&socketTimeout=15000
db.user=wifinexus_user
db.password=YOUR_LOCAL_PASSWORD
tcp.port=5000
network.scan.subnet=auto
network.gateway.ip=auto
network.nmap.path=/usr/bin/nmap
```

Environment variables also override `config.properties`:
- `WIFINEXUS_DB_URL`
- `WIFINEXUS_DB_USER`
- `WIFINEXUS_DB_PASSWORD`
- `WIFINEXUS_TCP_PORT`
- `WIFINEXUS_SCAN_SUBNET`
- `WIFINEXUS_NMAP_PATH`

---

## 5. Importing and Running in Eclipse IDE

1. Open **Eclipse IDE** and select workspace `/home/udhayavasu/eclipse-workspace`.
2. If `WIFINEXUS` is not already listed in **Package Explorer**:
   - Go to **File → Import → General → Existing Projects into Workspace**.
   - Browse to `/home/udhayavasu/eclipse-workspace/WIFINEXUS`.
   - Click **Finish**.
3. Right-click `WIFINEXUS` → **Refresh** (`F5`) so Eclipse picks up `lib/mysql-connector-j-26.10.0.jar`, `resources/`, and updated `.classpath`.
4. Ensure `config.properties` exists in the `WIFINEXUS` project root with your local MySQL password.
5. Expand `src/com/wifinexus/Main.java`, right-click → **Run As → Java Application**.
6. Sign in with your administrator credentials (or click **INITIAL SETUP** on a fresh database).

---

## 6. Building and Running the Standalone Runnable JAR

### Build from Terminal (Auto-Syncs Desktop)
```bash
cd /home/udhayavasu/eclipse-workspace/WIFINEXUS
./build-jar.sh
```
This compiles all Java sources (`--release 21`) into `bin/`, bundles `mysql-connector-j-26.10.0.jar` and resources into `deliverables/runnable-jar/WIFINEXUS.jar`, sets `Main-Class: com.wifinexus.Main`, and automatically syncs the latest JAR and runtime files into `/home/udhayavasu/Desktop/WIFINEXUS/`.

### Run from Ubuntu Desktop (Recommended Double-Click)
- Double-click **WIFINEXUS** (`~/Desktop/WIFINEXUS.desktop`) on your Ubuntu Desktop (if Ubuntu asks once, right-click it and select **Allow Launching**).
- You can also double-click `~/Desktop/WIFINEXUS/WIFINEXUS.jar` directly (associated with OpenJDK 21 Runtime with execute permission enabled) or run from terminal:
```bash
cd /home/udhayavasu/Desktop/WIFINEXUS
java -jar WIFINEXUS.jar
```

---

## 7. Building and Flashing ESP32 Firmware

1. Edit `/home/udhayavasu/Desktop/WIFINEXUS_ESP32/main/wifinexus_config.h` (created from `wifinexus_config.h.example`):
   - Set `WIFI_SSID` and `WIFI_PASSWORD` to your mobile hotspot credentials.
   - Set `SERVER_IP` to your Ubuntu laptop's current IP on the mobile hotspot (`ip -4 addr show`).
2. Register the ESP32's hotspot IP as **Authorized** in WIFINEXUS (**WI-FI DEVICES → ADD DEVICE**).
3. Build and flash via ESP-IDF:
   ```bash
   source ~/.espressif/v6.1.1/esp-idf/export.sh
   cd ~/Desktop/WIFINEXUS_ESP32
   idf.py build
   idf.py -p /dev/ttyUSB0 flash monitor
   ```
4. See [docs/HARDWARE_WIRING.md](docs/HARDWARE_WIRING.md) for the two-LED and OLED pin connections (no buzzer).

---

## 8. Completed Features

- **Administrator Authentication**: PBKDF2-SHA256 hashed passwords, first-time initial setup, and authenticated additional admin registration.
- **Dark Cybersecurity SOC Dashboard**: 9 working sections (Overview, Wi-Fi Devices, Network Monitor, Security Alerts, Server Monitor, ESP32 Controls, Database Monitor, Application Logs, Admin & Staff) with background `SwingWorker` execution so the UI never freezes.
- **Device Registry & Security Enforcement**: Strict IPv4 validation, duplicate ID/IP prevention, separate `authorization_status` (`Authorized`/`Blocked`) and `connection_status` (`Online`/`Offline`) so `Offline` devices are never accidentally treated as `Authorized`.
- **Dynamic Nmap Network Monitoring**: Auto-detects active interface, local IP, default gateway, and subnet CIDR; caps wider-than-`/24` subnets safely; clearly distinguishes **Detected Network Devices** from **Administrator-Registered Devices**; deduplicates alerts in memory and MySQL.
- **ESP32 TCP Server & Hardware Controls**: Thread-safe TCP server on port 5000 with `SAFE`/`ALERT`/`STATUS`/`PING`/`PONG` protocol, live heartbeat telemetry, controlled reconnect backoff, and two-LED (Green GPIO 18 / Red GPIO 19) + SSD1306 OLED (SDA GPIO 21 / SCL GPIO 22) control (no buzzer).
- **Alert Resolution & Audit Trail**: Filterable alert center with single/bulk alert resolution and automatic `SAFE` recovery when all alerts are cleared.
- **Standalone Runnable JAR**: Self-contained `WIFINEXUS.jar` requiring only Java 21+, MySQL, and Nmap.

---

## 9. Known Technical Limitations (Honest Disclosure)

1. **Mobile Hotspot Client Isolation & Disconnection**: A Samsung mobile hotspot does not expose enterprise RADIUS/802.1X or SNMP/SSH deauthentication APIs. Java **cannot** forcibly disconnect or block Wi-Fi association at the hotspot radio layer; WIFINEXUS provides realistic subnet monitoring, authorization checking, TCP access rejection, database alert logging, and physical ESP32 LED/OLED alerts.
2. **Nmap Discovery Coverage**: Running Nmap as a non-root user relies on ICMP/TCP host discovery rather than raw ARP scanning (`-PR`). Mobile phones in deep sleep, devices with host firewalls blocking pings/probes, or hotspots with AP/client isolation enabled may not appear in every scan.
3. **Dynamic DHCP IPs**: Mobile hotspots assign IPs via DHCP, so the laptop's IP (`SERVER_IP` in ESP32 config) or a client device's IP can change across hotspot restarts. Update `SERVER_IP` or device registry records if the hotspot subnet/IP changes.
4. **Wide Subnets**: On networks larger than `/24` (e.g., `/21` or `/16`), auto-detection caps the default scan range to the local `/24` around the host IP to avoid multi-minute scans; administrators can type any custom CIDR in the Network Monitor target box.

---

## 10. Live Web Application, Docker Cloud Backend & Laptop Bridge

The repository includes a live-only, responsive dark-cybersecurity web frontend under `web/` (`web/index.html`, `web/style.css`, `web/app.js`, `web/backend-config.json`) deployed automatically via `.github/workflows/deploy.yml` to:

- **Permanent Frontend URL (GitHub Pages):** https://udhaya6639tech.github.io/WIFINEXUS/

### Architecture: Cloud Docker Backend + Persistent MySQL + Laptop Bridge Agent

1. **GitHub Pages (`web/`)**: Serves the permanent HTTPS frontend with **no demo or simulated data**. Displays explicit `CONNECTED`, `DISCONNECTED`, and `BACKEND UNAVAILABLE` states, and authenticates administrators via PBKDF2-SHA256 against MySQL.
2. **Dockerized Java 21 REST Backend (`Dockerfile`, `docker-compose.yml`, `railway.json`, `render.yaml`)**: Runs `com.wifinexus.Main --api-only` with `WIFINEXUS_CLOUD_MODE=true`, connected to a persistent external MySQL database via environment variables (`WIFINEXUS_DB_URL`, `WIFINEXUS_DB_USER`, `WIFINEXUS_DB_PASSWORD`, or Railway's `MYSQL*` variables) with health check `GET /api/health`.
3. **Secure Laptop-Side Bridge Agent (`start-laptop-bridge.sh` / `--bridge`)**: Because a cloud server cannot directly reach an ESP32 or scan a private mobile hotspot subnet (`10.44.22.0/24`), the Ubuntu laptop runs an outbound HTTPS bridge authenticated with `X-WIFINEXUS-BRIDGE-TOKEN`. It hosts local TCP port `5000` for the physical ESP32-WROOM-32, executes live Ubuntu Nmap scans when requested from the web dashboard, and pushes real telemetry back to the cloud backend.

### Local Docker Compose Test
```bash
cp .env.docker.example .env
# Edit .env with strong passwords and random WIFINEXUS_BRIDGE_TOKEN
docker compose up --build
```

### Start the Laptop Bridge Agent (for Physical ESP32 + Hotspot Nmap)
```bash
export WIFINEXUS_CLOUD_URL="https://<your-deployed-backend-domain>"
export WIFINEXUS_BRIDGE_TOKEN="<same-token-configured-in-cloud>"
./start-laptop-bridge.sh
```

### Update the Live Website After Future Changes
```bash
cd /home/udhayavasu/eclipse-workspace/WIFINEXUS
git add web/ README.md
git commit -m "Update WIFINEXUS web dashboard"
git push origin main
```
GitHub Actions (`.github/workflows/deploy.yml`) automatically redeploys `web/` to GitHub Pages within ~1 minute.

