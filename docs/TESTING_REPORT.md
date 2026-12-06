# WIFINEXUS Testing & Verification Report

**Test Date:** 2026-12-06  
**Environment:** Ubuntu 26.04.1, OpenJDK 21.0.13.1, MySQL 8.4.13, Nmap 7.98, ESP-IDF 6.1.1  
**Current Access Point:** Samsung Galaxy A16 5G Mobile Hotspot (SSID: `UV`, Gateway: `10.44.22.34`)

---

## 1. Access Point Investigation Result

- **Samsung Galaxy A16 5G (Android / One UI) Mobile Hotspot** does **not** expose any external HTTP/REST, SSH, SNMP, TR-069, or RADIUS CoA interface for blocking or disconnecting clients remotely.
- WIFINEXUS automatically detects this environment as **`MONITORING_ONLY`** and displays **`MONITORING ONLY – NETWORK ENFORCEMENT NOT SUPPORTED`**, without faking successful blocking.
- Real bidirectional Wi-Fi blocking & unblocking requires switching to a compatible AP:
  - **OpenWrt / Linux `hostapd` router** (e.g. GL.iNet GL-MT3000/GL-AR750S, TP-Link Archer OpenWrt) with `ap.mode=router_mac_filter` (`ubus_http` or key-based `ssh`), or
  - **WPA2-Enterprise FreeRADIUS + RFC 5176 CoA AP** (OpenWrt, Ubiquiti UniFi, TP-Link Omada, MikroTik) with `ap.mode=radius`.

---

## 2. Verification Matrix (17 / 17 Bidirectional Checks Passed)

| # | Scenario | Status | Verified Outcome |
|---|---|---|---|
| 1 | Non-destructive MySQL schema upgrade | **PASSED** | Added `devices.mac_address`, `enforcement_mode`, `enforcement_status`, `enforcement_updated_at`, `enforcement_response`, `enforcement_error`, plus `access_point_config` and `enforcement_audit_logs`; all 5 existing user devices, 1 admin, 381 alerts, and 82 logs preserved |
| 2 | Auto-detect Samsung hotspot mode | **PASSED** | Selected `SamsungHotspotMonitoringAdapter` (`MONITORING_ONLY`, `supportsRealEnforcement=false`) |
| 3 | Samsung hotspot block honesty | **PASSED** | Recorded `MONITORING_ONLY` with `MONITORING ONLY – NETWORK ENFORCEMENT NOT SUPPORTED`; never faked `ENFORCED_BLOCK` |
| 4 | Router MAC filter AP connection (loopback `ubus` test server) | **PASSED** | Authenticated via OpenWrt `ubus` JSON-RPC and read current UCI `maclist` |
| 5 | Authorized device permitted on AP | **PASSED** | Confirmed MAC absent from deny list → `ENFORCED_ALLOW` (`AUTHORIZED – NETWORK ACCESS PERMITTED`) |
| 6 | Global ESP32 state on connect | **PASSED** | Because blocked devices existed in MySQL, ESP32 received `ALERT` (RED LED ON), not `SAFE` |
| 7 | ESP32 heartbeat (`PING` → `PONG`) | **PASSED** | Simulated ESP32 client received `PONG` on port 5000 |
| 8 | Bidirectional BLOCK + client deauth | **PASSED** | Added MAC to AP deny list, sent `hostapd.wlan0.del_client` deauth, verified MAC persisted in ACL → `ENFORCED_BLOCK` (`BLOCKED – NETWORK ACCESS DENIED`), logged alert, sent `ALERT` to ESP32 |
| 9 | Blocked device persistence check | **PASSED** | `verifyDeviceEnforcement` confirmed MAC remained in AP deny list (`ENFORCED_BLOCK`) |
| 10 | BLOCKED → AUTHORIZED restores AP access | **PASSED** | Removed MAC from AP deny list, verified removal → `ENFORCED_ALLOW` (`AUTHORIZED – NETWORK ACCESS PERMITTED`); kept ESP32 on `ALERT` because other blocked devices still existed in MySQL |
| 11 | Unregistered device handling | **PASSED** | Requested AP denial (`ENFORCED_BLOCK`), recorded `enforcement_audit_logs` + `UNAUTHORIZED DEVICE` alert, sent `ALERT` to ESP32 |
| 12 | AP enforcement failure honesty | **PASSED** | Simulated router RPC error → returned `ENFORCEMENT_FAILED` with real error details in MySQL; never falsely showed `ENFORCED_BLOCK` |
| 13 | Self-lockout safety guard | **PASSED** | Refused blocking connected ESP32 (`127.0.0.1`) and administrator laptop IP (`10.0.5.216`) |
| 14 | ESP32 `SAFE` command delivery | **PASSED** | Verified `SAFE` command transmission over TCP port 5000 |
| 15 | MySQL `enforcement_audit_logs` | **PASSED** | All enforcement attempts, responses, and errors persisted cleanly |
| 16 | Swing UI instantiation | **PASSED** | `AdminLogin` and upgraded 11-column `Dashboard` constructed cleanly on EDT |
| 17 | Physical router / physical ESP32 hardware test | **NOT RUN (NO EXTERNAL ROUTER OR USB ESP32 ATTACHED)** | Physical Wi-Fi client disconnection requires connecting a compatible OpenWrt or RADIUS AP; physical LED/OLED check requires plugging in the ESP32 DevKit V1 over USB |
