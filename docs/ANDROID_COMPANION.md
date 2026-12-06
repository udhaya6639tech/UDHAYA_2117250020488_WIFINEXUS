# WIFINEXUS – Android Hotspot Controller Companion Guide

**Application Name:** `WIFINEXUS Hotspot Controller`  
**Package Name:** `com.wifinexus.hotspotcontroller`  
**APK Deliverable:** `/home/udhayavasu/Desktop/WIFINEXUS_Hotspot_Controller.apk`  
**Target Phone:** Samsung Galaxy A16 5G (`SM-A166P/DS`, Android 14–16 / One UI 6.1–8.5)

---

## 1. Critical Android Hotspot Control Investigation

| Mechanism / API | Available to Third-Party APK on Samsung Galaxy A16 5G? | Technical Explanation |
|---|---|---|
| `TetheringManager` / `TetheringEventCallback.onClientsChanged` | **NO (System-only)** | Requires `android.permission.TETHER_PRIVILEGED` (`signature\|privileged`), reserved strictly for OEM/system apps in `/system/priv-app/`. Third-party APKs receive `SecurityException`. |
| `SoftApConfiguration` client blocklist / force-disconnect | **NO (System-only)** | Requires `TETHER_PRIVILEGED` / `NETWORK_SETTINGS` + platform signing key. |
| `/proc/net/arp` & `ip neigh` MAC address reading | **NO (Restricted Android 10+)** | Denied by Android SELinux (`EACCES`) for non-privileged apps on Android 10–16. |
| `WifiManager.LocalOnlyHotspotReservation` | **Partial (Not suitable)** | Creates an app-owned local-only hotspot **without internet sharing** and still has **no individual-client disconnect API**. |
| Samsung Knox SDK (`WifiPolicy`) | **NO for standard APK** | Requires a paid/approved Knox Platform for Enterprise (KPE) license + `KNOX_WIFI` + Device Owner MDM provisioning, and still does not provide a public third-party per-client hotspot kick API. |
| Documented standard APIs (`NetworkInterface`, Foreground Service, HMAC HTTP Server, Notifications, Hotspot Settings Intent) | **YES (Implemented)** | Detects active hotspot interface (`swlan0`/`ap0`) & gateway IP (`10.44.22.34`), maintains secure paired desktop communication on port `8765`, syncs `AUTHORIZED`/`UNAUTHORIZED` device states, raises owner alert notifications, and opens native Samsung Mobile Hotspot Settings in one tap (without Accessibility automation). |

---

## 2. Build, Install & Pair Commands

### Rebuild APK from Ubuntu
```bash
cd /home/udhayavasu/eclipse-workspace/WIFINEXUS/android-companion
./build-apk.sh
```
Output: `/home/udhayavasu/Desktop/WIFINEXUS_Hotspot_Controller.apk`

### Install on Samsung Galaxy A16 5G
- **Option 1 (USB / File Transfer):** Copy `/home/udhayavasu/Desktop/WIFINEXUS_Hotspot_Controller.apk` to your phone's `Downloads` folder, tap it in **My Files**, allow installing from unknown sources when prompted, and tap **Install**.
- **Option 2 (ADB, if USB debugging is enabled):**
  ```bash
  adb install -r /home/udhayavasu/Desktop/WIFINEXUS_Hotspot_Controller.apk
  ```

### Pair with WIFINEXUS Desktop
1. Enable your Samsung Mobile Hotspot (`UV`) and open **WIFINEXUS Hotspot Controller** on the phone.
2. Note the **Pairing Token** and **Phone IP** (e.g., `10.44.22.34`, port `8765`) displayed on screen.
3. Open **WIFINEXUS** on Ubuntu → go to **WI-FI DEVICES** → click **PAIR ANDROID PHONE**.
4. Enter `auto` (or `10.44.22.34`), port `8765`, and paste the **Pairing Token**, then click **OK**.
5. WIFINEXUS verifies HMAC-SHA256 pairing via `GET_HOTSPOT_STATUS` and activates `ANDROID_HOTSPOT_COMPANION` mode.
