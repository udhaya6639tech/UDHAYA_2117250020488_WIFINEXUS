package com.wifinexus.access;

import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DeviceDAO;
import com.wifinexus.database.DeviceValidator;
import com.wifinexus.database.EnforcementAuditDAO;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.network.NetworkDeviceScanner;
import com.wifinexus.network.WifinexusTcpServer;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Central bidirectional Wi-Fi access-control orchestrator.
 *
 * Coordinates:
 *  1. MySQL authorization status updates & enforcement state tracking
 *  2. Access Point enforcement via modular NetworkAccessController adapters
 *  3. Self-lockout protection (never disconnects admin laptop, ESP32, or gateway)
 *  4. Global ESP32 LED security state (never sends SAFE while blocked devices or
 *     unresolved security alerts remain)
 */
public final class AccessControlService {

    public static final class GlobalSecurityState {
        public final boolean safe;
        public final int unresolvedAlerts;
        public final int blockedDevices;
        public final String summary;

        public GlobalSecurityState(boolean safe, int unresolvedAlerts, int blockedDevices, String summary) {
            this.safe = safe;
            this.unresolvedAlerts = unresolvedAlerts;
            this.blockedDevices = blockedDevices;
            this.summary = summary;
        }
    }

    private static final Pattern ARP_MAC_PATTERN = Pattern.compile("lladdr\\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})");
    private static final DeviceDAO deviceDAO = new DeviceDAO();
    private static volatile NetworkAccessController activeController;
    // Set true when an administrator resolves an alert so the ESP32 GPIO 23 buzzer
    // immediately silences to SAFE and stays quiet until a NEW alert is generated.
    private static volatile boolean alarmSilencedByResolve = false;

    public static void clearAlarmSilencedFlag() {
        alarmSilencedByResolve = false;
    }

    public static boolean isAlarmSilencedByResolve() {
        return alarmSilencedByResolve;
    }

    /**
     * Immediately silences the ESP32 GPIO 23 buzzer (sends SAFE) when an administrator
     * resolves an unauthorized device alert, and prevents subsequent stale-alert syncs
     * from re-activating the buzzer until a genuinely new alert is raised.
     */
    public static void silenceEsp32BuzzerOnResolve(String reason) {
        alarmSilencedByResolve = true;
        if (WifinexusTcpServer.isEsp32Connected()) {
            WifinexusTcpServer.sendCommandToESP32("SAFE");
            AppLogger.security("ESP32-SYNC", "Buzzer silenced -> SAFE sent to ESP32 [trigger: " + reason + "]");
        }
        if (AppConfig.isCloudMode() && com.wifinexus.network.BridgeRelayState.isBridgeOnline()) {
            com.wifinexus.network.BridgeRelayState.enqueueAsync("ESP32_COMMAND", "SAFE");
        }
    }

    private AccessControlService() {
    }

    public static synchronized NetworkAccessController getController() {
        if (activeController == null) {
            reloadController();
        }
        return activeController;
    }

    public static synchronized NetworkAccessController reloadController() {
        activeController = AccessControllerFactory.createActiveController();
        AppLogger.info("ACCESS", "Active Access Control Adapter: " + activeController.getAdapterName()
                + " (mode=" + activeController.getMode() + ", supportsEnforcement=" + activeController.supportsRealEnforcement() + ")");
        persistAccessPointMetadata(activeController);
        return activeController;
    }

    /**
     * Allows testing or runtime switching to a specific controller instance.
     */
    public static synchronized void setController(NetworkAccessController controller) {
        activeController = controller != null ? controller : AccessControllerFactory.createActiveController();
        persistAccessPointMetadata(activeController);
    }

    private static void persistAccessPointMetadata(NetworkAccessController ctrl) {
        String gateway = "Unknown";
        try {
            gateway = NetworkDeviceScanner.detectNetworkContext("auto").gatewayIp;
        } catch (Exception ignored) {
        }
        String notes = ctrl.supportsRealEnforcement()
                ? "Active network enforcement configured via " + ctrl.getAdapterName()
                : EnforcementResult.MSG_MONITORING_ONLY;
        EnforcementAuditDAO.recordAccessPointState(
                AppConfig.getApName(),
                ctrl.getAccessPointType(),
                AppConfig.getApSsid(),
                gateway,
                ctrl.getManagementHost(),
                ctrl.getMode().name(),
                ctrl.supportsRealEnforcement(),
                notes
        );
    }

    // =========================================================================
    // BIDIRECTIONAL AUTHORIZE WORKFLOW
    // =========================================================================

    public static EnforcementResult authorizeDevice(DeviceTarget target, String actor) throws SQLException {
        if (target == null || target.deviceId == null || target.deviceId.isBlank()) {
            throw new IllegalArgumentException("Device ID is required to authorize a device.");
        }

        String resolvedMac = resolveBestMac(target);
        DeviceTarget enriched = new DeviceTarget(
                target.deviceId, target.deviceName, target.ipAddress, resolvedMac, target.deviceType
        );
        if (resolvedMac != null && !target.hasMacAddress()) {
            deviceDAO.updateMacIfMissing(target.ipAddress, resolvedMac);
        }

        NetworkAccessController controller = getController();

        // 1. Update authorization status & mark enforcement pending
        deviceDAO.updateAuthorizationStatus(enriched.deviceId, "Authorized");
        deviceDAO.updateEnforcementState(
                enriched.deviceId,
                controller.getMode().name(),
                EnforcementState.ENFORCEMENT_PENDING.name(),
                "Requesting network permission restoration from access point...",
                null
        );

        // 2. Request permission restoration through configured Wi-Fi access point
        EnforcementResult result = controller.allowDevice(enriched);

        // 3. Persist verified enforcement outcome in devices & audit table
        deviceDAO.updateEnforcementState(
                enriched.deviceId,
                result.mode.name(),
                result.state.name(),
                result.displayStatus + " | " + (result.apResponse != null ? result.apResponse : ""),
                result.errorDetails
        );

        EnforcementAuditDAO.logEnforcementEvent(
                enriched.deviceId,
                enriched.ipAddress,
                enriched.macAddress,
                "AUTHORIZE",
                result.mode.name(),
                result.state.name(),
                result.apResponse,
                result.errorDetails,
                actor
        );

        // 4. Clear scanner dedup & resolve open alerts for this IP
        if (enriched.ipAddress != null) {
            NetworkDeviceScanner.clearAlertCacheForIp(enriched.ipAddress);
            SecurityAlertManager.resolveAlertsForIp(enriched.ipAddress, actor);
        }

        // 5. Sync ESP32 based on GLOBAL security state (NEVER send SAFE if other threats remain)
        evaluateAndSyncEsp32State("Authorized device " + enriched.deviceId);
        com.wifinexus.intelligence.NetworkSecurityMonitor.requestAsyncRefresh("Authorized device " + enriched.deviceId);

        AppLogger.security("ACCESS", "AUTHORIZE " + enriched + " -> " + result.state + " (" + result.displayStatus + ")");
        return result;
    }

    // =========================================================================
    // BIDIRECTIONAL MARK UNAUTHORIZED WORKFLOW
    // =========================================================================

    public static EnforcementResult markDeviceUnauthorized(DeviceTarget target, String actor) throws SQLException {
        return blockDevice(target, actor);
    }

    public static EnforcementResult blockDevice(DeviceTarget target, String actor) throws SQLException {
        if (target == null || target.deviceId == null || target.deviceId.isBlank()) {
            throw new IllegalArgumentException("Device ID is required to mark a device unauthorized.");
        }

        String resolvedMac = resolveBestMac(target);
        DeviceTarget enriched = new DeviceTarget(
                target.deviceId, target.deviceName, target.ipAddress, resolvedMac, target.deviceType
        );
        if (resolvedMac != null && !target.hasMacAddress()) {
            deviceDAO.updateMacIfMissing(target.ipAddress, resolvedMac);
        }

        NetworkAccessController controller = getController();

        // Safety check: NEVER disconnect administrator's own laptop, ESP32 controller, or gateway
        String protectionReason = checkProtectedInfrastructure(enriched);
        if (protectionReason != null) {
            EnforcementResult blockedSelf = EnforcementResult.failed(
                    controller.getMode(),
                    "Safety protection prevented disconnecting infrastructure device",
                    protectionReason
            );
            EnforcementAuditDAO.logEnforcementEvent(
                    enriched.deviceId, enriched.ipAddress, enriched.macAddress,
                    "UNAUTHORIZED_REJECTED_SAFETY", controller.getMode().name(),
                    blockedSelf.state.name(), blockedSelf.apResponse, blockedSelf.errorDetails, actor
            );
            AppLogger.warn("ACCESS", "Safety guard prevented marking unauthorized " + enriched + ": " + protectionReason);
            return blockedSelf;
        }

        // 1. Update authorization status in MySQL & mark enforcement pending
        deviceDAO.updateAuthorizationStatus(enriched.deviceId, "Unauthorized");
        deviceDAO.updateEnforcementState(
                enriched.deviceId,
                controller.getMode().name(),
                EnforcementState.ENFORCEMENT_PENDING.name(),
                "Requesting network disconnection from access point / companion...",
                null
        );

        // 2. Request actual disconnection & denial through configured AP / paired Android companion
        EnforcementResult result = controller.blockDevice(enriched);

        // 3. Persist actual verified enforcement state (never fake ENFORCED_BLOCK)
        deviceDAO.updateEnforcementState(
                enriched.deviceId,
                result.mode.name(),
                result.state.name(),
                result.displayStatus + " | " + (result.apResponse != null ? result.apResponse : ""),
                result.errorDetails
        );

        EnforcementAuditDAO.logEnforcementEvent(
                enriched.deviceId,
                enriched.ipAddress,
                enriched.macAddress,
                "MARK_UNAUTHORIZED",
                result.mode.name(),
                result.state.name(),
                result.apResponse,
                result.errorDetails,
                actor
        );

        // 4. Record security alert in MySQL with honest enforcement detail
        String alertDesc = String.format(
                "Device '%s' (%s) marked UNAUTHORIZED by %s [%s]",
                enriched.deviceName != null ? enriched.deviceName : enriched.deviceId,
                enriched.deviceId,
                actor != null ? actor : "admin",
                result.state.name()
        );
        SecurityAlertManager.generateAlert(enriched.ipAddress, "UNAUTHORIZED DEVICE", alertDesc);

        // 5. Global ESP32 state -> ALERT (RED LED ON, GREEN LED OFF)
        evaluateAndSyncEsp32State("Marked device unauthorized: " + enriched.deviceId);
        com.wifinexus.intelligence.NetworkSecurityMonitor.requestAsyncRefresh("Marked device unauthorized: " + enriched.deviceId);

        AppLogger.security("ACCESS", "MARK_UNAUTHORIZED " + enriched + " -> " + result.state + " (" + result.displayStatus + ")");
        return result;
    }

    // =========================================================================
    // VERIFY AP ACCESS STATE
    // =========================================================================

    public static EnforcementResult verifyDeviceEnforcement(DeviceTarget target, String actor) throws SQLException {
        if (target == null) {
            throw new IllegalArgumentException("Target device is required.");
        }
        String resolvedMac = resolveBestMac(target);
        DeviceTarget enriched = new DeviceTarget(
                target.deviceId, target.deviceName, target.ipAddress, resolvedMac, target.deviceType
        );
        NetworkAccessController controller = getController();
        EnforcementResult result = controller.verifyDeviceAccess(enriched);

        if (enriched.deviceId != null && !enriched.deviceId.isBlank()) {
            deviceDAO.updateEnforcementState(
                    enriched.deviceId,
                    result.mode.name(),
                    result.state.name(),
                    result.displayStatus + " | " + (result.apResponse != null ? result.apResponse : ""),
                    result.errorDetails
            );
        }

        EnforcementAuditDAO.logEnforcementEvent(
                enriched.deviceId, enriched.ipAddress, enriched.macAddress,
                "VERIFY", result.mode.name(), result.state.name(),
                result.apResponse, result.errorDetails, actor
        );
        return result;
    }

    // =========================================================================
    // UNREGISTERED DEVICE DETECTION ENFORCEMENT
    // =========================================================================

    public static EnforcementResult handleUnregisteredDevice(String ipAddress, String macAddress,
                                                             String hostname, String subnet) {
        String resolvedMac = (macAddress != null && DeviceValidator.isValidMacAddress(macAddress))
                ? DeviceValidator.normalizeMacAddress(macAddress)
                : lookupMacFromLocalArp(ipAddress);

        DeviceTarget target = new DeviceTarget(
                null,
                (hostname != null && !hostname.isBlank() && !"-".equals(hostname)) ? hostname : "Unregistered Host",
                ipAddress,
                resolvedMac,
                "Unknown"
        );

        NetworkAccessController controller = getController();

        String protectionReason = checkProtectedInfrastructure(target);
        EnforcementResult result;
        if (protectionReason != null) {
            result = EnforcementResult.failed(controller.getMode(), "Skipped infrastructure host", protectionReason);
        } else {
            result = controller.blockDevice(target);
        }

        EnforcementAuditDAO.logEnforcementEvent(
                null, ipAddress, resolvedMac,
                "DENY_UNREGISTERED", result.mode.name(), result.state.name(),
                result.apResponse, result.errorDetails, "scanner"
        );

        String alertDescription = String.format(
                "Unregistered device (%s%s) detected on %s | Enforcement: %s",
                ipAddress,
                resolvedMac != null ? ", MAC=" + resolvedMac : "",
                subnet != null ? subnet : "hotspot",
                result.state.name()
        );
        SecurityAlertManager.generateAlertIfNotDuplicate(ipAddress, "UNAUTHORIZED DEVICE", alertDescription);

        // Ensure ESP32 turns RED LED ON
        evaluateAndSyncEsp32State("Unregistered device detected: " + ipAddress);
        com.wifinexus.intelligence.NetworkSecurityMonitor.requestAsyncRefresh("Unregistered device detected: " + ipAddress);
        return result;
    }

    // =========================================================================
    // GLOBAL ESP32 SECURITY STATE (NEVER SEND SAFE WHILE THREATS REMAIN!)
    // =========================================================================

    public static GlobalSecurityState getGlobalSecurityState() {
        try {
            int unresolved = SecurityAlertManager.getUnresolvedAlertCount();
            int unauthorized = deviceDAO.countUnauthorizedDevices();
            // Active hardware alarm (ESP32 Red LED + GPIO 23 Buzzer) silences to SAFE when
            // all open alerts are resolved OR immediately after an admin resolves an alert
            // (staying silenced until a brand-new unauthorized/security alert is generated).
            boolean safe = (unresolved == 0) || alarmSilencedByResolve;
            String summary;
            if (unresolved == 0 && unauthorized == 0) {
                summary = "NETWORK SAFE (0 open alerts, 0 unauthorized devices)";
            } else if (unresolved == 0) {
                summary = String.format("ALERTS RESOLVED (0 open alerts, %d unauthorized device(s) on watch)", unauthorized);
            } else if (alarmSilencedByResolve) {
                summary = String.format("ALARM SILENCED BY ADMIN (%d older alert(s), %d unauthorized device(s))",
                        unresolved, unauthorized);
            } else {
                summary = String.format("SECURITY ALERT (%d open alert(s), %d unauthorized device(s))", unresolved, unauthorized);
            }
            return new GlobalSecurityState(safe, unresolved, unauthorized, summary);
        } catch (SQLException e) {
            AppLogger.error("ACCESS", "Failed evaluating global security state", e);
            return new GlobalSecurityState(false, -1, -1, "DATABASE UNAVAILABLE — FAIL-SAFE ALERT STATE");
        }
    }

    /**
     * Evaluates overall system security across ALL devices and ALL unresolved alerts
     * and dispatches SAFE or ALERT to ESP32 accordingly.
     *
     * Never sends SAFE if any blocked device or active security alert remains.
     */
    public static GlobalSecurityState evaluateAndSyncEsp32State(String triggerReason) {
        GlobalSecurityState state = getGlobalSecurityState();
        if (WifinexusTcpServer.isEsp32Connected()) {
            String cmd = state.safe ? "SAFE" : "ALERT";
            WifinexusTcpServer.sendCommandToESP32(cmd);
            AppLogger.security("ESP32-SYNC",
                    "Global state -> " + cmd + " (" + state.summary + ") [trigger: " + triggerReason + "]");
        }
        return state;
    }

    // =========================================================================
    // SAFETY SELF-LOCKOUT PROTECTION & LOCAL ARP MAC DISCOVERY
    // =========================================================================

    public static String checkProtectedInfrastructure(DeviceTarget target) {
        if (target == null) {
            return null;
        }
        if ("ESP32".equalsIgnoreCase(target.deviceType)) {
            return "Refused to block ESP32 controller (" + target.ipAddress + ") to preserve security hardware link.";
        }
        String connectedEspIp = WifinexusTcpServer.getConnectedEsp32Ip();
        if (connectedEspIp != null && connectedEspIp.equals(target.ipAddress)) {
            return "Refused to block active ESP32 controller IP (" + connectedEspIp + ").";
        }

        // Protect administrator's own laptop IPs and MACs
        Set<String> localIps = new HashSet<>();
        Set<String> localMacs = new HashSet<>();
        collectLocalHostIdentifiers(localIps, localMacs);

        if (target.ipAddress != null && localIps.contains(target.ipAddress.trim())) {
            return "Refused to block administrator's own laptop IP (" + target.ipAddress + ").";
        }
        if (target.hasMacAddress() && DeviceValidator.isValidMacAddress(target.macAddress)) {
            String normMac = DeviceValidator.normalizeMacAddress(target.macAddress);
            if (localMacs.contains(normMac)) {
                return "Refused to block administrator's own laptop MAC (" + normMac + ").";
            }
        }

        try {
            String gw = NetworkDeviceScanner.detectNetworkContext("auto").gatewayIp;
            if (gw != null && gw.equals(target.ipAddress)) {
                return "Refused to block network gateway/hotspot IP (" + gw + ").";
            }
        } catch (Exception ignored) {
        }

        return null;
    }

    private static void collectLocalHostIdentifiers(Set<String> ips, Set<String> macs) {
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) {
                    continue;
                }
                byte[] hw = nif.getHardwareAddress();
                if (hw != null && hw.length == 6) {
                    macs.add(String.format("%02X:%02X:%02X:%02X:%02X:%02X",
                            hw[0], hw[1], hw[2], hw[3], hw[4], hw[5]));
                }
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        ips.add(addr.getHostAddress());
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static String resolveBestMac(DeviceTarget target) {
        if (target.hasMacAddress() && DeviceValidator.isValidMacAddress(target.macAddress)) {
            return DeviceValidator.normalizeMacAddress(target.macAddress);
        }
        return lookupMacFromLocalArp(target.ipAddress);
    }

    /**
     * Reads Linux ARP/neighbor cache (`ip neigh show <ip>`) to discover the
     * MAC address of a host on the local Wi-Fi subnet without requiring root.
     */
    public static String lookupMacFromLocalArp(String ipAddress) {
        if (!DeviceValidator.isValidIpv4(ipAddress)) {
            return null;
        }
        try {
            ProcessBuilder pb = new ProcessBuilder("ip", "neigh", "show", ipAddress.trim());
            pb.redirectErrorStream(true);
            Process p = pb.start();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    Matcher m = ARP_MAC_PATTERN.matcher(line);
                    if (m.find()) {
                        p.waitFor(2, TimeUnit.SECONDS);
                        return m.group(1).toUpperCase();
                    }
                }
            }
            p.waitFor(2, TimeUnit.SECONDS);
        } catch (Exception ignored) {
        }
        return null;
    }
}
