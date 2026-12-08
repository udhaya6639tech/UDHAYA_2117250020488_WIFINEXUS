package com.wifinexus.intelligence;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.access.DeviceTarget;
import com.wifinexus.access.EnforcementResult;
import com.wifinexus.access.NetworkAccessController;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DeviceValidator;
import com.wifinexus.database.EnforcementAuditDAO;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.database.ServerSecurityMonitor;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Automatic Defense Engine for Unauthorized Device Detection.
 *
 * Automated Response Pipeline:
 *   1. Identify detected device (IP, ARP MAC, hostname)
 *   2. Verify authorization status in MySQL
 *   3. Evaluate per-device risk score
 *   4. Record security event & incident in MySQL
 *   5. Trigger Network Risk % & Safety % recalculation
 *   6. Trigger existing alert & ESP32 notification (without altering TCP protocol)
 *   7. Attempt network blocking ONLY if the active AP adapter truly supports enforcement
 *   8. When AP blocking is unsupported (e.g., Samsung Galaxy A16 5G hotspot), honestly
 *      report BLOCKING UNAVAILABLE and never claim the device was disconnected
 *   9. Record enforcement outcome and provide clear manual recommendations
 */
public final class AutomaticDefenseEngine {

    public static final String STATUS_BLOCKING_UNAVAILABLE = "BLOCKING UNAVAILABLE";
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public static final class DefenseResponseReport {
        public final String ipAddress;
        public final String macAddress;
        public final String authorizationStatus;
        public final double deviceRiskPercentage;
        public final double networkRiskAfter;
        public final double networkSafetyAfter;
        public final boolean blockingSupported;
        public final String blockingOutcome;
        public final boolean esp32Notified;
        public final List<String> executedSteps;
        public final List<String> recommendedActions;
        public final String timestamp;

        public DefenseResponseReport(String ipAddress, String macAddress, String authorizationStatus,
                                     double deviceRiskPercentage, double networkRiskAfter,
                                     double networkSafetyAfter, boolean blockingSupported,
                                     String blockingOutcome, boolean esp32Notified,
                                     List<String> executedSteps, List<String> recommendedActions,
                                     String timestamp) {
            this.ipAddress = ipAddress;
            this.macAddress = macAddress;
            this.authorizationStatus = authorizationStatus;
            this.deviceRiskPercentage = deviceRiskPercentage;
            this.networkRiskAfter = networkRiskAfter;
            this.networkSafetyAfter = networkSafetyAfter;
            this.blockingSupported = blockingSupported;
            this.blockingOutcome = blockingOutcome;
            this.esp32Notified = esp32Notified;
            this.executedSteps = Collections.unmodifiableList(executedSteps);
            this.recommendedActions = Collections.unmodifiableList(recommendedActions);
            this.timestamp = timestamp;
        }
    }

    private AutomaticDefenseEngine() {
    }

    /**
     * Executes the honest automated defense response for a detected unauthorized/unregistered device.
     */
    public static DefenseResponseReport respondToUnauthorizedDevice(
            String ipAddress, String macAddress, String hostname, String sourceContext) {

        List<String> steps = new ArrayList<>();
        List<String> recommendations = new ArrayList<>();
        String now = LocalDateTime.now().format(TIME_FMT);

        // Step 1: Identify device
        String cleanIp = (ipAddress != null && !ipAddress.isBlank()) ? ipAddress.trim() : "UNKNOWN";
        String resolvedMac = (macAddress != null && DeviceValidator.isValidMacAddress(macAddress))
                ? DeviceValidator.normalizeMacAddress(macAddress)
                : AccessControlService.lookupMacFromLocalArp(cleanIp);
        String cleanHost = (hostname != null && !hostname.isBlank() && !"-".equals(hostname))
                ? hostname.trim() : "Unregistered Host";
        steps.add("1. Identified host IP=" + cleanIp
                + (resolvedMac != null ? ", MAC=" + resolvedMac : ", MAC=Unavailable")
                + " (" + cleanHost + ")");

        // Step 2: Check authorization status in MySQL
        String authStatus = DeviceValidator.getAuthorizationStatus(cleanIp);
        steps.add("2. Checked MySQL authorization status -> " + authStatus);

        if ("Authorized".equalsIgnoreCase(authStatus)) {
            steps.add("Device is already AUTHORIZED; no defensive blocking required.");
            NetworkSecurityMonitor.IntelligenceSnapshot snap = NetworkSecurityMonitor.getLatestSnapshot();
            return new DefenseResponseReport(
                    cleanIp, resolvedMac, authStatus,
                    0.0,
                    snap != null && snap.safetyReport.dataAvailable ? snap.safetyReport.riskPercentage : -1.0,
                    snap != null && snap.safetyReport.dataAvailable ? snap.safetyReport.safetyPercentage : -1.0,
                    AccessControlService.getController().supportsRealEnforcement(),
                    "NO_ACTION_AUTHORIZED",
                    false, steps, List.of("Device is authorized in MySQL registry."), now
            );
        }

        // Step 3: Evaluate device risk score
        DeviceRiskEvaluator.DeviceRiskProfile devProfile =
                DeviceRiskEvaluator.evaluateSingleDevice(cleanIp, resolvedMac, cleanHost);
        steps.add(String.format("3. Computed Device Risk = %.1f%% (Trust %.1f%%, Classification=%s)",
                devProfile.riskPercentage, devProfile.trustPercentage, devProfile.classification));

        // Step 4: Record security event & incident in MySQL
        ServerSecurityMonitor.recordConnection(
                cleanIp,
                "UNAUTHORIZED",
                "AutomaticDefenseEngine detected " + authStatus + " host via "
                        + (sourceContext != null ? sourceContext : "monitor")
        );
        boolean alertCreated = SecurityAlertManager.generateAlertIfNotDuplicate(
                cleanIp,
                "UNAUTHORIZED DEVICE",
                String.format("Auto-Defense: %s device %s (%s) risk=%.1f%%",
                        authStatus, cleanHost, cleanIp, devProfile.riskPercentage)
        );
        steps.add("4. Recorded security event in server_security_logs and incident in security_alerts (newAlert="
                + alertCreated + ")");

        // Step 5: Attempt network blocking ONLY if supported by active AP adapter
        NetworkAccessController controller = AccessControlService.getController();
        boolean supportsRealBlocking = controller != null && controller.supportsRealEnforcement();
        String blockingOutcome;

        DeviceTarget target = new DeviceTarget(null, cleanHost, cleanIp, resolvedMac, "Unknown");
        String infraGuard = AccessControlService.checkProtectedInfrastructure(target);

        if (infraGuard != null) {
            blockingOutcome = "SKIPPED_PROTECTED_INFRASTRUCTURE (" + infraGuard + ")";
            steps.add("5. Safety guard protected infrastructure host: " + infraGuard);
        } else if (supportsRealBlocking) {
            EnforcementResult enf = controller.blockDevice(target);
            blockingOutcome = enf.state.name() + " — " + enf.displayStatus;
            EnforcementAuditDAO.logEnforcementEvent(
                    null, cleanIp, resolvedMac,
                    "AUTO_DEFENSE_BLOCK", enf.mode.name(), enf.state.name(),
                    enf.apResponse, enf.errorDetails, "auto-defense"
            );
            steps.add("5. Executed AP enforcement via " + controller.getAdapterName() + " -> " + blockingOutcome);
        } else {
            // Honest reporting on Samsung Galaxy A16 5G mobile hotspot / Monitoring Only mode
            blockingOutcome = STATUS_BLOCKING_UNAVAILABLE
                    + " — Active AP (" + (controller != null ? controller.getAdapterName() : "Monitoring Only")
                    + ") does not expose a client blocking API.";
            EnforcementAuditDAO.logEnforcementEvent(
                    null, cleanIp, resolvedMac,
                    "AUTO_DEFENSE_BLOCK_ATTEMPT",
                    controller != null ? controller.getMode().name() : "MONITORING_ONLY",
                    "MONITORING_ONLY",
                    STATUS_BLOCKING_UNAVAILABLE,
                    "Samsung Galaxy A16 5G hotspot / unmanaged AP does not support remote client disconnection.",
                    "auto-defense"
            );
            steps.add("5. " + blockingOutcome);
            recommendations.add("BLOCKING UNAVAILABLE on current mobile hotspot: Manually review or block "
                    + cleanIp + (resolvedMac != null ? " (" + resolvedMac + ")" : "")
                    + " in the Samsung Galaxy A16 5G Mobile Hotspot settings, or rotate the hotspot passphrase.");
        }

        // Step 6: Trigger existing ESP32 security hardware alert (preserves SAFE/ALERT protocol)
        AccessControlService.GlobalSecurityState gs =
                AccessControlService.evaluateAndSyncEsp32State("AutomaticDefenseEngine: " + cleanIp);
        boolean esp32Sent = com.wifinexus.network.WifinexusTcpServer.isEsp32Connected();
        steps.add("6. Synced ESP32 hardware alert state (" + gs.summary + ", esp32Connected=" + esp32Sent + ")");

        // Step 7: Recalculate overall Network Risk % & Safety %
        NetworkSecurityMonitor.IntelligenceSnapshot updated =
                NetworkSecurityMonitor.evaluateNow(true, "AutomaticDefenseEngine: " + cleanIp);
        double netRisk = updated != null && updated.safetyReport.dataAvailable ? updated.safetyReport.riskPercentage : -1.0;
        double netSafety = updated != null && updated.safetyReport.dataAvailable ? updated.safetyReport.safetyPercentage : -1.0;
        steps.add(String.format("7. Updated Network Security Score -> Safety=%.1f%%, Risk=%.1f%%", netSafety, netRisk));

        recommendations.add("Inspect device " + cleanIp + " in Wi-Fi Devices / Security Alerts and either register & authorize it if legitimate or keep it marked Unauthorized.");
        if (resolvedMac == null) {
            recommendations.add("Run a local Nmap scan to capture the device's MAC address for identification.");
        }

        AppLogger.security("AUTO-DEFENSE",
                "Processed unauthorized host " + cleanIp + " | DeviceRisk=" + devProfile.riskPercentage
                        + "% | Enforcement=" + blockingOutcome);

        return new DefenseResponseReport(
                cleanIp, resolvedMac, authStatus,
                devProfile.riskPercentage, netRisk, netSafety,
                supportsRealBlocking, blockingOutcome, esp32Sent,
                steps, recommendations, now
        );
    }

    /**
     * Evaluates current AP enforcement readiness without creating fake alerts.
     */
    public static String describeDefenseCapability() {
        if (com.wifinexus.config.AppConfig.isCloudMode()
                && com.wifinexus.network.BridgeRelayState.isBridgeOnline()) {
            com.wifinexus.network.BridgeRelayState.BridgeTelemetry bt =
                    com.wifinexus.network.BridgeRelayState.getLatestTelemetry();
            if (bt != null && bt.apSupportsEnforcement) {
                return "ACTIVE AUTO-BLOCKING READY (" + bt.apAdapter + " via Bridge)";
            }
        }
        NetworkAccessController ctrl = AccessControlService.getController();
        if (ctrl != null && ctrl.supportsRealEnforcement()) {
            return "ACTIVE AUTO-BLOCKING READY (" + ctrl.getAdapterName() + ")";
        }
        return STATUS_BLOCKING_UNAVAILABLE + " (Monitoring, Alerting & ESP32 LED/OLED Active)";
    }
}
