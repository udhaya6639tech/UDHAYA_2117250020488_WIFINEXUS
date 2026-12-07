package com.wifinexus.hotspot;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.access.DeviceTarget;
import com.wifinexus.access.EnforcementResult;
import com.wifinexus.access.EnforcementState;
import com.wifinexus.access.NetworkAccessController;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.EnforcementAuditDAO;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.database.ServerSecurityMonitor;
import com.wifinexus.intelligence.NetworkSecurityMonitor;
import com.wifinexus.network.WifinexusTcpServer;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Automatic 12-Step Unauthorized Hotspot Device Response Service.
 *
 * When a live UNAUTHORIZED hotspot client is detected:
 *   1. Create a security event (server_security_logs)
 *   2. Record its available identity info (hotspot_client_sessions & hotspot_connection_events)
 *   3. Mark it UNAUTHORIZED
 *   4. Calculate / record its risk score
 *   5. Increase network risk appropriately (NetworkSecurityMonitor)
 *   6. Create a security incident (security_alerts, deduplicated)
 *   7. Trigger existing ESP32 security notification (without modifying firmware/GPIO/TCP protocol)
 *   8. Record detection time
 *   9. Track repeated attempts
 *  10. Expose in prominent unauthorized-device list
 *  11. Notify administrator listeners
 *  12. Attempt physical blocking ONLY when a genuine supported enforcement adapter confirms success
 *      (never claims hotspot blocking succeeded unless actually confirmed!)
 */
public final class UnauthorizedDeviceResponseService {

    public static final String BLOCKING_UNAVAILABLE = "BLOCKING UNAVAILABLE (Monitoring Only)";
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final int MAX_NOTIFICATIONS = 100;

    public static final class AdminNotification {
        public final String timestamp;
        public final String sessionKey;
        public final String deviceLabel;
        public final double riskPercentage;
        public final int attemptNumber;
        public final String enforcementOutcome;
        public final String message;

        public AdminNotification(String timestamp, String sessionKey, String deviceLabel,
                                 double riskPercentage, int attemptNumber,
                                 String enforcementOutcome, String message) {
            this.timestamp = timestamp;
            this.sessionKey = sessionKey;
            this.deviceLabel = deviceLabel;
            this.riskPercentage = riskPercentage;
            this.attemptNumber = attemptNumber;
            this.enforcementOutcome = enforcementOutcome;
            this.message = message;
        }
    }

    public static final class ResponseOutcome {
        public final String sessionKey;
        public final int attemptCount;
        public final boolean incidentCreated;
        public final boolean esp32Notified;
        public final boolean physicalBlockConfirmed;
        public final String enforcementOutcome;
        public final AdminNotification notification;

        public ResponseOutcome(String sessionKey, int attemptCount, boolean incidentCreated,
                               boolean esp32Notified, boolean physicalBlockConfirmed,
                               String enforcementOutcome, AdminNotification notification) {
            this.sessionKey = sessionKey;
            this.attemptCount = attemptCount;
            this.incidentCreated = incidentCreated;
            this.esp32Notified = esp32Notified;
            this.physicalBlockConfirmed = physicalBlockConfirmed;
            this.enforcementOutcome = enforcementOutcome;
            this.notification = notification;
        }
    }

    private final Set<String> respondedWhileLive = ConcurrentHashMap.newKeySet();
    private final LinkedList<AdminNotification> notifications = new LinkedList<>();
    private final CopyOnWriteArrayList<Consumer<AdminNotification>> adminListeners = new CopyOnWriteArrayList<>();

    public void addAdminNotificationListener(Consumer<AdminNotification> listener) {
        if (listener != null) {
            adminListeners.add(listener);
        }
    }

    public void removeAdminNotificationListener(Consumer<AdminNotification> listener) {
        if (listener != null) {
            adminListeners.remove(listener);
        }
    }

    public List<AdminNotification> getRecentNotifications() {
        synchronized (notifications) {
            return Collections.unmodifiableList(new LinkedList<>(notifications));
        }
    }

    /**
     * Marks a session as disconnected so if the same unauthorized device reconnects later,
     * it is accurately tracked as a new repeated attempt.
     */
    public void onClientDisconnected(String sessionKey) {
        if (sessionKey != null) {
            respondedWhileLive.remove(sessionKey);
        }
    }

    /**
     * Executes the complete 12-step automated response for a live UNAUTHORIZED hotspot client.
     * Avoids duplicate spam during consecutive unchanged polls while accurately tracking
     * every new connection or reconnection as a repeated attempt.
     */
    public ResponseOutcome respondToUnauthorizedClient(HotspotClientRepository.HotspotClientRecord client,
                                                       HotspotClientRepository repository,
                                                       boolean forceRepeatCount) {
        if (client == null || client.sessionKey == null) {
            return null;
        }
        boolean firstTimeThisConnection = respondedWhileLive.add(client.sessionKey);
        if (!firstTimeThisConnection && !forceRepeatCount) {
            return null; // Already processed during this unbroken live connection
        }

        String nowStr = LocalDateTime.now().format(TIME_FMT);
        int newAttemptCount = client.unauthorizedAttempts + 1;
        String ipOrKey = (client.ipAddress != null && !client.ipAddress.isBlank())
                ? client.ipAddress
                : (client.macAddress != null ? client.macAddress : client.sessionKey);
        String deviceLabel = client.deviceName
                + (client.ipAddress != null ? " [" + client.ipAddress + "]" : "")
                + (client.macAddress != null ? " MAC=" + client.macAddress : "");

        // Step 1: Create security event in server_security_logs
        ServerSecurityMonitor.recordConnection(
                ipOrKey,
                "UNAUTHORIZED",
                String.format(Locale.ROOT,
                        "Hotspot unauthorized client detected (attempt #%d): %s | Risk=%.1f%% | Source=%s",
                        newAttemptCount, deviceLabel, client.riskPercentage, client.dataSource)
        );

        // Step 12: Attempt physical blocking ONLY when a genuine supported enforcement adapter confirms success
        NetworkAccessController controller = AccessControlService.getController();
        boolean physicalBlockConfirmed = false;
        String enforcementOutcome;

        DeviceTarget target = new DeviceTarget(
                client.registeredDeviceId, client.deviceName, client.ipAddress, client.macAddress, "HotspotClient"
        );
        String infraGuard = AccessControlService.checkProtectedInfrastructure(target);

        if (infraGuard != null) {
            enforcementOutcome = "PROTECTED_INFRASTRUCTURE (" + infraGuard + ")";
        } else if (controller != null && controller.supportsRealEnforcement()) {
            EnforcementResult enf = controller.blockDevice(target);
            physicalBlockConfirmed = enf.verified && enf.state == EnforcementState.ENFORCED_BLOCK;
            enforcementOutcome = physicalBlockConfirmed
                    ? "BLOCKED (CONFIRMED BY AP: " + controller.getAdapterName() + ")"
                    : enf.state.name() + " — " + enf.displayStatus;
            EnforcementAuditDAO.logEnforcementEvent(
                    client.registeredDeviceId, ipOrKey, client.macAddress,
                    "HOTSPOT_AUTO_BLOCK", enf.mode.name(), enf.state.name(),
                    enf.apResponse, enf.errorDetails, "hotspot-defense"
            );
        } else {
            enforcementOutcome = BLOCKING_UNAVAILABLE;
            EnforcementAuditDAO.logEnforcementEvent(
                    client.registeredDeviceId, ipOrKey, client.macAddress,
                    "HOTSPOT_AUTO_BLOCK_ATTEMPT",
                    controller != null ? controller.getMode().name() : "MONITORING_ONLY",
                    "MONITORING_ONLY",
                    BLOCKING_UNAVAILABLE,
                    "Samsung Galaxy A16 5G mobile hotspot does not confirm or expose remote client blocking.",
                    "hotspot-defense"
            );
        }

        // Step 6: Create deduplicated security incident in security_alerts
        String alertDesc = String.format(Locale.ROOT,
                "Hotspot UNAUTHORIZED client %s (attempt #%d, risk=%.1f%%) | %s",
                deviceLabel, newAttemptCount, client.riskPercentage, enforcementOutcome);
        boolean incidentCreated = SecurityAlertManager.generateAlertIfNotDuplicate(
                ipOrKey,
                "UNAUTHORIZED HOTSPOT DEVICE",
                alertDesc.length() > 250 ? alertDesc.substring(0, 250) : alertDesc
        );

        // Step 2, 3, 8, 9: Persist updated attempt count, detection time & enforcement state
        HotspotClientRepository.HotspotClientRecord updated = repository.updateUnauthorizedMetadata(
                client.sessionKey, newAttemptCount, enforcementOutcome,
                "UNAUTHORIZED attempt #" + newAttemptCount + " at " + nowStr + " | " + enforcementOutcome
        );
        if (updated != null) {
            DeviceConnectionHistoryDAO.upsertClientSession(updated);
        }
        DeviceConnectionHistoryDAO.recordConnectionEvent(
                client.sessionKey,
                client.deviceName,
                client.macAddress,
                client.ipAddress,
                newAttemptCount > 1 ? "REPEAT_UNAUTHORIZED_ATTEMPT" : "UNAUTHORIZED_DETECTED",
                DeviceAuthorizationMatcher.AUTH_UNAUTHORIZED,
                client.riskPercentage,
                client.dataSource,
                "Attempt #" + newAttemptCount + " | " + enforcementOutcome
        );

        // Step 7: Trigger existing ESP32 security hardware alert (preserves SAFE/ALERT TCP protocol!)
        AccessControlService.evaluateAndSyncEsp32State("Unauthorized hotspot device: " + ipOrKey);
        boolean esp32Notified = WifinexusTcpServer.isEsp32Connected();

        // Step 5: Increase overall network risk score immediately
        NetworkSecurityMonitor.requestAsyncRefresh("Unauthorized hotspot device: " + ipOrKey);

        // Step 11: Notify administrator listeners
        String msg = String.format(Locale.ROOT,
                "UNAUTHORIZED HOTSPOT DEVICE (Attempt #%d): %s | Risk %.1f%% | Enforcement: %s",
                newAttemptCount, deviceLabel, client.riskPercentage, enforcementOutcome);
        AdminNotification notif = new AdminNotification(
                nowStr, client.sessionKey, deviceLabel, client.riskPercentage,
                newAttemptCount, enforcementOutcome, msg
        );
        synchronized (notifications) {
            notifications.addFirst(notif);
            while (notifications.size() > MAX_NOTIFICATIONS) {
                notifications.removeLast();
            }
        }
        AppLogger.security("HOTSPOT-ALERT", msg);

        for (Consumer<AdminNotification> listener : adminListeners) {
            try {
                listener.accept(notif);
            } catch (Exception ignored) {
            }
        }

        return new ResponseOutcome(
                client.sessionKey, newAttemptCount, incidentCreated,
                esp32Notified, physicalBlockConfirmed, enforcementOutcome, notif
        );
    }
}
