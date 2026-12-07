package com.wifinexus.hotspot;

import com.wifinexus.database.DeviceDAO;

import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Thread-safe repository for live, offline, historical, and unknown hotspot client records.
 *
 * Strictly enforces:
 *   - Only verified current clients from an authoritative hotspot data source are marked LIVE.
 *   - Disconnected clients transition cleanly from LIVE -> OFFLINE (with disconnectedAt timestamp).
 *   - Reconnecting clients transition from OFFLINE/HISTORICAL -> LIVE (incrementing reconnectCount).
 *   - Prior database records loaded on startup are labeled HISTORICAL (never claimed LIVE).
 *   - Duplicate devices (by MAC or IP) are never double-counted.
 */
public final class HotspotClientRepository {

    public enum ConnectionState {
        LIVE,
        OFFLINE,
        HISTORICAL,
        UNKNOWN
    }

    public static final class HotspotClientRecord {
        public final String sessionKey;
        public final String deviceName;
        public final String macAddress;
        public final String ipAddress;
        public final ConnectionState connectionState;
        public final String registrationStatus;
        public final String authorizationStatus;
        public final String registeredDeviceId;
        public final String employeeName;
        public final double trustScore;
        public final double riskPercentage;
        public final String dataSource;
        public final boolean authoritativeSource;
        public final Timestamp firstDetected;
        public final Timestamp lastDetected;
        public final Timestamp disconnectedAt;
        public final int reconnectCount;
        public final int unauthorizedAttempts;
        public final String enforcementStatus;
        public final String notes;

        public HotspotClientRecord(String sessionKey, String deviceName, String macAddress,
                                   String ipAddress, ConnectionState connectionState,
                                   String registrationStatus, String authorizationStatus,
                                   String registeredDeviceId, String employeeName,
                                   double trustScore, double riskPercentage,
                                   String dataSource, boolean authoritativeSource,
                                   Timestamp firstDetected, Timestamp lastDetected,
                                   Timestamp disconnectedAt, int reconnectCount,
                                   int unauthorizedAttempts, String enforcementStatus,
                                   String notes) {
            this.sessionKey = sessionKey;
            this.deviceName = deviceName;
            this.macAddress = macAddress;
            this.ipAddress = ipAddress;
            this.connectionState = connectionState;
            this.registrationStatus = registrationStatus;
            this.authorizationStatus = authorizationStatus;
            this.registeredDeviceId = registeredDeviceId;
            this.employeeName = employeeName;
            this.trustScore = trustScore;
            this.riskPercentage = riskPercentage;
            this.dataSource = dataSource;
            this.authoritativeSource = authoritativeSource;
            this.firstDetected = firstDetected;
            this.lastDetected = lastDetected;
            this.disconnectedAt = disconnectedAt;
            this.reconnectCount = reconnectCount;
            this.unauthorizedAttempts = unauthorizedAttempts;
            this.enforcementStatus = enforcementStatus;
            this.notes = notes;
        }
    }

    public static final class LifecycleTransition {
        public final HotspotClientRecord record;
        public final String eventType; // CONNECTED, RECONNECTED, DISCONNECTED, STATUS_CHANGED
        public final String details;

        public LifecycleTransition(HotspotClientRecord record, String eventType, String details) {
            this.record = record;
            this.eventType = eventType;
            this.details = details;
        }
    }

    public static final class LiveDeviceCounts {
        public final int totalLiveConnected;       // ONLY verified current LIVE clients
        public final int registeredApprovedSafe;   // LIVE + SAFE
        public final int unauthorizedDevices;      // LIVE + UNAUTHORIZED
        public final int suspendedDevices;         // LIVE + SUSPENDED
        public final int previouslyBlockedDevices; // LIVE + BLOCKED
        public final int unknownIdentityDevices;   // LIVE or current cycle UNKNOWN identity
        public final int offlineDevices;           // OFFLINE (disconnected or offline registered devices)
        public final int historicalRecords;        // HISTORICAL (prior sessions, not live)

        public LiveDeviceCounts(int totalLiveConnected, int registeredApprovedSafe,
                                int unauthorizedDevices, int suspendedDevices,
                                int previouslyBlockedDevices, int unknownIdentityDevices,
                                int offlineDevices, int historicalRecords) {
            this.totalLiveConnected = totalLiveConnected;
            this.registeredApprovedSafe = registeredApprovedSafe;
            this.unauthorizedDevices = unauthorizedDevices;
            this.suspendedDevices = suspendedDevices;
            this.previouslyBlockedDevices = previouslyBlockedDevices;
            this.unknownIdentityDevices = unknownIdentityDevices;
            this.offlineDevices = offlineDevices;
            this.historicalRecords = historicalRecords;
        }
    }

    private final Map<String, HotspotClientRecord> records = new LinkedHashMap<>();

    public synchronized void seedHistoricalRecords(List<HotspotClientRecord> historical) {
        if (historical == null) return;
        for (HotspotClientRecord rec : historical) {
            if (rec == null || rec.sessionKey == null) continue;
            if (!records.containsKey(rec.sessionKey)) {
                records.put(rec.sessionKey, rec);
            }
        }
    }

    public synchronized void clearAll() {
        records.clear();
    }

    /**
     * Reconciles a freshly discovered and DB-matched client list from one poll cycle.
     * Returns all state transitions (CONNECTED, RECONNECTED, DISCONNECTED, STATUS_CHANGED)
     * that should be persisted to DeviceConnectionHistoryDAO.
     */
    public synchronized List<LifecycleTransition> reconcilePoll(
            HotspotDeviceDiscoveryService.DiscoveryResult discovery,
            List<DeviceAuthorizationMatcher.MatchResult> matchedClients,
            DeviceAuthorizationMatcher.RegistrySnapshot registry) {

        List<LifecycleTransition> transitions = new ArrayList<>();
        Timestamp now = new Timestamp(System.currentTimeMillis());
        Set<String> seenKeysThisCycle = new LinkedHashSet<>();

        // 1. Process every client returned in this poll cycle
        if (discovery != null && discovery.authoritativeDataAvailable && matchedClients != null) {
            for (DeviceAuthorizationMatcher.MatchResult m : matchedClients) {
                if (m == null || seenKeysThisCycle.contains(m.sessionKey)) {
                    continue; // duplicate guard
                }
                seenKeysThisCycle.add(m.sessionKey);

                HotspotClientRecord prev = records.get(m.sessionKey);
                ConnectionState newState = m.identityVerified ? ConnectionState.LIVE : ConnectionState.UNKNOWN;

                Timestamp firstDet = (prev != null && prev.firstDetected != null) ? prev.firstDetected : now;
                int reconnects = prev != null ? prev.reconnectCount : 0;
                int unauthAttempts = prev != null ? prev.unauthorizedAttempts : 0;
                String prevEnf = prev != null ? prev.enforcementStatus : "NOT_APPLICABLE";

                String eventType = null;
                String eventDetails = null;

                if (prev == null) {
                    eventType = "CONNECTED";
                    eventDetails = "First detected via " + discovery.activeSourceName + " as " + m.authorizationStatus;
                } else if (prev.connectionState == ConnectionState.OFFLINE
                        || prev.connectionState == ConnectionState.HISTORICAL) {
                    reconnects++;
                    eventType = "RECONNECTED";
                    eventDetails = "Reconnected via " + discovery.activeSourceName + " (reconnect #" + reconnects + ")";
                } else if (!m.authorizationStatus.equals(prev.authorizationStatus)) {
                    eventType = "STATUS_CHANGED";
                    eventDetails = "Authorization changed " + prev.authorizationStatus + " -> " + m.authorizationStatus;
                }

                HotspotClientRecord updated = new HotspotClientRecord(
                        m.sessionKey,
                        m.deviceName,
                        m.macAddress,
                        m.ipAddress,
                        newState,
                        m.registrationStatus,
                        m.authorizationStatus,
                        m.registeredDeviceId,
                        m.employeeName,
                        m.trustScore,
                        m.riskPercentage,
                        discovery.activeSourceName,
                        true,
                        firstDet,
                        now,
                        null,
                        reconnects,
                        unauthAttempts,
                        prevEnf,
                        m.notes
                );
                records.put(m.sessionKey, updated);

                if (eventType != null) {
                    transitions.add(new LifecycleTransition(updated, eventType, eventDetails));
                }
            }

            // 2. Any previously LIVE or UNKNOWN-current client absent from an authoritative poll -> OFFLINE
            for (Map.Entry<String, HotspotClientRecord> entry : new ArrayList<>(records.entrySet())) {
                String key = entry.getKey();
                HotspotClientRecord prev = entry.getValue();
                if (!seenKeysThisCycle.contains(key) && prev.connectionState == ConnectionState.LIVE) {
                    HotspotClientRecord offlineRec = new HotspotClientRecord(
                            prev.sessionKey,
                            prev.deviceName,
                            prev.macAddress,
                            prev.ipAddress,
                            ConnectionState.OFFLINE,
                            prev.registrationStatus,
                            prev.authorizationStatus,
                            prev.registeredDeviceId,
                            prev.employeeName,
                            prev.trustScore,
                            prev.riskPercentage,
                            prev.dataSource,
                            prev.authoritativeSource,
                            prev.firstDetected,
                            prev.lastDetected,
                            now,
                            prev.reconnectCount,
                            prev.unauthorizedAttempts,
                            prev.enforcementStatus,
                            "Disconnected from hotspot (absent in authoritative poll)."
                    );
                    records.put(key, offlineRec);
                    transitions.add(new LifecycleTransition(
                            offlineRec, "DISCONNECTED",
                            "Client no longer present in authoritative hotspot list (" + discovery.activeSourceName + ")."
                    ));
                }
            }
        } else {
            // Authoritative data source unavailable -> never keep stale LIVE rows!
            for (Map.Entry<String, HotspotClientRecord> entry : new ArrayList<>(records.entrySet())) {
                HotspotClientRecord prev = entry.getValue();
                if (prev.connectionState == ConnectionState.LIVE) {
                    HotspotClientRecord downgraded = new HotspotClientRecord(
                            prev.sessionKey,
                            prev.deviceName,
                            prev.macAddress,
                            prev.ipAddress,
                            ConnectionState.UNKNOWN,
                            prev.registrationStatus,
                            prev.authorizationStatus,
                            prev.registeredDeviceId,
                            prev.employeeName,
                            prev.trustScore,
                            prev.riskPercentage,
                            prev.dataSource,
                            false,
                            prev.firstDetected,
                            prev.lastDetected,
                            prev.disconnectedAt,
                            prev.reconnectCount,
                            prev.unauthorizedAttempts,
                            prev.enforcementStatus,
                            "Live state unverified — hotspot data source disconnected."
                    );
                    records.put(entry.getKey(), downgraded);
                }
            }
        }

        // 3. Ensure registered MySQL devices not seen live are visible as OFFLINE (never LIVE!)
        if (registry != null && registry.databaseReachable && registry.allDevices != null) {
            for (DeviceDAO.DeviceRecord dev : registry.allDevices) {
                String normMac = HotspotDeviceDiscoveryService.normalizeValidMac(dev.macAddress);
                String normIp = HotspotDeviceDiscoveryService.normalizeValidIp(dev.ipAddress);
                String key = DeviceAuthorizationMatcher.buildSessionKey(normMac, normIp, dev.deviceName);
                if (records.containsKey(key) || containsMatchingRegisteredId(dev.deviceId)) {
                    continue;
                }
                String dbAuth = mapRegisteredDbStatus(dev.authorizationStatus);
                String emp = registry.employeeByDeviceId.getOrDefault(dev.deviceId, "Unassigned");
                double risk = (normIp != null && registry.riskByIp.containsKey(normIp))
                        ? registry.riskByIp.get(normIp).riskPercentage
                        : ("SAFE".equals(dbAuth) ? 5.0 : 55.0);
                records.put(key, new HotspotClientRecord(
                        key,
                        dev.deviceName,
                        normMac,
                        normIp,
                        ConnectionState.OFFLINE,
                        DeviceAuthorizationMatcher.REG_REGISTERED,
                        dbAuth,
                        dev.deviceId,
                        emp,
                        Math.round((100.0 - risk) * 10.0) / 10.0,
                        risk,
                        "MySQL Registry (Not Live)",
                        false,
                        dev.createdAt,
                        dev.lastSeen,
                        null,
                        0,
                        0,
                        dev.enforcementStatus != null ? dev.enforcementStatus : "MONITORING_ONLY",
                        "Registered in MySQL; not currently confirmed LIVE by an authoritative hotspot source."
                ));
            }
        }

        return transitions;
    }

    /**
     * Updates an existing record after unauthorized response execution (attempt count & enforcement outcome).
     */
    public synchronized HotspotClientRecord updateUnauthorizedMetadata(String sessionKey,
                                                                       int newAttemptCount,
                                                                       String enforcementStatus,
                                                                       String extraNote) {
        HotspotClientRecord prev = records.get(sessionKey);
        if (prev == null) return null;
        HotspotClientRecord updated = new HotspotClientRecord(
                prev.sessionKey,
                prev.deviceName,
                prev.macAddress,
                prev.ipAddress,
                prev.connectionState,
                prev.registrationStatus,
                prev.authorizationStatus,
                prev.registeredDeviceId,
                prev.employeeName,
                prev.trustScore,
                prev.riskPercentage,
                prev.dataSource,
                prev.authoritativeSource,
                prev.firstDetected,
                prev.lastDetected,
                prev.disconnectedAt,
                prev.reconnectCount,
                newAttemptCount,
                enforcementStatus != null ? enforcementStatus : prev.enforcementStatus,
                extraNote != null ? extraNote : prev.notes
        );
        records.put(sessionKey, updated);
        return updated;
    }

    public synchronized HotspotClientRecord getByKey(String sessionKey) {
        return records.get(sessionKey);
    }

    /**
     * Returns all records sorted: LIVE UNAUTHORIZED first, then other LIVE, UNKNOWN, OFFLINE, HISTORICAL.
     */
    public synchronized List<HotspotClientRecord> getAllRecords() {
        List<HotspotClientRecord> list = new ArrayList<>(records.values());
        list.sort(Comparator
                .comparingInt((HotspotClientRecord r) -> stateRank(r.connectionState))
                .thenComparingInt(r -> authRank(r.authorizationStatus))
                .thenComparingDouble((HotspotClientRecord r) -> -r.riskPercentage));
        return Collections.unmodifiableList(list);
    }

    /**
     * Returns only currently LIVE unauthorized devices for prominent display.
     */
    public synchronized List<HotspotClientRecord> getLiveUnauthorizedDevices() {
        List<HotspotClientRecord> list = new ArrayList<>();
        for (HotspotClientRecord r : records.values()) {
            if (r.connectionState == ConnectionState.LIVE
                    && DeviceAuthorizationMatcher.AUTH_UNAUTHORIZED.equals(r.authorizationStatus)) {
                list.add(r);
            }
        }
        list.sort(Comparator.comparingDouble((HotspotClientRecord r) -> -r.riskPercentage));
        return Collections.unmodifiableList(list);
    }

    /**
     * Computes exact Live Device Counts — ONLY verified current LIVE clients are included
     * in totalLiveConnected.
     */
    public synchronized LiveDeviceCounts computeCounts() {
        int liveTotal = 0;
        int liveSafe = 0;
        int liveUnauthorized = 0;
        int liveSuspended = 0;
        int liveBlocked = 0;
        int unknownId = 0;
        int offline = 0;
        int historical = 0;

        for (HotspotClientRecord r : records.values()) {
            switch (r.connectionState) {
                case LIVE -> {
                    liveTotal++;
                    switch (r.authorizationStatus) {
                        case DeviceAuthorizationMatcher.AUTH_SAFE -> liveSafe++;
                        case DeviceAuthorizationMatcher.AUTH_UNAUTHORIZED -> liveUnauthorized++;
                        case DeviceAuthorizationMatcher.AUTH_SUSPENDED -> liveSuspended++;
                        case DeviceAuthorizationMatcher.AUTH_BLOCKED -> liveBlocked++;
                        default -> unknownId++;
                    }
                }
                case UNKNOWN -> unknownId++;
                case OFFLINE -> offline++;
                case HISTORICAL -> historical++;
            }
        }

        return new LiveDeviceCounts(
                liveTotal, liveSafe, liveUnauthorized, liveSuspended,
                liveBlocked, unknownId, offline, historical
        );
    }

    private boolean containsMatchingRegisteredId(String deviceId) {
        if (deviceId == null) return false;
        for (HotspotClientRecord r : records.values()) {
            if (deviceId.equals(r.registeredDeviceId)) {
                return true;
            }
        }
        return false;
    }

    private static String mapRegisteredDbStatus(String dbStatus) {
        if (dbStatus == null) return DeviceAuthorizationMatcher.AUTH_UNKNOWN;
        String s = dbStatus.trim().toUpperCase();
        if ("AUTHORIZED".equals(s)) return DeviceAuthorizationMatcher.AUTH_SAFE;
        if ("SUSPENDED".equals(s)) return DeviceAuthorizationMatcher.AUTH_SUSPENDED;
        if ("BLOCKED".equals(s)) return DeviceAuthorizationMatcher.AUTH_BLOCKED;
        if ("UNAUTHORIZED".equals(s)) return DeviceAuthorizationMatcher.AUTH_UNAUTHORIZED;
        return DeviceAuthorizationMatcher.AUTH_UNKNOWN;
    }

    private static int stateRank(ConnectionState st) {
        return switch (st) {
            case LIVE -> 0;
            case UNKNOWN -> 1;
            case OFFLINE -> 2;
            case HISTORICAL -> 3;
        };
    }

    private static int authRank(String auth) {
        if (DeviceAuthorizationMatcher.AUTH_UNAUTHORIZED.equals(auth)) return 0;
        if (DeviceAuthorizationMatcher.AUTH_BLOCKED.equals(auth)) return 1;
        if (DeviceAuthorizationMatcher.AUTH_SUSPENDED.equals(auth)) return 2;
        if (DeviceAuthorizationMatcher.AUTH_UNKNOWN.equals(auth)) return 3;
        return 4;
    }
}
