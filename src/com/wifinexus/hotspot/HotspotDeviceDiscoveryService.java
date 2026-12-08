package com.wifinexus.hotspot;

import com.wifinexus.access.AndroidHotspotCompanionAdapter;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DeviceValidator;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Genuine, Authorized Hotspot Connected-Device Discovery Service.
 *
 * Platform Honesty for Samsung Galaxy A16 5G:
 *  - Stock Samsung Galaxy A16 5G (Android / One UI) mobile hotspot does NOT expose a
 *    public HTTP/SSH/SNMP API to connected Wi-Fi clients for enumerating all tethered clients.
 *  - An ordinary LAN/Nmap scan from a connected laptop is NOT proof of hotspot membership
 *    and is NEVER used by this service to fabricate hotspot client records.
 *  - Instead, this service probes genuine, authorized hotspot data sources in priority order:
 *      1. Custom registered HotspotClientDataSource (enterprise/router/test adapter)
 *      2. Paired WIFINEXUS Android Hotspot Controller Companion (HMAC-SHA256 signed API)
 *      3. Authorized USB/ADB Tether Neighbor Query on the hotspot phone itself (swlan0/ap0)
 *  - If no authorized hotspot data source is currently connected, it clearly reports the
 *    limitation and returns ZERO live clients (never fabricating fake connected devices).
 */
public final class HotspotDeviceDiscoveryService {

    public static final String SAMSUNG_LIMITATION_MESSAGE =
            "Samsung Galaxy A16 5G Limitation: Android/One UI mobile hotspot does not expose a public "
                    + "client-list API to connected Wi-Fi laptops, and ordinary LAN scans cannot prove "
                    + "hotspot membership. Connect a genuine authorized data source (pair the WIFINEXUS "
                    + "Android Hotspot Controller companion or attach the phone via authorized ADB, or use "
                    + "a managed AP adapter) to stream authoritative live hotspot clients.";

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /**
     * Pluggable adapter interface for any genuine, authorized hotspot/AP client data source.
     */
    public interface HotspotClientDataSource {
        String getSourceId();
        String getSourceName();
        boolean isAuthoritativeHotspotSource();
        boolean isAvailable();
        String getStatusSummary();
        List<RawDiscoveredClient> discoverClients() throws Exception;
    }

    /**
     * Raw client record returned by an authorized hotspot data source before DB matching.
     */
    public static final class RawDiscoveredClient {
        public final String deviceName;
        public final String macAddress;
        public final String ipAddress;
        public final boolean authoritativeSource;
        public final boolean identityVerified;
        public final String sourceName;
        public final String rawStatus;

        public RawDiscoveredClient(String deviceName, String macAddress, String ipAddress,
                                   boolean authoritativeSource, boolean identityVerified,
                                   String sourceName, String rawStatus) {
            this.deviceName = deviceName;
            this.macAddress = macAddress;
            this.ipAddress = ipAddress;
            this.authoritativeSource = authoritativeSource;
            this.identityVerified = identityVerified;
            this.sourceName = sourceName;
            this.rawStatus = rawStatus;
        }
    }

    /**
     * Outcome of a single hotspot discovery poll cycle.
     */
    public static final class DiscoveryResult {
        public final boolean authoritativeDataAvailable;
        public final String activeSourceId;
        public final String activeSourceName;
        public final String statusMessage;
        public final String limitationNotice;
        public final List<RawDiscoveredClient> clients;
        public final int duplicatesCollapsed;
        public final String discoveredAt;

        public DiscoveryResult(boolean authoritativeDataAvailable, String activeSourceId,
                               String activeSourceName, String statusMessage,
                               String limitationNotice, List<RawDiscoveredClient> clients,
                               int duplicatesCollapsed, String discoveredAt) {
            this.authoritativeDataAvailable = authoritativeDataAvailable;
            this.activeSourceId = activeSourceId;
            this.activeSourceName = activeSourceName;
            this.statusMessage = statusMessage;
            this.limitationNotice = limitationNotice;
            this.clients = Collections.unmodifiableList(clients);
            this.duplicatesCollapsed = duplicatesCollapsed;
            this.discoveredAt = discoveredAt;
        }
    }

    private volatile HotspotClientDataSource customAdapter;
    private final AndroidCompanionHotspotDataSource androidCompanionSource = new AndroidCompanionHotspotDataSource();
    private final AuthorizedAdbTetherDataSource adbTetherSource = new AuthorizedAdbTetherDataSource();

    public HotspotDeviceDiscoveryService() {
    }

    /**
     * Allows connecting a custom authorized HotspotClientDataSource (e.g., enterprise AP,
     * router DHCP/hostapd lease adapter, or integration test adapter). Pass null to revert
     * to automatic probe order.
     */
    public void setCustomDataSource(HotspotClientDataSource adapter) {
        this.customAdapter = adapter;
        if (adapter != null) {
            AppLogger.info("HOTSPOT-DISC", "Registered custom hotspot data source: "
                    + adapter.getSourceName() + " (authoritative=" + adapter.isAuthoritativeHotspotSource() + ")");
        } else {
            AppLogger.info("HOTSPOT-DISC", "Cleared custom hotspot data source; reverted to automatic adapter probing.");
        }
    }

    public HotspotClientDataSource getCustomDataSource() {
        return customAdapter;
    }

    /**
     * Queries the highest-priority genuine, available hotspot data source.
     * Never fabricates clients and never uses an ordinary LAN scan as hotspot membership proof.
     */
    public DiscoveryResult discover() {
        String now = LocalDateTime.now().format(TIME_FMT);
        List<String> diagnostics = new ArrayList<>();

        List<HotspotClientDataSource> candidates = new ArrayList<>();
        if (customAdapter != null) {
            candidates.add(customAdapter);
        }
        candidates.add(androidCompanionSource);
        candidates.add(adbTetherSource);

        for (HotspotClientDataSource source : candidates) {
            try {
                if (!source.isAvailable()) {
                    diagnostics.add(source.getSourceName() + ": " + source.getStatusSummary());
                    continue;
                }
                List<RawDiscoveredClient> raw = source.discoverClients();
                DeduplicationOutcome dedup = deduplicateClients(raw);
                String msg = String.format(
                        "Connected to %s (%s) — %d verified client(s)%s.",
                        source.getSourceName(),
                        source.isAuthoritativeHotspotSource() ? "AUTHORITATIVE" : "NON-AUTHORITATIVE",
                        dedup.uniqueClients.size(),
                        dedup.duplicatesRemoved > 0 ? ", " + dedup.duplicatesRemoved + " duplicate(s) collapsed" : ""
                );
                return new DiscoveryResult(
                        source.isAuthoritativeHotspotSource(),
                        source.getSourceId(),
                        source.getSourceName(),
                        msg,
                        source.isAuthoritativeHotspotSource() ? null : SAMSUNG_LIMITATION_MESSAGE,
                        dedup.uniqueClients,
                        dedup.duplicatesRemoved,
                        now
                );
            } catch (Exception e) {
                diagnostics.add(source.getSourceName() + ": error (" + e.getMessage() + ")");
                AppLogger.warn("HOTSPOT-DISC", "Data source " + source.getSourceName() + " failed: " + e.getMessage());
            }
        }

        // Honest unavailable outcome — zero fabricated clients
        String diagSummary = diagnostics.isEmpty()
                ? "No authorized hotspot client data source is connected."
                : "No authorized hotspot client data source available (" + String.join(" | ", diagnostics) + ").";

        return new DiscoveryResult(
                false,
                "UNAVAILABLE",
                "No Authorized Hotspot Source Connected",
                diagSummary,
                SAMSUNG_LIMITATION_MESSAGE,
                List.of(),
                0,
                now
        );
    }

    private static final class DeduplicationOutcome {
        final List<RawDiscoveredClient> uniqueClients;
        final int duplicatesRemoved;

        DeduplicationOutcome(List<RawDiscoveredClient> uniqueClients, int duplicatesRemoved) {
            this.uniqueClients = uniqueClients;
            this.duplicatesRemoved = duplicatesRemoved;
        }
    }

    /**
     * Collapses duplicate client entries from a data source within the same poll cycle,
     * preferring normalized MAC address as canonical key and falling back to IP address.
     */
    public static DeduplicationOutcome deduplicateClients(List<RawDiscoveredClient> input) {
        if (input == null || input.isEmpty()) {
            return new DeduplicationOutcome(List.of(), 0);
        }
        Map<String, RawDiscoveredClient> byKey = new LinkedHashMap<>();
        int duplicates = 0;

        for (RawDiscoveredClient c : input) {
            if (c == null) continue;
            String normMac = normalizeValidMac(c.macAddress);
            String normIp = normalizeValidIp(c.ipAddress);

            // If both MAC and IP are absent, keep keyed by name/status as identity-unverified
            String key;
            if (normMac != null) {
                key = "MAC:" + normMac;
            } else if (normIp != null) {
                key = "IP:" + normIp;
            } else {
                key = "UNIDENTIFIED:" + (c.deviceName != null ? c.deviceName.trim().toLowerCase(Locale.ROOT) : "unknown");
            }

            RawDiscoveredClient cleaned = new RawDiscoveredClient(
                    (c.deviceName != null && !c.deviceName.isBlank()) ? c.deviceName.trim() : "Unknown",
                    normMac,
                    normIp,
                    c.authoritativeSource,
                    c.identityVerified && (normMac != null || normIp != null),
                    c.sourceName,
                    c.rawStatus
            );

            RawDiscoveredClient existing = byKey.get(key);
            if (existing == null) {
                // Also avoid IP collision when one entry had MAC and a second duplicate lacked MAC
                if (normMac == null && normIp != null && containsIp(byKey, normIp)) {
                    duplicates++;
                } else {
                    byKey.put(key, cleaned);
                }
            } else {
                duplicates++;
                // Merge richer metadata (prefer non-Unknown name or populated IP)
                String mergedName = !"Unknown".equals(existing.deviceName) ? existing.deviceName : cleaned.deviceName;
                String mergedIp = existing.ipAddress != null ? existing.ipAddress : cleaned.ipAddress;
                String mergedMac = existing.macAddress != null ? existing.macAddress : cleaned.macAddress;
                byKey.put(key, new RawDiscoveredClient(
                        mergedName,
                        mergedMac,
                        mergedIp,
                        existing.authoritativeSource || cleaned.authoritativeSource,
                        existing.identityVerified || cleaned.identityVerified,
                        existing.sourceName,
                        existing.rawStatus
                ));
            }
        }
        return new DeduplicationOutcome(new ArrayList<>(byKey.values()), duplicates);
    }

    private static boolean containsIp(Map<String, RawDiscoveredClient> map, String ip) {
        for (RawDiscoveredClient c : map.values()) {
            if (ip.equals(c.ipAddress)) {
                return true;
            }
        }
        return false;
    }

    public static String normalizeValidMac(String rawMac) {
        if (rawMac == null || rawMac.isBlank()) return null;
        String candidate = rawMac.trim();
        if (DeviceValidator.isValidMacAddress(candidate)) {
            return DeviceValidator.normalizeMacAddress(candidate);
        }
        return null;
    }

    public static String normalizeValidIp(String rawIp) {
        if (rawIp == null || rawIp.isBlank()) return null;
        String candidate = rawIp.trim();
        if (DeviceValidator.isValidIpv4(candidate)) {
            return candidate;
        }
        return null;
    }

    // =========================================================================
    // ADAPTER 1: PAIRED WIFINEXUS ANDROID HOTSPOT COMPANION (HMAC-SHA256)
    // =========================================================================

    public static final class AndroidCompanionHotspotDataSource implements HotspotClientDataSource {
        private volatile String lastStatus = "Pairing token not configured";

        @Override
        public String getSourceId() {
            return "ANDROID_HOTSPOT_COMPANION";
        }

        @Override
        public String getSourceName() {
            return "WIFINEXUS Android Hotspot Companion";
        }

        @Override
        public boolean isAuthoritativeHotspotSource() {
            return true;
        }

        @Override
        public boolean isAvailable() {
            String token = AppConfig.getAndroidToken();
            if (token == null || token.isBlank()) {
                lastStatus = "Not paired (no Android companion token configured)";
                return false;
            }
            AndroidHotspotCompanionAdapter adapter = new AndroidHotspotCompanionAdapter();
            AndroidHotspotCompanionAdapter.PhoneHotspotStatus st = adapter.fetchHotspotStatus();
            if (!st.reachable) {
                lastStatus = "Companion unreachable at " + adapter.resolvePhoneHost() + ":" + adapter.resolvePhonePort();
                return false;
            }
            if (!st.paired) {
                lastStatus = "Companion rejected pairing token";
                return false;
            }
            if (!st.hotspotActive) {
                lastStatus = "Phone reachable (" + st.phoneModel + "), but Mobile Hotspot is OFF";
                return false;
            }
            lastStatus = "Paired & Active on " + st.phoneModel + " (" + st.hotspotInterface + ")";
            return true;
        }

        @Override
        public String getStatusSummary() {
            return lastStatus;
        }

        @Override
        public List<RawDiscoveredClient> discoverClients() throws Exception {
            AndroidHotspotCompanionAdapter adapter = new AndroidHotspotCompanionAdapter();
            List<AndroidHotspotCompanionAdapter.PhoneConnectedClient> phoneClients = adapter.fetchConnectedDevices();
            List<RawDiscoveredClient> out = new ArrayList<>();
            for (AndroidHotspotCompanionAdapter.PhoneConnectedClient pc : phoneClients) {
                String mac = normalizeValidMac(pc.macAddress);
                String ip = normalizeValidIp(pc.ipAddress);
                // Android 10+ restricts non-system APKs from reading client MACs; mark identityVerified honestly
                boolean hasVerifiedIdentity = (mac != null || ip != null);
                out.add(new RawDiscoveredClient(
                        pc.deviceName,
                        mac,
                        ip,
                        true,
                        hasVerifiedIdentity,
                        getSourceName() + " (" + pc.source + ")",
                        pc.status
                ));
            }
            return out;
        }
    }

    // =========================================================================
    // ADAPTER 2: AUTHORIZED USB/ADB TETHER DIAGNOSTICS ON HOTSPOT PHONE
    // =========================================================================

    public static final class AuthorizedAdbTetherDataSource implements HotspotClientDataSource {
        private static final Pattern ADB_NEIGH_PATTERN = Pattern.compile(
                "^(\\d{1,3}(?:\\.\\d{1,3}){3})\\s+dev\\s+(\\S+)\\s+lladdr\\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\\s+(\\S+).*$");

        private volatile String lastStatus = "Not checked";

        @Override
        public String getSourceId() {
            return "AUTHORIZED_ADB_TETHER";
        }

        @Override
        public String getSourceName() {
            return "Authorized ADB Hotspot Tether Interface";
        }

        @Override
        public boolean isAuthoritativeHotspotSource() {
            return true;
        }

        @Override
        public boolean isAvailable() {
            try {
                ProcessBuilder pb = new ProcessBuilder("adb", "devices");
                pb.redirectErrorStream(true);
                Process p = pb.start();
                boolean foundAuthorized = false;
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        String trimmed = line.trim();
                        if (!trimmed.isEmpty()
                                && !trimmed.startsWith("List of devices")
                                && !trimmed.startsWith("*")
                                && trimmed.endsWith("\tdevice")) {
                            foundAuthorized = true;
                        }
                    }
                }
                p.waitFor(3, TimeUnit.SECONDS);
                lastStatus = foundAuthorized
                        ? "Authorized Android device attached via ADB"
                        : "adb installed, but no authorized Android phone is attached";
                return foundAuthorized;
            } catch (Exception e) {
                lastStatus = "adb not installed or unavailable";
                return false;
            }
        }

        @Override
        public String getStatusSummary() {
            return lastStatus;
        }

        @Override
        public List<RawDiscoveredClient> discoverClients() throws Exception {
            List<RawDiscoveredClient> clients = new ArrayList<>();
            ProcessBuilder pb = new ProcessBuilder("adb", "shell", "ip", "neigh");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    Matcher m = ADB_NEIGH_PATTERN.matcher(line.trim());
                    if (!m.matches()) continue;
                    String ip = m.group(1);
                    String iface = m.group(2).toLowerCase(Locale.ROOT);
                    String mac = m.group(3).toUpperCase(Locale.ROOT);
                    String state = m.group(4).toUpperCase(Locale.ROOT);

                    // Restrict strictly to Android tether / SoftAP interfaces
                    boolean isTetherIface = iface.startsWith("swlan") || iface.startsWith("ap")
                            || iface.startsWith("wlan1") || iface.startsWith("wlan2")
                            || iface.startsWith("rndis");
                    boolean isActiveState = "REACHABLE".equals(state) || "DELAY".equals(state) || "PROBE".equals(state);
                    if (isTetherIface && isActiveState) {
                        clients.add(new RawDiscoveredClient(
                                "Hotspot Client (" + ip + ")",
                                mac,
                                ip,
                                true,
                                true,
                                getSourceName() + " [" + iface + "]",
                                state
                        ));
                    }
                }
            }
            p.waitFor(4, TimeUnit.SECONDS);
            return clients;
        }
    }

    // =========================================================================
    // ADAPTER 3: CLOUD BRIDGE RELAY (FOR RENDER DOCKER BACKEND)
    // =========================================================================

    public static final class CloudBridgeHotspotDataSource implements HotspotClientDataSource {
        private volatile String lastStatus = "Laptop Bridge Agent is offline";

        @Override
        public String getSourceId() {
            com.wifinexus.network.BridgeRelayState.BridgeHotspotSnapshot snap =
                    com.wifinexus.network.BridgeRelayState.getLatestHotspotSnapshot();
            return (snap != null && snap.sourceId != null && !snap.sourceId.isBlank())
                    ? "BRIDGE_" + snap.sourceId : "BRIDGE_RELAY";
        }

        @Override
        public String getSourceName() {
            com.wifinexus.network.BridgeRelayState.BridgeHotspotSnapshot snap =
                    com.wifinexus.network.BridgeRelayState.getLatestHotspotSnapshot();
            if (snap != null && snap.sourceName != null && !snap.sourceName.isBlank()) {
                return snap.sourceName + " (via Laptop Bridge)";
            }
            return "Laptop Bridge Hotspot Relay";
        }

        @Override
        public boolean isAuthoritativeHotspotSource() {
            com.wifinexus.network.BridgeRelayState.BridgeHotspotSnapshot snap =
                    com.wifinexus.network.BridgeRelayState.getLatestHotspotSnapshot();
            return snap != null && snap.authoritativeAvailable;
        }

        @Override
        public boolean isAvailable() {
            if (!com.wifinexus.network.BridgeRelayState.isBridgeOnline()) {
                lastStatus = "Laptop Bridge Agent is DISCONNECTED (start ./start-laptop-bridge.sh on Ubuntu laptop)";
                return false;
            }
            com.wifinexus.network.BridgeRelayState.BridgeHotspotSnapshot snap =
                    com.wifinexus.network.BridgeRelayState.getLatestHotspotSnapshot();
            if (snap == null) {
                lastStatus = "Laptop Bridge connected; awaiting hotspot discovery sync";
                return false;
            }
            if (!snap.authoritativeAvailable) {
                lastStatus = snap.statusMessage != null && !snap.statusMessage.isBlank()
                        ? snap.statusMessage
                        : "Laptop Bridge connected, but no authorized Android Companion or ADB tether source is active";
                return false;
            }
            lastStatus = snap.statusMessage != null && !snap.statusMessage.isBlank()
                    ? snap.statusMessage : "Authoritative hotspot clients relayed via Laptop Bridge";
            return true;
        }

        @Override
        public String getStatusSummary() {
            return lastStatus;
        }

        @Override
        public List<RawDiscoveredClient> discoverClients() {
            com.wifinexus.network.BridgeRelayState.BridgeHotspotSnapshot snap =
                    com.wifinexus.network.BridgeRelayState.getLatestHotspotSnapshot();
            if (snap == null || !snap.authoritativeAvailable || snap.clients == null) {
                return List.of();
            }
            List<RawDiscoveredClient> out = new ArrayList<>();
            for (com.wifinexus.network.BridgeRelayState.BridgeHotspotClient c : snap.clients) {
                out.add(new RawDiscoveredClient(
                        c.deviceName,
                        c.macAddress,
                        c.ipAddress,
                        c.authoritativeSource,
                        c.identityVerified,
                        c.sourceName,
                        c.rawStatus
                ));
            }
            return out;
        }
    }
}
