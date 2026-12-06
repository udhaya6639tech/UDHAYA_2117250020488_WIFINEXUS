package com.wifinexus.access;

import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.network.NetworkDeviceScanner;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Secure paired communication adapter between WIFINEXUS Java Desktop and the
 * native WIFINEXUS Hotspot Controller Android APK running on Samsung Galaxy A16 5G.
 *
 * Security:
 *  - Every request is authenticated with the paired token + timestamp + HMAC-SHA256 signature.
 *  - Unpaired or unsigned requests are rejected by the Android companion app.
 *
 * Honesty:
 *  - Never fakes ENFORCED_BLOCK or ENFORCED_ALLOW. Only reports ENFORCED_* if the
 *    phone explicitly responds with verified=true and ENFORCED_BLOCK/ENFORCED_ALLOW.
 *  - On stock Android/One UI where TETHER_PRIVILEGED is restricted to system apps,
 *    the phone reports MONITORING_ONLY and triggers a local owner alert notification.
 */
public class AndroidHotspotCompanionAdapter implements NetworkAccessController {

    public static final class PhoneHotspotStatus {
        public final boolean reachable;
        public final boolean paired;
        public final boolean hotspotActive;
        public final String phoneModel;
        public final String androidVersion;
        public final String hotspotInterface;
        public final String hotspotIp;
        public final String capabilityStatus;
        public final String lastResult;
        public final String error;

        public PhoneHotspotStatus(boolean reachable, boolean paired, boolean hotspotActive,
                                  String phoneModel, String androidVersion, String hotspotInterface,
                                  String hotspotIp, String capabilityStatus, String lastResult, String error) {
            this.reachable = reachable;
            this.paired = paired;
            this.hotspotActive = hotspotActive;
            this.phoneModel = phoneModel;
            this.androidVersion = androidVersion;
            this.hotspotInterface = hotspotInterface;
            this.hotspotIp = hotspotIp;
            this.capabilityStatus = capabilityStatus;
            this.lastResult = lastResult;
            this.error = error;
        }
    }

    public static final class PhoneConnectedClient {
        public final String deviceName;
        public final String ipAddress;
        public final String macAddress;
        public final String status;
        public final String source;

        public PhoneConnectedClient(String deviceName, String ipAddress, String macAddress,
                                    String status, String source) {
            this.deviceName = deviceName;
            this.ipAddress = ipAddress;
            this.macAddress = macAddress;
            this.status = status;
            this.source = source;
        }
    }

    private final HttpClient httpClient;
    private final int timeoutSeconds;

    public AndroidHotspotCompanionAdapter() {
        this.timeoutSeconds = AppConfig.getAndroidTimeoutSeconds();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(timeoutSeconds))
                .build();
    }

    public String resolvePhoneHost() {
        String configured = AppConfig.getAndroidHost();
        if (configured != null && !configured.isBlank() && !"auto".equalsIgnoreCase(configured.trim())) {
            return configured.trim();
        }
        try {
            String gw = NetworkDeviceScanner.detectNetworkContext("auto").gatewayIp;
            if (gw != null && !gw.isBlank() && !"Unknown".equalsIgnoreCase(gw)) {
                return gw;
            }
        } catch (Exception ignored) {
        }
        return "10.44.22.34";
    }

    public int resolvePhonePort() {
        return AppConfig.getAndroidPort();
    }

    private String resolveBaseUrl() {
        return "http://" + resolvePhoneHost() + ":" + resolvePhonePort();
    }

    @Override
    public AccessControlMode getMode() {
        return AccessControlMode.ANDROID_HOTSPOT_COMPANION;
    }

    @Override
    public String getAdapterName() {
        return "WIFINEXUS Android Hotspot Controller (" + resolvePhoneHost() + ":" + resolvePhonePort() + ")";
    }

    @Override
    public String getAccessPointType() {
        return "ANDROID_HOTSPOT_COMPANION";
    }

    @Override
    public String getAccessPointSummary() {
        return AppConfig.getApName() + " via Android APK [" + resolvePhoneHost() + ":" + resolvePhonePort() + "]";
    }

    @Override
    public String getManagementHost() {
        return resolvePhoneHost() + ":" + resolvePhonePort();
    }

    @Override
    public boolean supportsRealEnforcement() {
        // Stock Android third-party APKs cannot obtain TETHER_PRIVILEGED; enforcement
        // confirmation is strictly driven by the phone's actual runtime response.
        return false;
    }

    @Override
    public EnforcementResult blockDevice(DeviceTarget target) {
        try {
            // 1. Mark unauthorized on phone UI & trigger owner alert
            sendSignedCommand("MARK_UNAUTHORIZED", buildDevicePayload(target));
            // 2. Request supported disconnection attempt & read real verified result
            String disconnectResp = sendSignedCommand("DISCONNECT_DEVICE", buildDevicePayload(target));
            return parseEnforcementResponse(disconnectResp, true);
        } catch (Exception e) {
            AppLogger.error("ANDROID-AP", "Phone command MARK_UNAUTHORIZED/DISCONNECT_DEVICE failed", e);
            return EnforcementResult.failed(
                    getMode(),
                    "Android Hotspot Controller unreachable or rejected request",
                    e.getMessage()
            );
        }
    }

    @Override
    public EnforcementResult allowDevice(DeviceTarget target) {
        try {
            sendSignedCommand("AUTHORIZE_DEVICE", buildDevicePayload(target));
            String restoreResp = sendSignedCommand("RESTORE_DEVICE_ACCESS", buildDevicePayload(target));
            return parseEnforcementResponse(restoreResp, false);
        } catch (Exception e) {
            AppLogger.error("ANDROID-AP", "Phone command AUTHORIZE_DEVICE/RESTORE_DEVICE_ACCESS failed", e);
            return EnforcementResult.failed(
                    getMode(),
                    "Android Hotspot Controller unreachable or rejected request",
                    e.getMessage()
            );
        }
    }

    @Override
    public EnforcementResult verifyDeviceAccess(DeviceTarget target) {
        try {
            String resp = sendSignedCommand("GET_ENFORCEMENT_RESULT", buildDevicePayload(target));
            return parseEnforcementResponse(resp, false);
        } catch (Exception e) {
            return EnforcementResult.failed(
                    getMode(),
                    "Could not query Android Hotspot Controller",
                    e.getMessage()
            );
        }
    }

    @Override
    public boolean testAccessPointConnection(StringBuilder details) {
        PhoneHotspotStatus st = fetchHotspotStatus();
        if (details != null) {
            if (st.reachable && st.paired) {
                details.append("Paired & Connected to WIFINEXUS Android Hotspot Controller!\n")
                        .append("Endpoint: ").append(resolveBaseUrl()).append("\n")
                        .append("Phone Model: ").append(st.phoneModel).append(" (Android ").append(st.androidVersion).append(")\n")
                        .append("Hotspot Active: ").append(st.hotspotActive ? "YES (" + st.hotspotInterface + " / " + st.hotspotIp + ")" : "NO").append("\n")
                        .append("Enforcement Capability: ").append(st.capabilityStatus).append("\n")
                        .append("Last Phone Result: ").append(st.lastResult);
            } else {
                details.append("Android Hotspot Controller connection failed (").append(resolveBaseUrl()).append(")\n")
                        .append("Error: ").append(st.error != null ? st.error : "Unreachable");
            }
        }
        return st.reachable && st.paired;
    }

    public PhoneHotspotStatus fetchHotspotStatus() {
        try {
            String resp = sendSignedCommand("GET_HOTSPOT_STATUS", "{}");
            boolean paired = extractJsonBoolean(resp, "paired", true);
            boolean hotspotActive = extractJsonBoolean(resp, "hotspot_active", false);
            String model = extractJsonString(resp, "device_model", "Android Phone");
            String androidVer = extractJsonString(resp, "android_version", "Unknown");
            String iface = extractJsonString(resp, "hotspot_interface", "-");
            String ip = extractJsonString(resp, "hotspot_ip", resolvePhoneHost());
            String cap = extractJsonString(resp, "enforcement_capability", "MONITORING_ONLY");
            String last = extractJsonString(resp, "last_result", "-");
            return new PhoneHotspotStatus(true, paired, hotspotActive, model, androidVer, iface, ip, cap, last, null);
        } catch (Exception e) {
            return new PhoneHotspotStatus(false, false, false, "-", "-", "-", resolvePhoneHost(),
                    "UNREACHABLE", "-", e.getMessage());
        }
    }

    public List<PhoneConnectedClient> fetchConnectedDevices() throws Exception {
        String resp = sendSignedCommand("GET_CONNECTED_DEVICES", "{}");
        List<PhoneConnectedClient> list = new ArrayList<>();
        // Parse compact objects inside "devices":[{...},{...}]
        Matcher objMatcher = Pattern.compile("\\{[^{}]*\"ip\"\\s*:[^{}]*\\}").matcher(resp);
        while (objMatcher.find()) {
            String obj = objMatcher.group();
            list.add(new PhoneConnectedClient(
                    extractJsonString(obj, "name", "Unknown"),
                    extractJsonString(obj, "ip", "-"),
                    extractJsonString(obj, "mac", "Restricted (Android 10+)"),
                    extractJsonString(obj, "status", "UNKNOWN"),
                    extractJsonString(obj, "source", "Android Companion")
            ));
        }
        return list;
    }

    private EnforcementResult parseEnforcementResponse(String json, boolean isUnauthorizedAction) {
        boolean verified = extractJsonBoolean(json, "verified", false);
        String enfStatus = extractJsonString(json, "enforcement_status", "MONITORING_ONLY");
        String message = extractJsonString(json, "message", "Response received from Android Hotspot Controller");
        String reason = extractJsonString(json, "reason", "");

        if (verified && "ENFORCED_BLOCK".equalsIgnoreCase(enfStatus)) {
            return EnforcementResult.enforcedBlock(getMode(), message);
        }
        if (verified && "ENFORCED_ALLOW".equalsIgnoreCase(enfStatus)) {
            return EnforcementResult.enforcedAllow(getMode(), message);
        }
        if ("ENFORCEMENT_FAILED".equalsIgnoreCase(enfStatus)) {
            return EnforcementResult.failed(getMode(), message, reason.isBlank() ? message : reason);
        }
        // Honest default when Android OS denies TETHER_PRIVILEGED to third-party APKs
        String fullReason = !reason.isBlank() ? reason
                : (isUnauthorizedAction
                        ? "Android OS restricts individual hotspot client disconnection (TETHER_PRIVILEGED is system-only). Owner notification sent to phone."
                        : "Android OS restricts programmatic hotspot ACL restoration (TETHER_PRIVILEGED is system-only). Status synced to phone.");
        return EnforcementResult.monitoringOnly(getMode(), message, fullReason);
    }

    public String sendSignedCommand(String command, String payloadJson) throws Exception {
        String token = AppConfig.getAndroidToken();
        if (token == null || token.isBlank()) {
            throw new IllegalStateException(
                    "Android Hotspot Controller pairing token is not configured. Open 'PAIR ANDROID PHONE' in the dashboard and enter the token shown in the Android app."
            );
        }

        String safePayload = (payloadJson == null || payloadJson.isBlank()) ? "{}" : payloadJson;
        String body = "{\"command\":\"" + escapeJson(command) + "\",\"payload\":" + safePayload + "}";
        String timestamp = String.valueOf(System.currentTimeMillis());
        String signature = computeHmacSha256(token, timestamp + ":" + command + ":" + body);

        URI uri = URI.create(resolveBaseUrl() + "/api/command");
        HttpRequest req = HttpRequest.newBuilder()
                .uri(uri)
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .header("X-WIFINEXUS-TOKEN", token)
                .header("X-WIFINEXUS-TIMESTAMP", timestamp)
                .header("X-WIFINEXUS-COMMAND", command)
                .header("X-WIFINEXUS-SIGNATURE", signature)
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                .build();

        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() == 401 || resp.statusCode() == 403) {
            throw new IllegalStateException("Android phone rejected request (HTTP " + resp.statusCode() + "): Invalid pairing token or signature.");
        }
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("Android phone returned HTTP " + resp.statusCode() + ": " + resp.body());
        }
        return resp.body();
    }

    public static String computeHmacSha256(String secret, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] digest = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(digest);
    }

    private static String buildDevicePayload(DeviceTarget target) {
        if (target == null) {
            return "{}";
        }
        return String.format(
                "{\"device_id\":\"%s\",\"name\":\"%s\",\"ip\":\"%s\",\"mac\":\"%s\",\"type\":\"%s\"}",
                escapeJson(target.deviceId),
                escapeJson(target.deviceName),
                escapeJson(target.ipAddress),
                escapeJson(target.macAddress),
                escapeJson(target.deviceType)
        );
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", "");
    }

    private static String extractJsonString(String json, String key, String fallback) {
        if (json == null) return fallback;
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").matcher(json);
        if (m.find()) {
            return m.group(1).replace("\\\"", "\"").replace("\\\\", "\\");
        }
        return fallback;
    }

    private static boolean extractJsonBoolean(String json, String key, boolean fallback) {
        if (json == null) return fallback;
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(true|false)").matcher(json);
        if (m.find()) {
            return Boolean.parseBoolean(m.group(1));
        }
        return fallback;
    }
}
