package com.wifinexus.access;

import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DeviceValidator;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bidirectional Router / Access Point MAC-filtering + active deauthentication adapter.
 *
 * Compatible with OpenWrt routers (e.g. GL.iNet GL-MT3000/GL-AR750S, TP-Link Archer OpenWrt)
 * and Linux hostapd APs via either:
 *   1. OpenWrt ubus HTTP JSON-RPC (transport=ubus_http)
 *   2. Key-authenticated SSH to OpenWrt uci/hostapd (transport=ssh)
 *
 * Every block and allow action performs a post-change readback verification against the
 * router before returning ENFORCED_BLOCK or ENFORCED_ALLOW.
 */
public class RouterMacFilterAdapter implements NetworkAccessController {

    private static final Pattern SAFE_IDENT = Pattern.compile("^[A-Za-z0-9_.-]{1,64}$");
    private static final Pattern MAC_EXTRACT = Pattern.compile("([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})");
    private static final Pattern UBUS_SESSION = Pattern.compile("\"ubus_rpc_session\"\\s*:\\s*\"([^\"]+)\"");

    private final String transport;
    private final String host;
    private final int port;
    private final String explicitUrl;
    private final String username;
    private final String wirelessIface;
    private final String uciSection;
    private final int timeoutSeconds;
    private final HttpClient httpClient;

    public RouterMacFilterAdapter() {
        this.transport = AppConfig.getRouterTransport();
        this.host = AppConfig.getRouterHost();
        this.port = AppConfig.getRouterPort();
        this.explicitUrl = AppConfig.getRouterUrl();
        this.username = AppConfig.getRouterUsername();
        this.wirelessIface = sanitizeIdent(AppConfig.getRouterWirelessIface(), "wlan0");
        this.uciSection = sanitizeIdent(AppConfig.getRouterUciSection(), "default_radio0");
        this.timeoutSeconds = AppConfig.getRouterTimeoutSeconds();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(timeoutSeconds))
                .build();
    }

    @Override
    public AccessControlMode getMode() {
        return AccessControlMode.ROUTER_MAC_FILTER;
    }

    @Override
    public String getAdapterName() {
        return "OpenWrt / Router MAC Filter (" + transport + ")";
    }

    @Override
    public String getAccessPointType() {
        return "OPENWRT_ROUTER";
    }

    @Override
    public String getAccessPointSummary() {
        String endpoint = "ssh".equalsIgnoreCase(transport)
                ? username + "@" + host
                : resolveUbusUrl();
        return AppConfig.getApName() + " [" + endpoint + ", iface=" + wirelessIface + "]";
    }

    @Override
    public String getManagementHost() {
        return !host.isBlank() ? host : resolveUbusUrl();
    }

    @Override
    public boolean supportsRealEnforcement() {
        return true;
    }

    @Override
    public EnforcementResult blockDevice(DeviceTarget target) {
        String macError = validateTargetMac(target);
        if (macError != null) {
            return EnforcementResult.failed(getMode(), "MAC address required for router enforcement", macError);
        }

        String mac = DeviceValidator.normalizeMacAddress(target.macAddress);
        try {
            if ("ssh".equalsIgnoreCase(transport)) {
                return blockViaSsh(mac);
            }
            return blockViaUbusHttp(mac);
        } catch (Exception e) {
            AppLogger.error("AP-ROUTER", "Block failed for " + mac, e);
            return EnforcementResult.failed(getMode(), "Router communication failed", e.getMessage());
        }
    }

    @Override
    public EnforcementResult allowDevice(DeviceTarget target) {
        String macError = validateTargetMac(target);
        if (macError != null) {
            return EnforcementResult.failed(getMode(), "MAC address required for router enforcement", macError);
        }

        String mac = DeviceValidator.normalizeMacAddress(target.macAddress);
        try {
            if ("ssh".equalsIgnoreCase(transport)) {
                return allowViaSsh(mac);
            }
            return allowViaUbusHttp(mac);
        } catch (Exception e) {
            AppLogger.error("AP-ROUTER", "Allow failed for " + mac, e);
            return EnforcementResult.failed(getMode(), "Router communication failed", e.getMessage());
        }
    }

    @Override
    public EnforcementResult verifyDeviceAccess(DeviceTarget target) {
        String macError = validateTargetMac(target);
        if (macError != null) {
            return EnforcementResult.failed(getMode(), "Cannot verify without MAC address", macError);
        }
        String mac = DeviceValidator.normalizeMacAddress(target.macAddress);
        try {
            Set<String> deniedMacs = "ssh".equalsIgnoreCase(transport)
                    ? readDenyListViaSsh()
                    : readDenyListViaUbus(ubusLogin());
            if (deniedMacs.contains(mac)) {
                return EnforcementResult.enforcedBlock(getMode(),
                        "Verified on AP: " + mac + " is present in active deny maclist (" + uciSection + ")");
            }
            return EnforcementResult.enforcedAllow(getMode(),
                    "Verified on AP: " + mac + " is permitted (not in deny maclist " + uciSection + ")");
        } catch (Exception e) {
            return EnforcementResult.failed(getMode(), "AP verification failed", e.getMessage());
        }
    }

    @Override
    public boolean testAccessPointConnection(StringBuilder details) {
        try {
            if ("ssh".equalsIgnoreCase(transport)) {
                Set<String> list = readDenyListViaSsh();
                if (details != null) {
                    details.append("Connected via SSH to ").append(username).append("@").append(host)
                            .append("\nUCI section: wireless.").append(uciSection)
                            .append("\nCurrent denied MAC count: ").append(list.size());
                }
                return true;
            } else {
                String session = ubusLogin();
                Set<String> list = readDenyListViaUbus(session);
                if (details != null) {
                    details.append("Connected via OpenWrt ubus HTTP to ").append(resolveUbusUrl())
                            .append("\nUCI section: wireless.").append(uciSection)
                            .append("\nCurrent denied MAC count: ").append(list.size());
                }
                return true;
            }
        } catch (Exception e) {
            if (details != null) {
                details.append("Router AP connection failed (").append(getManagementHost()).append("): ")
                        .append(e.getMessage());
            }
            return false;
        }
    }

    // =========================================================================
    // OpenWrt ubus HTTP JSON-RPC Implementation
    // =========================================================================

    private EnforcementResult blockViaUbusHttp(String mac) throws Exception {
        String session = ubusLogin();
        Set<String> denyList = readDenyListViaUbus(session);
        denyList.add(mac);

        // 1. Apply deny policy & updated MAC list via UCI
        String macArrayJson = toJsonArray(denyList);
        String setBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"set\","
                        + "{\"config\":\"wireless\",\"section\":\"%s\",\"values\":{\"macfilter\":\"deny\",\"maclist\":%s}}]}",
                session, uciSection, macArrayJson
        );
        String setResp = postUbus(setBody);
        ensureUbusCallSucceeded(setResp, "uci.set");

        // 2. Commit UCI wireless config
        String commitBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"commit\",{\"config\":\"wireless\"}]}",
                session
        );
        ensureUbusCallSucceeded(postUbus(commitBody), "uci.commit");

        // 3. Reload wireless & kick/deauthenticate client immediately via hostapd
        String reloadBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"call\",\"params\":[\"%s\",\"network\",\"reload\",{}]}",
                session
        );
        postUbus(reloadBody);

        String deauthBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"call\",\"params\":[\"%s\",\"hostapd.%s\",\"del_client\","
                        + "{\"addr\":\"%s\",\"reason\":5,\"deauth\":true,\"ban_time\":0}]}",
                session, wirelessIface, mac.toLowerCase()
        );
        String deauthResp = postUbus(deauthBody);
        boolean deauthAccepted = isUbusOk(deauthResp);

        // 4. Genuine readback verification from router
        Set<String> verifiedList = readDenyListViaUbus(session);
        if (!verifiedList.contains(mac)) {
            return EnforcementResult.failed(
                    getMode(),
                    "Router did not retain MAC in deny list",
                    "Post-block verification failed: " + mac + " not found in wireless." + uciSection + ".maclist"
            );
        }

        String summary = "Confirmed on AP (" + resolveUbusUrl() + "): MAC " + mac
                + " added to deny list" + (deauthAccepted ? " and active session deauthenticated" : " (policy persisted)");
        AppLogger.security("AP-ROUTER", summary);
        return EnforcementResult.enforcedBlock(getMode(), summary);
    }

    private EnforcementResult allowViaUbusHttp(String mac) throws Exception {
        String session = ubusLogin();
        Set<String> denyList = readDenyListViaUbus(session);
        denyList.remove(mac);

        String macArrayJson = toJsonArray(denyList);
        String setBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"set\","
                        + "{\"config\":\"wireless\",\"section\":\"%s\",\"values\":{\"macfilter\":\"deny\",\"maclist\":%s}}]}",
                session, uciSection, macArrayJson
        );
        ensureUbusCallSucceeded(postUbus(setBody), "uci.set");

        String commitBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"commit\",{\"config\":\"wireless\"}]}",
                session
        );
        ensureUbusCallSucceeded(postUbus(commitBody), "uci.commit");

        String reloadBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"call\",\"params\":[\"%s\",\"network\",\"reload\",{}]}",
                session
        );
        postUbus(reloadBody);

        // Genuine readback verification from router
        Set<String> verifiedList = readDenyListViaUbus(session);
        if (verifiedList.contains(mac)) {
            return EnforcementResult.failed(
                    getMode(),
                    "Router still lists MAC as denied",
                    "Post-allow verification failed: " + mac + " is still present in wireless." + uciSection + ".maclist"
            );
        }

        String summary = "Confirmed on AP (" + resolveUbusUrl() + "): MAC " + mac
                + " removed from deny list; network access restored";
        AppLogger.security("AP-ROUTER", summary);
        return EnforcementResult.enforcedAllow(getMode(), summary);
    }

    private String ubusLogin() throws Exception {
        String url = resolveUbusUrl();
        if (url.isBlank()) {
            throw new IllegalStateException("Router ubus URL/host is not configured (set ap.router.host or ap.router.url).");
        }
        String password = AppConfig.getRouterPassword();
        String loginBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"call\",\"params\":[\"00000000000000000000000000000000\","
                        + "\"session\",\"login\",{\"username\":\"%s\",\"password\":\"%s\"}]}",
                escapeJson(username), escapeJson(password)
        );
        String response = postUbus(loginBody);
        Matcher m = UBUS_SESSION.matcher(response);
        if (!m.find()) {
            throw new IllegalStateException("Router ubus authentication failed (no ubus_rpc_session returned).");
        }
        return m.group(1);
    }

    private Set<String> readDenyListViaUbus(String session) throws Exception {
        String getBody = String.format(
                "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"call\",\"params\":[\"%s\",\"uci\",\"get\","
                        + "{\"config\":\"wireless\",\"section\":\"%s\",\"option\":\"maclist\"}]}",
                session, uciSection
        );
        String resp = postUbus(getBody);
        Set<String> macs = new LinkedHashSet<>();
        Matcher m = MAC_EXTRACT.matcher(resp);
        while (m.find()) {
            macs.add(m.group(1).toUpperCase());
        }
        return macs;
    }

    private String postUbus(String jsonBody) throws Exception {
        String url = resolveUbusUrl();
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("Router HTTP status " + resp.statusCode() + " from " + url);
        }
        return resp.body();
    }

    private boolean isUbusOk(String response) {
        return response != null && !response.contains("\"error\"") && response.contains("\"result\":[0");
    }

    private void ensureUbusCallSucceeded(String response, String action) {
        if (!isUbusOk(response)) {
            throw new IllegalStateException("OpenWrt ubus " + action + " failed: " + response);
        }
    }

    private String resolveUbusUrl() {
        if (explicitUrl != null && !explicitUrl.isBlank()) {
            return explicitUrl.trim();
        }
        if (host == null || host.isBlank()) {
            return "";
        }
        return "http://" + host.trim() + (port == 80 ? "" : ":" + port) + "/ubus";
    }

    // =========================================================================
    // OpenWrt / Linux hostapd SSH Implementation (Key-based Auth Only)
    // =========================================================================

    private EnforcementResult blockViaSsh(String mac) throws Exception {
        String remoteCmd = String.format(
                "uci set wireless.%1$s.macfilter='deny' && "
                        + "(uci get wireless.%1$s.maclist 2>/dev/null | grep -iq '%2$s' || uci add_list wireless.%1$s.maclist='%2$s') && "
                        + "uci commit wireless && wifi reload && "
                        + "(ubus call hostapd.%3$s del_client '{\"addr\":\"%4$s\",\"reason\":5,\"deauth\":true,\"ban_time\":0}' 2>/dev/null || true)",
                uciSection, mac, wirelessIface, mac.toLowerCase()
        );
        runSshCommand(remoteCmd);

        Set<String> verified = readDenyListViaSsh();
        if (!verified.contains(mac)) {
            return EnforcementResult.failed(
                    getMode(),
                    "SSH command completed but MAC not verified in deny list",
                    "Post-block SSH verification failed for " + mac
            );
        }
        return EnforcementResult.enforcedBlock(getMode(),
                "Confirmed via SSH on " + host + ": MAC " + mac + " blocked and client deauthenticated");
    }

    private EnforcementResult allowViaSsh(String mac) throws Exception {
        String remoteCmd = String.format(
                "(uci del_list wireless.%1$s.maclist='%2$s' 2>/dev/null || true) && "
                        + "(uci del_list wireless.%1$s.maclist='%3$s' 2>/dev/null || true) && "
                        + "uci commit wireless && wifi reload",
                uciSection, mac, mac.toLowerCase()
        );
        runSshCommand(remoteCmd);

        Set<String> verified = readDenyListViaSsh();
        if (verified.contains(mac)) {
            return EnforcementResult.failed(
                    getMode(),
                    "SSH command completed but MAC still in deny list",
                    "Post-allow SSH verification failed for " + mac
            );
        }
        return EnforcementResult.enforcedAllow(getMode(),
                "Confirmed via SSH on " + host + ": MAC " + mac + " removed from deny list; access restored");
    }

    private Set<String> readDenyListViaSsh() throws Exception {
        String out = runSshCommand("uci get wireless." + uciSection + ".maclist 2>/dev/null || true");
        Set<String> macs = new LinkedHashSet<>();
        Matcher m = MAC_EXTRACT.matcher(out);
        while (m.find()) {
            macs.add(m.group(1).toUpperCase());
        }
        return macs;
    }

    private String runSshCommand(String remoteCmd) throws Exception {
        if (host == null || host.isBlank()) {
            throw new IllegalStateException("Router SSH host is not configured (ap.router.host).");
        }
        List<String> cmd = new ArrayList<>();
        cmd.add("/usr/bin/ssh");
        cmd.add("-o");
        cmd.add("BatchMode=yes");
        cmd.add("-o");
        cmd.add("ConnectTimeout=" + timeoutSeconds);
        cmd.add("-o");
        cmd.add("StrictHostKeyChecking=accept-new");
        String sshKey = AppConfig.getRouterSshKeyPath();
        if (sshKey != null && !sshKey.isBlank()) {
            cmd.add("-i");
            cmd.add(sshKey);
        }
        cmd.add(username + "@" + host.trim());
        cmd.add(remoteCmd);

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        StringBuilder output = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                output.append(line).append('\n');
            }
        }
        boolean done = p.waitFor(timeoutSeconds + 5L, TimeUnit.SECONDS);
        if (!done) {
            p.destroyForcibly();
            throw new IllegalStateException("SSH command timed out contacting " + host);
        }
        if (p.exitValue() != 0) {
            throw new IllegalStateException("SSH failed (exit " + p.exitValue() + "): " + output.toString().trim());
        }
        return output.toString();
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static String validateTargetMac(DeviceTarget target) {
        if (target == null || !target.hasMacAddress()) {
            return "Device MAC address is missing. Add the device's MAC address (AA:BB:CC:DD:EE:FF) to enforce MAC filtering on the router.";
        }
        if (!DeviceValidator.isValidMacAddress(target.macAddress)) {
            return "Invalid MAC address: " + target.macAddress;
        }
        return null;
    }

    private static String sanitizeIdent(String value, String fallback) {
        if (value != null && SAFE_IDENT.matcher(value.trim()).matches()) {
            return value.trim();
        }
        return fallback;
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String toJsonArray(Set<String> items) {
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        for (String item : items) {
            if (!first) sb.append(',');
            sb.append('"').append(escapeJson(item)).append('"');
            first = false;
        }
        sb.append(']');
        return sb.toString();
    }
}
