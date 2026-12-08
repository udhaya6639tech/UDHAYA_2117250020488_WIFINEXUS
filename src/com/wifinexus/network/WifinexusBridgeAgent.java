package com.wifinexus.network;

import com.wifinexus.access.AccessControllerFactory;
import com.wifinexus.access.NetworkAccessController;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Secure Laptop-Side Bridge Agent for WIFINEXUS Cloud Deployment.
 *
 * Runs on the Ubuntu laptop connected to the private Wi-Fi hotspot (e.g., Samsung Galaxy A16 5G
 * SSID "UV", 10.44.22.0/24) and communicates OUTBOUND over HTTPS with the cloud-hosted
 * WIFINEXUS Java REST backend (Render / Railway / Docker).
 *
 * Responsibilities:
 *  1. Hosts the local TCP port 5000 server for the physical ESP32-WROOM-32 (10.44.22.225).
 *  2. Pushes real ESP32 state, TCP protocol events, local network context, and AP capabilities
 *     to the cloud backend using X-WIFINEXUS-BRIDGE-TOKEN authentication.
 *  3. Receives authorized IP allowlist & global SAFE/ALERT state from Cloud MySQL.
 *  4. Executes real ESP32 commands (SAFE, ALERT, PING) and real Ubuntu Nmap subnet scans
 *     requested by authenticated web administrators, reporting real results back to the cloud.
 */
public final class WifinexusBridgeAgent {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final Pattern NMAP_REPORT_PATTERN = Pattern.compile(
            "^Nmap scan report for\\s+(?:(.+?)\\s+\\(([^)]+)\\)|(\\d+\\.\\d+\\.\\d+\\.\\d+))$"
    );
    private static final Pattern NMAP_MAC_PATTERN = Pattern.compile(
            "^MAC Address:\\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?:\\s+\\((.*)\\))?$"
    );

    private static final AtomicBoolean running = new AtomicBoolean(false);
    private static volatile Thread agentThread;

    private WifinexusBridgeAgent() {
    }

    public static void startAgent(String cloudBaseUrl, String bridgeToken, boolean standaloneBridgeMode) {
        String cleanUrl = cloudBaseUrl == null ? "" : cloudBaseUrl.trim().replaceAll("/+$", "");
        String cleanToken = bridgeToken == null ? "" : bridgeToken.trim();
        if (cleanUrl.isEmpty() || cleanToken.isEmpty()) {
            AppLogger.warn("BRIDGE", "Bridge agent not started: WIFINEXUS_CLOUD_URL and WIFINEXUS_BRIDGE_TOKEN are required.");
            return;
        }
        if (!cleanUrl.startsWith("https://") && !cleanUrl.startsWith("http://127.0.0.1") && !cleanUrl.startsWith("http://localhost")) {
            AppLogger.warn("BRIDGE", "Refusing insecure non-HTTPS cloud bridge URL: " + cleanUrl);
            return;
        }
        if (!running.compareAndSet(false, true)) {
            return;
        }

        if (standaloneBridgeMode) {
            WifinexusTcpServer.setBridgeCloudState(Set.of(), false);
        }
        if (!WifinexusTcpServer.isRunning()) {
            WifinexusTcpServer.startServer();
        }

        HttpClient http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();

        agentThread = new Thread(() -> runLoop(http, cleanUrl, cleanToken, standaloneBridgeMode), "WIFINEXUS-BRIDGE-AGENT");
        agentThread.setDaemon(!standaloneBridgeMode);
        agentThread.start();
        AppLogger.info("BRIDGE", "Laptop Bridge Agent started -> " + cleanUrl + " (poll " + AppConfig.getBridgePollIntervalMs() + " ms)");
    }

    public static void stopAgent() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        Thread t = agentThread;
        agentThread = null;
        if (t != null) {
            t.interrupt();
        }
        WifinexusTcpServer.clearBridgeCloudState();
        AppLogger.info("BRIDGE", "Laptop Bridge Agent stopped.");
    }

    public static boolean isRunning() {
        return running.get();
    }

    private static void runLoop(HttpClient http, String cloudBaseUrl, String token, boolean standaloneBridgeMode) {
        String hostname = resolveLocalHostname();
        NetworkAccessController apController = AccessControllerFactory.createActiveController();
        com.wifinexus.hotspot.HotspotDeviceDiscoveryService localHotspotDiscovery =
                new com.wifinexus.hotspot.HotspotDeviceDiscoveryService();
        int pollMs = AppConfig.getBridgePollIntervalMs();
        int autoScanSec = Math.max(15, AppConfig.getAutoScanIntervalSeconds());
        boolean lastConnected = false;
        long lastHotspotSyncMs = 0L;
        long lastAutoScanMs = 0L;

        while (running.get()) {
            try {
                NetworkDeviceScanner.NetworkContext ctx = NetworkDeviceScanner.detectNetworkContext("auto");
                String syncPayload = buildSyncPayload(hostname, ctx, apController);

                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(cloudBaseUrl + "/api/bridge/sync"))
                        .timeout(Duration.ofSeconds(15))
                        .header("Content-Type", "application/json")
                        .header("X-WIFINEXUS-BRIDGE-TOKEN", token)
                        .POST(HttpRequest.BodyPublishers.ofString(syncPayload, StandardCharsets.UTF_8))
                        .build();

                HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (resp.statusCode() == 200) {
                    if (!lastConnected) {
                        AppLogger.info("BRIDGE", "Authenticated with cloud backend at " + cloudBaseUrl);
                        lastConnected = true;
                    }
                    processCloudSyncResponse(http, cloudBaseUrl, token, resp.body(), standaloneBridgeMode, ctx);

                    // Relay genuine authorized hotspot discovery every 12 seconds
                    long nowMs = System.currentTimeMillis();
                    if ((nowMs - lastHotspotSyncMs) >= 12_000L) {
                        lastHotspotSyncMs = nowMs;
                        relayLocalHotspotDiscovery(http, cloudBaseUrl, token, localHotspotDiscovery);
                    }
                    // Automatic 30-second hotspot subnet scan to detect newly connected unregistered devices
                    if (AppConfig.isAutoScanEnabled() && (nowMs - lastAutoScanMs) >= (autoScanSec * 1000L)) {
                        lastAutoScanMs = nowMs;
                        executeLiveNmapScan(http, cloudBaseUrl, token, "auto-scan", ctx);
                    }
                } else {
                    if (lastConnected) {
                        lastConnected = false;
                    }
                    AppLogger.warn("BRIDGE", "Cloud sync rejected (HTTP " + resp.statusCode() + "): " + resp.body());
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                if (lastConnected) {
                    lastConnected = false;
                }
                AppLogger.warn("BRIDGE", "Cloud sync failed (" + e.getMessage() + "). Retrying in " + pollMs + "ms...");
            }

            try {
                Thread.sleep(pollMs);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private static String buildSyncPayload(String hostname, NetworkDeviceScanner.NetworkContext ctx,
                                           NetworkAccessController apController) {
        List<String> events = WifinexusTcpServer.getEsp32EventLog();
        int start = Math.max(0, events.size() - 35);
        StringBuilder ev = new StringBuilder("[");
        for (int i = start; i < events.size(); i++) {
            if (i > start) ev.append(',');
            ev.append(q(events.get(i)));
        }
        ev.append(']');

        return "{"
                + "\"agentHost\":" + q(hostname) + ","
                + "\"tcpServerRunning\":" + WifinexusTcpServer.isRunning() + ","
                + "\"tcpPort\":" + WifinexusTcpServer.getPort() + ","
                + "\"esp32Connected\":" + WifinexusTcpServer.isEsp32Connected() + ","
                + "\"esp32Ip\":" + q(WifinexusTcpServer.getConnectedEsp32Ip()) + ","
                + "\"lastHeartbeat\":" + q(WifinexusTcpServer.getLastHeartbeatTime()) + ","
                + "\"lastCommand\":" + q(WifinexusTcpServer.getLastCommandSent()) + ","
                + "\"esp32Events\":" + ev + ","
                + "\"interfaceName\":" + q(ctx != null ? ctx.interfaceName : "-") + ","
                + "\"localIp\":" + q(ctx != null ? ctx.localIp : "-") + ","
                + "\"gatewayIp\":" + q(ctx != null ? ctx.gatewayIp : "-") + ","
                + "\"scanSubnet\":" + q(ctx != null ? ctx.effectiveScanSubnet : "-") + ","
                + "\"apMode\":" + q(apController.getMode().name()) + ","
                + "\"apAdapter\":" + q(apController.getAdapterName()) + ","
                + "\"apSummary\":" + q(apController.getAccessPointSummary()) + ","
                + "\"apSupportsEnforcement\":" + apController.supportsRealEnforcement()
                + "}";
    }

    private static void processCloudSyncResponse(HttpClient http, String cloudBaseUrl, String token,
                                                 String json, boolean standaloneBridgeMode,
                                                 NetworkDeviceScanner.NetworkContext ctx) {
        if (standaloneBridgeMode) {
            Set<String> allowedIps = extractStringArray(json, "authorizedIps");
            boolean globalSafe = json.contains("\"globalSafe\":true");
            WifinexusTcpServer.setBridgeCloudState(allowedIps, globalSafe);
        }

        List<String[]> commands = extractPendingCommands(json);
        for (String[] cmd : commands) {
            String cmdId = cmd[0];
            String type = cmd[1];
            String payload = cmd[2];
            if ("ESP32_COMMAND".equalsIgnoreCase(type)) {
                executeEsp32Command(http, cloudBaseUrl, token, cmdId, payload);
            } else if ("NETWORK_SCAN".equalsIgnoreCase(type)) {
                executeLiveNmapScan(http, cloudBaseUrl, token, cmdId, ctx);
            }
        }
    }

    private static void executeEsp32Command(HttpClient http, String cloudBaseUrl, String token,
                                            String cmdId, String command) {
        boolean connected = WifinexusTcpServer.isEsp32Connected();
        boolean sent = false;
        String message;
        String detail = WifinexusTcpServer.getConnectedEsp32Ip() != null ? WifinexusTcpServer.getConnectedEsp32Ip() : "";

        if (!connected) {
            message = "ESP32 hardware is DISCONNECTED from laptop TCP port " + WifinexusTcpServer.getPort() + ". Command was NOT sent.";
        } else {
            WifinexusTcpServer.CommandExecutionResult res =
                    WifinexusTcpServer.sendCommandWithAck(command, "CLOUD_BRIDGE:" + cmdId);
            boolean requiresAck = !"PING".equalsIgnoreCase(command);
            sent = requiresAck ? res.acknowledged : res.sent;
            if (res.acknowledged) {
                message = "Hardware CONFIRMED " + command + " (" + res.ackMessage + " in " + res.latencyMs + "ms) on ESP32 (" + detail + ")";
            } else if (!requiresAck && res.sent) {
                message = "Transmitted " + command + " to physical ESP32 (" + detail + ")";
            } else {
                message = res.errorDetails != null
                        ? res.errorDetails
                        : ("ESP32 did not acknowledge " + command + " (status=" + res.deliveryStatus + ")");
            }
        }

        String body = "{"
                + "\"commandId\":" + q(cmdId) + ","
                + "\"success\":" + sent + ","
                + "\"message\":" + q(message) + ","
                + "\"detail\":" + q(detail)
                + "}";
        postJsonQuietly(http, cloudBaseUrl + "/api/bridge/command-result", token, body);
    }

    private static void executeLiveNmapScan(HttpClient http, String cloudBaseUrl, String token,
                                            String cmdId, NetworkDeviceScanner.NetworkContext ctx) {
        String subnet = (ctx != null && ctx.effectiveScanSubnet != null && !ctx.effectiveScanSubnet.isBlank())
                ? ctx.effectiveScanSubnet
                : AppConfig.getScanSubnet();
        String nmapPath = AppConfig.getNmapPath();
        String ts = LocalDateTime.now().format(TIME_FMT);
        List<String[]> hosts = new ArrayList<>();
        String message;
        boolean ok = false;

        try {
            ProcessBuilder pb = new ProcessBuilder(nmapPath, "-sn", subnet);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String currentIp = null;
            String currentHost = "-";
            String currentMac = "-";

            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    String trimmed = line.trim();
                    Matcher mReport = NMAP_REPORT_PATTERN.matcher(trimmed);
                    if (mReport.matches()) {
                        if (currentIp != null) {
                            hosts.add(new String[]{currentIp, currentHost, currentMac});
                        }
                        if (mReport.group(3) != null) {
                            currentIp = mReport.group(3).trim();
                            currentHost = "-";
                        } else {
                            currentHost = mReport.group(1).trim();
                            currentIp = mReport.group(2).trim();
                        }
                        currentMac = "-";
                    } else {
                        Matcher mMac = NMAP_MAC_PATTERN.matcher(trimmed);
                        if (mMac.matches() && currentIp != null) {
                            currentMac = mMac.group(1).toUpperCase();
                        }
                    }
                }
            }
            if (currentIp != null) {
                hosts.add(new String[]{currentIp, currentHost, currentMac});
            }

            boolean finished = p.waitFor(AppConfig.getScanTimeoutSeconds(), TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                message = "Ubuntu Nmap scan timed out on " + subnet;
            } else {
                ok = true;
                message = "Live Ubuntu Nmap scan (" + subnet + ") completed at " + ts + " — " + hosts.size() + " host(s) discovered.";
            }
        } catch (Exception e) {
            message = "Ubuntu Nmap execution failed: " + e.getMessage();
        }

        StringBuilder sb = new StringBuilder("{");
        sb.append("\"commandId\":").append(q(cmdId)).append(',')
                .append("\"success\":").append(ok).append(',')
                .append("\"timestamp\":").append(q(ts)).append(',')
                .append("\"message\":").append(q(message)).append(',')
                .append("\"interfaceName\":").append(q(ctx != null ? ctx.interfaceName : "-")).append(',')
                .append("\"localIp\":").append(q(ctx != null ? ctx.localIp : "-")).append(',')
                .append("\"gatewayIp\":").append(q(ctx != null ? ctx.gatewayIp : "-")).append(',')
                .append("\"scanSubnet\":").append(q(subnet)).append(',')
                .append("\"hosts\":[");
        for (int i = 0; i < hosts.size(); i++) {
            String[] h = hosts.get(i);
            if (i > 0) sb.append(',');
            sb.append("{\"ipAddress\":").append(q(h[0]))
                    .append(",\"hostname\":").append(q(h[1]))
                    .append(",\"macAddress\":").append(q(h[2]))
                    .append("}");
        }
        sb.append("]}");
        postJsonQuietly(http, cloudBaseUrl + "/api/bridge/scan-report", token, sb.toString());
    }

    private static void relayLocalHotspotDiscovery(HttpClient http, String cloudBaseUrl, String token,
                                                   com.wifinexus.hotspot.HotspotDeviceDiscoveryService discovery) {
        try {
            com.wifinexus.hotspot.HotspotDeviceDiscoveryService.DiscoveryResult res = discovery.discover();
            StringBuilder sb = new StringBuilder("{");
            sb.append("\"authoritativeAvailable\":").append(res.authoritativeDataAvailable).append(',')
                    .append("\"sourceId\":").append(q(res.activeSourceId)).append(',')
                    .append("\"sourceName\":").append(q(res.activeSourceName)).append(',')
                    .append("\"statusMessage\":").append(q(res.statusMessage)).append(',')
                    .append("\"limitationNotice\":").append(q(res.limitationNotice)).append(',')
                    .append("\"discoveredAt\":").append(q(res.discoveredAt)).append(',')
                    .append("\"clients\":[");
            for (int i = 0; i < res.clients.size(); i++) {
                com.wifinexus.hotspot.HotspotDeviceDiscoveryService.RawDiscoveredClient c = res.clients.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"deviceName\":").append(q(c.deviceName)).append(',')
                        .append("\"macAddress\":").append(q(c.macAddress)).append(',')
                        .append("\"ipAddress\":").append(q(c.ipAddress)).append(',')
                        .append("\"authoritativeSource\":").append(c.authoritativeSource).append(',')
                        .append("\"identityVerified\":").append(c.identityVerified).append(',')
                        .append("\"sourceName\":").append(q(c.sourceName)).append(',')
                        .append("\"rawStatus\":").append(q(c.rawStatus))
                        .append("}");
            }
            sb.append("]}");
            postJsonQuietly(http, cloudBaseUrl + "/api/bridge/hotspot-sync", token, sb.toString());
        } catch (Exception e) {
            AppLogger.warn("BRIDGE", "Hotspot discovery relay failed: " + e.getMessage());
        }
    }

    private static void postJsonQuietly(HttpClient http, String url, String token, String body) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(15))
                    .header("Content-Type", "application/json")
                    .header("X-WIFINEXUS-BRIDGE-TOKEN", token)
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                    .build();
            http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (Exception e) {
            AppLogger.warn("BRIDGE", "Failed posting bridge callback to " + url + ": " + e.getMessage());
        }
    }

    private static Set<String> extractStringArray(String json, String fieldName) {
        Set<String> out = new HashSet<>();
        Matcher arr = Pattern.compile("\"" + Pattern.quote(fieldName) + "\"\\s*:\\s*\\[(.*?)\\]", Pattern.DOTALL).matcher(json);
        if (arr.find()) {
            Matcher item = Pattern.compile("\"([^\"]+)\"").matcher(arr.group(1));
            while (item.find()) {
                out.add(item.group(1).trim());
            }
        }
        return out;
    }

    private static List<String[]> extractPendingCommands(String json) {
        List<String[]> list = new ArrayList<>();
        Matcher arr = Pattern.compile("\"pendingCommands\"\\s*:\\s*\\[(.*?)\\]", Pattern.DOTALL).matcher(json);
        if (!arr.find()) {
            return list;
        }
        Matcher obj = Pattern.compile("\\{([^}]*)\\}").matcher(arr.group(1));
        while (obj.find()) {
            String chunk = obj.group(1);
            String id = extractField(chunk, "commandId");
            String type = extractField(chunk, "type");
            String payload = extractField(chunk, "payload");
            if (!id.isEmpty() && !type.isEmpty()) {
                list.add(new String[]{id, type, payload});
            }
        }
        return list;
    }

    private static String extractField(String chunk, String key) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(chunk);
        return m.find() ? m.group(1) : "";
    }

    private static String resolveLocalHostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "ubuntu-laptop";
        }
    }

    private static String q(String s) {
        if (s == null) return "\"\"";
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", "") + "\"";
    }
}
