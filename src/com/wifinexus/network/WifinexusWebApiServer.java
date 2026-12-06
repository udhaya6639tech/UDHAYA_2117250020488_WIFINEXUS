package com.wifinexus.network;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.wifinexus.access.AccessControlService;
import com.wifinexus.access.DeviceTarget;
import com.wifinexus.access.EnforcementResult;
import com.wifinexus.access.NetworkAccessController;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.database.DeviceDAO;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.database.ServerSecurityMonitor;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Optional lightweight REST API server built on JDK's com.sun.net.httpserver.HttpServer
 * so the browser-based WIFINEXUS web dashboard can connect to a locally running Java
 * backend when available.
 *
 * Security guarantees:
 *  - Binds to 127.0.0.1 by default (never exposed to the internet).
 *  - Never exposes database passwords, pairing tokens, or router credentials.
 *  - Write actions require a configured X-WIFINEXUS-API-TOKEN when web.api.token is set.
 */
public final class WifinexusWebApiServer {

    private static final AtomicBoolean running = new AtomicBoolean(false);
    private static volatile HttpServer httpServer;
    private static final DeviceDAO deviceDAO = new DeviceDAO();

    private WifinexusWebApiServer() {
    }

    public static void startServer() {
        if (!AppConfig.isWebApiEnabled()) {
            return;
        }
        if (!running.compareAndSet(false, true)) {
            return;
        }
        String host = AppConfig.getWebApiHost();
        int port = AppConfig.getWebApiPort();
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(host, port), 0);
            server.createContext("/api/health", WifinexusWebApiServer::handleHealth);
            server.createContext("/api/devices", WifinexusWebApiServer::handleDevices);
            server.createContext("/api/devices/authorize", WifinexusWebApiServer::handleAuthorizeDevice);
            server.createContext("/api/devices/unauthorized", WifinexusWebApiServer::handleMarkUnauthorized);
            server.createContext("/api/alerts", WifinexusWebApiServer::handleAlerts);
            server.createContext("/api/alerts/resolve", WifinexusWebApiServer::handleResolveAlert);
            server.createContext("/api/network", WifinexusWebApiServer::handleNetwork);
            server.createContext("/api/network/scan", WifinexusWebApiServer::handleNetworkScan);
            server.createContext("/api/esp32", WifinexusWebApiServer::handleEsp32);
            server.createContext("/api/database", WifinexusWebApiServer::handleDatabase);
            server.setExecutor(Executors.newFixedThreadPool(4, r -> {
                Thread t = new Thread(r, "WIFINEXUS-WEB-API");
                t.setDaemon(true);
                return t;
            }));
            server.start();
            httpServer = server;
            AppLogger.info("WEB-API", "Local Web Dashboard API listening on http://" + host + ":" + port);
        } catch (IOException e) {
            running.set(false);
            AppLogger.warn("WEB-API", "Could not start Web API on " + host + ":" + port + ": " + e.getMessage());
        }
    }

    public static void stopServer() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        HttpServer server = httpServer;
        httpServer = null;
        if (server != null) {
            server.stop(0);
            AppLogger.info("WEB-API", "Local Web Dashboard API stopped.");
        }
    }

    public static boolean isRunning() {
        return running.get();
    }

    private static boolean handlePreflight(HttpExchange ex) throws IOException {
        Headers h = ex.getResponseHeaders();
        String origin = ex.getRequestHeaders().getFirst("Origin");
        h.set("Access-Control-Allow-Origin", (origin != null && !origin.isBlank()) ? origin : "*");
        h.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        h.set("Access-Control-Allow-Headers", "Content-Type, X-WIFINEXUS-API-TOKEN");
        h.set("Vary", "Origin");
        if ("OPTIONS".equalsIgnoreCase(ex.getRequestMethod())) {
            ex.sendResponseHeaders(204, -1);
            ex.close();
            return true;
        }
        return false;
    }

    private static boolean checkWriteAuth(HttpExchange ex) throws IOException {
        String configuredToken = AppConfig.getWebApiToken();
        if (configuredToken == null || configuredToken.isBlank()) {
            // Require loopback caller if no explicit token configured
            String remote = ex.getRemoteAddress().getAddress().getHostAddress();
            if (!"127.0.0.1".equals(remote) && !"::1".equals(remote) && !"0:0:0:0:0:0:0:1".equals(remote)) {
                sendJson(ex, 403, "{\"error\":\"Write API requires loopback or configured web.api.token\"}");
                return false;
            }
            return true;
        }
        String provided = ex.getRequestHeaders().getFirst("X-WIFINEXUS-API-TOKEN");
        if (provided == null || !MessageDigest.isEqual(
                configuredToken.getBytes(StandardCharsets.UTF_8),
                provided.trim().getBytes(StandardCharsets.UTF_8))) {
            sendJson(ex, 401, "{\"error\":\"Unauthorized: missing or invalid X-WIFINEXUS-API-TOKEN\"}");
            return false;
        }
        return true;
    }

    private static void handleHealth(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        try {
            DatabaseConnection.DatabaseHealth db = DatabaseConnection.testConnection();
            AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
            NetworkAccessController ctrl = AccessControlService.getController();
            int totalConns = db.connected ? ServerSecurityMonitor.getTotalLogCount() : 0;
            int onlineDevices = db.connected ? deviceDAO.countOnlineDevices() : 0;

            String json = "{"
                    + "\"mode\":\"LIVE_BACKEND\","
                    + "\"version\":\"2.1.0\","
                    + "\"databaseConnected\":" + db.connected + ","
                    + "\"databaseLatencyMs\":" + db.latencyMs + ","
                    + "\"globalSafe\":" + gs.safe + ","
                    + "\"globalSummary\":" + q(gs.summary) + ","
                    + "\"unresolvedAlerts\":" + Math.max(0, gs.unresolvedAlerts) + ","
                    + "\"unauthorizedDevices\":" + Math.max(0, gs.blockedDevices) + ","
                    + "\"onlineDevices\":" + onlineDevices + ","
                    + "\"serverConnections\":" + totalConns + ","
                    + "\"apMode\":" + q(ctrl.getMode().name()) + ","
                    + "\"apAdapter\":" + q(ctrl.getAdapterName()) + ","
                    + "\"apSummary\":" + q(ctrl.getAccessPointSummary()) + ","
                    + "\"apSupportsEnforcement\":" + ctrl.supportsRealEnforcement() + ","
                    + "\"tcpServerRunning\":" + WifinexusTcpServer.isRunning() + ","
                    + "\"tcpPort\":" + WifinexusTcpServer.getPort() + ","
                    + "\"esp32Connected\":" + WifinexusTcpServer.isEsp32Connected() + ","
                    + "\"esp32Ip\":" + q(WifinexusTcpServer.getConnectedEsp32Ip()) + ","
                    + "\"lastHeartbeat\":" + q(WifinexusTcpServer.getLastHeartbeatTime()) + ","
                    + "\"writeTokenRequired\":" + (!AppConfig.getWebApiToken().isBlank())
                    + "}";
            sendJson(ex, 200, json);
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleDevices(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        try {
            List<DeviceDAO.DeviceRecord> records = deviceDAO.getAllDeviceRecords();
            StringBuilder sb = new StringBuilder("{\"devices\":[");
            for (int i = 0; i < records.size(); i++) {
                DeviceDAO.DeviceRecord r = records.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"deviceId\":").append(q(r.deviceId)).append(',')
                        .append("\"deviceName\":").append(q(r.deviceName)).append(',')
                        .append("\"macAddress\":").append(q(r.macAddress != null ? r.macAddress : "-")).append(',')
                        .append("\"ipAddress\":").append(q(r.ipAddress)).append(',')
                        .append("\"deviceType\":").append(q(r.deviceType)).append(',')
                        .append("\"authorizationStatus\":").append(q(DeviceDAO.toDisplayAuthorization(r.authorizationStatus))).append(',')
                        .append("\"enforcementStatus\":").append(q(r.enforcementStatus)).append(',')
                        .append("\"connectionStatus\":").append(q(r.connectionStatus)).append(',')
                        .append("\"lastSeen\":").append(q(r.lastSeen != null ? r.lastSeen.toString() : "Never")).append(',')
                        .append("\"enforcementResponse\":").append(q(r.enforcementResponse != null ? r.enforcementResponse : "")).append(',')
                        .append("\"enforcementError\":").append(q(r.enforcementError != null ? r.enforcementError : ""))
                        .append("}");
            }
            sb.append("]}");
            sendJson(ex, 200, sb.toString());
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleAuthorizeDevice(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        if (!checkWriteAuth(ex)) return;
        try {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String deviceId = extractJsonField(body, "deviceId");
            DeviceDAO.DeviceRecord rec = deviceDAO.findById(deviceId);
            if (rec == null) {
                sendJson(ex, 404, "{\"error\":\"Device not found\"}");
                return;
            }
            DeviceTarget target = new DeviceTarget(rec.deviceId, rec.deviceName, rec.ipAddress, rec.macAddress, rec.deviceType);
            EnforcementResult res = AccessControlService.authorizeDevice(target, "web-dashboard");
            sendJson(ex, 200, formatEnforcementJson(res));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleMarkUnauthorized(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        if (!checkWriteAuth(ex)) return;
        try {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String deviceId = extractJsonField(body, "deviceId");
            DeviceDAO.DeviceRecord rec = deviceDAO.findById(deviceId);
            if (rec == null) {
                sendJson(ex, 404, "{\"error\":\"Device not found\"}");
                return;
            }
            DeviceTarget target = new DeviceTarget(rec.deviceId, rec.deviceName, rec.ipAddress, rec.macAddress, rec.deviceType);
            EnforcementResult res = AccessControlService.markDeviceUnauthorized(target, "web-dashboard");
            sendJson(ex, 200, formatEnforcementJson(res));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleAlerts(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        try {
            List<Object[]> alerts = SecurityAlertManager.getAlerts("ALL", 100);
            StringBuilder sb = new StringBuilder("{\"alerts\":[");
            for (int i = 0; i < alerts.size(); i++) {
                Object[] r = alerts.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"alertId\":").append(r[0]).append(',')
                        .append("\"deviceIp\":").append(q(String.valueOf(r[1]))).append(',')
                        .append("\"alertType\":").append(q(String.valueOf(r[2]))).append(',')
                        .append("\"description\":").append(q(String.valueOf(r[3]))).append(',')
                        .append("\"alertTime\":").append(q(r[4] != null ? r[4].toString() : "-")).append(',')
                        .append("\"status\":").append(q(String.valueOf(r[5]))).append(',')
                        .append("\"resolvedBy\":").append(q(String.valueOf(r[6])))
                        .append("}");
            }
            sb.append("]}");
            sendJson(ex, 200, sb.toString());
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleResolveAlert(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        if (!checkWriteAuth(ex)) return;
        try {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String idStr = extractJsonField(body, "alertId");
            int alertId = Integer.parseInt(idStr);
            boolean ok = SecurityAlertManager.resolveAlert(alertId, "web-dashboard");
            AccessControlService.GlobalSecurityState gs = AccessControlService.evaluateAndSyncEsp32State("Web resolved alert #" + alertId);
            sendJson(ex, 200, "{\"resolved\":" + ok + ",\"globalSafe\":" + gs.safe + ",\"globalSummary\":" + q(gs.summary) + "}");
        } catch (Exception e) {
            sendJson(ex, 400, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleNetwork(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        try {
            NetworkDeviceScanner.NetworkContext ctx = NetworkDeviceScanner.detectNetworkContext("auto");
            NetworkDeviceScanner.ScanResult last = NetworkDeviceScanner.getLastScanResult();
            sendJson(ex, 200, formatNetworkJson(ctx, last));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleNetworkScan(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        if (!checkWriteAuth(ex)) return;
        try {
            NetworkDeviceScanner.ScanResult res = NetworkDeviceScanner.scanNetworkDetailed("auto");
            sendJson(ex, 200, formatNetworkJson(res.context, res));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleEsp32(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        try {
            AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
            List<String> events = WifinexusTcpServer.getEsp32EventLog();
            StringBuilder sb = new StringBuilder("{");
            sb.append("\"serverRunning\":").append(WifinexusTcpServer.isRunning()).append(',')
                    .append("\"port\":").append(WifinexusTcpServer.getPort()).append(',')
                    .append("\"connected\":").append(WifinexusTcpServer.isEsp32Connected()).append(',')
                    .append("\"esp32Ip\":").append(q(WifinexusTcpServer.getConnectedEsp32Ip())).append(',')
                    .append("\"lastHeartbeat\":").append(q(WifinexusTcpServer.getLastHeartbeatTime())).append(',')
                    .append("\"lastCommand\":").append(q(WifinexusTcpServer.getLastCommandSent())).append(',')
                    .append("\"globalSafe\":").append(gs.safe).append(',')
                    .append("\"globalSummary\":").append(q(gs.summary)).append(',')
                    .append("\"events\":[");
            int start = Math.max(0, events.size() - 25);
            for (int i = start; i < events.size(); i++) {
                if (i > start) sb.append(',');
                sb.append(q(events.get(i)));
            }
            sb.append("]}");
            sendJson(ex, 200, sb.toString());
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static void handleDatabase(HttpExchange ex) throws IOException {
        if (handlePreflight(ex)) return;
        try {
            DatabaseConnection.DatabaseHealth h = DatabaseConnection.testConnection();
            Map<String, Integer> counts = h.connected ? DatabaseConnection.getTableRowCounts() : Map.of();
            StringBuilder sb = new StringBuilder("{");
            sb.append("\"connected\":").append(h.connected).append(',')
                    .append("\"catalog\":").append(q(h.catalog)).append(',')
                    .append("\"serverVersion\":").append(q(h.serverVersion)).append(',')
                    .append("\"latencyMs\":").append(h.latencyMs).append(',')
                    .append("\"tables\":{");
            boolean first = true;
            for (Map.Entry<String, Integer> entry : counts.entrySet()) {
                if (!first) sb.append(',');
                sb.append(q(entry.getKey())).append(':').append(entry.getValue());
                first = false;
            }
            sb.append("}}");
            sendJson(ex, 200, sb.toString());
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(e.getMessage()) + "}");
        }
    }

    private static String formatEnforcementJson(EnforcementResult res) {
        return "{"
                + "\"state\":" + q(res.state.name()) + ","
                + "\"mode\":" + q(res.mode.name()) + ","
                + "\"verified\":" + res.verified + ","
                + "\"displayStatus\":" + q(res.displayStatus) + ","
                + "\"apResponse\":" + q(res.apResponse) + ","
                + "\"errorDetails\":" + q(res.errorDetails)
                + "}";
    }

    private static String formatNetworkJson(NetworkDeviceScanner.NetworkContext ctx,
                                            NetworkDeviceScanner.ScanResult last) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"interfaceName\":").append(q(ctx != null ? ctx.interfaceName : "-")).append(',')
                .append("\"localIp\":").append(q(ctx != null ? ctx.localIp : "-")).append(',')
                .append("\"gatewayIp\":").append(q(ctx != null ? ctx.gatewayIp : "-")).append(',')
                .append("\"scanSubnet\":").append(q(ctx != null ? ctx.effectiveScanSubnet : "-")).append(',')
                .append("\"lastMessage\":").append(q(last != null ? last.message : "No scan executed yet.")).append(',')
                .append("\"lastTimestamp\":").append(q(last != null ? last.timestamp : "-")).append(',')
                .append("\"detected\":[");
        if (last != null) {
            for (int i = 0; i < last.detectedDevices.size(); i++) {
                NetworkDeviceScanner.DetectedDevice d = last.detectedDevices.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"ipAddress\":").append(q(d.ipAddress)).append(',')
                        .append("\"hostname\":").append(q(d.hostname)).append(',')
                        .append("\"macAddress\":").append(q(d.macAddress)).append(',')
                        .append("\"registered\":").append(d.registered).append(',')
                        .append("\"registeredName\":").append(q(d.registeredDeviceName)).append(',')
                        .append("\"authorizationStatus\":").append(q(d.authorizationStatus))
                        .append("}");
            }
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String extractJsonField(String json, String field) {
        if (json == null) return "";
        Matcher m = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*(?:\"([^\"]*)\"|(\\d+))").matcher(json);
        if (m.find()) {
            return m.group(1) != null ? m.group(1) : m.group(2);
        }
        return "";
    }

    private static String q(String s) {
        if (s == null) return "\"\"";
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", "") + "\"";
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        } finally {
            ex.close();
        }
    }
}
