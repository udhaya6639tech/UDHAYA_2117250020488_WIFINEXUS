package com.wifinexus.soc;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.database.ServerSecurityMonitor;
import com.wifinexus.network.NetworkDeviceScanner;
import com.wifinexus.network.WifinexusTcpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure Java 21 Server-Side Rendered Enterprise SOC Web Platform (ZERO JavaScript).
 *
 * Runs alongside WifinexusTcpServer (port 5000) and existing Swing desktop UI
 * without altering ESP32 firmware, TCP protocol, or MySQL records.
 *
 * Enforces `Content-Security-Policy: script-src 'none'` on every response so
 * zero JavaScript can ever execute in the browser.
 */
public final class SocDashboardServer {

    private static final int MAX_FORM_BYTES = 32 * 1024;
    private static final AtomicBoolean running = new AtomicBoolean(false);
    private static volatile HttpServer httpServer;
    private static volatile Instant startedAt;

    private SocDashboardServer() {
    }

    public static void startServer() {
        if (!AppConfig.isSocWebEnabled()) {
            return;
        }
        if (!running.compareAndSet(false, true)) {
            return;
        }
        String host = AppConfig.getSocWebHost();
        int port = AppConfig.getSocWebPort();
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(host, port), 0);

            server.createContext("/", SocDashboardServer::handleRoot);
            server.createContext("/soc/assets/", SocDashboardServer::handleAssets);
            server.createContext("/soc/login", SocDashboardServer::handleLogin);
            server.createContext("/soc/logout", SocDashboardServer::handleLogout);

            // Phase 1 Live Modules
            server.createContext("/soc", SocDashboardServer::handleOverview);
            server.createContext("/soc/overview", SocDashboardServer::handleOverview);
            server.createContext("/soc/network", SocDashboardServer::handleNetwork);
            server.createContext("/soc/network/scan", SocDashboardServer::handleNetworkScan);
            server.createContext("/soc/health", SocDashboardServer::handleSystemHealth);

            // Phase 2-9 Enterprise Module Routes (Live DB summary views ready for incremental phase activation)
            server.createContext("/soc/devices", ex -> handleUpcomingModule(ex, "devices", "Device Management", "Phase 2 — Advanced Employee Device Registry, Authentication & Trust Scoring"));
            server.createContext("/soc/employees", ex -> handleUpcomingModule(ex, "employees", "Employee Management", "Phase 2 — Corporate Onboarding, Offboarding, Departments & Device Mapping"));
            server.createContext("/soc/alerts", ex -> handleUpcomingModule(ex, "alerts", "Alert Center", "Phase 3 — Categorized Real-Time Alerts, Acknowledgment, Assignment & Escalation"));
            server.createContext("/soc/incidents", ex -> handleUpcomingModule(ex, "incidents", "Incident Management", "Phase 3 — Consolidated Security Incidents, Investigation Notes & Timelines"));
            server.createContext("/soc/ai", ex -> handleUpcomingModule(ex, "ai", "AI Security Intelligence", "Phase 4 — Java Rule Engine, Statistical Anomaly Detection & Risk Scoring (Advisory)"));
            server.createContext("/soc/threats", ex -> handleUpcomingModule(ex, "threats", "Threat Detection", "Phase 3 & 4 — Automated Threat Classification, Severity & Risk Analysis"));
            server.createContext("/soc/analytics", ex -> handleUpcomingModule(ex, "analytics", "Network Analytics", "Phase 6 — Historical Connection Analytics & Security Event Correlation"));
            server.createContext("/soc/policies", ex -> handleUpcomingModule(ex, "policies", "Security Policies", "Phase 5 — Zero Trust Access Policies, RBAC & MFA Enforcement"));
            server.createContext("/soc/reports", ex -> handleUpcomingModule(ex, "reports", "Reports & Auditing", "Phase 7 — Pure Java PDF, Excel (.xlsx) & CSV Compliance Report Center"));
            server.createContext("/soc/admin", ex -> handleUpcomingModule(ex, "admin", "Administrator Control Center", "Phase 8 — Multi-Admin RBAC, Backups, Audit Explorer & Diagnostics"));
            server.createContext("/soc/settings", ex -> handleUpcomingModule(ex, "settings", "Application Settings", "Phase 8 — Security Configuration, Alert Preferences & Automation Schedules"));

            server.setExecutor(Executors.newFixedThreadPool(8, r -> {
                Thread t = new Thread(r, "WIFINEXUS-SOC-HTTP");
                t.setDaemon(true);
                return t;
            }));
            server.start();
            httpServer = server;
            startedAt = Instant.now();
            AppLogger.info("SOC-WEB", "Enterprise Pure-Java SOC Dashboard listening on http://" + host + ":" + port + "/soc/overview (Zero JavaScript)");
        } catch (IOException e) {
            running.set(false);
            AppLogger.warn("SOC-WEB", "Could not start Enterprise SOC Dashboard on " + host + ":" + port + ": " + e.getMessage());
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
            AppLogger.info("SOC-WEB", "Enterprise Pure-Java SOC Dashboard stopped.");
        }
    }

    public static boolean isRunning() {
        return running.get();
    }

    public static long getUptimeSeconds() {
        return startedAt != null ? Math.max(0, Instant.now().getEpochSecond() - startedAt.getEpochSecond()) : 0;
    }

    // =========================================================================
    // ROOT, STATIC CSS/PNG ASSETS & AUTHENTICATION
    // =========================================================================

    private static void handleRoot(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        if ("/".equals(path) || path.isEmpty()) {
            redirect(ex, "/soc/overview");
            return;
        }
        sendHtml(ex, 404, "<h1>404 Not Found</h1><p><a href=\"/soc/overview\">Return to WIFINEXUS SOC</a></p>");
    }

    private static void handleAssets(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        if ("/soc/assets/soc.css".equals(path)) {
            serveClasspathResource(ex, "/soc/soc.css", "text/css; charset=utf-8");
        } else if ("/soc/assets/wifinexus.png".equals(path)) {
            serveClasspathResource(ex, "/icons/wifinexus.png", "image/png");
        } else {
            sendText(ex, 404, "Asset not found");
        }
    }

    private static void handleLogin(HttpExchange ex) throws IOException {
        if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
            if (SocSessionManager.getSession(ex) != null) {
                redirect(ex, "/soc/overview");
                return;
            }
            Map<String, String> q = parseQuery(ex);
            DatabaseConnection.DatabaseHealth db = DatabaseConnection.testConnection();
            String html = SocHtmlLayout.renderLoginPage(q.get("error"), db.connected, WifinexusTcpServer.isEsp32Connected());
            sendHtml(ex, 200, html);
            return;
        }

        if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
            String clientIp = ex.getRemoteAddress().getAddress().getHostAddress();
            if (SocSessionManager.isLockedOut(clientIp)) {
                redirect(ex, "/soc/login?error=" + urlEnc("Account temporarily locked after repeated failed attempts. Try again in 5 minutes."));
                return;
            }
            Map<String, String> form = parseFormBody(ex);
            String user = form.getOrDefault("username", "").trim();
            String pass = form.getOrDefault("password", "");
            SocSessionManager.Session session = SocSessionManager.authenticate(user, pass, clientIp);
            if (session == null) {
                redirect(ex, "/soc/login?error=" + urlEnc("Invalid administrator username or password."));
                return;
            }
            ex.getResponseHeaders().add("Set-Cookie", SocSessionManager.buildSetCookieHeader(session.sessionId));
            redirect(ex, "/soc/overview?flash=" + urlEnc("Welcome back, " + session.username + ". Live SOC telemetry active.") + "&type=success");
            return;
        }

        sendText(ex, 405, "Method Not Allowed");
    }

    private static void handleLogout(HttpExchange ex) throws IOException {
        if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
            SocSessionManager.Session s = SocSessionManager.getSession(ex);
            Map<String, String> form = parseFormBody(ex);
            if (s != null && SocSessionManager.verifyCsrf(s, form.get("csrf"))) {
                SocSessionManager.destroySession(ex);
            }
        }
        ex.getResponseHeaders().add("Set-Cookie", SocSessionManager.buildClearCookieHeader());
        redirect(ex, "/soc/login");
    }

    // =========================================================================
    // PHASE 1 MODULE 1: SECURITY OVERVIEW
    // =========================================================================

    private static void handleOverview(HttpExchange ex) throws IOException {
        SocSessionManager.Session session = requireSession(ex);
        if (session == null) return;

        Map<String, String> q = parseQuery(ex);
        int refreshSec = resolveRefresh(q);
        SocOverviewService.OverviewSnapshot ov = SocOverviewService.collectOverview();

        StringBuilder body = new StringBuilder(8192);

        // Row 1: Primary KPI Grid
        body.append("<section class=\"kpi-grid\">\n")
            .append(kpiCard("Total Registered Devices", String.valueOf(ov.totalDevices),
                    ov.authorizedDevices + " authorized &middot; " + ov.unauthorizedDevices + " unauthorized", "blue"))
            .append(kpiCard("Online / Offline Devices", ov.onlineDevices + " / " + ov.offlineDevices,
                    "Live connection state from MySQL", "green"))
            .append(kpiCard("Open / Total Security Alerts", ov.openAlerts + " / " + ov.totalAlerts,
                    ov.resolvedAlerts + " resolved &middot; " + ov.criticalThreats + " critical active", ov.openAlerts > 0 ? "red" : "green"))
            .append(kpiCard("Unauthorized TCP Attempts", String.valueOf(ov.unauthorizedAttempts),
                    "Out of " + ov.totalConnectionLogs + " TCP connection log(s)", ov.unauthorizedAttempts > 0 ? "amber" : "cyan"))
            .append("</section>\n");

        // Row 2: Security Posture Gauge + 7-Day Real Alert Trend Chart (Pure Java SVG)
        body.append("<section class=\"split-1-2\">\n")
            .append("<div class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">Overall Security Posture Score</h2>")
            .append("<span class=\"badge ").append(ov.postureScore >= 80 ? "badge-green" : (ov.postureScore >= 50 ? "badge-amber" : "badge-red"))
            .append("\">").append(SocHtmlLayout.esc(ov.postureGrade)).append("</span></div>\n")
            .append("<div class=\"svg-wrap\">").append(SocSvgCharts.renderPostureGauge(ov.postureScore, ov.postureGrade)).append("</div>\n")
            .append("<p class=\"muted\" style=\"text-align:center;\">").append(SocHtmlLayout.esc(ov.postureExplanation)).append("</p>\n")
            .append("</div>\n")
            .append("<div class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">7-Day Security Alert Activity (Live MySQL)</h2>")
            .append("<span class=\"badge badge-cyan\">Java SVG Visual</span></div>\n")
            .append("<div class=\"svg-wrap\">").append(SocSvgCharts.renderDailyAlertsBarChart(ov.alertTrend7Days)).append("</div>\n")
            .append("<p class=\"muted\">Real daily counts queried directly from <code>security_alerts</code> (zero fabricated traffic).</p>\n")
            .append("</div>\n</section>\n");

        // Row 3: Live Platform Component Health + Device Authorization SVG Breakdown
        String activeSubnet = ov.netContext != null ? ov.netContext.effectiveScanSubnet : "Unknown";
        String activeIface = ov.netContext != null ? ov.netContext.interfaceName : "Unknown";
        body.append("<section class=\"split-2\">\n")
            .append("<div class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">Live Infrastructure &amp; IoT Security Status</h2>")
            .append("<a class=\"btn btn-secondary btn-sm\" href=\"/soc/health\">Full System Health</a></div>\n")
            .append("<div class=\"status-list\">\n")
            .append(statusItem("Network Status", ov.globalSafe ? "SAFE" : "ALERT", ov.globalSafe ? "green" : "red"))
            .append(statusItem("ESP32 Controller (Port " + ov.tcpPort + ")",
                    ov.esp32Connected ? "CONNECTED (" + ov.esp32Ip + ")" : "DISCONNECTED",
                    ov.esp32Connected ? "green" : "amber"))
            .append(statusItem("Java 21 SOC Backend", "ONLINE (Uptime " + getUptimeSeconds() + "s)", "green"))
            .append(statusItem("MySQL Database (" + ov.dbCatalog + ")",
                    ov.dbConnected ? "CONNECTED (" + ov.dbLatencyMs + " ms)" : "OFFLINE",
                    ov.dbConnected ? "green" : "red"))
            .append(statusItem("Active Subnet (" + activeIface + ")", activeSubnet, "green"))
            .append(statusItem("AP Enforcement Mode", ov.apSupportsEnforcement ? ov.apMode : "MONITORING ONLY",
                    ov.apSupportsEnforcement ? "green" : "amber"))
            .append("</div>\n")
            .append("<div class=\"callout\"><strong>Hardware Preservation Active:</strong> ESP32-WROOM-32 TCP port <code>")
            .append(ov.tcpPort).append("</code> (Green LED GPIO 18, Red LED GPIO 19, Active Buzzer GPIO 23, OLED GPIO 21/22) operates untouched. Last heartbeat: <code>")
            .append(SocHtmlLayout.esc(ov.lastHeartbeat)).append("</code> &middot; Last command: <code>")
            .append(SocHtmlLayout.esc(ov.lastCommand)).append("</code>.</div>\n")
            .append("</div>\n");

        String[][] breakdown = {
                {"Authorized Devices", String.valueOf(ov.authorizedDevices), "#22c55e"},
                {"Unauthorized Devices", String.valueOf(ov.unauthorizedDevices), "#ef4444"},
                {"Currently Online", String.valueOf(ov.onlineDevices), "#00d4e8"},
                {"Currently Offline", String.valueOf(ov.offlineDevices), "#64748b"},
                {"Registered Employees", String.valueOf(ov.totalEmployees), "#3b82f6"}
        };
        body.append("<div class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">Asset &amp; Authorization Distribution</h2>")
            .append("<span class=\"badge badge-blue\">Live MySQL</span></div>\n")
            .append("<div class=\"svg-wrap\">").append(SocSvgCharts.renderHorizontalBreakdown(breakdown)).append("</div>\n")
            .append("<div class=\"btn-row\">")
            .append("<a class=\"btn btn-primary btn-sm\" href=\"/soc/network\">Live Network Monitor</a>")
            .append("<a class=\"btn btn-secondary btn-sm\" href=\"/soc/health\">Diagnostics &amp; Logs</a>")
            .append("</div>\n</div>\n</section>\n");

        // Row 4: Recent Security Activities Table
        body.append("<section class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">Recent Security Activities (Latest 12 Events from MySQL)</h2>")
            .append("<span class=\"badge badge-muted\">").append(ov.recentAlerts.size()).append(" shown</span></div>\n")
            .append("<div class=\"table-wrap\"><table class=\"data-table\"><thead><tr>")
            .append("<th>Alert ID</th><th>Device IP</th><th>Event Type</th><th>Description</th><th>Status</th><th>Resolved By</th><th>Timestamp</th>")
            .append("</tr></thead><tbody>\n");

        if (ov.recentAlerts.isEmpty()) {
            body.append("<tr><td colspan=\"7\" class=\"muted\">No security activities recorded in MySQL.</td></tr>\n");
        } else {
            for (Object[] r : ov.recentAlerts) {
                String type = String.valueOf(r[2]);
                String status = String.valueOf(r[5]);
                String typeBadge = "SAFE".equalsIgnoreCase(type) ? "badge-green" : "badge-red";
                String statusBadge = "Resolved".equalsIgnoreCase(status) ? "badge-green" : "badge-amber";
                body.append("<tr>")
                    .append("<td>#").append(SocHtmlLayout.esc(r[0])).append("</td>")
                    .append("<td><code>").append(SocHtmlLayout.esc(r[1])).append("</code></td>")
                    .append("<td><span class=\"badge ").append(typeBadge).append("\">").append(SocHtmlLayout.esc(type)).append("</span></td>")
                    .append("<td>").append(SocHtmlLayout.esc(r[3])).append("</td>")
                    .append("<td><span class=\"badge ").append(statusBadge).append("\">").append(SocHtmlLayout.esc(status)).append("</span></td>")
                    .append("<td>").append(SocHtmlLayout.esc(r[6])).append("</td>")
                    .append("<td>").append(SocHtmlLayout.esc(r[4] != null ? r[4].toString() : "-")).append("</td>")
                    .append("</tr>\n");
            }
        }
        body.append("</tbody></table></div>\n</section>\n");

        String html = SocHtmlLayout.renderPage(
                "overview", "Security Overview",
                "Real-time corporate Wi-Fi cybersecurity posture, live IoT state, and security telemetry",
                session, ov, refreshSec, q.get("type"), q.get("flash"), body.toString());
        sendHtml(ex, 200, html);
    }

    // =========================================================================
    // PHASE 1 MODULE 2: LIVE NETWORK MONITORING
    // =========================================================================

    private static void handleNetwork(HttpExchange ex) throws IOException {
        SocSessionManager.Session session = requireSession(ex);
        if (session == null) return;

        Map<String, String> q = parseQuery(ex);
        int refreshSec = resolveRefresh(q);
        SocOverviewService.OverviewSnapshot ov = SocOverviewService.collectOverview();
        NetworkDeviceScanner.NetworkContext ctx = ov.netContext != null
                ? ov.netContext
                : NetworkDeviceScanner.detectNetworkContext("auto");
        NetworkDeviceScanner.ScanResult last = NetworkDeviceScanner.getLastScanResult();

        StringBuilder body = new StringBuilder(6144);
        body.append("<section class=\"kpi-grid\">\n")
            .append(kpiCard("Active Interface", ctx.interfaceName, "Auto-detected via Linux routing", "cyan"))
            .append(kpiCard("Local Host IPv4", ctx.localIp, "WIFINEXUS SOC server host", "blue"))
            .append(kpiCard("Default Gateway", ctx.gatewayIp, "Active router / mobile hotspot", "green"))
            .append(kpiCard("Effective Scan Subnet", ctx.effectiveScanSubnet,
                    ctx.cappedToSlash24 ? "Capped to /24 for safe scan speed" : "Full local CIDR", "amber"))
            .append("</section>\n");

        // Trigger Live Nmap Scan Form (Pure HTML POST + CSRF, Zero JS)
        body.append("<section class=\"card\">\n")
            .append("<div class=\"card-header\"><div><h2 class=\"card-title\">Live Local Subnet Discovery (Ubuntu Nmap vs. MySQL Registry)</h2>")
            .append("<p class=\"muted\">").append(SocHtmlLayout.esc(last != null ? last.message : "No Nmap scan executed yet in this session.")).append("</p></div>\n")
            .append("<form method=\"POST\" action=\"/soc/network/scan\" class=\"form-inline\">")
            .append("<input type=\"hidden\" name=\"csrf\" value=\"").append(SocHtmlLayout.esc(session.csrfToken)).append("\">")
            .append("<input type=\"text\" name=\"subnet\" class=\"input\" value=\"auto\" placeholder=\"auto or CIDR\" aria-label=\"Target Subnet\">")
            .append("<button type=\"submit\" class=\"btn btn-primary\">Run Live Nmap Scan</button>")
            .append("</form></div>\n")
            .append("<div class=\"callout warn\"><strong>Honest Discovery &amp; Enforcement Notice:</strong> ")
            .append(SocHtmlLayout.esc(ov.apSummary))
            .append(" Only hosts actually discovered by Nmap or recorded in MySQL are displayed.</div>\n");

        body.append("<div class=\"table-wrap\"><table class=\"data-table\"><thead><tr>")
            .append("<th>Detected IP</th><th>Hostname</th><th>MAC Address</th><th>Registry Status</th><th>Registered Device</th><th>Authorization</th>")
            .append("</tr></thead><tbody>\n");
        if (last == null || last.detectedDevices.isEmpty()) {
            body.append("<tr><td colspan=\"6\" class=\"muted\">Click <strong>Run Live Nmap Scan</strong> to discover active hosts on <code>")
                .append(SocHtmlLayout.esc(ctx.effectiveScanSubnet)).append("</code>.</td></tr>\n");
        } else {
            for (NetworkDeviceScanner.DetectedDevice d : last.detectedDevices) {
                String st = d.authorizationStatus != null ? d.authorizationStatus : "Unknown";
                String badgeCls = st.toUpperCase().contains("UNAUTH") || st.toUpperCase().contains("UNREG")
                        ? "badge-red"
                        : (st.toUpperCase().contains("AUTH") ? "badge-green" : "badge-cyan");
                body.append("<tr>")
                    .append("<td><code>").append(SocHtmlLayout.esc(d.ipAddress)).append("</code></td>")
                    .append("<td>").append(SocHtmlLayout.esc(d.hostname)).append("</td>")
                    .append("<td><code>").append(SocHtmlLayout.esc(d.macAddress)).append("</code></td>")
                    .append("<td><span class=\"badge ").append(d.registered ? "badge-green" : "badge-amber").append("\">")
                    .append(d.registered ? "Registered" : "Detected Only").append("</span></td>")
                    .append("<td>").append(SocHtmlLayout.esc(d.registeredDeviceName)).append("</td>")
                    .append("<td><span class=\"badge ").append(badgeCls).append("\">").append(SocHtmlLayout.esc(st)).append("</span></td>")
                    .append("</tr>\n");
            }
        }
        body.append("</tbody></table></div>\n</section>\n");

        // Recent TCP Connection Logs from MySQL
        List<Object[]> tcpLogs = List.of();
        if (ov.dbConnected) {
            try {
                tcpLogs = ServerSecurityMonitor.getRecentLogs(20);
            } catch (Exception ignored) {
            }
        }
        body.append("<section class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">Recent TCP Server Connection Logs (Port ").append(ov.tcpPort).append(")</h2>")
            .append("<span class=\"badge badge-cyan\">server_security_logs</span></div>\n")
            .append("<div class=\"table-wrap\"><table class=\"data-table\"><thead><tr>")
            .append("<th>Log ID</th><th>Client IP</th><th>Status</th><th>Description</th><th>Event Time</th>")
            .append("</tr></thead><tbody>\n");
        if (tcpLogs.isEmpty()) {
            body.append("<tr><td colspan=\"5\" class=\"muted\">No TCP connection logs recorded yet.</td></tr>\n");
        } else {
            for (Object[] r : tcpLogs) {
                String st = String.valueOf(r[2]);
                String cls = st.toUpperCase().contains("UNAUTH") ? "badge-red"
                        : ("AUTHORIZED".equalsIgnoreCase(st) ? "badge-green" : "badge-cyan");
                body.append("<tr><td>#").append(SocHtmlLayout.esc(r[0])).append("</td>")
                    .append("<td><code>").append(SocHtmlLayout.esc(r[1])).append("</code></td>")
                    .append("<td><span class=\"badge ").append(cls).append("\">").append(SocHtmlLayout.esc(st)).append("</span></td>")
                    .append("<td>").append(SocHtmlLayout.esc(r[3])).append("</td>")
                    .append("<td>").append(SocHtmlLayout.esc(r[4] != null ? r[4].toString() : "-")).append("</td></tr>\n");
            }
        }
        body.append("</tbody></table></div>\n</section>\n");

        String html = SocHtmlLayout.renderPage(
                "network", "Live Network Monitoring",
                "Real-time Ubuntu Nmap subnet discovery, active gateway detection, and TCP port 5000 connection audit",
                session, ov, refreshSec, q.get("type"), q.get("flash"), body.toString());
        sendHtml(ex, 200, html);
    }

    private static void handleNetworkScan(HttpExchange ex) throws IOException {
        SocSessionManager.Session session = requireSession(ex);
        if (session == null) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            redirect(ex, "/soc/network");
            return;
        }
        Map<String, String> form = parseFormBody(ex);
        if (!SocSessionManager.verifyCsrf(session, form.get("csrf"))) {
            redirect(ex, "/soc/network?type=error&flash=" + urlEnc("Invalid CSRF token. Please retry."));
            return;
        }
        String subnet = form.getOrDefault("subnet", "auto").trim();
        NetworkDeviceScanner.ScanResult res = NetworkDeviceScanner.scanNetworkDetailed(subnet.isEmpty() ? "auto" : subnet);
        String type = res.success ? "success" : "warn";
        redirect(ex, "/soc/network?type=" + type + "&flash=" + urlEnc(res.message));
    }

    // =========================================================================
    // PHASE 1 MODULE 13: SYSTEM HEALTH & LIVE SANITIZED LOGS
    // =========================================================================

    private static void handleSystemHealth(HttpExchange ex) throws IOException {
        SocSessionManager.Session session = requireSession(ex);
        if (session == null) return;

        Map<String, String> q = parseQuery(ex);
        int refreshSec = resolveRefresh(q);
        String levelFilter = q.getOrDefault("level", "ALL").toUpperCase();
        String logQuery = q.getOrDefault("q", "").trim();

        SocOverviewService.OverviewSnapshot ov = SocOverviewService.collectOverview();
        Runtime rt = Runtime.getRuntime();
        long usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
        long maxMb = rt.maxMemory() / (1024 * 1024);
        int activeThreads = Thread.activeCount();

        StringBuilder body = new StringBuilder(8192);
        body.append("<section class=\"kpi-grid\">\n")
            .append(kpiCard("MySQL Database", ov.dbConnected ? "CONNECTED" : "OFFLINE",
                    ov.dbVersion + " (" + ov.dbLatencyMs + " ms)", ov.dbConnected ? "green" : "red"))
            .append(kpiCard("JDBC Connection Pool",
                    DatabaseConnection.getIdlePoolSize() + " / " + DatabaseConnection.getMaxPoolSize() + " idle",
                    "Validated pooled MySQL connections", "cyan"))
            .append(kpiCard("JVM Heap & Threads", usedMb + " / " + maxMb + " MB",
                    "Java " + System.getProperty("java.version") + " &middot; " + activeThreads + " threads", "blue"))
            .append(kpiCard("ESP32 TCP Server",
                    ov.tcpRunning ? (ov.esp32Connected ? "ESP32 ONLINE" : "LISTENING :" + ov.tcpPort) : "STOPPED",
                    "Active sessions: " + SocSessionManager.getActiveSessionCount() + " &middot; Uptime: " + getUptimeSeconds() + "s",
                    ov.esp32Connected ? "green" : "amber"))
            .append("</section>\n");

        // Database Table Row Counts + ESP32 Hardware Protocol Log
        body.append("<section class=\"split-2\">\n")
            .append("<div class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">MySQL Schema &amp; Live Row Counts</h2>")
            .append("<span class=\"badge badge-cyan\">").append(SocHtmlLayout.esc(ov.dbCatalog)).append("</span></div>\n")
            .append("<div class=\"table-wrap\"><table class=\"data-table\" style=\"min-width:320px;\"><thead><tr>")
            .append("<th>Table</th><th>Live Rows</th><th>Engine</th></tr></thead><tbody>\n");
        for (Map.Entry<String, Integer> entry : ov.tableCounts.entrySet()) {
            body.append("<tr><td><code>").append(SocHtmlLayout.esc(entry.getKey())).append("</code></td>")
                .append("<td><strong>").append(entry.getValue()).append("</strong></td>")
                .append("<td><span class=\"badge badge-blue\">InnoDB / JDBC</span></td></tr>\n");
        }
        body.append("</tbody></table></div>\n</div>\n");

        List<String> espEvents = WifinexusTcpServer.getEsp32EventLog();
        StringBuilder espLog = new StringBuilder();
        int start = Math.max(0, espEvents.size() - 25);
        for (int i = start; i < espEvents.size(); i++) {
            espLog.append(espEvents.get(i)).append('\n');
        }
        body.append("<div class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">ESP32 Hardware &amp; TCP Protocol Log</h2>")
            .append("<span class=\"badge ").append(ov.esp32Connected ? "badge-green" : "badge-amber").append("\">")
            .append(ov.esp32Connected ? "CONNECTED" : "WAITING ON PORT " + ov.tcpPort).append("</span></div>\n")
            .append("<p class=\"muted\">Preserved Hardware: Green LED (GPIO 18), Red LED (GPIO 19), Active Buzzer (GPIO 23), SSD1306 OLED (GPIO 21/22).</p>\n")
            .append("<pre class=\"console-box\">").append(SocHtmlLayout.esc(espLog.length() > 0 ? espLog.toString() : "No ESP32 TCP events recorded yet in this session.")).append("</pre>\n")
            .append("</div>\n</section>\n");

        // Live Sanitized Java Application Logs (Filterable via standard HTML GET form)
        List<AppLogger.LogEntry> allLogs = AppLogger.getEntries();
        body.append("<section class=\"card\">\n")
            .append("<div class=\"card-header\"><h2 class=\"card-title\">Live Application Event Logs (Password-Redacted)</h2>\n")
            .append("<form method=\"GET\" action=\"/soc/health\" class=\"form-inline\">")
            .append("<select name=\"level\" class=\"input\" aria-label=\"Filter Level\">")
            .append(opt("ALL", "All Levels", levelFilter))
            .append(opt("SECURITY", "SECURITY", levelFilter))
            .append(opt("ERROR", "ERROR", levelFilter))
            .append(opt("WARN", "WARN", levelFilter))
            .append(opt("INFO", "INFO", levelFilter))
            .append("</select>")
            .append("<input type=\"search\" name=\"q\" class=\"input\" value=\"").append(SocHtmlLayout.esc(logQuery)).append("\" placeholder=\"Filter component/message...\">")
            .append("<button type=\"submit\" class=\"btn btn-primary btn-sm\">Filter</button>")
            .append("</form></div>\n")
            .append("<div class=\"table-wrap\"><table class=\"data-table\"><thead><tr>")
            .append("<th>Timestamp</th><th>Level</th><th>Component</th><th>Message</th></tr></thead><tbody>\n");

        int shown = 0;
        for (int i = allLogs.size() - 1; i >= 0 && shown < 80; i--) {
            AppLogger.LogEntry e = allLogs.get(i);
            if (!"ALL".equals(levelFilter) && !levelFilter.equalsIgnoreCase(e.level)) {
                continue;
            }
            if (!logQuery.isEmpty()
                    && !(e.component + " " + e.message).toLowerCase().contains(logQuery.toLowerCase())) {
                continue;
            }
            String cls = "ERROR".equals(e.level) ? "badge-red"
                    : ("WARN".equals(e.level) ? "badge-amber"
                    : ("SECURITY".equals(e.level) ? "badge-cyan" : "badge-green"));
            body.append("<tr><td><code>").append(SocHtmlLayout.esc(e.timestamp)).append("</code></td>")
                .append("<td><span class=\"badge ").append(cls).append("\">").append(SocHtmlLayout.esc(e.level)).append("</span></td>")
                .append("<td><strong>").append(SocHtmlLayout.esc(e.component)).append("</strong></td>")
                .append("<td>").append(SocHtmlLayout.esc(e.message)).append("</td></tr>\n");
            shown++;
        }
        if (shown == 0) {
            body.append("<tr><td colspan=\"4\" class=\"muted\">No log entries match the current filter.</td></tr>\n");
        }
        body.append("</tbody></table></div>\n</section>\n");

        String html = SocHtmlLayout.renderPage(
                "health", "System Health",
                "Real-time MySQL diagnostics, JDBC pool telemetry, JVM metrics, ESP32 link, and sanitized logs",
                session, ov, refreshSec, q.get("type"), q.get("flash"), body.toString());
        sendHtml(ex, 200, html);
    }

    // =========================================================================
    // PHASE 2-9 NAVIGATION PLACEHOLDERS (Honest Live DB Counts, Zero Fake Data)
    // =========================================================================

    private static void handleUpcomingModule(HttpExchange ex, String key, String title, String phaseDetail) throws IOException {
        SocSessionManager.Session session = requireSession(ex);
        if (session == null) return;

        Map<String, String> q = parseQuery(ex);
        SocOverviewService.OverviewSnapshot ov = SocOverviewService.collectOverview();
        String body = """
                <section class="card">
                  <div class="card-header">
                    <h2 class="card-title">%s</h2>
                    <span class="badge badge-cyan">Scheduled Implementation Phase</span>
                  </div>
                  <p class="muted">%s</p>
                  <div class="callout">
                    <strong>Phase 1 Active:</strong> The Enterprise Pure-Java SSR SOC shell, PBKDF2 authentication,
                    <strong>Security Overview</strong>, <strong>Live Network Monitoring</strong>, and <strong>System Health</strong>
                    are live with real MySQL &amp; ESP32 data (<code>%d</code> registered devices, <code>%d</code> employees,
                    <code>%d</code> alerts recorded). Full enterprise controls for this module will be activated in its dedicated phase.
                  </div>
                  <div class="btn-row">
                    <a class="btn btn-primary btn-sm" href="/soc/overview">Back to Security Overview</a>
                    <a class="btn btn-secondary btn-sm" href="/soc/network">Live Network Monitoring</a>
                    <a class="btn btn-secondary btn-sm" href="/soc/health">System Health</a>
                  </div>
                </section>
                """.formatted(
                SocHtmlLayout.esc(title),
                SocHtmlLayout.esc(phaseDetail),
                ov.totalDevices,
                ov.totalEmployees,
                ov.totalAlerts
        );
        String html = SocHtmlLayout.renderPage(
                key, title, phaseDetail, session, ov, resolveRefresh(q), null, null, body);
        sendHtml(ex, 200, html);
    }

    // =========================================================================
    // HTML & HTTP HELPERS
    // =========================================================================

    private static SocSessionManager.Session requireSession(HttpExchange ex) throws IOException {
        SocSessionManager.Session s = SocSessionManager.getSession(ex);
        if (s == null) {
            redirect(ex, "/soc/login");
            return null;
        }
        return s;
    }

    private static String kpiCard(String label, String value, String sub, String accent) {
        String valCls = value.length() > 10 ? "kpi-value sm" : "kpi-value";
        return "<div class=\"kpi-card " + accent + "\">"
                + "<div class=\"kpi-label\">" + SocHtmlLayout.esc(label) + "</div>"
                + "<div class=\"" + valCls + "\">" + SocHtmlLayout.esc(value) + "</div>"
                + "<div class=\"kpi-sub\">" + sub + "</div></div>\n";
    }

    private static String statusItem(String label, String value, String ledColor) {
        return "<div class=\"status-item\"><div><div class=\"kpi-label\">" + SocHtmlLayout.esc(label) + "</div>"
                + "<div style=\"font-weight:700;font-size:0.86rem;margin-top:2px;\">" + SocHtmlLayout.esc(value) + "</div></div>"
                + "<span class=\"led " + ledColor + "\"></span></div>\n";
    }

    private static String opt(String val, String label, String selected) {
        return "<option value=\"" + SocHtmlLayout.esc(val) + "\"" + (val.equals(selected) ? " selected" : "") + ">"
                + SocHtmlLayout.esc(label) + "</option>";
    }

    private static int resolveRefresh(Map<String, String> q) {
        String raw = q.get("refresh");
        if (raw != null && !raw.isBlank()) {
            try {
                int v = Integer.parseInt(raw.trim());
                return v <= 0 ? 0 : Math.max(5, Math.min(300, v));
            } catch (NumberFormatException ignored) {
            }
        }
        return AppConfig.getSocRefreshSeconds();
    }

    private static Map<String, String> parseQuery(HttpExchange ex) {
        return parseUrlEncoded(ex.getRequestURI().getRawQuery());
    }

    private static Map<String, String> parseFormBody(HttpExchange ex) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        try (InputStream in = ex.getRequestBody()) {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > MAX_FORM_BYTES) {
                    break;
                }
                out.write(buf, 0, n);
            }
        }
        return parseUrlEncoded(out.toString(StandardCharsets.UTF_8));
    }

    private static Map<String, String> parseUrlEncoded(String raw) {
        Map<String, String> map = new HashMap<>();
        if (raw == null || raw.isBlank()) {
            return map;
        }
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                map.put(k, v);
            }
        }
        return map;
    }

    private static String urlEnc(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }

    private static void applySecurityHeaders(HttpExchange ex) {
        Headers h = ex.getResponseHeaders();
        h.set("Content-Security-Policy",
                "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Referrer-Policy", "no-referrer");
        h.set("Cache-Control", "no-store");
    }

    private static void redirect(HttpExchange ex, String location) throws IOException {
        applySecurityHeaders(ex);
        ex.getResponseHeaders().set("Location", location);
        ex.sendResponseHeaders(303, -1);
        ex.close();
    }

    private static void sendHtml(HttpExchange ex, int status, String html) throws IOException {
        applySecurityHeaders(ex);
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        } finally {
            ex.close();
        }
    }

    private static void sendText(HttpExchange ex, int status, String text) throws IOException {
        applySecurityHeaders(ex);
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        } finally {
            ex.close();
        }
    }

    private static void serveClasspathResource(HttpExchange ex, String resourcePath, String contentType) throws IOException {
        applySecurityHeaders(ex);
        try (InputStream in = SocDashboardServer.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                sendText(ex, 404, "Resource not found: " + resourcePath);
                return;
            }
            byte[] bytes = in.readAllBytes();
            ex.getResponseHeaders().set("Content-Type", contentType);
            ex.getResponseHeaders().set("Cache-Control", "public, max-age=300");
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(bytes);
            } finally {
                ex.close();
            }
        }
    }
}
