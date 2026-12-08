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
import com.wifinexus.database.AdminManager;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.database.DeviceDAO;
import com.wifinexus.database.DeviceValidator;
import com.wifinexus.database.EmployeeDAO;
import com.wifinexus.database.EnforcementAuditDAO;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.database.ServerSecurityMonitor;
import com.wifinexus.hotspot.DeviceAuthorizationMatcher;
import com.wifinexus.hotspot.DeviceConnectionHistoryDAO;
import com.wifinexus.hotspot.HotspotClientRepository;
import com.wifinexus.hotspot.HotspotDeviceDiscoveryService;
import com.wifinexus.hotspot.LiveConnectedDeviceManager;
import com.wifinexus.hotspot.UnauthorizedDeviceResponseService;
import com.wifinexus.intelligence.AutomaticDefenseEngine;
import com.wifinexus.intelligence.DeviceRiskEvaluator;
import com.wifinexus.intelligence.NetworkBehaviourAnalyzer;
import com.wifinexus.intelligence.NetworkRiskEngine;
import com.wifinexus.intelligence.NetworkSafetyCalculator;
import com.wifinexus.intelligence.NetworkSecurityHistory;
import com.wifinexus.intelligence.NetworkSecurityMonitor;
import com.wifinexus.intelligence.SecurityRecommendationEngine;
import com.wifinexus.intelligence.ThreatImpactCalculator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Production REST API server for the WIFINEXUS Web Application, built on JDK's
 * com.sun.net.httpserver.HttpServer with zero extra external JAR dependencies.
 *
 * Security guarantees:
 *  - Binds to 127.0.0.1 by default (exposed publicly only via HTTPS reverse proxy / Cloudflare Tunnel).
 *  - Real PBKDF2-SHA256 administrator authentication backed by MySQL `admins` table.
 *  - All operational endpoints require a valid Bearer session token (or configured X-WIFINEXUS-API-TOKEN).
 *  - Per-IP login rate limiting protects against brute-force attempts.
 *  - Strict input validation on all API inputs and 32 KB max request body size.
 *  - Never exposes database passwords, pairing tokens, router passwords, or RADIUS secrets.
 */
public final class WifinexusWebApiServer {

    private static final int MAX_BODY_BYTES = 32 * 1024;
    private static final int MAX_LOGIN_FAILURES = 10;
    private static final long LOGIN_WINDOW_MS = 5 * 60 * 1000L;
    private static final Pattern DEVICE_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,20}$");
    private static final Set<String> ALLOWED_DEVICE_TYPES = Set.of(
            "Laptop", "Desktop", "Mobile", "Phone", "Tablet", "ESP32", "IoT", "Server", "Router", "Other"
    );

    private static final AtomicBoolean running = new AtomicBoolean(false);
    private static volatile HttpServer httpServer;
    private static volatile Instant startedAt;
    private static final DeviceDAO deviceDAO = new DeviceDAO();
    private static final EmployeeDAO employeeDAO = new EmployeeDAO();
    private static final Pattern EMPLOYEE_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,20}$");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final ConcurrentHashMap<String, SessionInfo> sessions = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, LoginRateState> loginRates = new ConcurrentHashMap<>();

    private static final class SessionInfo {
        final String username;
        final String role;
        volatile Instant expiresAt;

        SessionInfo(String username, String role, Instant expiresAt) {
            this.username = username;
            this.role = role;
            this.expiresAt = expiresAt;
        }
    }

    private static final class LoginRateState {
        int failures;
        long windowStartMs;
    }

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

            // Public readiness & auth endpoints
            server.createContext("/", WifinexusWebApiServer::handleRoot);
            server.createContext("/api/health", WifinexusWebApiServer::handleHealth);
            server.createContext("/api/auth/setup", WifinexusWebApiServer::handleInitialAdminSetup);
            server.createContext("/api/auth/login", WifinexusWebApiServer::handleLogin);
            server.createContext("/api/auth/logout", WifinexusWebApiServer::handleLogout);
            server.createContext("/api/auth/me", WifinexusWebApiServer::handleAuthMe);

            // Authenticated Laptop Bridge Agent endpoints (X-WIFINEXUS-BRIDGE-TOKEN)
            server.createContext("/api/bridge/sync", WifinexusWebApiServer::handleBridgeSync);
            server.createContext("/api/bridge/command-result", WifinexusWebApiServer::handleBridgeCommandResult);
            server.createContext("/api/bridge/scan-report", WifinexusWebApiServer::handleBridgeScanReport);
            server.createContext("/api/bridge/hotspot-sync", WifinexusWebApiServer::handleBridgeHotspotSync);

            // Authenticated operational endpoints (all 11 desktop SOC modules)
            server.createContext("/api/overview", WifinexusWebApiServer::handleOverview);
            server.createContext("/api/intelligence", WifinexusWebApiServer::handleIntelligence);
            server.createContext("/api/intelligence/recalculate", WifinexusWebApiServer::handleIntelligenceRecalculate);
            server.createContext("/api/intelligence/weights", WifinexusWebApiServer::handleIntelligenceWeights);
            server.createContext("/api/hotspot", WifinexusWebApiServer::handleHotspot);
            server.createContext("/api/hotspot/poll", WifinexusWebApiServer::handleHotspotPoll);
            server.createContext("/api/devices", WifinexusWebApiServer::handleDevices);
            server.createContext("/api/devices/update", WifinexusWebApiServer::handleUpdateDevice);
            server.createContext("/api/devices/delete", WifinexusWebApiServer::handleDeleteDevice);
            server.createContext("/api/devices/authorize", WifinexusWebApiServer::handleAuthorizeDevice);
            server.createContext("/api/devices/unauthorized", WifinexusWebApiServer::handleMarkUnauthorized);
            server.createContext("/api/devices/verify", WifinexusWebApiServer::handleVerifyDevice);
            server.createContext("/api/alerts", WifinexusWebApiServer::handleAlerts);
            server.createContext("/api/alerts/resolve", WifinexusWebApiServer::handleResolveAlert);
            server.createContext("/api/alerts/resolve-all", WifinexusWebApiServer::handleResolveAllAlerts);
            server.createContext("/api/network", WifinexusWebApiServer::handleNetwork);
            server.createContext("/api/network/scan", WifinexusWebApiServer::handleNetworkScan);
            server.createContext("/api/network/auto-scan", WifinexusWebApiServer::handleNetworkAutoScan);
            server.createContext("/api/network/authorize-host", WifinexusWebApiServer::handleAuthorizeDiscoveredHost);
            server.createContext("/api/server", WifinexusWebApiServer::handleServerMonitor);
            server.createContext("/api/esp32", WifinexusWebApiServer::handleEsp32);
            server.createContext("/api/esp32/command", WifinexusWebApiServer::handleEsp32Command);
            server.createContext("/api/database", WifinexusWebApiServer::handleDatabase);
            server.createContext("/api/audit", WifinexusWebApiServer::handleAudit);
            server.createContext("/api/logs", WifinexusWebApiServer::handleAppLogs);
            server.createContext("/api/logs/clear", WifinexusWebApiServer::handleClearAppLogs);
            server.createContext("/api/employees", WifinexusWebApiServer::handleEmployees);
            server.createContext("/api/employees/update", WifinexusWebApiServer::handleUpdateEmployee);
            server.createContext("/api/employees/delete", WifinexusWebApiServer::handleDeleteEmployee);
            server.createContext("/api/admins", WifinexusWebApiServer::handleAdmins);
            server.createContext("/api/info", WifinexusWebApiServer::handleInfo);

            server.setExecutor(Executors.newFixedThreadPool(8, r -> {
                Thread t = new Thread(r, "WIFINEXUS-WEB-API");
                t.setDaemon(true);
                return t;
            }));
            server.start();
            httpServer = server;
            startedAt = Instant.now();
            AppLogger.info("WEB-API", "WIFINEXUS Web REST API listening on http://" + host + ":" + port);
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
        sessions.clear();
        if (server != null) {
            server.stop(0);
            AppLogger.info("WEB-API", "WIFINEXUS Web REST API stopped.");
        }
    }

    public static boolean isRunning() {
        return running.get();
    }

    // =========================================================================
    // CORS, SECURITY HEADERS & AUTHENTICATION
    // =========================================================================

    private static final String PRODUCTION_GITHUB_PAGES_ORIGIN = "https://udhaya6639tech.github.io";

    private static boolean handleCorsAndPreflight(HttpExchange ex) throws IOException {
        Headers h = ex.getResponseHeaders();
        String origin = ex.getRequestHeaders().getFirst("Origin");
        if (origin != null && !origin.isBlank() && isAllowedOrigin(origin)) {
            h.set("Access-Control-Allow-Origin", origin.trim());
            h.set("Vary", "Origin");
        } else if (origin == null || origin.isBlank()) {
            h.set("Access-Control-Allow-Origin", PRODUCTION_GITHUB_PAGES_ORIGIN);
            h.set("Vary", "Origin");
        }
        h.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
        h.set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-WIFINEXUS-API-TOKEN, X-WIFINEXUS-BRIDGE-TOKEN");
        h.set("Access-Control-Allow-Private-Network", "true");
        h.set("Access-Control-Max-Age", "600");
        h.set("X-Content-Type-Options", "nosniff");
        h.set("Cache-Control", "no-store");

        if ("OPTIONS".equalsIgnoreCase(ex.getRequestMethod())) {
            ex.sendResponseHeaders(204, -1);
            ex.close();
            return true;
        }
        return false;
    }

    private static boolean isAllowedOrigin(String origin) {
        String trimmed = origin.trim();
        if ("null".equals(trimmed)
                || PRODUCTION_GITHUB_PAGES_ORIGIN.equalsIgnoreCase(trimmed)
                || (PRODUCTION_GITHUB_PAGES_ORIGIN + "/").equalsIgnoreCase(trimmed)) {
            return true;
        }
        String allowed = AppConfig.getWebApiAllowedOrigins();
        if ("*".equals(allowed)) {
            return true;
        }
        for (String entry : allowed.split(",")) {
            String candidate = entry.trim();
            if (candidate.isEmpty()) {
                continue;
            }
            if (trimmed.equalsIgnoreCase(candidate)
                    || trimmed.startsWith(candidate + ":")
                    || trimmed.equalsIgnoreCase(candidate + "/")) {
                return true;
            }
        }
        return false;
    }

    private static String extractBearerToken(HttpExchange ex) {
        String authHeader = ex.getRequestHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return authHeader.substring(7).trim();
        }
        return null;
    }

    /**
     * Authenticates the request via Bearer admin session token or configured X-WIFINEXUS-API-TOKEN.
     * Returns the authenticated actor username, or null after writing HTTP 401.
     */
    private static String requireAuthenticatedActor(HttpExchange ex) throws IOException {
        purgeExpiredSessions();

        // 1. Check Bearer session token from real /api/auth/login
        String bearer = extractBearerToken(ex);
        if (bearer != null && !bearer.isEmpty()) {
            SessionInfo info = sessions.get(bearer);
            if (info != null && info.expiresAt.isAfter(Instant.now())) {
                info.expiresAt = Instant.now().plusSeconds(AppConfig.getWebApiSessionTtlMinutes() * 60L);
                return info.username;
            }
        }

        // 2. Check optional static automation token (only when explicitly configured)
        String configuredToken = AppConfig.getWebApiToken();
        if (configuredToken != null && !configuredToken.isBlank()) {
            String provided = ex.getRequestHeaders().getFirst("X-WIFINEXUS-API-TOKEN");
            if (provided != null && MessageDigest.isEqual(
                    configuredToken.getBytes(StandardCharsets.UTF_8),
                    provided.trim().getBytes(StandardCharsets.UTF_8))) {
                return "api-token";
            }
        }

        sendJson(ex, 401, "{\"authenticated\":false,\"error\":\"Authentication required. Please sign in with your WIFINEXUS administrator account.\"}");
        return null;
    }

    private static void purgeExpiredSessions() {
        Instant now = Instant.now();
        sessions.entrySet().removeIf(e -> e.getValue().expiresAt.isBefore(now));
    }

    private static String getClientKey(HttpExchange ex) {
        String cfIp = ex.getRequestHeaders().getFirst("CF-Connecting-IP");
        if (cfIp != null && !cfIp.isBlank()) {
            return cfIp.trim();
        }
        String xff = ex.getRequestHeaders().getFirst("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        return ex.getRemoteAddress().getAddress().getHostAddress();
    }

    private static boolean isRateLimited(String clientKey) {
        LoginRateState state = loginRates.get(clientKey);
        if (state == null) {
            return false;
        }
        synchronized (state) {
            long now = System.currentTimeMillis();
            if (now - state.windowStartMs > LOGIN_WINDOW_MS) {
                state.failures = 0;
                state.windowStartMs = now;
                return false;
            }
            return state.failures >= MAX_LOGIN_FAILURES;
        }
    }

    private static void recordLoginFailure(String clientKey) {
        LoginRateState state = loginRates.computeIfAbsent(clientKey, k -> {
            LoginRateState s = new LoginRateState();
            s.windowStartMs = System.currentTimeMillis();
            return s;
        });
        synchronized (state) {
            long now = System.currentTimeMillis();
            if (now - state.windowStartMs > LOGIN_WINDOW_MS) {
                state.failures = 1;
                state.windowStartMs = now;
            } else {
                state.failures++;
            }
        }
    }

    private static void clearLoginFailures(String clientKey) {
        loginRates.remove(clientKey);
    }

    // =========================================================================
    // PUBLIC HEALTH & AUTH HANDLERS
    // =========================================================================

    private static boolean requireBridgeAuth(HttpExchange ex) throws IOException {
        String configured = AppConfig.getBridgeToken();
        if (configured == null || configured.isBlank()) {
            sendJson(ex, 503, "{\"error\":\"Bridge token is not configured on backend (set WIFINEXUS_BRIDGE_TOKEN).\"}");
            return false;
        }
        String provided = ex.getRequestHeaders().getFirst("X-WIFINEXUS-BRIDGE-TOKEN");
        if (provided == null || !MessageDigest.isEqual(
                configured.getBytes(StandardCharsets.UTF_8),
                provided.trim().getBytes(StandardCharsets.UTF_8))) {
            sendJson(ex, 401, "{\"error\":\"Invalid or missing X-WIFINEXUS-BRIDGE-TOKEN.\"}");
            return false;
        }
        return true;
    }

    private static void syncCloudBridgeEsp32IfOnline() {
        if (AppConfig.isCloudMode() && BridgeRelayState.isBridgeOnline()) {
            BridgeRelayState.BridgeTelemetry t = BridgeRelayState.getLatestTelemetry();
            if (t != null && t.esp32Connected) {
                AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
                BridgeRelayState.enqueueAsync("ESP32_COMMAND", gs.safe ? "SAFE" : "ALERT");
            }
        }
    }

    private static void handleRoot(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        String rawPath = ex.getRequestURI().getPath();
        if (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath)) {
            rawPath = "/index.html";
        }
        if (rawPath.startsWith("/api/")) {
            sendJson(ex, 404, "{\"error\":\"Endpoint not found: " + rawPath.replace("\"", "") + "\"}");
            return;
        }
        // Serve local web/ dashboard directly from http://127.0.0.1:8085/ (zero external cloud dependency)
        java.nio.file.Path webRoot = resolveWebStaticRoot();
        if (webRoot != null) {
            String rel = rawPath.startsWith("/") ? rawPath.substring(1) : rawPath;
            java.nio.file.Path target = webRoot.resolve(rel).normalize();
            if (target.startsWith(webRoot) && java.nio.file.Files.isRegularFile(target)) {
                byte[] bytes = java.nio.file.Files.readAllBytes(target);
                ex.getResponseHeaders().set("Content-Type", detectContentType(rel));
                ex.sendResponseHeaders(200, bytes.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(bytes);
                }
                return;
            }
        }
        if ("/index.html".equals(rawPath)) {
            sendJson(ex, 200, "{\"service\":\"WIFINEXUS Local Docker Java 21 REST API\",\"version\":\"2.5.0\",\"health\":\"/api/health\"}");
            return;
        }
        sendJson(ex, 404, "{\"error\":\"Resource not found: " + rawPath.replace("\"", "") + "\"}");
    }

    private static java.nio.file.Path resolveWebStaticRoot() {
        java.nio.file.Path cwdWeb = java.nio.file.Paths.get("web").toAbsolutePath().normalize();
        if (java.nio.file.Files.isDirectory(cwdWeb)) {
            return cwdWeb;
        }
        java.nio.file.Path appWeb = java.nio.file.Paths.get("/app/web").toAbsolutePath().normalize();
        if (java.nio.file.Files.isDirectory(appWeb)) {
            return appWeb;
        }
        java.nio.file.Path base = AppConfig.resolveProjectBaseDir();
        if (base != null) {
            java.nio.file.Path projWeb = base.resolve("web").toAbsolutePath().normalize();
            if (java.nio.file.Files.isDirectory(projWeb)) {
                return projWeb;
            }
        }
        return null;
    }

    private static String detectContentType(String relPath) {
        String lower = relPath.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".html")) return "text/html; charset=utf-8";
        if (lower.endsWith(".js")) return "application/javascript; charset=utf-8";
        if (lower.endsWith(".css")) return "text/css; charset=utf-8";
        if (lower.endsWith(".json")) return "application/json; charset=utf-8";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".svg")) return "image/svg+xml";
        if (lower.endsWith(".ico")) return "image/x-icon";
        return "application/octet-stream";
    }

    private static void handleHealth(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        try {
            DatabaseConnection.DatabaseHealth db = DatabaseConnection.testConnection();
            if (db.connected) {
                DatabaseConnection.ensureSchemaReady();
            }
            boolean hasAdmin = db.connected && AdminManager.hasAnyAdmin();
            boolean cloud = AppConfig.isCloudMode();
            boolean localDocker = AppConfig.isLocalDockerMode();
            boolean bridgeOnline = BridgeRelayState.isBridgeOnline();
            BridgeRelayState.BridgeTelemetry bt = bridgeOnline ? BridgeRelayState.getLatestTelemetry() : null;
            boolean tcpRunning = cloud ? (bt != null && bt.tcpServerRunning) : WifinexusTcpServer.isRunning();
            boolean espConnected = cloud ? (bt != null && bt.esp32Connected) : WifinexusTcpServer.isEsp32Connected();
            String modeName = localDocker
                    ? "LOCAL_DOCKER_SERVER"
                    : (cloud ? "LOCAL_DOCKER_BRIDGE" : "LOCAL_JAVA_BACKEND");

            String json = "{"
                    + "\"mode\":" + q(modeName) + ","
                    + "\"localDockerMode\":" + localDocker + ","
                    + "\"cloudMode\":" + cloud + ","
                    + "\"backendStatus\":\"CONNECTED\","
                    + "\"version\":\"2.5.0\","
                    + "\"authRequired\":true,"
                    + "\"databaseConnected\":" + db.connected + ","
                    + "\"databaseHost\":" + q(AppConfig.getDbHost()) + ","
                    + "\"databaseLatencyMs\":" + db.latencyMs + ","
                    + "\"hasAnyAdmin\":" + hasAdmin + ","
                    + "\"bridgeConnected\":" + bridgeOnline + ","
                    + "\"bridgeHost\":" + q(bt != null ? bt.agentHost : "") + ","
                    + "\"tcpServerRunning\":" + tcpRunning + ","
                    + "\"esp32Connected\":" + espConnected + ","
                    + "\"autoScanRunning\":" + NetworkDeviceScanner.isAutoScanRunning() + ","
                    + "\"serverTime\":" + q(Instant.now().toString())
                    + "}";
            sendJson(ex, 200, json);
        } catch (Exception e) {
            sendJson(ex, 500, "{\"backendStatus\":\"ERROR\",\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleInitialAdminSetup(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        try {
            DatabaseConnection.DatabaseHealth db = DatabaseConnection.testConnection();
            if (!db.connected) {
                sendJson(ex, 503, "{\"error\":\"MySQL database is currently unreachable.\"}");
                return;
            }
            if (AdminManager.hasAnyAdmin()) {
                sendJson(ex, 403, "{\"error\":\"Initial administrator already exists. Use /api/auth/login.\"}");
                return;
            }
            Map<String, String> body = parseJsonBody(ex);
            String username = trimOrEmpty(body.get("username"));
            String password = body.getOrDefault("password", "");
            if (username.length() < 3 || username.length() > 50) {
                sendJson(ex, 400, "{\"error\":\"Username must be 3-50 characters.\"}");
                return;
            }
            if (password.length() < 8 || password.length() > 128) {
                sendJson(ex, 400, "{\"error\":\"Password must be at least 8 characters.\"}");
                return;
            }
            boolean ok = AdminManager.registerAdmin(username, password);
            if (!ok) {
                sendJson(ex, 409, "{\"error\":\"Could not create initial administrator.\"}");
                return;
            }
            AppLogger.security("WEB-AUTH", "Initial cloud administrator created via web setup: " + username);
            sendJson(ex, 201, "{\"created\":true,\"username\":" + q(username) + "}");
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleLogin(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String clientKey = getClientKey(ex);
        if (isRateLimited(clientKey)) {
            ex.getResponseHeaders().set("Retry-After", "300");
            sendJson(ex, 429, "{\"error\":\"Too many failed login attempts. Try again in 5 minutes.\"}");
            return;
        }

        try {
            Map<String, String> body = parseJsonBody(ex);
            String username = trimOrEmpty(body.get("username"));
            String password = body.getOrDefault("password", "");

            if (username.isEmpty() || password.isEmpty()) {
                sendJson(ex, 400, "{\"error\":\"Username and password are required.\"}");
                return;
            }
            if (username.length() > 64 || password.length() > 128) {
                sendJson(ex, 400, "{\"error\":\"Invalid credential length.\"}");
                return;
            }

            DatabaseConnection.DatabaseHealth db = DatabaseConnection.testConnection();
            if (!db.connected) {
                sendJson(ex, 503, "{\"error\":\"MySQL database is currently unreachable from the Java backend.\"}");
                return;
            }

            boolean valid = AdminManager.loginAdmin(username, password);
            if (!valid) {
                recordLoginFailure(clientKey);
                sendJson(ex, 401, "{\"authenticated\":false,\"error\":\"Invalid administrator username or password.\"}");
                return;
            }

            clearLoginFailures(clientKey);
            byte[] tokenBytes = new byte[32];
            SECURE_RANDOM.nextBytes(tokenBytes);
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
            Instant expiresAt = Instant.now().plusSeconds(AppConfig.getWebApiSessionTtlMinutes() * 60L);
            sessions.put(token, new SessionInfo(username, "ADMIN", expiresAt));

            AppLogger.security("WEB-AUTH", "Web administrator logged in: " + username + " from " + clientKey);
            sendJson(ex, 200, "{"
                    + "\"authenticated\":true,"
                    + "\"username\":" + q(username) + ","
                    + "\"role\":\"ADMIN\","
                    + "\"token\":" + q(token) + ","
                    + "\"expiresAt\":" + q(expiresAt.toString())
                    + "}");
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleLogout(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String bearer = extractBearerToken(ex);
        if (bearer != null) {
            SessionInfo removed = sessions.remove(bearer);
            if (removed != null) {
                AppLogger.security("WEB-AUTH", "Web administrator logged out: " + removed.username);
            }
        }
        sendJson(ex, 200, "{\"authenticated\":false,\"loggedOut\":true}");
    }

    private static void handleAuthMe(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        String bearer = extractBearerToken(ex);
        SessionInfo info = bearer != null ? sessions.get(bearer) : null;
        String expiresAt = info != null ? info.expiresAt.toString() : "";
        String role = info != null ? info.role : "ADMIN";
        sendJson(ex, 200, "{"
                + "\"authenticated\":true,"
                + "\"username\":" + q(actor) + ","
                + "\"role\":" + q(role) + ","
                + "\"expiresAt\":" + q(expiresAt)
                + "}");
    }

    // =========================================================================
    // AUTHENTICATED OPERATIONAL HANDLERS
    // =========================================================================

    private static void handleOverview(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            DatabaseConnection.DatabaseHealth db = DatabaseConnection.testConnection();
            AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
            NetworkAccessController ctrl = AccessControlService.getController();
            int authorizedDevices = db.connected ? deviceDAO.countByAuthorization("Authorized") : 0;
            int onlineDevices = db.connected ? deviceDAO.countOnlineDevices() : 0;
            int totalDevices = db.connected ? deviceDAO.getAllDeviceRecords().size() : 0;
            int totalEmployees = db.connected ? employeeDAO.getAllEmployees().size() : 0;
            int totalConns = db.connected ? ServerSecurityMonitor.getTotalLogCount() : 0;

            NetworkSecurityMonitor.IntelligenceSnapshot intel = NetworkSecurityMonitor.getLatestSnapshot();
            if (intel == null && db.connected) {
                intel = NetworkSecurityMonitor.evaluateNow(false, "API Overview Init");
            }
            NetworkSafetyCalculator.SafetyReport sr = intel != null ? intel.safetyReport : null;
            LiveConnectedDeviceManager.HotspotMonitoringSnapshot hsSnap = LiveConnectedDeviceManager.getLatestSnapshot();
            int liveHotspotClients = (hsSnap != null && hsSnap.counts != null) ? hsSnap.counts.totalLiveConnected : 0;
            int liveHotspotUnauth = (hsSnap != null && hsSnap.counts != null) ? hsSnap.counts.unauthorizedDevices : 0;

            boolean cloud = AppConfig.isCloudMode();
            boolean bridgeOnline = BridgeRelayState.isBridgeOnline();
            BridgeRelayState.BridgeTelemetry bt = bridgeOnline ? BridgeRelayState.getLatestTelemetry() : null;

            String apMode = (cloud && bt != null) ? bt.apMode : ctrl.getMode().name();
            String apAdapter = (cloud && bt != null) ? bt.apAdapter : ctrl.getAdapterName();
            String apSummary = (cloud && bt != null) ? bt.apSummary : ctrl.getAccessPointSummary();
            boolean apSupports = (cloud && bt != null) ? bt.apSupportsEnforcement : ctrl.supportsRealEnforcement();
            boolean tcpRunning = cloud ? (bt != null && bt.tcpServerRunning) : WifinexusTcpServer.isRunning();
            int tcpPort = (cloud && bt != null) ? bt.tcpPort : WifinexusTcpServer.getPort();
            boolean espConnected = cloud ? (bt != null && bt.esp32Connected) : WifinexusTcpServer.isEsp32Connected();
            String espIp = cloud ? (bt != null ? bt.esp32Ip : "") : WifinexusTcpServer.getConnectedEsp32Ip();
            String lastHb = cloud ? (bt != null ? bt.lastHeartbeat : "Never") : WifinexusTcpServer.getLastHeartbeatTime();
            String lastCmd = cloud ? (bt != null ? bt.lastCommand : "None") : WifinexusTcpServer.getLastCommandSent();

            String json = "{"
                    + "\"mode\":" + q(cloud ? "CLOUD_DOCKER_BACKEND" : "LIVE_BACKEND") + ","
                    + "\"cloudMode\":" + cloud + ","
                    + "\"bridgeConnected\":" + bridgeOnline + ","
                    + "\"bridgeHost\":" + q(bt != null ? bt.agentHost : "") + ","
                    + "\"bridgeLastSync\":" + q(bt != null ? bt.lastSyncIso : "") + ","
                    + "\"backendStatus\":\"CONNECTED\","
                    + "\"actor\":" + q(actor) + ","
                    + "\"databaseConnected\":" + db.connected + ","
                    + "\"databaseLatencyMs\":" + db.latencyMs + ","
                    + "\"globalSafe\":" + gs.safe + ","
                    + "\"globalSummary\":" + q(gs.summary) + ","
                    + "\"totalDevices\":" + totalDevices + ","
                    + "\"totalEmployees\":" + totalEmployees + ","
                    + "\"authorizedDevices\":" + authorizedDevices + ","
                    + "\"unauthorizedDevices\":" + Math.max(0, gs.blockedDevices) + ","
                    + "\"unresolvedAlerts\":" + Math.max(0, gs.unresolvedAlerts) + ","
                    + "\"onlineDevices\":" + onlineDevices + ","
                    + "\"serverConnections\":" + totalConns + ","
                    + "\"riskDataAvailable\":" + (sr != null && sr.dataAvailable) + ","
                    + "\"safetyPercentage\":" + num(sr != null ? sr.safetyPercentage : -1.0) + ","
                    + "\"riskPercentage\":" + num(sr != null ? sr.riskPercentage : -1.0) + ","
                    + "\"riskClassification\":" + q(sr != null ? sr.classification : NetworkRiskEngine.CLASS_INSUFFICIENT) + ","
                    + "\"safetyTrend\":" + q(sr != null ? sr.trend : NetworkRiskEngine.CLASS_INSUFFICIENT) + ","
                    + "\"dataConfidence\":" + q(sr != null ? sr.dataConfidence : NetworkRiskEngine.CLASS_INSUFFICIENT) + ","
                    + "\"liveHotspotClients\":" + liveHotspotClients + ","
                    + "\"liveHotspotUnauthorized\":" + liveHotspotUnauth + ","
                    + "\"apMode\":" + q(apMode) + ","
                    + "\"apAdapter\":" + q(apAdapter) + ","
                    + "\"apSummary\":" + q(apSummary) + ","
                    + "\"apSupportsEnforcement\":" + apSupports + ","
                    + "\"tcpServerRunning\":" + tcpRunning + ","
                    + "\"tcpPort\":" + tcpPort + ","
                    + "\"esp32Connected\":" + espConnected + ","
                    + "\"esp32Ip\":" + q(espIp) + ","
                    + "\"lastHeartbeat\":" + q(lastHb) + ","
                    + "\"lastCommand\":" + q(lastCmd) + ","
                    + "\"lastCommandStatus\":" + q(cloud ? (espConnected ? "RELAY" : "DISCONNECTED") : WifinexusTcpServer.getLastCommandStatus()) + ","
                    + "\"lastAcknowledgedCommand\":" + q(cloud ? lastCmd : WifinexusTcpServer.getLastAcknowledgedCommand()) + ","
                    + "\"lastAckMessage\":" + q(cloud ? "" : WifinexusTcpServer.getLastAckMessage()) + ","
                    + "\"confirmedAlertActive\":" + (cloud ? (!gs.safe && espConnected ? "true" : "false") : (WifinexusTcpServer.getConfirmedAlertActive() == null ? "null" : WifinexusTcpServer.getConfirmedAlertActive().toString())) + ","
                    + "\"confirmedBuzzerActive\":" + (cloud ? (!gs.safe && espConnected ? "true" : "false") : (WifinexusTcpServer.getConfirmedBuzzerActive() == null ? "null" : WifinexusTcpServer.getConfirmedBuzzerActive().toString()))
                    + "}";
            sendJson(ex, 200, json);
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleDevices(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        String method = ex.getRequestMethod();
        if ("GET".equalsIgnoreCase(method)) {
            try {
                List<DeviceDAO.DeviceRecord> records = deviceDAO.getAllDeviceRecords();
                StringBuilder sb = new StringBuilder("{\"devices\":[");
                for (int i = 0; i < records.size(); i++) {
                    DeviceDAO.DeviceRecord r = records.get(i);
                    if (i > 0) sb.append(',');
                    sb.append(formatDeviceRecordJson(r));
                }
                sb.append("]}");
                sendJson(ex, 200, sb.toString());
            } catch (Exception e) {
                sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
            }
            return;
        }

        if ("POST".equalsIgnoreCase(method)) {
            try {
                Map<String, String> body = parseJsonBody(ex);
                String deviceId = trimOrEmpty(body.get("deviceId"));
                String deviceName = trimOrEmpty(body.get("deviceName"));
                String ipAddress = trimOrEmpty(body.get("ipAddress"));
                String macAddress = trimOrEmpty(body.get("macAddress"));
                String deviceType = trimOrEmpty(body.getOrDefault("deviceType", "Other"));
                String authStatus = trimOrEmpty(body.getOrDefault("authorizationStatus", "AUTHORIZED"));

                validateDeviceInput(deviceId, deviceName, ipAddress, macAddress, deviceType, authStatus);
                String normalizedAuth = normalizeApiAuthStatus(authStatus);

                deviceDAO.addDevice(
                        deviceId,
                        deviceName,
                        macAddress.isEmpty() ? null : macAddress,
                        ipAddress,
                        deviceType,
                        normalizedAuth
                );

                DeviceTarget target = new DeviceTarget(deviceId, deviceName, ipAddress, macAddress.isEmpty() ? null : macAddress, deviceType);
                EnforcementResult enforcementResult;
                if (DeviceDAO.isUnauthorizedStatus(normalizedAuth)) {
                    enforcementResult = AccessControlService.markDeviceUnauthorized(target, "web:" + actor);
                    if (!"Unauthorized".equalsIgnoreCase(normalizedAuth)) {
                        deviceDAO.updateAuthorizationStatus(deviceId, normalizedAuth);
                    }
                } else if ("Authorized".equalsIgnoreCase(normalizedAuth)) {
                    enforcementResult = AccessControlService.authorizeDevice(target, "web:" + actor);
                } else {
                    enforcementResult = AccessControlService.verifyDeviceEnforcement(target, "web:" + actor);
                }
                syncCloudBridgeEsp32IfOnline();

                DeviceDAO.DeviceRecord saved = deviceDAO.findById(deviceId);
                sendJson(ex, 201, "{"
                        + "\"created\":true,"
                        + "\"device\":" + (saved != null ? formatDeviceRecordJson(saved) : "null") + ","
                        + "\"enforcement\":" + formatEnforcementJson(enforcementResult)
                        + "}");
            } catch (IllegalArgumentException e) {
                sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
            } catch (Exception e) {
                sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
            }
            return;
        }

        sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
    }

    private static void handleUpdateDevice(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String deviceId = trimOrEmpty(body.get("deviceId"));
            String deviceName = trimOrEmpty(body.get("deviceName"));
            String ipAddress = trimOrEmpty(body.get("ipAddress"));
            String macAddress = trimOrEmpty(body.get("macAddress"));
            String deviceType = trimOrEmpty(body.getOrDefault("deviceType", "Other"));
            String authStatus = trimOrEmpty(body.getOrDefault("authorizationStatus", "AUTHORIZED"));

            validateDeviceInput(deviceId, deviceName, ipAddress, macAddress, deviceType, authStatus);
            DeviceDAO.DeviceRecord existing = deviceDAO.findById(deviceId);
            if (existing == null) {
                sendJson(ex, 404, "{\"error\":\"Device not found: " + deviceId + "\"}");
                return;
            }

            String normalizedAuth = normalizeApiAuthStatus(authStatus);
            if (DeviceDAO.isUnauthorizedStatus(normalizedAuth)) {
                String protect = AccessControlService.checkProtectedInfrastructure(
                        new DeviceTarget(deviceId, deviceName, ipAddress, macAddress.isEmpty() ? null : macAddress, deviceType));
                if (protect != null) {
                    sendJson(ex, 409, "{\"error\":" + q(protect) + "}");
                    return;
                }
            }

            boolean updated = deviceDAO.updateDevice(
                    deviceId,
                    deviceName,
                    macAddress.isEmpty() ? null : macAddress,
                    ipAddress,
                    deviceType,
                    normalizedAuth
            );
            if (!updated) {
                sendJson(ex, 404, "{\"error\":\"Device could not be updated.\"}");
                return;
            }

            DeviceTarget target = new DeviceTarget(deviceId, deviceName, ipAddress, macAddress.isEmpty() ? null : macAddress, deviceType);
            EnforcementResult enf;
            if (DeviceDAO.isUnauthorizedStatus(normalizedAuth)) {
                enf = AccessControlService.markDeviceUnauthorized(target, "web:" + actor);
                if (!"Unauthorized".equalsIgnoreCase(normalizedAuth)) {
                    deviceDAO.updateAuthorizationStatus(deviceId, normalizedAuth);
                }
            } else if ("Authorized".equalsIgnoreCase(normalizedAuth)) {
                enf = AccessControlService.authorizeDevice(target, "web:" + actor);
            } else {
                enf = AccessControlService.verifyDeviceEnforcement(target, "web:" + actor);
            }
            syncCloudBridgeEsp32IfOnline();

            DeviceDAO.DeviceRecord saved = deviceDAO.findById(deviceId);
            sendJson(ex, 200, "{"
                    + "\"updated\":true,"
                    + "\"device\":" + (saved != null ? formatDeviceRecordJson(saved) : "null") + ","
                    + "\"enforcement\":" + formatEnforcementJson(enf)
                    + "}");
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleDeleteDevice(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String deviceId = trimOrEmpty(body.get("deviceId"));
            if (!DEVICE_ID_PATTERN.matcher(deviceId).matches()) {
                sendJson(ex, 400, "{\"error\":\"Invalid deviceId.\"}");
                return;
            }
            DeviceDAO.DeviceRecord existing = deviceDAO.findById(deviceId);
            if (existing == null) {
                sendJson(ex, 404, "{\"error\":\"Device not found.\"}");
                return;
            }
            String activeEspIp = WifinexusTcpServer.getConnectedEsp32Ip();
            if ("ESP32".equalsIgnoreCase(existing.deviceType)
                    && activeEspIp != null && activeEspIp.equals(existing.ipAddress)) {
                sendJson(ex, 409, "{\"error\":\"Cannot delete the currently connected ESP32 controller.\"}");
                return;
            }

            boolean deleted = deviceDAO.deleteDevice(deviceId);
            AccessControlService.GlobalSecurityState gs = AccessControlService.evaluateAndSyncEsp32State("Web deleted device " + deviceId + " by " + actor);
            syncCloudBridgeEsp32IfOnline();
            sendJson(ex, 200, "{"
                    + "\"deleted\":" + deleted + ","
                    + "\"deviceId\":" + q(deviceId) + ","
                    + "\"globalSafe\":" + gs.safe + ","
                    + "\"globalSummary\":" + q(gs.summary)
                    + "}");
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleAuthorizeDevice(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String deviceId = trimOrEmpty(body.get("deviceId"));
            if (!DEVICE_ID_PATTERN.matcher(deviceId).matches()) {
                sendJson(ex, 400, "{\"error\":\"Invalid deviceId.\"}");
                return;
            }
            DeviceDAO.DeviceRecord rec = deviceDAO.findById(deviceId);
            if (rec == null) {
                sendJson(ex, 404, "{\"error\":\"Device not found.\"}");
                return;
            }
            DeviceTarget target = new DeviceTarget(rec.deviceId, rec.deviceName, rec.ipAddress, rec.macAddress, rec.deviceType);
            EnforcementResult res = AccessControlService.authorizeDevice(target, "web:" + actor);
            syncCloudBridgeEsp32IfOnline();
            sendJson(ex, 200, formatEnforcementJson(res));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleMarkUnauthorized(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String deviceId = trimOrEmpty(body.get("deviceId"));
            if (!DEVICE_ID_PATTERN.matcher(deviceId).matches()) {
                sendJson(ex, 400, "{\"error\":\"Invalid deviceId.\"}");
                return;
            }
            DeviceDAO.DeviceRecord rec = deviceDAO.findById(deviceId);
            if (rec == null) {
                sendJson(ex, 404, "{\"error\":\"Device not found.\"}");
                return;
            }
            DeviceTarget target = new DeviceTarget(rec.deviceId, rec.deviceName, rec.ipAddress, rec.macAddress, rec.deviceType);
            EnforcementResult res = AccessControlService.markDeviceUnauthorized(target, "web:" + actor);
            syncCloudBridgeEsp32IfOnline();
            sendJson(ex, 200, formatEnforcementJson(res));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleVerifyDevice(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String deviceId = trimOrEmpty(body.get("deviceId"));
            if (!DEVICE_ID_PATTERN.matcher(deviceId).matches()) {
                sendJson(ex, 400, "{\"error\":\"Invalid deviceId.\"}");
                return;
            }
            DeviceDAO.DeviceRecord rec = deviceDAO.findById(deviceId);
            if (rec == null) {
                sendJson(ex, 404, "{\"error\":\"Device not found.\"}");
                return;
            }
            DeviceTarget target = new DeviceTarget(rec.deviceId, rec.deviceName, rec.ipAddress, rec.macAddress, rec.deviceType);
            EnforcementResult res = AccessControlService.verifyDeviceEnforcement(target, "web:" + actor);
            sendJson(ex, 200, formatEnforcementJson(res));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleAlerts(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            List<Object[]> alerts = SecurityAlertManager.getAlerts("ALL", 150);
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
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleResolveAlert(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String idStr = trimOrEmpty(body.get("alertId"));
            int alertId = Integer.parseInt(idStr);
            if (alertId <= 0) {
                sendJson(ex, 400, "{\"error\":\"alertId must be a positive integer.\"}");
                return;
            }
            boolean ok = SecurityAlertManager.resolveAlert(alertId, "web:" + actor);
            AccessControlService.GlobalSecurityState gs = AccessControlService.evaluateAndSyncEsp32State("Web resolved alert #" + alertId);
            syncCloudBridgeEsp32IfOnline();
            sendJson(ex, 200, "{"
                    + "\"resolved\":" + ok + ","
                    + "\"alertId\":" + alertId + ","
                    + "\"globalSafe\":" + gs.safe + ","
                    + "\"globalSummary\":" + q(gs.summary)
                    + "}");
        } catch (NumberFormatException e) {
            sendJson(ex, 400, "{\"error\":\"alertId must be a valid integer.\"}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleResolveAllAlerts(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            int resolvedCount = SecurityAlertManager.resolveAllUnresolved("web:" + actor);
            AccessControlService.GlobalSecurityState gs = AccessControlService.evaluateAndSyncEsp32State("Web resolved all alerts");
            syncCloudBridgeEsp32IfOnline();
            sendJson(ex, 200, "{"
                    + "\"resolvedCount\":" + resolvedCount + ","
                    + "\"globalSafe\":" + gs.safe + ","
                    + "\"globalSummary\":" + q(gs.summary)
                    + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleNetwork(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            if (AppConfig.isCloudMode()) {
                sendJson(ex, 200, formatCloudBridgeNetworkJson());
                return;
            }
            NetworkDeviceScanner.NetworkContext ctx = NetworkDeviceScanner.detectNetworkContext("auto");
            NetworkDeviceScanner.ScanResult last = NetworkDeviceScanner.getLastScanResult();
            sendJson(ex, 200, formatNetworkJson(ctx, last));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleNetworkScan(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            if (AppConfig.isCloudMode()) {
                if (!BridgeRelayState.isBridgeOnline()) {
                    sendJson(ex, 503, "{\"error\":\"Laptop Bridge Agent is DISCONNECTED. Start ./start-laptop-bridge.sh on your Ubuntu laptop to run real Nmap scans on your private hotspot.\"}");
                    return;
                }
                AppLogger.info("WEB-API", "Dispatching live Nmap scan to Laptop Bridge Agent (requested by web:" + actor + ")");
                BridgeRelayState.CommandOutcome outcome = BridgeRelayState.dispatchAndAwait("NETWORK_SCAN", "auto", 50);
                if (!outcome.success) {
                    sendJson(ex, 504, "{\"error\":" + q(outcome.message) + "}");
                    return;
                }
                sendJson(ex, 200, formatCloudBridgeNetworkJson());
                return;
            }
            AppLogger.info("WEB-API", "Live Nmap network scan requested by web:" + actor);
            NetworkDeviceScanner.ScanResult res = NetworkDeviceScanner.scanNetworkDetailed("auto");
            sendJson(ex, 200, formatNetworkJson(res.context, res));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleNetworkAutoScan(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            if (AppConfig.isCloudMode()) {
                sendJson(ex, 200, formatCloudBridgeNetworkJson());
                return;
            }
            Map<String, String> body = parseJsonBody(ex);
            boolean enable = "true".equalsIgnoreCase(body.get("enabled"));
            int intervalSec = Math.max(15, parseIntOrDefault(body.get("intervalSeconds"), AppConfig.getAutoScanIntervalSeconds()));
            if (enable) {
                NetworkDeviceScanner.startAutoScan(intervalSec, "auto", null);
                AppLogger.info("WEB-API", "30s automatic network scan ENABLED (" + intervalSec + "s) by web:" + actor);
            } else {
                NetworkDeviceScanner.stopAutoScan();
                AppLogger.info("WEB-API", "Automatic network scan STOPPED by web:" + actor);
            }
            NetworkDeviceScanner.NetworkContext ctx = NetworkDeviceScanner.detectNetworkContext("auto");
            sendJson(ex, 200, formatNetworkJson(ctx, NetworkDeviceScanner.getLastScanResult()));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    /**
     * 1-click Authorize for any unregistered or unauthorized host detected on the 30s hotspot scan.
     * Registers (or updates) the device as Authorized in MySQL, resolves open alerts for its IP,
     * and sends SAFE to the ESP32 (Green LED ON, Red LED & Buzzer OFF) if no other open alerts remain.
     */
    private static void handleAuthorizeDiscoveredHost(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String ip = trimOrEmpty(body.get("ipAddress"));
            String macRaw = trimOrEmpty(body.get("macAddress")).replaceAll("\\s*\\(.*\\)$", "").trim();
            String hostname = trimOrEmpty(body.get("hostname"));
            if (!DeviceValidator.isValidIpv4(ip)) {
                sendJson(ex, 400, "{\"error\":\"Valid IPv4 address is required.\"}");
                return;
            }
            String cleanMac = DeviceValidator.isValidMacAddress(macRaw) ? DeviceValidator.normalizeMacAddress(macRaw) : null;
            DeviceDAO.DeviceRecord existing = deviceDAO.findByIp(ip);
            String deviceId;
            String deviceName;
            String deviceType;
            if (existing != null) {
                deviceId = existing.deviceId;
                deviceName = existing.deviceName;
                deviceType = existing.deviceType;
                if (cleanMac != null && (existing.macAddress == null || existing.macAddress.isBlank())) {
                    deviceDAO.updateMacIfMissing(ip, cleanMac);
                }
            } else {
                String suffix = ip.substring(ip.lastIndexOf('.') + 1);
                deviceId = "DEV-" + suffix + "-" + (System.currentTimeMillis() % 1000);
                deviceName = (!hostname.isEmpty() && !"-".equals(hostname)) ? hostname : ("Hotspot Device " + ip);
                deviceType = "Mobile";
                deviceDAO.addDevice(deviceId, deviceName, cleanMac, ip, deviceType, "Authorized");
            }
            DeviceTarget target = new DeviceTarget(deviceId, deviceName, ip, cleanMac, deviceType);
            AccessControlService.authorizeDevice(target, "web:" + actor);
            AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
            sendJson(ex, 200, "{"
                    + "\"authorized\":true,"
                    + "\"deviceId\":" + q(deviceId) + ","
                    + "\"deviceName\":" + q(deviceName) + ","
                    + "\"ipAddress\":" + q(ip) + ","
                    + "\"globalSafe\":" + gs.safe + ","
                    + "\"unresolvedAlerts\":" + gs.unresolvedAlerts + ","
                    + "\"globalSummary\":" + q(gs.summary)
                    + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleEsp32(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
            boolean cloud = AppConfig.isCloudMode();
            boolean bridgeOnline = BridgeRelayState.isBridgeOnline();
            BridgeRelayState.BridgeTelemetry bt = bridgeOnline ? BridgeRelayState.getLatestTelemetry() : null;

            boolean srvRunning = cloud ? (bt != null && bt.tcpServerRunning) : WifinexusTcpServer.isRunning();
            int port = (cloud && bt != null) ? bt.tcpPort : WifinexusTcpServer.getPort();
            boolean connected = cloud ? (bt != null && bt.esp32Connected) : WifinexusTcpServer.isEsp32Connected();
            String espIp = cloud ? (bt != null ? bt.esp32Ip : "") : WifinexusTcpServer.getConnectedEsp32Ip();
            String lastHb = cloud ? (bt != null ? bt.lastHeartbeat : "Never") : WifinexusTcpServer.getLastHeartbeatTime();
            String lastCmd = cloud ? (bt != null ? bt.lastCommand : "None") : WifinexusTcpServer.getLastCommandSent();
            List<String> events = cloud
                    ? (bt != null ? bt.esp32Events : List.of("Laptop Bridge Agent is DISCONNECTED. Run ./start-laptop-bridge.sh on your Ubuntu laptop to connect physical ESP32."))
                    : WifinexusTcpServer.getEsp32EventLog();

            StringBuilder sb = new StringBuilder("{");
            sb.append("\"cloudMode\":").append(cloud).append(',')
                    .append("\"bridgeConnected\":").append(bridgeOnline).append(',')
                    .append("\"bridgeHost\":").append(q(bt != null ? bt.agentHost : "")).append(',')
                    .append("\"bridgeLastSync\":").append(q(bt != null ? bt.lastSyncIso : "")).append(',')
                    .append("\"serverRunning\":").append(srvRunning).append(',')
                    .append("\"port\":").append(port).append(',')
                    .append("\"connected\":").append(connected).append(',')
                    .append("\"esp32Ip\":").append(q(espIp)).append(',')
                    .append("\"lastHeartbeat\":").append(q(lastHb)).append(',')
                    .append("\"lastCommand\":").append(q(lastCmd)).append(',')
                    .append("\"lastCommandStatus\":").append(q(cloud ? (connected ? "RELAY" : "DISCONNECTED") : WifinexusTcpServer.getLastCommandStatus())).append(',')
                    .append("\"lastAcknowledgedCommand\":").append(q(cloud ? lastCmd : WifinexusTcpServer.getLastAcknowledgedCommand())).append(',')
                    .append("\"lastAckTime\":").append(q(cloud ? lastHb : WifinexusTcpServer.getLastAckTime())).append(',')
                    .append("\"lastAckMessage\":").append(q(cloud ? "" : WifinexusTcpServer.getLastAckMessage())).append(',')
                    .append("\"confirmedAlertActive\":").append(cloud ? "null" : (WifinexusTcpServer.getConfirmedAlertActive() == null ? "null" : WifinexusTcpServer.getConfirmedAlertActive().toString())).append(',')
                    .append("\"confirmedBuzzerActive\":").append(cloud ? "null" : (WifinexusTcpServer.getConfirmedBuzzerActive() == null ? "null" : WifinexusTcpServer.getConfirmedBuzzerActive().toString())).append(',')
                    .append("\"lastServerError\":").append(q(cloud ? "" : WifinexusTcpServer.getLastServerError())).append(',')
                    .append("\"globalSafe\":").append(gs.safe).append(',')
                    .append("\"globalSummary\":").append(q(gs.summary)).append(',')
                    .append("\"buzzerSupported\":true,")
                    .append("\"buzzerPin\":\"GPIO 23\",")
                    .append("\"greenLedPin\":\"GPIO 18\",")
                    .append("\"redLedPin\":\"GPIO 19\",")
                    .append("\"oledPins\":\"GPIO 21 (SDA) / GPIO 22 (SCL) @ 0x3C\",")
                    .append("\"hardwareSpec\":\"ESP32-WROOM-32 DevKit V1 (ESP-IDF 6.1.1) | Green LED GPIO 18 | Red LED GPIO 19 | Active Buzzer GPIO 23 (BC547) | SSD1306 OLED GPIO 21/22\",")
                    .append("\"events\":[");
            int start = Math.max(0, events.size() - 40);
            for (int i = start; i < events.size(); i++) {
                if (i > start) sb.append(',');
                sb.append(q(events.get(i)));
            }
            sb.append("],\"commandHistory\":[");
            List<com.wifinexus.database.Esp32CommandDAO.Esp32CommandRecord> history =
                    com.wifinexus.database.Esp32CommandDAO.getRecentCommands(25);
            for (int i = 0; i < history.size(); i++) {
                com.wifinexus.database.Esp32CommandDAO.Esp32CommandRecord r = history.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"commandId\":").append(r.commandId).append(',')
                        .append("\"esp32Ip\":").append(q(r.esp32Ip)).append(',')
                        .append("\"command\":").append(q(r.command)).append(',')
                        .append("\"triggerSource\":").append(q(r.triggerSource)).append(',')
                        .append("\"deliveryStatus\":").append(q(r.deliveryStatus)).append(',')
                        .append("\"ackMessage\":").append(q(r.ackMessage)).append(',')
                        .append("\"redLedState\":").append(q(r.redLedState)).append(',')
                        .append("\"greenLedState\":").append(q(r.greenLedState)).append(',')
                        .append("\"buzzerState\":").append(q(r.buzzerState)).append(',')
                        .append("\"errorDetails\":").append(q(r.errorDetails)).append(',')
                        .append("\"latencyMs\":").append(r.latencyMs != null ? r.latencyMs.toString() : "null").append(',')
                        .append("\"sentAt\":").append(q(r.sentAt)).append(',')
                        .append("\"acknowledgedAt\":").append(q(r.acknowledgedAt))
                        .append("}");
            }
            sb.append("]}");
            sendJson(ex, 200, sb.toString());
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleEsp32Command(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String command = trimOrEmpty(body.get("command")).toUpperCase();
            if (!Set.of("SAFE", "ALERT", "PING", "STATUS").contains(command)) {
                sendJson(ex, 400, "{\"sent\":false,\"error\":\"Command must be SAFE, ALERT, PING, or STATUS.\"}");
                return;
            }
            int manualAlertsResolved = 0;
            if ("SAFE".equals(command)) {
                int nonManualOpen = SecurityAlertManager.getUnresolvedNonManualAlertCount();
                if (nonManualOpen > 0) {
                    sendJson(ex, 409, "{\"sent\":false,\"connected\":true,\"error\":"
                            + q("Cannot switch to SAFE while " + nonManualOpen + " detected device alert(s) remain open. Click Authorize in Network Monitor or Resolve in Security Alerts first.")
                            + "}");
                    return;
                }
            }

            if (AppConfig.isCloudMode()) {
                if (!BridgeRelayState.isBridgeOnline()) {
                    sendJson(ex, 503, "{\"sent\":false,\"connected\":false,\"error\":\"Laptop Bridge Agent is DISCONNECTED. Command was NOT sent to ESP32.\"}");
                    return;
                }
                BridgeRelayState.BridgeTelemetry bt = BridgeRelayState.getLatestTelemetry();
                if (bt == null || !bt.esp32Connected) {
                    sendJson(ex, 503, "{\"sent\":false,\"connected\":false,\"error\":\"Physical ESP32 is DISCONNECTED from laptop TCP port 5000. Command was NOT sent.\"}");
                    return;
                }
                if ("SAFE".equals(command)) {
                    manualAlertsResolved = SecurityAlertManager.resolveManualTestAlerts("web:" + actor);
                }
                BridgeRelayState.CommandOutcome outcome = BridgeRelayState.dispatchAndAwait("ESP32_COMMAND", command, 10);
                if (!outcome.success) {
                    sendJson(ex, 503, "{\"sent\":false,\"connected\":false,\"error\":" + q(outcome.message) + "}");
                    return;
                }
                sendJson(ex, 200, "{"
                        + "\"sent\":true,"
                        + "\"connected\":true,"
                        + "\"viaBridge\":true,"
                        + "\"manualAlertsResolved\":" + manualAlertsResolved + ","
                        + "\"command\":" + q(command) + ","
                        + "\"esp32Ip\":" + q(outcome.detail) + ","
                        + "\"message\":" + q(outcome.message)
                        + "}");
                return;
            }

            if (!WifinexusTcpServer.isRunning()) {
                sendJson(ex, 503, "{\"sent\":false,\"connected\":false,\"error\":\"ESP32 TCP server on port " + WifinexusTcpServer.getPort() + " is not running.\"}");
                return;
            }
            if (!WifinexusTcpServer.isEsp32Connected()) {
                sendJson(ex, 503, "{\"sent\":false,\"connected\":false,\"error\":\"ESP32 hardware is currently DISCONNECTED from TCP port " + WifinexusTcpServer.getPort() + ". Command was NOT sent.\"}");
                return;
            }

            // Manual ALERT creates a tracked manual test alert (resolved automatically when admin clicks SAFE)
            if ("ALERT".equals(command)) {
                String espIpForAlert = WifinexusTcpServer.getConnectedEsp32Ip() != null
                        ? WifinexusTcpServer.getConnectedEsp32Ip()
                        : "ESP32-MANUAL";
                SecurityAlertManager.generateAlertIfNotDuplicate(
                        espIpForAlert,
                        "MANUAL TEST ALERT",
                        "Manual ALERT triggered by admin '" + actor + "' via ESP32 Controls"
                );
            } else if ("SAFE".equals(command)) {
                // Zero real detected-device alerts are open; resolve any manual test alert and switch ESP32 back to SAFE
                manualAlertsResolved = SecurityAlertManager.resolveManualTestAlerts("web:" + actor);
            }

            // PING performs a real bidirectional hardware probe using ESP32 STATUS telemetry (returns response + latency)
            String wireCommand = "PING".equals(command) ? "STATUS" : command;
            WifinexusTcpServer.CommandExecutionResult res =
                    WifinexusTcpServer.sendCommandWithAck(wireCommand, "MANUAL_WEB:" + actor + ":" + command);
            if (!res.sent) {
                sendJson(ex, 503, "{\"sent\":false,\"acknowledged\":false,\"connected\":false,"
                        + "\"deliveryStatus\":" + q(res.deliveryStatus) + ","
                        + "\"error\":" + q(res.errorDetails != null ? res.errorDetails : "Failed to transmit command to ESP32 socket.") + "}");
                return;
            }
            if (!res.acknowledged) {
                sendJson(ex, 504, "{\"sent\":true,\"acknowledged\":false,\"connected\":true,"
                        + "\"commandId\":" + res.commandId + ","
                        + "\"command\":" + q(command) + ","
                        + "\"deliveryStatus\":" + q(res.deliveryStatus) + ","
                        + "\"latencyMs\":" + res.latencyMs + ","
                        + "\"error\":" + q(res.errorDetails != null ? res.errorDetails : "ESP32 did not acknowledge command execution.") + "}");
                return;
            }
            AppLogger.security("WEB-ESP32", "Web admin '" + actor + "' command " + command
                    + " -> " + res.deliveryStatus + " (" + res.esp32Ip
                    + (res.ackMessage != null ? ", ack=" + res.ackMessage : "")
                    + ", latency=" + res.latencyMs + "ms)");
            sendJson(ex, 200, "{"
                    + "\"sent\":true,"
                    + "\"acknowledged\":" + res.acknowledged + ","
                    + "\"connected\":true,"
                    + "\"manualAlertsResolved\":" + manualAlertsResolved + ","
                    + "\"commandId\":" + res.commandId + ","
                    + "\"command\":" + q(command) + ","
                    + "\"deliveryStatus\":" + q(res.deliveryStatus) + ","
                    + "\"ackMessage\":" + q(res.ackMessage) + ","
                    + "\"latencyMs\":" + res.latencyMs + ","
                    + "\"esp32Ip\":" + q(res.esp32Ip) + ","
                    + "\"lastCommand\":" + q(WifinexusTcpServer.getLastCommandSent())
                    + "}");
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"sent\":false,\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"sent\":false,\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleDatabase(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            DatabaseConnection.DatabaseHealth h = DatabaseConnection.testConnection();
            Map<String, Integer> counts = h.connected ? DatabaseConnection.getTableRowCounts() : Map.of();
            StringBuilder sb = new StringBuilder("{");
            sb.append("\"connected\":").append(h.connected).append(',')
                    .append("\"catalog\":").append(q(h.catalog)).append(',')
                    .append("\"serverVersion\":").append(q(h.serverVersion)).append(',')
                    .append("\"latencyMs\":").append(h.latencyMs).append(',')
                    .append("\"error\":").append(q(h.errorMessage)).append(',')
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
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleAudit(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            List<Object[]> logs = EnforcementAuditDAO.getRecentEnforcementLogs(50);
            StringBuilder sb = new StringBuilder("{\"logs\":[");
            for (int i = 0; i < logs.size(); i++) {
                Object[] r = logs.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"auditId\":").append(r[0]).append(',')
                        .append("\"deviceId\":").append(q(String.valueOf(r[1]))).append(',')
                        .append("\"deviceIp\":").append(q(String.valueOf(r[2]))).append(',')
                        .append("\"macAddress\":").append(q(String.valueOf(r[3]))).append(',')
                        .append("\"requestedAction\":").append(q(String.valueOf(r[4]))).append(',')
                        .append("\"enforcementMode\":").append(q(String.valueOf(r[5]))).append(',')
                        .append("\"enforcementStatus\":").append(q(String.valueOf(r[6]))).append(',')
                        .append("\"apResponse\":").append(q(String.valueOf(r[7]))).append(',')
                        .append("\"errorDetails\":").append(q(String.valueOf(r[8]))).append(',')
                        .append("\"actor\":").append(q(String.valueOf(r[9]))).append(',')
                        .append("\"eventTime\":").append(q(r[10] != null ? r[10].toString() : "-"))
                        .append("}");
            }
            sb.append("]}");
            sendJson(ex, 200, sb.toString());
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleInfo(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        NetworkAccessController ctrl = AccessControlService.getController();
        long uptimeSeconds = startedAt != null ? Math.max(0, Instant.now().getEpochSecond() - startedAt.getEpochSecond()) : 0;
        boolean cloud = AppConfig.isCloudMode();
        boolean bridgeOnline = BridgeRelayState.isBridgeOnline();
        BridgeRelayState.BridgeTelemetry bt = bridgeOnline ? BridgeRelayState.getLatestTelemetry() : null;
        String json = "{"
                + "\"application\":\"WIFINEXUS – AI-Powered Corporate Wi-Fi Security System\","
                + "\"version\":\"2.5.0\","
                + "\"cloudMode\":" + cloud + ","
                + "\"bridgeConnected\":" + bridgeOnline + ","
                + "\"bridgeHost\":" + q(bt != null ? bt.agentHost : "") + ","
                + "\"javaVersion\":" + q(System.getProperty("java.version")) + ","
                + "\"osName\":" + q(System.getProperty("os.name") + " " + System.getProperty("os.version")) + ","
                + "\"tcpPort\":" + (bt != null ? bt.tcpPort : WifinexusTcpServer.getPort()) + ","
                + "\"webApiPort\":" + AppConfig.getWebApiPort() + ","
                + "\"apName\":" + q(AppConfig.getApName()) + ","
                + "\"apSsid\":" + q(AppConfig.getApSsid()) + ","
                + "\"apAdapter\":" + q((cloud && bt != null) ? bt.apAdapter : ctrl.getAdapterName()) + ","
                + "\"apMode\":" + q((cloud && bt != null) ? bt.apMode : ctrl.getMode().name()) + ","
                + "\"apSupportsEnforcement\":" + ((cloud && bt != null) ? bt.apSupportsEnforcement : ctrl.supportsRealEnforcement()) + ","
                + "\"uptimeSeconds\":" + uptimeSeconds + ","
                + "\"authenticatedUser\":" + q(actor)
                + "}";
        sendJson(ex, 200, json);
    }

    // =========================================================================
    // RISK INTELLIGENCE & HOTSPOT CLIENT MONITORING HANDLERS (JAVA-ONLY LOGIC)
    // =========================================================================

    private static void handleIntelligence(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            NetworkSecurityHistory.TimePeriod period = parseTimePeriod(extractQueryParam(ex, "period"));
            NetworkSecurityMonitor.IntelligenceSnapshot snap = NetworkSecurityMonitor.getLatestSnapshot();
            if (snap == null) {
                snap = NetworkSecurityMonitor.evaluateNow(false, "Web Intelligence Load by " + actor);
            }
            sendJson(ex, 200, formatIntelligenceJson(snap, period));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleIntelligenceRecalculate(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            NetworkSecurityHistory.TimePeriod period = parseTimePeriod(body.get("period"));
            NetworkSecurityMonitor.IntelligenceSnapshot snap =
                    NetworkSecurityMonitor.evaluateNow(true, "Web Manual Recalculation by " + actor);
            sendJson(ex, 200, formatIntelligenceJson(snap, period));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleIntelligenceWeights(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            double wUnauth = parseDoubleInRange(body.get("unauthorizedDevices"), "unauthorizedDevices");
            double wThreats = parseDoubleInRange(body.get("criticalThreats"), "criticalThreats");
            double wSusp = parseDoubleInRange(body.get("suspiciousBehaviour"), "suspiciousBehaviour");
            double wAuth = parseDoubleInRange(body.get("authFailures"), "authFailures");
            double wAbn = parseDoubleInRange(body.get("abnormalPatterns"), "abnormalPatterns");
            double wHealth = parseDoubleInRange(body.get("systemHealth"), "systemHealth");
            if (wUnauth + wThreats + wSusp + wAuth + wAbn + wHealth <= 0.0) {
                sendJson(ex, 400, "{\"error\":\"At least one risk weight must be greater than 0.\"}");
                return;
            }
            NetworkRiskEngine.setWeights(new NetworkRiskEngine.RiskWeights(
                    wUnauth, wThreats, wSusp, wAuth, wAbn, wHealth));
            AppLogger.security("INTELLIGENCE", "Risk weights updated via web:" + actor);
            NetworkSecurityHistory.TimePeriod period = parseTimePeriod(body.get("period"));
            NetworkSecurityMonitor.IntelligenceSnapshot snap =
                    NetworkSecurityMonitor.evaluateNow(true, "Web Risk Weight Update by " + actor);
            sendJson(ex, 200, formatIntelligenceJson(snap, period));
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static String formatIntelligenceJson(NetworkSecurityMonitor.IntelligenceSnapshot snap,
                                                 NetworkSecurityHistory.TimePeriod period) {
        NetworkSafetyCalculator.SafetyReport sr = snap.safetyReport;
        NetworkRiskEngine.NetworkRiskAssessment ra = snap.riskAssessment;
        NetworkRiskEngine.RiskWeights w = NetworkRiskEngine.getWeights();

        List<NetworkSecurityHistory.RiskHistoryPoint> periodPts = NetworkSecurityHistory.getHistoryByPeriod(period);
        NetworkSecurityHistory.PeriodComparison comp = NetworkSecurityHistory.compareSecurityPeriods(period);
        List<NetworkSecurityHistory.RiskHistoryPoint> recentEvals = NetworkSecurityHistory.getRecentHistory(60);
        List<NetworkSecurityHistory.RiskAlertRecord> riskAlerts = NetworkSecurityHistory.getRecentRiskAlerts(60);

        StringBuilder sb = new StringBuilder(8192);
        sb.append("{");
        sb.append("\"safetyReport\":{")
                .append("\"dataAvailable\":").append(sr.dataAvailable).append(',')
                .append("\"safetyPercentage\":").append(num(sr.safetyPercentage)).append(',')
                .append("\"riskPercentage\":").append(num(sr.riskPercentage)).append(',')
                .append("\"classification\":").append(q(sr.classification)).append(',')
                .append("\"dataConfidence\":").append(q(sr.dataConfidence)).append(',')
                .append("\"hasPreviousScore\":").append(sr.hasPreviousScore).append(',')
                .append("\"previousSafetyScore\":").append(num(sr.previousSafetyScore)).append(',')
                .append("\"safetyDelta\":").append(num(sr.safetyDelta)).append(',')
                .append("\"previousFormatted\":").append(q(sr.formattedPreviousSafety())).append(',')
                .append("\"trend\":").append(q(sr.trend)).append(',')
                .append("\"lastCalculatedAt\":").append(q(sr.formattedTimestamp()))
                .append("},");

        sb.append("\"assessment\":{")
                .append("\"dataAvailable\":").append(ra.dataAvailable).append(',')
                .append("\"riskPercentage\":").append(num(ra.riskPercentage)).append(',')
                .append("\"classification\":").append(q(ra.classification)).append(',')
                .append("\"dataConfidence\":").append(q(ra.dataConfidence)).append(',')
                .append("\"registeredDeviceCount\":").append(ra.registeredDeviceCount).append(',')
                .append("\"authorizedDeviceCount\":").append(ra.authorizedDeviceCount).append(',')
                .append("\"unauthorizedDeviceCount\":").append(ra.unauthorizedDeviceCount).append(',')
                .append("\"unregisteredDetectedCount\":").append(ra.unregisteredDetectedCount).append(',')
                .append("\"unresolvedAlertCount\":").append(ra.unresolvedAlertCount).append(',')
                .append("\"uniqueAlertSourceCount\":").append(ra.uniqueAlertSourceCount).append(',')
                .append("\"databaseConnected\":").append(ra.databaseConnected).append(',')
                .append("\"esp32Connected\":").append(ra.esp32Connected).append(',')
                .append("\"tcpServerRunning\":").append(ra.tcpServerRunning).append(',')
                .append("\"apSupportsBlocking\":").append(ra.apSupportsBlocking).append(',')
                .append("\"summaryReason\":").append(q(ra.summaryReason)).append(',')
                .append("\"weights\":{")
                .append("\"unauthorizedDevices\":").append(num(w.unauthorizedDevices)).append(',')
                .append("\"criticalThreats\":").append(num(w.criticalThreats)).append(',')
                .append("\"suspiciousBehaviour\":").append(num(w.suspiciousBehaviour)).append(',')
                .append("\"authFailures\":").append(num(w.authFailures)).append(',')
                .append("\"abnormalPatterns\":").append(num(w.abnormalPatterns)).append(',')
                .append("\"systemHealth\":").append(num(w.systemHealth))
                .append("},\"contributors\":[");
        for (int i = 0; i < ra.contributors.size(); i++) {
            NetworkRiskEngine.RiskContributor c = ra.contributors.get(i);
            if (i > 0) sb.append(',');
            sb.append("{")
                    .append("\"indicatorName\":").append(q(c.indicatorName)).append(',')
                    .append("\"weightPercent\":").append(num(c.weightPercent)).append(',')
                    .append("\"rawScore\":").append(num(c.rawScore)).append(',')
                    .append("\"weightedContribution\":").append(num(c.weightedContribution)).append(',')
                    .append("\"eventCount\":").append(c.eventCount).append(',')
                    .append("\"reason\":").append(q(c.reason))
                    .append("}");
        }
        sb.append("]},");

        sb.append("\"defenseCapability\":").append(q(AutomaticDefenseEngine.describeDefenseCapability())).append(',')
                .append("\"identityHonestyNote\":").append(q(DeviceRiskEvaluator.IDENTITY_HONESTY_NOTE)).append(',')
                .append("\"methodologyNote\":").append(q(NetworkBehaviourAnalyzer.METHODOLOGY_NOTE)).append(',')
                .append("\"triggerReason\":").append(q(snap.triggerReason)).append(',');

        sb.append("\"deviceProfiles\":[");
        for (int i = 0; i < snap.deviceProfiles.size(); i++) {
            DeviceRiskEvaluator.DeviceRiskProfile d = snap.deviceProfiles.get(i);
            if (i > 0) sb.append(',');
            sb.append("{")
                    .append("\"deviceId\":").append(q(d.deviceId)).append(',')
                    .append("\"deviceName\":").append(q(d.deviceName)).append(',')
                    .append("\"ipAddress\":").append(q(d.ipAddress)).append(',')
                    .append("\"macAddress\":").append(q(d.macAddress)).append(',')
                    .append("\"deviceType\":").append(q(d.deviceType)).append(',')
                    .append("\"employeeName\":").append(q(d.employeeName)).append(',')
                    .append("\"authorizationStatus\":").append(q(d.authorizationStatus)).append(',')
                    .append("\"connectionStatus\":").append(q(d.connectionStatus)).append(',')
                    .append("\"enforcementDisplay\":").append(q(d.enforcementDisplay)).append(',')
                    .append("\"riskPercentage\":").append(num(d.riskPercentage)).append(',')
                    .append("\"trustPercentage\":").append(num(d.trustPercentage)).append(',')
                    .append("\"classification\":").append(q(d.classification)).append(',')
                    .append("\"unauthorizedAttempts\":").append(d.unauthorizedAttempts).append(',')
                    .append("\"authFailures\":").append(d.authFailures).append(',')
                    .append("\"suspiciousConnections\":").append(d.suspiciousConnections).append(',')
                    .append("\"unresolvedIncidents\":").append(d.unresolvedIncidents).append(',')
                    .append("\"totalHistoricalAlerts\":").append(d.totalHistoricalAlerts).append(',')
                    .append("\"connectionFrequency24h\":").append(d.connectionFrequency24h).append(',')
                    .append("\"lastSeen\":").append(q(d.lastSeen)).append(',')
                    .append("\"recommendedAction\":").append(q(d.recommendedAction)).append(',')
                    .append("\"explanation\":").append(q(d.explanation)).append(',')
                    .append("\"registered\":").append(d.registered)
                    .append("}");
        }
        sb.append("],");

        ThreatImpactCalculator.ThreatImpactReport ti = snap.threatImpact;
        sb.append("\"threatImpact\":{")
                .append("\"headline\":").append(q(ti != null ? ti.headline : ra.summaryReason)).append(',')
                .append("\"items\":[");
        if (ti != null && ti.items != null) {
            for (int i = 0; i < ti.items.size(); i++) {
                ThreatImpactCalculator.ThreatImpactItem item = ti.items.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"sourceType\":").append(q(item.sourceType)).append(',')
                        .append("\"targetEntity\":").append(q(item.targetEntity)).append(',')
                        .append("\"severity\":").append(q(item.severity)).append(',')
                        .append("\"estimatedRiskImpact\":").append(num(item.estimatedRiskImpact)).append(',')
                        .append("\"status\":").append(q(item.status)).append(',')
                        .append("\"summary\":").append(q(item.summary)).append(',')
                        .append("\"timestamp\":").append(q(item.timestamp))
                        .append("}");
            }
        }
        sb.append("]},");

        NetworkBehaviourAnalyzer.BehaviourAnalysisReport br = snap.behaviourReport;
        sb.append("\"behaviour\":{")
                .append("\"dataAvailable\":").append(br != null && br.dataAvailable).append(',')
                .append("\"totalTelemetrySamples\":").append(br != null ? br.totalTelemetrySamples : 0).append(',')
                .append("\"totalAuthFailures24h\":").append(br != null ? br.totalAuthFailures24h : 0).append(',')
                .append("\"totalUnauthorizedAttempts24h\":").append(br != null ? br.totalUnauthorizedAttempts24h : 0).append(',')
                .append("\"totalSuspiciousEvents24h\":").append(br != null ? br.totalSuspiciousEvents24h : 0).append(',')
                .append("\"totalAbnormalPatterns24h\":").append(br != null ? br.totalAbnormalPatterns24h : 0).append(',')
                .append("\"suspiciousBehaviourScore\":").append(num(br != null ? br.suspiciousBehaviourScore : 0.0)).append(',')
                .append("\"authFailureScore\":").append(num(br != null ? br.authFailureScore : 0.0)).append(',')
                .append("\"abnormalConnectionScore\":").append(num(br != null ? br.abnormalConnectionScore : 0.0)).append(',')
                .append("\"findings\":[");
        if (br != null && br.findings != null) {
            for (int i = 0; i < br.findings.size(); i++) {
                NetworkBehaviourAnalyzer.BehaviourFinding f = br.findings.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"category\":").append(q(f.category)).append(',')
                        .append("\"ipAddress\":").append(q(f.ipAddress)).append(',')
                        .append("\"severity\":").append(q(f.severity)).append(',')
                        .append("\"scoreImpact\":").append(num(f.scoreImpact)).append(',')
                        .append("\"eventCount\":").append(f.eventCount).append(',')
                        .append("\"methodLabel\":").append(q(f.methodLabel)).append(',')
                        .append("\"explanation\":").append(q(f.explanation)).append(',')
                        .append("\"observedAt\":").append(q(f.observedAt))
                        .append("}");
            }
        }
        sb.append("]},");

        sb.append("\"recommendations\":[");
        for (int i = 0; i < snap.recommendations.size(); i++) {
            SecurityRecommendationEngine.SecurityRecommendation r = snap.recommendations.get(i);
            if (i > 0) sb.append(',');
            sb.append("{")
                    .append("\"priority\":").append(q(r.priority)).append(',')
                    .append("\"category\":").append(q(r.category)).append(',')
                    .append("\"title\":").append(q(r.title)).append(',')
                    .append("\"explanation\":").append(q(r.explanation)).append(',')
                    .append("\"targetDevice\":").append(q(r.targetDevice))
                    .append("}");
        }
        sb.append("],");

        sb.append("\"history\":{")
                .append("\"period\":").append(q(period.name())).append(',')
                .append("\"periodLabel\":").append(q(period.getLabel())).append(',')
                .append("\"comparison\":{")
                .append("\"available\":").append(comp.available).append(',')
                .append("\"currentAvgSafety\":").append(num(comp.currentAvgSafety)).append(',')
                .append("\"previousAvgSafety\":").append(num(comp.previousAvgSafety)).append(',')
                .append("\"deltaSafety\":").append(num(comp.deltaSafety)).append(',')
                .append("\"summary\":").append(q(comp.summary))
                .append("},\"points\":[");
        for (int i = 0; i < periodPts.size(); i++) {
            NetworkSecurityHistory.RiskHistoryPoint p = periodPts.get(i);
            if (i > 0) sb.append(',');
            sb.append(formatRiskHistoryPointJson(p));
        }
        sb.append("],\"recentEvaluations\":[");
        for (int i = 0; i < recentEvals.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(formatRiskHistoryPointJson(recentEvals.get(i)));
        }
        sb.append("],\"riskAlerts\":[");
        for (int i = 0; i < riskAlerts.size(); i++) {
            NetworkSecurityHistory.RiskAlertRecord a = riskAlerts.get(i);
            if (i > 0) sb.append(',');
            sb.append("{")
                    .append("\"alertId\":").append(a.alertId).append(',')
                    .append("\"severity\":").append(q(a.severity)).append(',')
                    .append("\"thresholdCrossed\":").append(a.thresholdCrossed).append(',')
                    .append("\"currentRisk\":").append(num(a.currentRisk)).append(',')
                    .append("\"previousRisk\":").append(num(a.previousRisk)).append(',')
                    .append("\"contributorsSummary\":").append(q(a.contributorsSummary)).append(',')
                    .append("\"incidentCreated\":").append(a.incidentCreated).append(',')
                    .append("\"triggeredAt\":").append(q(a.triggeredAt != null ? a.triggeredAt.toString() : "-"))
                    .append("}");
        }
        sb.append("]}}");
        return sb.toString();
    }

    private static String formatRiskHistoryPointJson(NetworkSecurityHistory.RiskHistoryPoint p) {
        return "{"
                + "\"historyId\":" + p.historyId + ","
                + "\"periodLabel\":" + q(p.periodLabel) + ","
                + "\"safetyPercentage\":" + num(p.safetyPercentage) + ","
                + "\"riskPercentage\":" + num(p.riskPercentage) + ","
                + "\"classification\":" + q(p.classification) + ","
                + "\"dataConfidence\":" + q(p.dataConfidence) + ","
                + "\"trend\":" + q(p.trend) + ","
                + "\"authorizedCount\":" + p.authorizedCount + ","
                + "\"unauthorizedCount\":" + p.unauthorizedCount + ","
                + "\"criticalThreats\":" + p.criticalThreats + ","
                + "\"sampleCount\":" + p.sampleCount + ","
                + "\"calculatedAt\":" + q(p.calculatedAt != null ? p.calculatedAt.toString() : "-")
                + "}";
    }

    private static void handleHotspot(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            LiveConnectedDeviceManager.HotspotMonitoringSnapshot snap = LiveConnectedDeviceManager.getLatestSnapshot();
            if (snap == null) {
                snap = LiveConnectedDeviceManager.pollNow();
            }
            sendJson(ex, 200, formatHotspotJson(snap));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleHotspotPoll(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            AppLogger.info("HOTSPOT-API", "Manual hotspot poll requested by web:" + actor);
            LiveConnectedDeviceManager.HotspotMonitoringSnapshot snap = LiveConnectedDeviceManager.pollNow();
            sendJson(ex, 200, formatHotspotJson(snap));
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static String formatHotspotJson(LiveConnectedDeviceManager.HotspotMonitoringSnapshot snap) {
        HotspotDeviceDiscoveryService.DiscoveryResult disc = snap != null ? snap.discovery : null;
        HotspotClientRepository.LiveDeviceCounts c = snap != null ? snap.counts : null;
        List<DeviceConnectionHistoryDAO.ConnectionEventRecord> events = DeviceConnectionHistoryDAO.getRecentEvents(100);
        boolean cloud = AppConfig.isCloudMode();
        boolean bridgeOnline = BridgeRelayState.isBridgeOnline();

        StringBuilder sb = new StringBuilder(8192);
        sb.append("{")
                .append("\"cloudMode\":").append(cloud).append(',')
                .append("\"bridgeConnected\":").append(bridgeOnline).append(',')
                .append("\"databaseReachable\":").append(snap != null && snap.databaseReachable).append(',')
                .append("\"samsungLimitationMessage\":").append(q(HotspotDeviceDiscoveryService.SAMSUNG_LIMITATION_MESSAGE)).append(',')
                .append("\"macSecurityWarning\":").append(q(DeviceAuthorizationMatcher.MAC_SECURITY_WARNING)).append(',');

        sb.append("\"discovery\":{")
                .append("\"authoritativeDataAvailable\":").append(disc != null && disc.authoritativeDataAvailable).append(',')
                .append("\"activeSourceId\":").append(q(disc != null ? disc.activeSourceId : "UNAVAILABLE")).append(',')
                .append("\"activeSourceName\":").append(q(disc != null ? disc.activeSourceName : "No Authorized Hotspot Source Connected")).append(',')
                .append("\"statusMessage\":").append(q(disc != null ? disc.statusMessage : HotspotDeviceDiscoveryService.SAMSUNG_LIMITATION_MESSAGE)).append(',')
                .append("\"limitationNotice\":").append(q(disc != null && disc.limitationNotice != null ? disc.limitationNotice : "")).append(',')
                .append("\"duplicatesCollapsed\":").append(disc != null ? disc.duplicatesCollapsed : 0).append(',')
                .append("\"discoveredAt\":").append(q(disc != null ? disc.discoveredAt : "Never"))
                .append("},");

        sb.append("\"counts\":{")
                .append("\"totalLiveConnected\":").append(c != null ? c.totalLiveConnected : 0).append(',')
                .append("\"registeredApprovedSafe\":").append(c != null ? c.registeredApprovedSafe : 0).append(',')
                .append("\"unauthorizedDevices\":").append(c != null ? c.unauthorizedDevices : 0).append(',')
                .append("\"suspendedDevices\":").append(c != null ? c.suspendedDevices : 0).append(',')
                .append("\"previouslyBlockedDevices\":").append(c != null ? c.previouslyBlockedDevices : 0).append(',')
                .append("\"unknownIdentityDevices\":").append(c != null ? c.unknownIdentityDevices : 0).append(',')
                .append("\"offlineDevices\":").append(c != null ? c.offlineDevices : 0).append(',')
                .append("\"historicalRecords\":").append(c != null ? c.historicalRecords : 0)
                .append("},");

        sb.append("\"liveUnauthorized\":[");
        if (snap != null && snap.liveUnauthorized != null) {
            for (int i = 0; i < snap.liveUnauthorized.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(formatHotspotRecordJson(snap.liveUnauthorized.get(i)));
            }
        }
        sb.append("],\"allRecords\":[");
        if (snap != null && snap.allRecords != null) {
            for (int i = 0; i < snap.allRecords.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(formatHotspotRecordJson(snap.allRecords.get(i)));
            }
        }
        sb.append("],\"connectionEvents\":[");
        for (int i = 0; i < events.size(); i++) {
            DeviceConnectionHistoryDAO.ConnectionEventRecord ev = events.get(i);
            if (i > 0) sb.append(',');
            sb.append("{")
                    .append("\"eventId\":").append(ev.eventId).append(',')
                    .append("\"sessionKey\":").append(q(ev.sessionKey)).append(',')
                    .append("\"deviceName\":").append(q(ev.deviceName)).append(',')
                    .append("\"macAddress\":").append(q(ev.macAddress != null ? ev.macAddress : "-")).append(',')
                    .append("\"ipAddress\":").append(q(ev.ipAddress != null ? ev.ipAddress : "-")).append(',')
                    .append("\"eventType\":").append(q(ev.eventType)).append(',')
                    .append("\"authorizationStatus\":").append(q(ev.authorizationStatus)).append(',')
                    .append("\"riskPercentage\":").append(num(ev.riskPercentage)).append(',')
                    .append("\"dataSource\":").append(q(ev.dataSource)).append(',')
                    .append("\"details\":").append(q(ev.details != null ? ev.details : "-")).append(',')
                    .append("\"eventTime\":").append(q(ev.eventTime != null ? ev.eventTime.toString() : "-"))
                    .append("}");
        }
        sb.append("],\"notifications\":[");
        if (snap != null && snap.recentNotifications != null) {
            for (int i = 0; i < snap.recentNotifications.size(); i++) {
                UnauthorizedDeviceResponseService.AdminNotification n = snap.recentNotifications.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"timestamp\":").append(q(n.timestamp)).append(',')
                        .append("\"sessionKey\":").append(q(n.sessionKey)).append(',')
                        .append("\"deviceLabel\":").append(q(n.deviceLabel)).append(',')
                        .append("\"riskPercentage\":").append(num(n.riskPercentage)).append(',')
                        .append("\"attemptNumber\":").append(n.attemptNumber).append(',')
                        .append("\"enforcementOutcome\":").append(q(n.enforcementOutcome)).append(',')
                        .append("\"message\":").append(q(n.message))
                        .append("}");
            }
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String formatHotspotRecordJson(HotspotClientRepository.HotspotClientRecord r) {
        return "{"
                + "\"sessionKey\":" + q(r.sessionKey) + ","
                + "\"deviceName\":" + q(r.deviceName) + ","
                + "\"macAddress\":" + q(r.macAddress != null ? r.macAddress : "-") + ","
                + "\"ipAddress\":" + q(r.ipAddress != null ? r.ipAddress : "-") + ","
                + "\"connectionState\":" + q(r.connectionState.name()) + ","
                + "\"registrationStatus\":" + q(r.registrationStatus) + ","
                + "\"authorizationStatus\":" + q(r.authorizationStatus) + ","
                + "\"registeredDeviceId\":" + q(r.registeredDeviceId != null ? r.registeredDeviceId : "") + ","
                + "\"employeeName\":" + q(r.employeeName) + ","
                + "\"trustScore\":" + num(r.trustScore) + ","
                + "\"riskPercentage\":" + num(r.riskPercentage) + ","
                + "\"dataSource\":" + q(r.dataSource) + ","
                + "\"authoritativeSource\":" + r.authoritativeSource + ","
                + "\"firstDetected\":" + q(r.firstDetected != null ? r.firstDetected.toString() : "Never") + ","
                + "\"lastDetected\":" + q(r.lastDetected != null ? r.lastDetected.toString() : "Never") + ","
                + "\"disconnectedAt\":" + q(r.disconnectedAt != null ? r.disconnectedAt.toString() : "-") + ","
                + "\"reconnectCount\":" + r.reconnectCount + ","
                + "\"unauthorizedAttempts\":" + r.unauthorizedAttempts + ","
                + "\"enforcementStatus\":" + q(r.enforcementStatus != null ? r.enforcementStatus : "NOT_APPLICABLE") + ","
                + "\"notes\":" + q(r.notes != null ? r.notes : "")
                + "}";
    }

    private static void handleBridgeHotspotSync(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        if (!requireBridgeAuth(ex)) return;

        try {
            String raw = readRawBody(ex);
            Map<String, String> flat = parseFlatJsonObjectLenient(raw);
            boolean authoritative = "true".equalsIgnoreCase(flat.get("authoritativeAvailable"));
            String sourceId = trimOrEmpty(flat.getOrDefault("sourceId", "UNAVAILABLE"));
            String sourceName = trimOrEmpty(flat.getOrDefault("sourceName", "Laptop Bridge Hotspot Relay"));
            String statusMsg = trimOrEmpty(flat.get("statusMessage"));
            String limitNotice = trimOrEmpty(flat.get("limitationNotice"));
            String discoveredAt = trimOrEmpty(flat.get("discoveredAt"));
            List<BridgeRelayState.BridgeHotspotClient> clients = extractBridgeHotspotClients(raw);

            BridgeRelayState.updateHotspotSnapshot(new BridgeRelayState.BridgeHotspotSnapshot(
                    System.currentTimeMillis(), authoritative, sourceId, sourceName,
                    statusMsg, limitNotice, discoveredAt, clients
            ));
            LiveConnectedDeviceManager.requestAsyncPoll();
            syncCloudBridgeEsp32IfOnline();
            sendJson(ex, 200, "{\"recorded\":true,\"clientCount\":" + clients.size() + "}");
        } catch (Exception e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    // =========================================================================
    // SERVER MONITOR, APPLICATION LOGS, AND ADMIN & STAFF MANAGEMENT HANDLERS
    // =========================================================================

    private static void handleServerMonitor(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            boolean cloud = AppConfig.isCloudMode();
            boolean bridgeOnline = BridgeRelayState.isBridgeOnline();
            BridgeRelayState.BridgeTelemetry bt = bridgeOnline ? BridgeRelayState.getLatestTelemetry() : null;
            DatabaseConnection.DatabaseHealth db = DatabaseConnection.testConnection();

            int totalLogs = db.connected ? ServerSecurityMonitor.getTotalLogCount() : 0;
            int unauthLogs = db.connected ? ServerSecurityMonitor.getUnauthorizedCount() : 0;
            List<Object[]> recent = db.connected ? ServerSecurityMonitor.getRecentLogs(100) : List.of();

            Runtime rt = Runtime.getRuntime();
            long usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
            long maxMb = rt.maxMemory() / (1024 * 1024);
            long uptimeSec = startedAt != null ? Math.max(0, Instant.now().getEpochSecond() - startedAt.getEpochSecond()) : 0;

            StringBuilder sb = new StringBuilder("{");
            sb.append("\"cloudMode\":").append(cloud).append(',')
                    .append("\"bridgeConnected\":").append(bridgeOnline).append(',')
                    .append("\"bridgeHost\":").append(q(bt != null ? bt.agentHost : "")).append(',')
                    .append("\"tcpServerRunning\":").append(cloud ? (bt != null && bt.tcpServerRunning) : WifinexusTcpServer.isRunning()).append(',')
                    .append("\"tcpPort\":").append(cloud && bt != null ? bt.tcpPort : WifinexusTcpServer.getPort()).append(',')
                    .append("\"esp32Connected\":").append(cloud ? (bt != null && bt.esp32Connected) : WifinexusTcpServer.isEsp32Connected()).append(',')
                    .append("\"webApiRunning\":").append(isRunning()).append(',')
                    .append("\"webApiPort\":").append(AppConfig.getWebApiPort()).append(',')
                    .append("\"uptimeSeconds\":").append(uptimeSec).append(',')
                    .append("\"jvmUsedMb\":").append(usedMb).append(',')
                    .append("\"jvmMaxMb\":").append(maxMb).append(',')
                    .append("\"dbPoolIdle\":").append(DatabaseConnection.getIdlePoolSize()).append(',')
                    .append("\"dbPoolMax\":").append(DatabaseConnection.getMaxPoolSize()).append(',')
                    .append("\"totalConnectionLogs\":").append(totalLogs).append(',')
                    .append("\"unauthorizedAttempts\":").append(unauthLogs).append(',')
                    .append("\"logs\":[");
            for (int i = 0; i < recent.size(); i++) {
                Object[] r = recent.get(i);
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"logId\":").append(r[0]).append(',')
                        .append("\"ipAddress\":").append(q(String.valueOf(r[1]))).append(',')
                        .append("\"status\":").append(q(String.valueOf(r[2]))).append(',')
                        .append("\"description\":").append(q(String.valueOf(r[3]))).append(',')
                        .append("\"eventTime\":").append(q(r[4] != null ? r[4].toString() : "-"))
                        .append("}");
            }
            sb.append("]}");
            sendJson(ex, 200, sb.toString());
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleAppLogs(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        List<AppLogger.LogEntry> all = AppLogger.getEntries();
        int count = Math.min(200, all.size());
        StringBuilder sb = new StringBuilder("{\"logs\":[");
        for (int i = 0; i < count; i++) {
            AppLogger.LogEntry e = all.get(all.size() - 1 - i);
            if (i > 0) sb.append(',');
            sb.append("{")
                    .append("\"timestamp\":").append(q(e.timestamp)).append(',')
                    .append("\"level\":").append(q(e.level)).append(',')
                    .append("\"component\":").append(q(e.component)).append(',')
                    .append("\"message\":").append(q(e.message))
                    .append("}");
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    private static void handleClearAppLogs(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        AppLogger.clear();
        AppLogger.security("LOGS", "Application log buffer cleared by web:" + actor);
        sendJson(ex, 200, "{\"cleared\":true}");
    }

    private static void handleEmployees(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        String method = ex.getRequestMethod();
        if ("GET".equalsIgnoreCase(method)) {
            try {
                List<String[]> rows = employeeDAO.getAllEmployees();
                StringBuilder sb = new StringBuilder("{\"employees\":[");
                for (int i = 0; i < rows.size(); i++) {
                    String[] r = rows.get(i);
                    if (i > 0) sb.append(',');
                    sb.append("{")
                            .append("\"employeeId\":").append(q(r[0])).append(',')
                            .append("\"name\":").append(q(r[1])).append(',')
                            .append("\"department\":").append(q(r[2])).append(',')
                            .append("\"email\":").append(q(r[3])).append(',')
                            .append("\"accessLevel\":").append(q(r[4]))
                            .append("}");
                }
                sb.append("]}");
                sendJson(ex, 200, sb.toString());
            } catch (Exception e) {
                sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
            }
            return;
        }

        if ("POST".equalsIgnoreCase(method)) {
            try {
                Map<String, String> body = parseJsonBody(ex);
                String id = trimOrEmpty(body.get("employeeId"));
                String name = trimOrEmpty(body.get("name"));
                String dept = trimOrEmpty(body.get("department"));
                String email = trimOrEmpty(body.get("email"));
                String level = trimOrEmpty(body.getOrDefault("accessLevel", "Standard"));

                validateEmployeeInput(id, name, dept, email, level);
                employeeDAO.addEmployee(id, name, dept, email, level);
                AppLogger.security("STAFF", "Employee added via web:" + actor + " -> " + id);
                sendJson(ex, 201, "{\"created\":true,\"employeeId\":" + q(id) + "}");
            } catch (IllegalArgumentException e) {
                sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
            } catch (Exception e) {
                sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
            }
            return;
        }

        sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
    }

    private static void handleUpdateEmployee(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String id = trimOrEmpty(body.get("employeeId"));
            String name = trimOrEmpty(body.get("name"));
            String dept = trimOrEmpty(body.get("department"));
            String email = trimOrEmpty(body.get("email"));
            String level = trimOrEmpty(body.getOrDefault("accessLevel", "Standard"));

            validateEmployeeInput(id, name, dept, email, level);
            employeeDAO.updateEmployee(id, name, dept, email, level);
            AppLogger.security("STAFF", "Employee updated via web:" + actor + " -> " + id);
            sendJson(ex, 200, "{\"updated\":true,\"employeeId\":" + q(id) + "}");
        } catch (IllegalArgumentException e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleDeleteEmployee(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String id = trimOrEmpty(body.get("employeeId"));
            if (!EMPLOYEE_ID_PATTERN.matcher(id).matches()) {
                sendJson(ex, 400, "{\"error\":\"Invalid employeeId.\"}");
                return;
            }
            employeeDAO.deleteEmployee(id);
            AppLogger.security("STAFF", "Employee deleted via web:" + actor + " -> " + id);
            sendJson(ex, 200, "{\"deleted\":true,\"employeeId\":" + q(id) + "}");
        } catch (Exception e) {
            sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleAdmins(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        String actor = requireAuthenticatedActor(ex);
        if (actor == null) return;

        String method = ex.getRequestMethod();
        if ("GET".equalsIgnoreCase(method)) {
            try {
                List<String[]> admins = AdminManager.getAllAdmins();
                StringBuilder sb = new StringBuilder("{\"admins\":[");
                for (int i = 0; i < admins.size(); i++) {
                    String[] r = admins.get(i);
                    if (i > 0) sb.append(',');
                    sb.append("{")
                            .append("\"adminId\":").append(q(r[0])).append(',')
                            .append("\"username\":").append(q(r[1])).append(',')
                            .append("\"createdAt\":").append(q(r[2]))
                            .append("}");
                }
                sb.append("]}");
                sendJson(ex, 200, sb.toString());
            } catch (Exception e) {
                sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
            }
            return;
        }

        if ("POST".equalsIgnoreCase(method)) {
            try {
                Map<String, String> body = parseJsonBody(ex);
                String username = trimOrEmpty(body.get("username"));
                String password = body.getOrDefault("password", "");
                if (username.length() < 3 || username.length() > 50) {
                    sendJson(ex, 400, "{\"error\":\"Username must be 3-50 characters.\"}");
                    return;
                }
                if (password.length() < 8 || password.length() > 128) {
                    sendJson(ex, 400, "{\"error\":\"Password must be at least 8 characters.\"}");
                    return;
                }
                boolean ok = AdminManager.registerAdditionalAdmin(username, password);
                if (!ok) {
                    sendJson(ex, 409, "{\"error\":\"Could not create administrator (username may already exist).\"}");
                    return;
                }
                AppLogger.security("WEB-AUTH", "Additional administrator '" + username + "' created by web:" + actor);
                sendJson(ex, 201, "{\"created\":true,\"username\":" + q(username) + "}");
            } catch (IllegalArgumentException e) {
                sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
            } catch (Exception e) {
                sendJson(ex, 500, "{\"error\":" + q(safeMsg(e)) + "}");
            }
            return;
        }

        sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
    }

    private static void validateEmployeeInput(String id, String name, String dept, String email, String level) {
        if (!EMPLOYEE_ID_PATTERN.matcher(id).matches()) {
            throw new IllegalArgumentException("Employee ID must be 1-20 characters (letters, digits, ., _, -).");
        }
        if (name.isEmpty() || name.length() > 100) {
            throw new IllegalArgumentException("Employee name is required (max 100 characters).");
        }
        if (dept.length() > 100) {
            throw new IllegalArgumentException("Department must be 100 characters or fewer.");
        }
        if (!email.isEmpty() && (email.length() > 150 || !EMAIL_PATTERN.matcher(email).matches())) {
            throw new IllegalArgumentException("Enter a valid email address.");
        }
        if (level.length() > 30) {
            throw new IllegalArgumentException("Access level must be 30 characters or fewer.");
        }
    }

    // =========================================================================
    // AUTHENTICATED LAPTOP BRIDGE AGENT HANDLERS
    // =========================================================================

    private static void handleBridgeSync(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        if (!requireBridgeAuth(ex)) return;

        try {
            String raw = readRawBody(ex);
            Map<String, String> flat = parseFlatJsonObjectLenient(raw);
            List<String> events = extractJsonStringArray(raw, "esp32Events");

            BridgeRelayState.BridgeTelemetry telemetry = new BridgeRelayState.BridgeTelemetry(
                    trimOrEmpty(flat.getOrDefault("agentHost", "ubuntu-laptop")),
                    System.currentTimeMillis(),
                    "true".equalsIgnoreCase(flat.get("tcpServerRunning")),
                    parseIntOrDefault(flat.get("tcpPort"), 5000),
                    "true".equalsIgnoreCase(flat.get("esp32Connected")),
                    trimOrEmpty(flat.get("esp32Ip")),
                    trimOrEmpty(flat.getOrDefault("lastHeartbeat", "Never")),
                    trimOrEmpty(flat.getOrDefault("lastCommand", "None")),
                    events,
                    trimOrEmpty(flat.getOrDefault("interfaceName", "-")),
                    trimOrEmpty(flat.getOrDefault("localIp", "-")),
                    trimOrEmpty(flat.getOrDefault("gatewayIp", "-")),
                    trimOrEmpty(flat.getOrDefault("scanSubnet", "-")),
                    trimOrEmpty(flat.getOrDefault("apMode", "MONITORING_ONLY")),
                    trimOrEmpty(flat.getOrDefault("apAdapter", "Laptop Hotspot")),
                    trimOrEmpty(flat.getOrDefault("apSummary", "")),
                    "true".equalsIgnoreCase(flat.get("apSupportsEnforcement"))
            );
            BridgeRelayState.updateTelemetry(telemetry);

            AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
            List<DeviceDAO.DeviceRecord> allDevices = List.of();
            try {
                allDevices = deviceDAO.getAllDeviceRecords();
            } catch (Exception ignored) {
            }
            List<BridgeRelayState.QueuedCommand> pending = BridgeRelayState.drainPendingCommands();

            StringBuilder sb = new StringBuilder("{");
            sb.append("\"synced\":true,\"globalSafe\":").append(gs.safe).append(",\"authorizedIps\":[");
            boolean firstIp = true;
            for (DeviceDAO.DeviceRecord d : allDevices) {
                if ("Authorized".equalsIgnoreCase(d.authorizationStatus) && d.ipAddress != null && !d.ipAddress.isBlank()) {
                    if (!firstIp) sb.append(',');
                    sb.append(q(d.ipAddress));
                    firstIp = false;
                }
            }
            sb.append("],\"pendingCommands\":[");
            for (int i = 0; i < pending.size(); i++) {
                BridgeRelayState.QueuedCommand c = pending.get(i);
                if (i > 0) sb.append(',');
                sb.append("{\"commandId\":").append(q(c.commandId))
                        .append(",\"type\":").append(q(c.type))
                        .append(",\"payload\":").append(q(c.payload))
                        .append("}");
            }
            sb.append("]}");
            sendJson(ex, 200, sb.toString());
        } catch (Exception e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleBridgeCommandResult(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        if (!requireBridgeAuth(ex)) return;

        try {
            Map<String, String> body = parseJsonBody(ex);
            String commandId = trimOrEmpty(body.get("commandId"));
            boolean ok = "true".equalsIgnoreCase(body.get("success"));
            String message = trimOrEmpty(body.get("message"));
            String detail = trimOrEmpty(body.get("detail"));
            BridgeRelayState.completeCommand(new BridgeRelayState.CommandOutcome(commandId, ok, message, detail));
            sendJson(ex, 200, "{\"recorded\":true}");
        } catch (Exception e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static void handleBridgeScanReport(HttpExchange ex) throws IOException {
        if (handleCorsAndPreflight(ex)) return;
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        if (!requireBridgeAuth(ex)) return;

        try {
            String raw = readRawBody(ex);
            Map<String, String> flat = parseFlatJsonObjectLenient(raw);
            String commandId = trimOrEmpty(flat.get("commandId"));
            boolean ok = "true".equalsIgnoreCase(flat.get("success"));
            String timestamp = trimOrEmpty(flat.get("timestamp"));
            String message = trimOrEmpty(flat.get("message"));
            String iface = trimOrEmpty(flat.getOrDefault("interfaceName", "-"));
            String localIp = trimOrEmpty(flat.getOrDefault("localIp", "-"));
            String gwIp = trimOrEmpty(flat.getOrDefault("gatewayIp", "-"));
            String subnet = trimOrEmpty(flat.getOrDefault("scanSubnet", "-"));

            List<BridgeRelayState.BridgeScanHost> hosts = extractBridgeScanHosts(raw);
            BridgeRelayState.updateScanSnapshot(new BridgeRelayState.BridgeScanSnapshot(
                    timestamp, message, iface, localIp, gwIp, subnet, hosts
            ));

            // Flag newly seen unregistered/unauthorized non-gateway, non-laptop hosts in Cloud MySQL security_alerts
            boolean anyNewBridgeAlert = false;
            java.util.Set<String> seenBridgeIps = java.util.concurrent.ConcurrentHashMap.newKeySet();
            for (BridgeRelayState.BridgeScanHost h : hosts) {
                if (h.ipAddress != null && !h.ipAddress.isBlank()) {
                    seenBridgeIps.add(h.ipAddress.trim());
                }
            }
            NetworkDeviceScanner.reconcileSeenIps(seenBridgeIps);
            for (BridgeRelayState.BridgeScanHost h : hosts) {
                if (h.ipAddress == null || h.ipAddress.isBlank()
                        || h.ipAddress.equals(localIp) || h.ipAddress.equals(gwIp)) {
                    continue;
                }
                String cleanIp = h.ipAddress.trim();
                DeviceDAO.DeviceRecord rec = null;
                try {
                    rec = deviceDAO.findByIp(cleanIp);
                } catch (Exception ignored) {
                }
                if (rec == null && !NetworkDeviceScanner.isIpAcknowledged(cleanIp)) {
                    boolean created = SecurityAlertManager.generateAlertIfNotDuplicate(
                            cleanIp,
                            "UNAUTHORIZED DEVICE",
                            "Unregistered device (" + cleanIp + ") detected on " + subnet + " via Laptop Bridge Nmap scan"
                    );
                    if (created) {
                        NetworkDeviceScanner.acknowledgeResolvedIp(cleanIp);
                        anyNewBridgeAlert = true;
                    }
                }
            }
            if (anyNewBridgeAlert) {
                syncCloudBridgeEsp32IfOnline();
            }

            BridgeRelayState.completeCommand(new BridgeRelayState.CommandOutcome(commandId, ok, message, subnet));
            sendJson(ex, 200, "{\"recorded\":true,\"hostCount\":" + hosts.size() + "}");
        } catch (Exception e) {
            sendJson(ex, 400, "{\"error\":" + q(safeMsg(e)) + "}");
        }
    }

    private static String formatCloudBridgeNetworkJson() {
        boolean bridgeOnline = BridgeRelayState.isBridgeOnline();
        BridgeRelayState.BridgeTelemetry bt = bridgeOnline ? BridgeRelayState.getLatestTelemetry() : null;
        BridgeRelayState.BridgeScanSnapshot snap = BridgeRelayState.getLatestScanSnapshot();

        String iface = snap != null ? snap.interfaceName : (bt != null ? bt.interfaceName : "-");
        String localIp = snap != null ? snap.localIp : (bt != null ? bt.localIp : "-");
        String gwIp = snap != null ? snap.gatewayIp : (bt != null ? bt.gatewayIp : "-");
        String subnet = snap != null ? snap.scanSubnet : (bt != null ? bt.scanSubnet : "-");
        String msg = snap != null
                ? snap.message
                : (bridgeOnline
                        ? "Laptop Bridge Agent (" + bt.agentHost + ") connected. Click Run Live Network Scan to execute Ubuntu Nmap discovery."
                        : "Laptop Bridge Agent is DISCONNECTED. Cloud servers cannot scan your private hotspot LAN directly; start ./start-laptop-bridge.sh on your Ubuntu laptop.");

        StringBuilder sb = new StringBuilder("{");
        sb.append("\"cloudMode\":true,")
                .append("\"bridgeConnected\":").append(bridgeOnline).append(',')
                .append("\"bridgeHost\":").append(q(bt != null ? bt.agentHost : "")).append(',')
                .append("\"autoScanRunning\":").append(bridgeOnline && AppConfig.isAutoScanEnabled()).append(',')
                .append("\"autoScanIntervalSeconds\":").append(AppConfig.getAutoScanIntervalSeconds()).append(',')
                .append("\"scanInProgress\":false,")
                .append("\"interfaceName\":").append(q(iface)).append(',')
                .append("\"localIp\":").append(q(localIp)).append(',')
                .append("\"gatewayIp\":").append(q(gwIp)).append(',')
                .append("\"scanSubnet\":").append(q(subnet)).append(',')
                .append("\"lastMessage\":").append(q(msg)).append(',')
                .append("\"lastTimestamp\":").append(q(snap != null ? snap.timestamp : "-")).append(',')
                .append("\"detected\":[");
        if (snap != null) {
            for (int i = 0; i < snap.hosts.size(); i++) {
                BridgeRelayState.BridgeScanHost h = snap.hosts.get(i);
                DeviceDAO.DeviceRecord rec = null;
                try {
                    rec = deviceDAO.findByIp(h.ipAddress);
                } catch (Exception ignored) {
                }
                boolean reg = rec != null;
                String regName = reg ? rec.deviceName : "-";
                String authStr;
                if (h.ipAddress.equals(gwIp)) {
                    authStr = "Gateway (Hotspot)";
                } else if (reg) {
                    authStr = DeviceDAO.toDisplayAuthorization(rec.authorizationStatus);
                } else {
                    authStr = "Unregistered (Alert)";
                }
                if (i > 0) sb.append(',');
                sb.append("{")
                        .append("\"ipAddress\":").append(q(h.ipAddress)).append(',')
                        .append("\"hostname\":").append(q(h.hostname)).append(',')
                        .append("\"macAddress\":").append(q(h.macAddress)).append(',')
                        .append("\"registered\":").append(reg).append(',')
                        .append("\"registeredName\":").append(q(regName)).append(',')
                        .append("\"authorizationStatus\":").append(q(authStr))
                        .append("}");
            }
        }
        sb.append("]}");
        return sb.toString();
    }

    // =========================================================================
    // VALIDATION & JSON FORMATTING HELPERS
    // =========================================================================

    private static void validateDeviceInput(String deviceId, String deviceName, String ipAddress,
                                            String macAddress, String deviceType, String authStatus) {
        if (!DEVICE_ID_PATTERN.matcher(deviceId).matches()) {
            throw new IllegalArgumentException("Device ID must be 1-20 characters (letters, digits, ., _, -).");
        }
        if (deviceName.isEmpty() || deviceName.length() > 100) {
            throw new IllegalArgumentException("Device Name must be between 1 and 100 characters.");
        }
        if (!DeviceValidator.isValidIpv4(ipAddress)) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + ipAddress);
        }
        if (!macAddress.isEmpty() && !DeviceValidator.isValidMacAddress(macAddress)) {
            throw new IllegalArgumentException("Invalid MAC address (expected AA:BB:CC:DD:EE:FF): " + macAddress);
        }
        if (!ALLOWED_DEVICE_TYPES.contains(deviceType)) {
            throw new IllegalArgumentException("Invalid deviceType: " + deviceType);
        }
        String upperAuth = authStatus.toUpperCase(Locale.ROOT);
        if (!Set.of("AUTHORIZED", "UNAUTHORIZED", "SUSPENDED", "BLOCKED", "UNVERIFIED").contains(upperAuth)) {
            throw new IllegalArgumentException("authorizationStatus must be AUTHORIZED, UNAUTHORIZED, SUSPENDED, BLOCKED, or UNVERIFIED.");
        }
    }

    private static String normalizeApiAuthStatus(String raw) {
        if (raw == null) return "Authorized";
        String u = raw.trim().toUpperCase(Locale.ROOT);
        return switch (u) {
            case "UNAUTHORIZED" -> "Unauthorized";
            case "SUSPENDED" -> "Suspended";
            case "BLOCKED" -> "Blocked";
            case "UNVERIFIED" -> "Unverified";
            default -> "Authorized";
        };
    }

    private static NetworkSecurityHistory.TimePeriod parseTimePeriod(String raw) {
        if (raw == null || raw.isBlank()) return NetworkSecurityHistory.TimePeriod.HOURLY;
        try {
            return NetworkSecurityHistory.TimePeriod.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return NetworkSecurityHistory.TimePeriod.HOURLY;
        }
    }

    private static String extractQueryParam(HttpExchange ex, String key) {
        String raw = ex.getRequestURI().getRawQuery();
        if (raw == null || raw.isBlank()) return null;
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(key)) {
                return pair.substring(eq + 1);
            }
        }
        return null;
    }

    private static double parseDoubleInRange(String raw, String field) {
        try {
            double v = Double.parseDouble(trimOrEmpty(raw));
            if (Double.isNaN(v) || Double.isInfinite(v) || v < 0.0 || v > 100.0) {
                throw new IllegalArgumentException(field + " must be between 0 and 100.");
            }
            return v;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid number for " + field);
        }
    }

    private static String num(double v) {
        if (Double.isNaN(v) || Double.isInfinite(v)) return "-1";
        return String.format(Locale.ROOT, "%.2f", v);
    }

    private static String formatDeviceRecordJson(DeviceDAO.DeviceRecord r) {
        return "{"
                + "\"deviceId\":" + q(r.deviceId) + ","
                + "\"deviceName\":" + q(r.deviceName) + ","
                + "\"macAddress\":" + q(r.macAddress != null ? r.macAddress : "") + ","
                + "\"ipAddress\":" + q(r.ipAddress) + ","
                + "\"deviceType\":" + q(r.deviceType) + ","
                + "\"authorizationStatus\":" + q(DeviceDAO.toDisplayAuthorization(r.authorizationStatus)) + ","
                + "\"enforcementMode\":" + q(r.enforcementMode) + ","
                + "\"enforcementStatus\":" + q(r.enforcementStatus) + ","
                + "\"connectionStatus\":" + q(r.connectionStatus) + ","
                + "\"lastSeen\":" + q(r.lastSeen != null ? r.lastSeen.toString() : "Never") + ","
                + "\"enforcementResponse\":" + q(r.enforcementResponse != null ? r.enforcementResponse : "") + ","
                + "\"enforcementError\":" + q(r.enforcementError != null ? r.enforcementError : "")
                + "}";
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
        sb.append("\"cloudMode\":false,")
                .append("\"autoScanRunning\":").append(NetworkDeviceScanner.isAutoScanRunning()).append(',')
                .append("\"autoScanIntervalSeconds\":").append(AppConfig.getAutoScanIntervalSeconds()).append(',')
                .append("\"scanInProgress\":").append(NetworkDeviceScanner.isScanInProgress()).append(',')
                .append("\"interfaceName\":").append(q(ctx != null ? ctx.interfaceName : "-")).append(',')
                .append("\"localIp\":").append(q(ctx != null ? ctx.localIp : "-")).append(',')
                .append("\"gatewayIp\":").append(q(ctx != null ? ctx.gatewayIp : "-")).append(',')
                .append("\"scanSubnet\":").append(q(ctx != null ? ctx.effectiveScanSubnet : "-")).append(',')
                .append("\"lastMessage\":").append(q(last != null ? last.message : "No live Nmap scan executed yet since startup.")).append(',')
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

    /**
     * Reads UTF-8 request body up to MAX_BODY_BYTES and parses a flat JSON object safely.
     */
    private static Map<String, String> parseJsonBody(HttpExchange ex) throws IOException {
        byte[] buf = new byte[4096];
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int total = 0;
        try (InputStream in = ex.getRequestBody()) {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > MAX_BODY_BYTES) {
                    throw new IllegalArgumentException("Request body exceeds 32 KB limit.");
                }
                out.write(buf, 0, n);
            }
        }
        String raw = out.toString(StandardCharsets.UTF_8).trim();
        if (raw.isEmpty()) {
            return new HashMap<>();
        }
        return parseFlatJsonObject(raw);
    }

    private static Map<String, String> parseFlatJsonObject(String json) {
        Map<String, String> map = new HashMap<>();
        int i = 0;
        int len = json.length();
        while (i < len && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= len || json.charAt(i) != '{') {
            throw new IllegalArgumentException("Request body must be a JSON object.");
        }
        i++;
        while (i < len) {
            while (i < len && Character.isWhitespace(json.charAt(i))) i++;
            if (i < len && json.charAt(i) == '}') {
                break;
            }
            if (i >= len || json.charAt(i) != '"') {
                throw new IllegalArgumentException("Malformed JSON key.");
            }
            int[] next = new int[1];
            String key = readJsonString(json, i, next);
            i = next[0];
            while (i < len && Character.isWhitespace(json.charAt(i))) i++;
            if (i >= len || json.charAt(i) != ':') {
                throw new IllegalArgumentException("Expected ':' after JSON key.");
            }
            i++;
            while (i < len && Character.isWhitespace(json.charAt(i))) i++;
            if (i >= len) {
                throw new IllegalArgumentException("Unexpected end of JSON.");
            }
            char c = json.charAt(i);
            String val;
            if (c == '"') {
                val = readJsonString(json, i, next);
                i = next[0];
            } else {
                int start = i;
                while (i < len && json.charAt(i) != ',' && json.charAt(i) != '}') {
                    i++;
                }
                val = json.substring(start, i).trim();
                if ("null".equals(val)) {
                    val = "";
                }
            }
            map.put(key, val);
            while (i < len && Character.isWhitespace(json.charAt(i))) i++;
            if (i < len && json.charAt(i) == ',') {
                i++;
            } else if (i < len && json.charAt(i) == '}') {
                break;
            }
        }
        return map;
    }

    private static String readJsonString(String s, int startQuote, int[] nextPos) {
        StringBuilder sb = new StringBuilder();
        int i = startQuote + 1;
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i++);
            if (c == '"') {
                nextPos[0] = i;
                return sb.toString();
            }
            if (c == '\\' && i < len) {
                char esc = s.charAt(i++);
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'u' -> {
                        if (i + 4 <= len) {
                            int code = Integer.parseInt(s.substring(i, i + 4), 16);
                            sb.append((char) code);
                            i += 4;
                        }
                    }
                    default -> sb.append(esc);
                }
            } else {
                sb.append(c);
            }
        }
        throw new IllegalArgumentException("Unterminated JSON string.");
    }

    private static String readRawBody(HttpExchange ex) throws IOException {
        byte[] buf = new byte[4096];
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int total = 0;
        try (InputStream in = ex.getRequestBody()) {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > MAX_BODY_BYTES * 2) {
                    throw new IllegalArgumentException("Request body exceeds size limit.");
                }
                out.write(buf, 0, n);
            }
        }
        return out.toString(StandardCharsets.UTF_8).trim();
    }

    private static Map<String, String> parseFlatJsonObjectLenient(String json) {
        Map<String, String> map = new HashMap<>();
        int i = 0;
        int len = json.length();
        while (i < len && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= len || json.charAt(i) != '{') {
            return map;
        }
        i++;
        while (i < len) {
            while (i < len && Character.isWhitespace(json.charAt(i))) i++;
            if (i < len && json.charAt(i) == '}') break;
            if (i >= len || json.charAt(i) != '"') break;
            int[] next = new int[1];
            String key = readJsonString(json, i, next);
            i = next[0];
            while (i < len && Character.isWhitespace(json.charAt(i))) i++;
            if (i >= len || json.charAt(i) != ':') break;
            i++;
            while (i < len && Character.isWhitespace(json.charAt(i))) i++;
            if (i >= len) break;
            char c = json.charAt(i);
            if (c == '"') {
                String val = readJsonString(json, i, next);
                i = next[0];
                map.put(key, val);
            } else if (c == '[' || c == '{') {
                char open = c;
                char close = (c == '[') ? ']' : '}';
                int depth = 1;
                i++;
                boolean inStr = false;
                while (i < len && depth > 0) {
                    char ch = json.charAt(i++);
                    if (ch == '"' && (i < 2 || json.charAt(i - 2) != '\\')) {
                        inStr = !inStr;
                    } else if (!inStr) {
                        if (ch == open) depth++;
                        else if (ch == close) depth--;
                    }
                }
            } else {
                int start = i;
                while (i < len && json.charAt(i) != ',' && json.charAt(i) != '}') i++;
                String val = json.substring(start, i).trim();
                map.put(key, "null".equals(val) ? "" : val);
            }
            while (i < len && Character.isWhitespace(json.charAt(i))) i++;
            if (i < len && json.charAt(i) == ',') i++;
            else if (i < len && json.charAt(i) == '}') break;
        }
        return map;
    }

    private static String extractJsonArrayBody(String json, String fieldName) {
        String keyToken = "\"" + fieldName + "\"";
        int idx = json.indexOf(keyToken);
        if (idx < 0) return null;
        int colon = json.indexOf(':', idx + keyToken.length());
        if (colon < 0) return null;
        int open = json.indexOf('[', colon + 1);
        if (open < 0) return null;
        int depth = 1;
        boolean inStr = false;
        int i = open + 1;
        while (i < json.length() && depth > 0) {
            char c = json.charAt(i);
            if (inStr) {
                if (c == '\\') {
                    i += 2;
                    continue;
                }
                if (c == '"') {
                    inStr = false;
                }
            } else {
                if (c == '"') {
                    inStr = true;
                } else if (c == '[') {
                    depth++;
                } else if (c == ']') {
                    depth--;
                    if (depth == 0) {
                        return json.substring(open + 1, i);
                    }
                }
            }
            i++;
        }
        return null;
    }

    private static List<String> extractJsonStringArray(String json, String fieldName) {
        List<String> list = new java.util.ArrayList<>();
        String body = extractJsonArrayBody(json, fieldName);
        if (body == null) return list;
        int i = 0;
        int[] next = new int[1];
        while (i < body.length()) {
            int qIdx = body.indexOf('"', i);
            if (qIdx < 0) break;
            list.add(readJsonString(body, qIdx, next));
            i = next[0];
        }
        return list;
    }

    private static List<BridgeRelayState.BridgeScanHost> extractBridgeScanHosts(String json) {
        List<BridgeRelayState.BridgeScanHost> hosts = new java.util.ArrayList<>();
        String body = extractJsonArrayBody(json, "hosts");
        if (body == null) return hosts;
        int i = 0;
        while (i < body.length()) {
            int start = body.indexOf('{', i);
            if (start < 0) break;
            int depth = 1;
            boolean inStr = false;
            int j = start + 1;
            while (j < body.length() && depth > 0) {
                char c = body.charAt(j);
                if (inStr) {
                    if (c == '\\') {
                        j += 2;
                        continue;
                    }
                    if (c == '"') inStr = false;
                } else {
                    if (c == '"') inStr = true;
                    else if (c == '{') depth++;
                    else if (c == '}') depth--;
                }
                j++;
            }
            if (depth == 0) {
                Map<String, String> item = parseFlatJsonObjectLenient(body.substring(start, j));
                String ip = trimOrEmpty(item.get("ipAddress"));
                if (!ip.isEmpty() && DeviceValidator.isValidIpv4(ip)) {
                    hosts.add(new BridgeRelayState.BridgeScanHost(
                            ip,
                            trimOrEmpty(item.getOrDefault("hostname", "-")),
                            trimOrEmpty(item.getOrDefault("macAddress", "-"))
                    ));
                }
                i = j;
            } else {
                break;
            }
        }
        return hosts;
    }

    private static List<BridgeRelayState.BridgeHotspotClient> extractBridgeHotspotClients(String json) {
        List<BridgeRelayState.BridgeHotspotClient> clients = new java.util.ArrayList<>();
        String body = extractJsonArrayBody(json, "clients");
        if (body == null) return clients;
        int i = 0;
        while (i < body.length()) {
            int start = body.indexOf('{', i);
            if (start < 0) break;
            int depth = 1;
            boolean inStr = false;
            int j = start + 1;
            while (j < body.length() && depth > 0) {
                char c = body.charAt(j);
                if (inStr) {
                    if (c == '\\') {
                        j += 2;
                        continue;
                    }
                    if (c == '"') inStr = false;
                } else {
                    if (c == '"') inStr = true;
                    else if (c == '{') depth++;
                    else if (c == '}') depth--;
                }
                j++;
            }
            if (depth == 0) {
                Map<String, String> item = parseFlatJsonObjectLenient(body.substring(start, j));
                clients.add(new BridgeRelayState.BridgeHotspotClient(
                        trimOrEmpty(item.getOrDefault("deviceName", "Unknown")),
                        trimOrEmpty(item.get("macAddress")),
                        trimOrEmpty(item.get("ipAddress")),
                        "true".equalsIgnoreCase(item.get("authoritativeSource")),
                        "true".equalsIgnoreCase(item.get("identityVerified")),
                        trimOrEmpty(item.getOrDefault("sourceName", "Laptop Bridge")),
                        trimOrEmpty(item.getOrDefault("rawStatus", "CONNECTED"))
                ));
                i = j;
            } else {
                break;
            }
        }
        return clients;
    }

    private static int parseIntOrDefault(String s, int fallback) {
        try {
            return Integer.parseInt(trimOrEmpty(s));
        } catch (Exception e) {
            return fallback;
        }
    }

    private static String trimOrEmpty(String s) {
        return s == null ? "" : s.trim();
    }

    private static String safeMsg(Exception e) {
        return (e.getMessage() != null && !e.getMessage().isBlank()) ? e.getMessage() : e.getClass().getSimpleName();
    }

    private static String q(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder(s.length() + 4);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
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
