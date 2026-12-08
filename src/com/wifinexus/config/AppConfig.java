package com.wifinexus.config;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

/**
 * Centralized configuration loader for WIFINEXUS.
 * Priority (highest to lowest):
 *   1. Environment variables (WIFINEXUS_DB_URL, WIFINEXUS_DB_USER, WIFINEXUS_DB_PASSWORD, etc.)
 *   2. External config.properties (current working dir, JAR directory, or ~/.wifinexus/config.properties)
 *   3. Bundled default-config.properties (non-sensitive defaults only)
 */
public final class AppConfig {

    private static final Properties properties = new Properties();
    private static volatile Path loadedConfigPath = null;
    private static volatile boolean initialized = false;

    private AppConfig() {
    }

    public static synchronized void load() {
        if (initialized) {
            return;
        }
        reload();
    }

    public static synchronized void reload() {
        properties.clear();
        loadedConfigPath = null;

        // 1. Load bundled non-sensitive defaults
        try (InputStream in = AppConfig.class.getResourceAsStream("/default-config.properties")) {
            if (in != null) {
                properties.load(in);
            }
        } catch (IOException e) {
            System.err.println("Could not load bundled default-config.properties: " + e.getMessage());
        }

        // 2. Locate and load external config.properties
        Path externalPath = findExternalConfigFile();
        if (externalPath != null && Files.isRegularFile(externalPath)) {
            try (InputStream in = Files.newInputStream(externalPath)) {
                properties.load(in);
                loadedConfigPath = externalPath.toAbsolutePath().normalize();
            } catch (IOException e) {
                System.err.println("Could not read config file " + externalPath + ": " + e.getMessage());
            }
        }

        initialized = true;
    }

    private static Path findExternalConfigFile() {
        String customPath = System.getProperty("wifinexus.config");
        if (customPath != null && !customPath.isBlank()) {
            Path p = Paths.get(customPath);
            if (Files.isRegularFile(p)) {
                return p;
            }
        }

        String envPath = System.getenv("WIFINEXUS_CONFIG");
        if (envPath != null && !envPath.isBlank()) {
            Path p = Paths.get(envPath);
            if (Files.isRegularFile(p)) {
                return p;
            }
        }

        // Next to running JAR or project root (parent of bin/) — independent of current working directory
        Path codeDir = resolveProjectBaseDir();
        if (codeDir != null) {
            Path direct = codeDir.resolve("config.properties");
            if (Files.isRegularFile(direct)) {
                return direct;
            }
        }

        // Current working directory fallback
        Path cwdConfig = Paths.get("config.properties");
        if (Files.isRegularFile(cwdConfig)) {
            return cwdConfig;
        }

        // User home fallback
        Path homeConfig = Paths.get(System.getProperty("user.home"), ".wifinexus", "config.properties");
        if (Files.isRegularFile(homeConfig)) {
            return homeConfig;
        }

        return null;
    }

    /**
     * Resolves the authoritative WIFINEXUS directory from the running JAR or Eclipse bin/ folder
     * so configuration loading never depends on the current working directory.
     */
    public static Path resolveProjectBaseDir() {
        try {
            Path codeLocation = Paths.get(
                    AppConfig.class.getProtectionDomain().getCodeSource().getLocation().toURI()
            );
            Path baseDir = Files.isRegularFile(codeLocation) ? codeLocation.getParent() : codeLocation;
            if (baseDir != null) {
                if (Files.isRegularFile(baseDir.resolve("config.properties"))) {
                    return baseDir.toAbsolutePath().normalize();
                }
                Path parent = baseDir.getParent();
                if (parent != null && (Files.isRegularFile(parent.resolve("config.properties"))
                        || "bin".equals(baseDir.getFileName() != null ? baseDir.getFileName().toString() : ""))) {
                    return parent.toAbsolutePath().normalize();
                }
                return baseDir.toAbsolutePath().normalize();
            }
        } catch (Exception ignored) {
            // Fall back cleanly
        }
        return null;
    }

    public static String get(String key, String envVar, String defaultValue) {
        load();
        if (envVar != null && !envVar.isBlank()) {
            String envVal = System.getenv(envVar);
            if (envVal != null && !envVal.isBlank()) {
                return envVal.trim();
            }
        }
        String propVal = properties.getProperty(key);
        if (propVal != null && !propVal.isBlank()) {
            return propVal.trim();
        }
        return defaultValue;
    }

    public static int getInt(String key, String envVar, int defaultValue) {
        String value = get(key, envVar, String.valueOf(defaultValue));
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    public static boolean getBoolean(String key, String envVar, boolean defaultValue) {
        String value = get(key, envVar, String.valueOf(defaultValue));
        return Boolean.parseBoolean(value);
    }

    public static String getDbHost() {
        String envHost = System.getenv("DB_HOST");
        if (envHost != null && !envHost.isBlank()) {
            return envHost.trim();
        }
        return get("db.host", "WIFINEXUS_DB_HOST", "localhost");
    }

    public static boolean isLocalDockerMode() {
        return getBoolean("docker.local.mode", "WIFINEXUS_DOCKER_LOCAL", false);
    }

    public static String getDbUrl() {
        String explicit = get("db.url", "WIFINEXUS_DB_URL", "");
        if (!explicit.isBlank()) {
            return explicit;
        }
        // Standard local Docker Compose MySQL environment variables: DB_HOST, DB_PORT, DB_NAME
        String dbHost = System.getenv("DB_HOST");
        if (dbHost != null && !dbHost.isBlank()) {
            String dbPort = System.getenv("DB_PORT");
            String port = (dbPort != null && !dbPort.isBlank()) ? dbPort.trim() : "3306";
            String dbNameEnv = System.getenv("DB_NAME");
            String dbName = (dbNameEnv != null && !dbNameEnv.isBlank()) ? dbNameEnv.trim() : "wifinexus";
            return "jdbc:mysql://" + dbHost.trim() + ":" + port + "/" + dbName
                    + "?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&autoReconnect=true&connectTimeout=10000&socketTimeout=30000";
        }
        return "jdbc:mysql://localhost:3306/wifinexus?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&autoReconnect=true&connectTimeout=5000&socketTimeout=15000";
    }

    public static String getDbUser() {
        String dbUserEnv = System.getenv("DB_USERNAME");
        if (dbUserEnv != null && !dbUserEnv.isBlank()) {
            return dbUserEnv.trim();
        }
        String explicit = get("db.user", "WIFINEXUS_DB_USER", "");
        if (!explicit.isBlank()) {
            return explicit;
        }
        return "wifinexus_user";
    }

    public static String getDbPassword() {
        load();
        String dbPassEnv = System.getenv("DB_PASSWORD");
        if (dbPassEnv != null && !dbPassEnv.isEmpty()) {
            return dbPassEnv;
        }
        String envVal = System.getenv("WIFINEXUS_DB_PASSWORD");
        if (envVal != null && !envVal.isEmpty()) {
            return envVal;
        }
        String propVal = properties.getProperty("db.password");
        return propVal != null ? propVal : "";
    }

    public static int getTcpPort() {
        return getInt("tcp.port", "WIFINEXUS_TCP_PORT", 5000);
    }

    public static int getHeartbeatTimeoutMs() {
        return getInt("tcp.heartbeat.timeout.ms", "WIFINEXUS_HEARTBEAT_TIMEOUT_MS", 15000);
    }

    public static String getScanSubnet() {
        return get("network.scan.subnet", "WIFINEXUS_SCAN_SUBNET", "auto");
    }

    public static String getGatewayIp() {
        return get("network.gateway.ip", "WIFINEXUS_GATEWAY_IP", "auto");
    }

    public static String getNmapPath() {
        return get("network.nmap.path", "WIFINEXUS_NMAP_PATH", "/usr/bin/nmap");
    }

    public static int getScanTimeoutSeconds() {
        return getInt("network.scan.timeout.seconds", "WIFINEXUS_SCAN_TIMEOUT_SECONDS", 45);
    }

    public static boolean isAutoScanEnabled() {
        return getBoolean("network.auto.scan.enabled", "WIFINEXUS_AUTO_SCAN_ENABLED", true);
    }

    public static int getAutoScanIntervalSeconds() {
        return Math.max(10, getInt("network.auto.scan.interval.seconds", "WIFINEXUS_AUTO_SCAN_INTERVAL", 30));
    }

    // Access Point Enforcement Settings
    public static String getApMode() {
        return get("ap.mode", "WIFINEXUS_AP_MODE", "auto");
    }

    public static String getApName() {
        return get("ap.name", "WIFINEXUS_AP_NAME", "Samsung Galaxy A16 5G Mobile Hotspot");
    }

    public static String getApSsid() {
        return get("ap.ssid", "WIFINEXUS_AP_SSID", "UV");
    }

    public static String getRouterTransport() {
        return get("ap.router.transport", "WIFINEXUS_AP_ROUTER_TRANSPORT", "ubus_http");
    }

    public static String getRouterHost() {
        return get("ap.router.host", "WIFINEXUS_AP_ROUTER_HOST", "");
    }

    public static int getRouterPort() {
        return getInt("ap.router.port", "WIFINEXUS_AP_ROUTER_PORT", 80);
    }

    public static String getRouterUrl() {
        return get("ap.router.url", "WIFINEXUS_AP_ROUTER_URL", "");
    }

    public static String getRouterUsername() {
        return get("ap.router.username", "WIFINEXUS_AP_ROUTER_USER", "root");
    }

    public static String getRouterPassword() {
        return getSecret("ap.router.password", "WIFINEXUS_AP_PASSWORD");
    }

    public static String getRouterSshKeyPath() {
        return get("ap.router.ssh.key", "WIFINEXUS_AP_SSH_KEY", "");
    }

    public static String getRouterWirelessIface() {
        return get("ap.router.wireless.iface", "WIFINEXUS_AP_WIFI_IFACE", "wlan0");
    }

    public static String getRouterUciSection() {
        return get("ap.router.uci.section", "WIFINEXUS_AP_UCI_SECTION", "default_radio0");
    }

    public static int getRouterTimeoutSeconds() {
        return Math.max(2, getInt("ap.router.timeout.seconds", "WIFINEXUS_AP_TIMEOUT_SECONDS", 8));
    }

    public static String getRadiusDbUrl() {
        return get("ap.radius.db.url", "WIFINEXUS_RADIUS_DB_URL", "");
    }

    public static String getRadiusDbUser() {
        return get("ap.radius.db.user", "WIFINEXUS_RADIUS_DB_USER", "");
    }

    public static String getRadiusDbPassword() {
        return getSecret("ap.radius.db.password", "WIFINEXUS_RADIUS_DB_PASSWORD");
    }

    public static String getRadiusNasIp() {
        return get("ap.radius.nas.ip", "WIFINEXUS_RADIUS_NAS_IP", "");
    }

    public static int getRadiusCoaPort() {
        return getInt("ap.radius.coa.port", "WIFINEXUS_RADIUS_COA_PORT", 3799);
    }

    public static String getRadiusCoaSecret() {
        return getSecret("ap.radius.coa.secret", "WIFINEXUS_RADIUS_COA_SECRET");
    }

    public static String getRadclientPath() {
        return get("ap.radius.radclient.path", "WIFINEXUS_RADCLIENT_PATH", "/usr/bin/radclient");
    }

    // Android Hotspot Controller Companion APK settings
    public static String getAndroidHost() {
        return get("ap.android.host", "WIFINEXUS_ANDROID_HOST", "auto");
    }

    public static int getAndroidPort() {
        return getInt("ap.android.port", "WIFINEXUS_ANDROID_PORT", 8765);
    }

    public static String getAndroidToken() {
        return getSecret("ap.android.token", "WIFINEXUS_ANDROID_TOKEN");
    }

    public static int getAndroidTimeoutSeconds() {
        return Math.max(2, getInt("ap.android.timeout.seconds", "WIFINEXUS_ANDROID_TIMEOUT", 8));
    }

    // Web Dashboard REST API settings
    public static boolean isWebApiEnabled() {
        return getBoolean("web.api.enabled", "WIFINEXUS_WEB_API_ENABLED", true);
    }

    public static String getWebApiHost() {
        String envHost = System.getenv("WIFINEXUS_WEB_API_HOST");
        if (envHost != null && !envHost.isBlank()) {
            return envHost.trim();
        }
        if (isCloudMode()) {
            return "0.0.0.0";
        }
        return get("web.api.host", null, "127.0.0.1");
    }

    public static int getWebApiPort() {
        String explicit = System.getenv("WIFINEXUS_WEB_API_PORT");
        if (explicit != null && !explicit.isBlank()) {
            try {
                return Integer.parseInt(explicit.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        // Standard PaaS PORT env var (Render, Railway, Fly.io, Cloud Run)
        String paasPort = System.getenv("PORT");
        if (paasPort != null && !paasPort.isBlank()) {
            try {
                return Integer.parseInt(paasPort.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return getInt("web.api.port", null, 8085);
    }

    public static String getWebApiToken() {
        return getSecret("web.api.token", "WIFINEXUS_WEB_API_TOKEN");
    }

    public static String getWebApiAllowedOrigins() {
        return get(
                "web.api.allowed.origins",
                "WIFINEXUS_WEB_API_ALLOWED_ORIGINS",
                "https://udhaya6639tech.github.io,http://127.0.0.1,http://localhost"
        );
    }

    public static int getWebApiSessionTtlMinutes() {
        return Math.max(15, getInt("web.api.session.ttl.minutes", "WIFINEXUS_WEB_API_SESSION_TTL", 480));
    }

    // Cloud & Laptop-Side Bridge Agent settings
    public static boolean isCloudMode() {
        return getBoolean("cloud.mode", "WIFINEXUS_CLOUD_MODE", false);
    }

    public static String getBridgeToken() {
        return getSecret("bridge.token", "WIFINEXUS_BRIDGE_TOKEN");
    }

    public static String getBridgeCloudUrl() {
        return get("bridge.cloud.url", "WIFINEXUS_CLOUD_URL", "");
    }

    public static int getBridgePollIntervalMs() {
        return Math.max(1500, getInt("bridge.poll.interval.ms", "WIFINEXUS_BRIDGE_POLL_MS", 2500));
    }

    public static String getBootstrapAdminUser() {
        return get("admin.bootstrap.user", "WIFINEXUS_BOOTSTRAP_ADMIN_USER", "");
    }

    public static String getBootstrapAdminPassword() {
        return getSecret("admin.bootstrap.password", "WIFINEXUS_BOOTSTRAP_ADMIN_PASS");
    }

    // Enterprise Pure-Java SSR SOC Dashboard settings (Zero JavaScript)
    public static boolean isSocWebEnabled() {
        return getBoolean("soc.web.enabled", "WIFINEXUS_SOC_WEB_ENABLED", true);
    }

    public static String getSocWebHost() {
        return get("soc.web.host", "WIFINEXUS_SOC_WEB_HOST", "127.0.0.1");
    }

    public static int getSocWebPort() {
        return getInt("soc.web.port", "WIFINEXUS_SOC_WEB_PORT", 8088);
    }

    public static int getSocRefreshSeconds() {
        return Math.max(0, getInt("soc.refresh.seconds", "WIFINEXUS_SOC_REFRESH_SECONDS", 30));
    }

    private static String getSecret(String key, String envVar) {
        load();
        if (envVar != null && !envVar.isBlank()) {
            String envVal = System.getenv(envVar);
            if (envVal != null) {
                return envVal;
            }
        }
        String propVal = properties.getProperty(key);
        return propVal != null ? propVal : "";
    }

    public static synchronized void setRuntimeOverride(String key, String value) {
        load();
        if (value == null) {
            properties.remove(key);
        } else {
            properties.setProperty(key, value);
        }
    }

    public static String getConfigSourceDescription() {
        load();
        boolean envOverride = System.getenv("WIFINEXUS_DB_URL") != null
                || System.getenv("WIFINEXUS_DB_USER") != null
                || System.getenv("WIFINEXUS_DB_PASSWORD") != null;
        if (loadedConfigPath != null) {
            return loadedConfigPath.toString() + (envOverride ? " (+ env overrides)" : "");
        }
        return envOverride ? "Environment variables" : "Built-in defaults (no config.properties found)";
    }

    public static synchronized void setAndSaveRuntimeProperty(String key, String value) {
        load();
        properties.setProperty(key, value);
        Path baseDir = resolveProjectBaseDir();
        Path target = loadedConfigPath != null
                ? loadedConfigPath
                : (baseDir != null ? baseDir.resolve("config.properties") : Paths.get("config.properties"));
        try (OutputStream out = Files.newOutputStream(target)) {
            properties.store(out, "WIFINEXUS Runtime Configuration");
            loadedConfigPath = target.toAbsolutePath().normalize();
        } catch (IOException e) {
            AppLogger.warn("CONFIG", "Could not persist property '" + key + "' to " + target + ": " + e.getMessage());
        }
    }
}
