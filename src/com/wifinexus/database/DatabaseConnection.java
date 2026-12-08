package com.wifinexus.database;

import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;

public class DatabaseConnection {

    private static final int MAX_POOL_SIZE = 6;
    private static final long MAX_IDLE_MS = 180_000L;

    private static final class PooledSlot {
        final Connection raw;
        final long returnedAtMs;
        final String urlKey;

        PooledSlot(Connection raw, String urlKey) {
            this.raw = raw;
            this.urlKey = urlKey;
            this.returnedAtMs = System.currentTimeMillis();
        }
    }

    private static final ArrayBlockingQueue<PooledSlot> pool = new ArrayBlockingQueue<>(MAX_POOL_SIZE);
    private static final AtomicBoolean schemaInitialized = new AtomicBoolean(false);

    static {
        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
        } catch (ClassNotFoundException e) {
            AppLogger.error("DATABASE", "MySQL JDBC Driver not found on classpath", e);
        }
    }

    public static final class DatabaseHealth {
        public final boolean connected;
        public final String catalog;
        public final String serverVersion;
        public final String sanitizedUrl;
        public final String username;
        public final long latencyMs;
        public final String errorMessage;

        public DatabaseHealth(boolean connected, String catalog, String serverVersion,
                              String sanitizedUrl, String username, long latencyMs,
                              String errorMessage) {
            this.connected = connected;
            this.catalog = catalog;
            this.serverVersion = serverVersion;
            this.sanitizedUrl = sanitizedUrl;
            this.username = username;
            this.latencyMs = latencyMs;
            this.errorMessage = errorMessage;
        }
    }

    public static Connection getConnection() throws SQLException {
        String url = AppConfig.getDbUrl();
        String user = AppConfig.getDbUser();
        String password = AppConfig.getDbPassword();
        String urlKey = url + "|" + user;

        // Reuse a validated idle connection from the pool when available
        PooledSlot slot;
        while ((slot = pool.poll()) != null) {
            boolean fresh = (System.currentTimeMillis() - slot.returnedAtMs) < MAX_IDLE_MS;
            if (fresh && urlKey.equals(slot.urlKey) && isConnectionHealthy(slot.raw)) {
                return wrapPooledConnection(slot.raw, urlKey);
            }
            closeQuietly(slot.raw);
        }

        try {
            Connection raw = DriverManager.getConnection(url, user, password);
            return wrapPooledConnection(raw, urlKey);
        } catch (SQLException e) {
            clearPool();
            throw e;
        }
    }

    /**
     * Waits for local Docker MySQL to finish initializing on container boot and retries
     * automatically without crashing or falling back to any fake/in-memory storage.
     */
    public static boolean waitForDatabaseReady(int maxAttempts, long retryDelayMs) {
        int attempts = Math.max(1, maxAttempts);
        long delay = Math.max(500L, retryDelayMs);
        for (int i = 1; i <= attempts; i++) {
            DatabaseHealth h = testConnection();
            if (h.connected) {
                AppLogger.info("DATABASE", "Connected to local MySQL on attempt " + i + "/" + attempts
                        + " (" + h.serverVersion + ", " + h.latencyMs + "ms, " + h.sanitizedUrl + ")");
                return true;
            }
            AppLogger.warn("DATABASE", "Waiting for MySQL (" + i + "/" + attempts + "): "
                    + (h.errorMessage != null ? h.errorMessage : "not ready yet"));
            if (i < attempts) {
                try {
                    Thread.sleep(delay);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        AppLogger.error("DATABASE", "MySQL did not become ready after " + attempts + " attempts.");
        return false;
    }

    public static int getIdlePoolSize() {
        return pool.size();
    }

    public static int getMaxPoolSize() {
        return MAX_POOL_SIZE;
    }

    public static void clearPool() {
        PooledSlot slot;
        while ((slot = pool.poll()) != null) {
            closeQuietly(slot.raw);
        }
    }

    private static boolean isConnectionHealthy(Connection con) {
        try {
            return con != null && !con.isClosed() && con.isValid(2);
        } catch (SQLException e) {
            return false;
        }
    }

    private static void closeQuietly(Connection con) {
        if (con != null) {
            try {
                con.close();
            } catch (SQLException ignored) {
            }
        }
    }

    private static Connection wrapPooledConnection(Connection raw, String urlKey) {
        AtomicBoolean logicalClosed = new AtomicBoolean(false);
        return (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if ("close".equals(name)) {
                        if (logicalClosed.compareAndSet(false, true)) {
                            try {
                                if (!raw.isClosed()) {
                                    if (!raw.getAutoCommit()) {
                                        raw.rollback();
                                        raw.setAutoCommit(true);
                                    }
                                    if (!pool.offer(new PooledSlot(raw, urlKey))) {
                                        closeQuietly(raw);
                                    }
                                }
                            } catch (SQLException e) {
                                closeQuietly(raw);
                            }
                        }
                        return null;
                    }
                    if ("isClosed".equals(name)) {
                        return logicalClosed.get() || raw.isClosed();
                    }
                    try {
                        return method.invoke(raw, args);
                    } catch (InvocationTargetException ite) {
                        throw ite.getCause();
                    }
                }
        );
    }

    public static String getSanitizedUrl() {
        String url = AppConfig.getDbUrl();
        return url.replaceAll("(?i)(password=)[^&]+", "$1****");
    }

    public static DatabaseHealth testConnection() {
        long start = System.currentTimeMillis();
        String url = getSanitizedUrl();
        String user = AppConfig.getDbUser();

        try (Connection con = getConnection()) {
            long elapsed = System.currentTimeMillis() - start;
            DatabaseMetaData meta = con.getMetaData();
            String version = meta.getDatabaseProductName() + " " + meta.getDatabaseProductVersion();
            return new DatabaseHealth(true, con.getCatalog(), version, url, user, elapsed, null);
        } catch (SQLException e) {
            long elapsed = System.currentTimeMillis() - start;
            return new DatabaseHealth(false, "wifinexus", "Unavailable", url, user, elapsed, e.getMessage());
        }
    }

    /**
     * Non-destructive schema verification and upgrade.
     * Preserves all existing tables and rows, adds missing columns needed for
     * authorization vs. online-status separation and alert resolution, and creates
     * compatibility views (admin_users, connection_logs).
     */
    public static void ensureSchemaReady() {
        if (schemaInitialized.get()) {
            return;
        }

        try (Connection con = getConnection()) {
            try (Statement st = con.createStatement()) {
                st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS admins (
                        admin_id INT NOT NULL AUTO_INCREMENT,
                        username VARCHAR(50) NOT NULL,
                        password_hash VARCHAR(255) NOT NULL,
                        password_salt VARCHAR(255) NOT NULL,
                        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (admin_id),
                        UNIQUE KEY uq_admins_username (username)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                    """);

                st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS devices (
                        device_id VARCHAR(20) NOT NULL,
                        device_name VARCHAR(100) NOT NULL,
                        ip_address VARCHAR(45) NOT NULL,
                        device_type VARCHAR(30) DEFAULT 'Other',
                        status VARCHAR(30) DEFAULT 'Authorized',
                        authorization_status VARCHAR(20) NOT NULL DEFAULT 'Authorized',
                        connection_status VARCHAR(20) NOT NULL DEFAULT 'Offline',
                        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                        last_seen TIMESTAMP NULL DEFAULT NULL,
                        PRIMARY KEY (device_id)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                    """);

                st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS security_alerts (
                        alert_id INT NOT NULL AUTO_INCREMENT,
                        device_ip VARCHAR(45) NOT NULL,
                        alert_type VARCHAR(50) NOT NULL,
                        description VARCHAR(255) DEFAULT NULL,
                        alert_time TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                        status VARCHAR(30) DEFAULT 'Unresolved',
                        resolved_at TIMESTAMP NULL DEFAULT NULL,
                        resolved_by VARCHAR(50) DEFAULT NULL,
                        PRIMARY KEY (alert_id)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                    """);

                st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS server_security_logs (
                        log_id INT NOT NULL AUTO_INCREMENT,
                        ip_address VARCHAR(45) NOT NULL,
                        connection_status VARCHAR(50) NOT NULL,
                        description VARCHAR(255) DEFAULT NULL,
                        event_time TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (log_id)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                    """);

                st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS employees (
                        employee_id VARCHAR(20) NOT NULL,
                        name VARCHAR(100) NOT NULL,
                        department VARCHAR(100) DEFAULT NULL,
                        email VARCHAR(150) DEFAULT NULL,
                        access_level VARCHAR(30) DEFAULT NULL,
                        PRIMARY KEY (employee_id)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                    """);
            }

            // Safely add new columns to existing tables without losing data
            boolean addedAuthCol = addColumnIfMissing(con, "devices", "authorization_status",
                    "VARCHAR(20) NOT NULL DEFAULT 'Authorized'");
            boolean addedConnCol = addColumnIfMissing(con, "devices", "connection_status",
                    "VARCHAR(20) NOT NULL DEFAULT 'Offline'");
            addColumnIfMissing(con, "devices", "created_at",
                    "TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP");
            addColumnIfMissing(con, "devices", "updated_at",
                    "TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP");
            addColumnIfMissing(con, "devices", "last_seen",
                    "TIMESTAMP NULL DEFAULT NULL");

            if (addedAuthCol || addedConnCol) {
                try (Statement st = con.createStatement()) {
                    // Preserve existing authorization intent cleanly:
                    // Blocked -> Blocked / Offline
                    // Online -> Authorized / Online
                    // Authorized -> Authorized / Offline
                    // Offline -> Unverified (never silently treated as Authorized) / Offline
                    st.executeUpdate("""
                        UPDATE devices
                        SET authorization_status = CASE
                            WHEN LOWER(IFNULL(status, '')) = 'blocked' THEN 'Blocked'
                            WHEN LOWER(IFNULL(status, '')) IN ('authorized', 'online') THEN 'Authorized'
                            ELSE 'Unverified'
                        END,
                        connection_status = CASE
                            WHEN LOWER(IFNULL(status, '')) = 'online' THEN 'Online'
                            ELSE 'Offline'
                        END
                        """);
                    AppLogger.info("DATABASE", "Migrated existing devices rows to explicit authorization_status and connection_status.");
                }
            }

            addColumnIfMissing(con, "security_alerts", "resolved_at", "TIMESTAMP NULL DEFAULT NULL");
            addColumnIfMissing(con, "security_alerts", "resolved_by", "VARCHAR(50) NULL DEFAULT NULL");

            // Non-destructive bidirectional Wi-Fi access enforcement columns on devices
            addColumnIfMissing(con, "devices", "mac_address", "VARCHAR(17) NULL DEFAULT NULL");
            addColumnIfMissing(con, "devices", "employee_id", "VARCHAR(20) NULL DEFAULT NULL");
            addColumnIfMissing(con, "devices", "enforcement_mode", "VARCHAR(40) NOT NULL DEFAULT 'MONITORING_ONLY'");
            addColumnIfMissing(con, "devices", "enforcement_status", "VARCHAR(30) NOT NULL DEFAULT 'MONITORING_ONLY'");
            addColumnIfMissing(con, "devices", "enforcement_updated_at", "TIMESTAMP NULL DEFAULT NULL");
            addColumnIfMissing(con, "devices", "enforcement_response", "VARCHAR(255) NULL DEFAULT NULL");
            addColumnIfMissing(con, "devices", "enforcement_error", "VARCHAR(255) NULL DEFAULT NULL");

            // Access point metadata & enforcement audit trail tables
            try (Statement st = con.createStatement()) {
                st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS access_point_config (
                        ap_id INT NOT NULL AUTO_INCREMENT,
                        ap_name VARCHAR(100) NOT NULL,
                        ap_type VARCHAR(40) NOT NULL,
                        ssid VARCHAR(64) DEFAULT NULL,
                        gateway_ip VARCHAR(45) DEFAULT NULL,
                        management_host VARCHAR(100) DEFAULT NULL,
                        enforcement_mode VARCHAR(40) NOT NULL,
                        supports_enforcement TINYINT(1) NOT NULL DEFAULT 0,
                        notes VARCHAR(255) DEFAULT NULL,
                        updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                        PRIMARY KEY (ap_id)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                    """);

                st.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS enforcement_audit_logs (
                        audit_id INT NOT NULL AUTO_INCREMENT,
                        device_id VARCHAR(20) DEFAULT NULL,
                        device_ip VARCHAR(45) NOT NULL,
                        mac_address VARCHAR(17) DEFAULT NULL,
                        requested_action VARCHAR(30) NOT NULL,
                        enforcement_mode VARCHAR(40) NOT NULL,
                        enforcement_status VARCHAR(30) NOT NULL,
                        ap_response VARCHAR(255) DEFAULT NULL,
                        error_details VARCHAR(255) DEFAULT NULL,
                        actor VARCHAR(50) NOT NULL DEFAULT 'system',
                        event_time TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (audit_id),
                        INDEX idx_enforcement_device (device_ip, event_time),
                        INDEX idx_enforcement_status (enforcement_status)
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                    """);
            }

            // Create non-destructive compatibility views
            try (Statement st = con.createStatement()) {
                st.executeUpdate("""
                    CREATE OR REPLACE VIEW admin_users AS
                    SELECT admin_id, username, password_hash, password_salt, created_at
                    FROM admins
                    """);
                st.executeUpdate("""
                    CREATE OR REPLACE VIEW connection_logs AS
                    SELECT log_id, ip_address, connection_status, description, event_time
                    FROM server_security_logs
                    """);
            } catch (SQLException viewEx) {
                AppLogger.warn("DATABASE", "Could not create compatibility views: " + viewEx.getMessage());
            }

            // Create non-destructive Network Security Intelligence & Risk Scoring tables
            com.wifinexus.intelligence.NetworkSecurityHistory.ensureIntelligenceTablesReady(con);
            // Create non-destructive Hotspot Connected Device Monitoring tables
            com.wifinexus.hotspot.DeviceConnectionHistoryDAO.ensureHotspotTablesReady(con);
            // Create non-destructive ESP32 hardware command delivery & acknowledgement log table
            Esp32CommandDAO.ensureTableReady(con);

            schemaInitialized.set(true);
            AppLogger.info("DATABASE", "MySQL schema verified successfully (database: wifinexus).");
        } catch (SQLException e) {
            AppLogger.error("DATABASE", "Schema verification failed", e);
        }
    }

    private static boolean addColumnIfMissing(Connection con, String tableName,
                                              String columnName, String columnDefinition) throws SQLException {
        String checkSql = """
            SELECT COUNT(*) FROM information_schema.columns
            WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?
            """;
        try (PreparedStatement ps = con.prepareStatement(checkSql)) {
            ps.setString(1, tableName);
            ps.setString(2, columnName);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next() && rs.getInt(1) > 0) {
                    return false;
                }
            }
        }
        String alterSql = "ALTER TABLE `" + tableName + "` ADD COLUMN `" + columnName + "` " + columnDefinition;
        try (Statement st = con.createStatement()) {
            st.executeUpdate(alterSql);
            AppLogger.info("DATABASE", "Added column " + tableName + "." + columnName);
            return true;
        }
    }

    public static Map<String, Integer> getTableRowCounts() throws SQLException {
        Map<String, Integer> counts = new LinkedHashMap<>();
        String[] tables = {
                "devices",
                "security_alerts",
                "enforcement_audit_logs",
                "access_point_config",
                "admins",
                "server_security_logs",
                "employees",
                "network_risk_history",
                "device_risk_history",
                "risk_contributors",
                "security_recommendations",
                "risk_alert_history",
                "hotspot_client_sessions",
                "hotspot_connection_events",
                "esp32_command_logs"
        };
        try (Connection con = getConnection()) {
            for (String table : tables) {
                String sql = "SELECT COUNT(*) FROM `" + table + "`";
                try (PreparedStatement ps = con.prepareStatement(sql);
                     ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        counts.put(table, rs.getInt(1));
                    }
                } catch (SQLException e) {
                    counts.put(table, -1);
                }
            }
        }
        return counts;
    }

    public static void main(String[] args) {
        DatabaseHealth health = testConnection();
        if (health.connected) {
            System.out.println("WIFINEXUS DATABASE CONNECTED SUCCESSFULLY!");
            System.out.println("Database: " + health.catalog + " (" + health.serverVersion + ")");
            ensureSchemaReady();
        } else {
            System.out.println("DATABASE CONNECTION FAILED: " + health.errorMessage);
        }
    }
}
