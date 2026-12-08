package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * Persists every ESP32 hardware command dispatch, acknowledgement, hardware
 * execution state (Red LED GPIO 19, Green LED GPIO 18, Active Buzzer GPIO 23),
 * latency, and failure/timeout detail in MySQL.
 */
public class Esp32CommandDAO {

    public static final class Esp32CommandRecord {
        public final long commandId;
        public final String esp32Ip;
        public final String command;
        public final String triggerSource;
        public final String deliveryStatus;
        public final String ackMessage;
        public final String redLedState;
        public final String greenLedState;
        public final String buzzerState;
        public final String errorDetails;
        public final Integer latencyMs;
        public final String sentAt;
        public final String acknowledgedAt;

        public Esp32CommandRecord(long commandId, String esp32Ip, String command, String triggerSource,
                                  String deliveryStatus, String ackMessage, String redLedState,
                                  String greenLedState, String buzzerState, String errorDetails,
                                  Integer latencyMs, String sentAt, String acknowledgedAt) {
            this.commandId = commandId;
            this.esp32Ip = esp32Ip;
            this.command = command;
            this.triggerSource = triggerSource;
            this.deliveryStatus = deliveryStatus;
            this.ackMessage = ackMessage;
            this.redLedState = redLedState;
            this.greenLedState = greenLedState;
            this.buzzerState = buzzerState;
            this.errorDetails = errorDetails;
            this.latencyMs = latencyMs;
            this.sentAt = sentAt;
            this.acknowledgedAt = acknowledgedAt;
        }
    }

    public static void ensureTableReady(Connection con) throws SQLException {
        try (Statement st = con.createStatement()) {
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS esp32_command_logs (
                    command_id BIGINT NOT NULL AUTO_INCREMENT,
                    esp32_ip VARCHAR(45) NOT NULL,
                    command VARCHAR(20) NOT NULL,
                    trigger_source VARCHAR(150) NOT NULL,
                    delivery_status VARCHAR(30) NOT NULL DEFAULT 'PENDING_ACK',
                    ack_message VARCHAR(120) DEFAULT NULL,
                    red_led_state VARCHAR(20) NOT NULL DEFAULT 'UNVERIFIED',
                    green_led_state VARCHAR(20) NOT NULL DEFAULT 'UNVERIFIED',
                    buzzer_state VARCHAR(20) NOT NULL DEFAULT 'UNVERIFIED',
                    error_details VARCHAR(255) DEFAULT NULL,
                    latency_ms INT DEFAULT NULL,
                    sent_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                    acknowledged_at TIMESTAMP NULL DEFAULT NULL,
                    PRIMARY KEY (command_id),
                    INDEX idx_esp32_cmd_sent (sent_at),
                    INDEX idx_esp32_cmd_status (delivery_status)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """);
        }
    }

    public static long logCommandDispatch(String esp32Ip, String command, String triggerSource,
                                          String initialStatus, String errorDetails) {
        String sql = """
            INSERT INTO esp32_command_logs
            (esp32_ip, command, trigger_source, delivery_status, error_details)
            VALUES (?, ?, ?, ?, ?)
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, truncate(esp32Ip == null || esp32Ip.isBlank() ? "DISCONNECTED" : esp32Ip, 45));
            ps.setString(2, truncate(command == null ? "UNKNOWN" : command.trim().toUpperCase(), 20));
            ps.setString(3, truncate(triggerSource == null || triggerSource.isBlank() ? "SYSTEM" : triggerSource, 150));
            ps.setString(4, truncate(initialStatus == null ? "PENDING_ACK" : initialStatus, 30));
            ps.setString(5, errorDetails == null ? null : truncate(errorDetails, 255));
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) {
                    return keys.getLong(1);
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("ESP32-DB", "Failed to log ESP32 command dispatch: " + e.getMessage());
        }
        return -1L;
    }

    public static void markCommandAcknowledged(long commandId, String ackMessage,
                                               String redLedState, String greenLedState,
                                               String buzzerState, long latencyMs) {
        if (commandId <= 0) {
            return;
        }
        String sql = """
            UPDATE esp32_command_logs
            SET delivery_status = 'ACKNOWLEDGED',
                ack_message = ?,
                red_led_state = ?,
                green_led_state = ?,
                buzzer_state = ?,
                error_details = NULL,
                latency_ms = ?,
                acknowledged_at = NOW()
            WHERE command_id = ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, truncate(ackMessage == null ? "ACK" : ackMessage, 120));
            ps.setString(2, truncate(redLedState == null ? "UNVERIFIED" : redLedState, 20));
            ps.setString(3, truncate(greenLedState == null ? "UNVERIFIED" : greenLedState, 20));
            ps.setString(4, truncate(buzzerState == null ? "UNVERIFIED" : buzzerState, 20));
            ps.setInt(5, (int) Math.max(0L, Math.min(Integer.MAX_VALUE, latencyMs)));
            ps.setLong(6, commandId);
            ps.executeUpdate();
        } catch (SQLException e) {
            AppLogger.warn("ESP32-DB", "Failed to update ESP32 command ACK #" + commandId + ": " + e.getMessage());
        }
    }

    public static void markCommandFailed(long commandId, String failureStatus, String errorDetails) {
        if (commandId <= 0) {
            return;
        }
        String sql = """
            UPDATE esp32_command_logs
            SET delivery_status = ?,
                error_details = ?
            WHERE command_id = ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, truncate(failureStatus == null ? "FAILED" : failureStatus, 30));
            ps.setString(2, truncate(errorDetails == null ? "Command failed" : errorDetails, 255));
            ps.setLong(3, commandId);
            ps.executeUpdate();
        } catch (SQLException e) {
            AppLogger.warn("ESP32-DB", "Failed to update ESP32 command failure #" + commandId + ": " + e.getMessage());
        }
    }

    public static List<Esp32CommandRecord> getRecentCommands(int limit) {
        List<Esp32CommandRecord> list = new ArrayList<>();
        int safeLimit = Math.max(1, Math.min(100, limit));
        String sql = """
            SELECT command_id, esp32_ip, command, trigger_source, delivery_status,
                   ack_message, red_led_state, green_led_state, buzzer_state,
                   error_details, latency_ms, sent_at, acknowledged_at
            FROM esp32_command_logs
            ORDER BY command_id DESC
            LIMIT ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, safeLimit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Object latObj = rs.getObject("latency_ms");
                    Integer lat = latObj != null ? ((Number) latObj).intValue() : null;
                    list.add(new Esp32CommandRecord(
                            rs.getLong("command_id"),
                            rs.getString("esp32_ip"),
                            rs.getString("command"),
                            rs.getString("trigger_source"),
                            rs.getString("delivery_status"),
                            rs.getString("ack_message"),
                            rs.getString("red_led_state"),
                            rs.getString("green_led_state"),
                            rs.getString("buzzer_state"),
                            rs.getString("error_details"),
                            lat,
                            rs.getTimestamp("sent_at") != null ? rs.getTimestamp("sent_at").toString() : "-",
                            rs.getTimestamp("acknowledged_at") != null ? rs.getTimestamp("acknowledged_at").toString() : "-"
                    ));
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("ESP32-DB", "Failed to load ESP32 command logs: " + e.getMessage());
        }
        return list;
    }

    private static String truncate(String value, int maxLen) {
        if (value == null) return "";
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
