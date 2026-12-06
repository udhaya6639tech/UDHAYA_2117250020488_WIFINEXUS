package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

public class SecurityAlertLogger {

    public static void logAction(
            String deviceIP,
            String alertType,
            String description) {
        logAction(deviceIP, alertType, description, "admin");
    }

    public static void logAction(
            String deviceIP,
            String alertType,
            String description,
            String actor) {

        String sql = """
            INSERT INTO security_alerts
            (device_ip, alert_type, description, status, resolved_at, resolved_by)
            VALUES (?, ?, ?, 'Resolved', NOW(), ?)
            """;

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {

            ps.setString(1, deviceIP == null || deviceIP.isBlank() ? "SYSTEM" : deviceIP.trim());
            ps.setString(2, alertType == null ? "ACTION" : alertType.trim());
            ps.setString(3, description == null ? "" : description.trim());
            ps.setString(4, actor == null || actor.isBlank() ? "admin" : actor.trim());

            ps.executeUpdate();
            AppLogger.security("ALERTS", "Security action logged [" + alertType + "] (" + deviceIP + "): " + description);

        } catch (SQLException e) {
            AppLogger.error("ALERTS", "Security log error", e);
        }
    }
}
