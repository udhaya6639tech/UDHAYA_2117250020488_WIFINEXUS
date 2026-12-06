package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

public class DeviceStatusUpdater {

    /**
     * Preserves legacy signature while separating live connectivity ("Online"/"Offline")
     * from administrator authorization ("Authorized"/"Blocked") so marking a device
     * Offline never erases or corrupts its authorization status.
     */
    public static void updateStatus(String ipAddress, String status) {
        if (ipAddress == null || ipAddress.isBlank() || status == null || status.isBlank()) {
            return;
        }

        if ("Online".equalsIgnoreCase(status) || "Offline".equalsIgnoreCase(status)) {
            updateConnectionStatus(ipAddress, "Online".equalsIgnoreCase(status) ? "Online" : "Offline");
            return;
        }

        if ("Authorized".equalsIgnoreCase(status) || "Blocked".equalsIgnoreCase(status)
                || "Unauthorized".equalsIgnoreCase(status)) {
            String normalized = ("Blocked".equalsIgnoreCase(status) || "Unauthorized".equalsIgnoreCase(status))
                    ? "Unauthorized" : "Authorized";
            String sql = "UPDATE devices SET authorization_status = ?, status = ? WHERE ip_address = ?";
            try (Connection connection = DatabaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setString(1, normalized);
                statement.setString(2, normalized);
                statement.setString(3, ipAddress.trim());
                int rows = statement.executeUpdate();
                if (rows > 0) {
                    AppLogger.info("DEVICES", "Device authorization updated: " + ipAddress + " -> " + normalized);
                }
            } catch (SQLException e) {
                AppLogger.error("DEVICES", "Failed updating authorization for " + ipAddress, e);
            }
        }
    }

    public static void updateConnectionStatus(String ipAddress, String connectionStatus) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return;
        }

        boolean isOnline = "Online".equalsIgnoreCase(connectionStatus);
        String sql = isOnline
                ? "UPDATE devices SET connection_status = 'Online', last_seen = NOW() WHERE ip_address = ?"
                : "UPDATE devices SET connection_status = 'Offline' WHERE ip_address = ?";

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, ipAddress.trim());
            int rows = statement.executeUpdate();
            if (rows > 0) {
                AppLogger.info("DEVICES", "Device connection state: " + ipAddress + " -> " + (isOnline ? "Online" : "Offline"));
            }
        } catch (SQLException e) {
            AppLogger.error("DEVICES", "Device connection status update failed for " + ipAddress, e);
        }
    }
}
