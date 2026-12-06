package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class ServerSecurityMonitor {

    public static void recordConnection(
            String ipAddress,
            String status,
            String description) {

        String sql = """
            INSERT INTO server_security_logs
            (ip_address, connection_status, description, event_time)
            VALUES (?, ?, ?, NOW())
            """;

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setString(1, ipAddress == null ? "UNKNOWN" : ipAddress.trim());
            statement.setString(2, status == null ? "EVENT" : status.trim());
            statement.setString(3, description == null ? "" : description.trim());

            statement.executeUpdate();
            AppLogger.info("TCP-LOG", ipAddress + " -> " + status + " (" + description + ")");

        } catch (SQLException e) {
            AppLogger.error("TCP-LOG", "Server security log error", e);
        }
    }

    public static List<Object[]> getRecentLogs(int limit) throws SQLException {
        List<Object[]> rows = new ArrayList<>();
        String sql = """
            SELECT log_id, ip_address, connection_status, description, event_time
            FROM server_security_logs
            ORDER BY log_id DESC
            LIMIT ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, Math.max(1, limit));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(new Object[]{
                            rs.getInt("log_id"),
                            rs.getString("ip_address"),
                            rs.getString("connection_status"),
                            rs.getString("description"),
                            rs.getTimestamp("event_time")
                    });
                }
            }
        }
        return rows;
    }

    public static int getTotalLogCount() throws SQLException {
        String sql = "SELECT COUNT(*) FROM server_security_logs";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    public static int getUnauthorizedCount() throws SQLException {
        String sql = "SELECT COUNT(*) FROM server_security_logs WHERE connection_status = 'UNAUTHORIZED'";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }
}
