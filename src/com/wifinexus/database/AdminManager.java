package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class AdminManager {

    public static boolean hasAnyAdmin() {
        String sql = "SELECT COUNT(*) FROM admins";
        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() && rs.getInt(1) > 0;
        } catch (SQLException e) {
            AppLogger.error("AUTH", "Failed checking existing admins", e);
            return true; // Fail-safe: do not expose unauthenticated registration on DB error
        }
    }

    public static boolean registerAdmin(String username, String password) {
        return registerAdminInternal(username, password, false);
    }

    /**
     * Allows an already authenticated administrator to create another admin account.
     */
    public static boolean registerAdditionalAdmin(String username, String password) {
        return registerAdminInternal(username, password, true);
    }

    private static boolean registerAdminInternal(String username, String password, boolean allowWhenExisting) {
        if (username == null || username.isBlank() || username.trim().length() < 3) {
            AppLogger.warn("AUTH", "Admin registration rejected: username must be at least 3 characters.");
            return false;
        }
        if (password == null || password.length() < 8) {
            AppLogger.warn("AUTH", "Admin registration rejected: password must be at least 8 characters.");
            return false;
        }

        String trimmedUsername = username.trim();
        String checkCountSql = "SELECT COUNT(*) FROM admins";
        String checkDupSql = "SELECT COUNT(*) FROM admins WHERE username = ?";
        String insertSql = "INSERT INTO admins (username, password_hash, password_salt) VALUES (?, ?, ?)";

        try (Connection connection = DatabaseConnection.getConnection()) {
            if (!allowWhenExisting) {
                try (PreparedStatement check = connection.prepareStatement(checkCountSql);
                     ResultSet result = check.executeQuery()) {
                    if (result.next() && result.getInt(1) > 0) {
                        AppLogger.warn("AUTH", "Initial admin registration blocked: an administrator already exists.");
                        return false;
                    }
                }
            }

            try (PreparedStatement dup = connection.prepareStatement(checkDupSql)) {
                dup.setString(1, trimmedUsername);
                try (ResultSet rs = dup.executeQuery()) {
                    if (rs.next() && rs.getInt(1) > 0) {
                        AppLogger.warn("AUTH", "Admin registration rejected: username already exists (" + trimmedUsername + ").");
                        return false;
                    }
                }
            }

            String salt = AdminPasswordUtil.generateSalt();
            String passwordHash = AdminPasswordUtil.hashPassword(password, salt);

            try (PreparedStatement statement = connection.prepareStatement(insertSql)) {
                statement.setString(1, trimmedUsername);
                statement.setString(2, passwordHash);
                statement.setString(3, salt);
                boolean inserted = statement.executeUpdate() == 1;
                if (inserted) {
                    AppLogger.security("AUTH", "Administrator account registered: " + trimmedUsername);
                }
                return inserted;
            }
        } catch (Exception e) {
            AppLogger.error("AUTH", "Admin registration failed", e);
            return false;
        }
    }

    public static boolean loginAdmin(String username, String password) {
        if (username == null || username.isBlank() || password == null || password.isEmpty()) {
            return false;
        }

        String trimmedUsername = username.trim();
        String sql = "SELECT password_hash, password_salt FROM admins WHERE username = ?";

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setString(1, trimmedUsername);

            try (ResultSet result = statement.executeQuery()) {
                if (result.next()) {
                    String storedHash = result.getString("password_hash");
                    String salt = result.getString("password_salt");
                    boolean ok = AdminPasswordUtil.verifyPassword(password, salt, storedHash);
                    if (ok) {
                        AppLogger.security("AUTH", "Administrator login successful: " + trimmedUsername);
                    } else {
                        AppLogger.warn("AUTH", "Failed login attempt for username: " + trimmedUsername);
                    }
                    return ok;
                }
            }
            AppLogger.warn("AUTH", "Failed login attempt for unknown username: " + trimmedUsername);
        } catch (Exception e) {
            AppLogger.error("AUTH", "Admin login failed due to database error", e);
        }

        return false;
    }

    public static List<String[]> getAllAdmins() throws SQLException {
        List<String[]> admins = new ArrayList<>();
        String sql = "SELECT admin_id, username, created_at FROM admins ORDER BY admin_id ASC";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                admins.add(new String[]{
                        String.valueOf(rs.getInt("admin_id")),
                        rs.getString("username"),
                        rs.getTimestamp("created_at") != null ? rs.getTimestamp("created_at").toString() : "-"
                });
            }
        }
        return admins;
    }
}
