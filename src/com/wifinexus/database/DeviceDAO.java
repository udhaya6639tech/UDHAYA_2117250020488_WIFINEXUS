package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

public class DeviceDAO {

    public static final class DeviceRecord {
        public final String deviceId;
        public final String deviceName;
        public final String macAddress;
        public final String ipAddress;
        public final String deviceType;
        public final String authorizationStatus;
        public final String connectionStatus;
        public final String enforcementMode;
        public final String enforcementStatus;
        public final Timestamp enforcementUpdatedAt;
        public final String enforcementResponse;
        public final String enforcementError;
        public final Timestamp lastSeen;
        public final Timestamp createdAt;

        public DeviceRecord(String deviceId, String deviceName, String macAddress,
                            String ipAddress, String deviceType, String authorizationStatus,
                            String connectionStatus, String enforcementMode, String enforcementStatus,
                            Timestamp enforcementUpdatedAt, String enforcementResponse,
                            String enforcementError, Timestamp lastSeen, Timestamp createdAt) {
            this.deviceId = deviceId;
            this.deviceName = deviceName;
            this.macAddress = macAddress;
            this.ipAddress = ipAddress;
            this.deviceType = deviceType;
            this.authorizationStatus = authorizationStatus;
            this.connectionStatus = connectionStatus;
            this.enforcementMode = enforcementMode;
            this.enforcementStatus = enforcementStatus;
            this.enforcementUpdatedAt = enforcementUpdatedAt;
            this.enforcementResponse = enforcementResponse;
            this.enforcementError = enforcementError;
            this.lastSeen = lastSeen;
            this.createdAt = createdAt;
        }
    }

    public boolean deviceIdExists(String deviceId) throws SQLException {
        String sql = "SELECT COUNT(*) FROM devices WHERE device_id = ?";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, deviceId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }

    public boolean ipAddressExists(String ipAddress, String excludeDeviceId) throws SQLException {
        String sql = excludeDeviceId == null
                ? "SELECT COUNT(*) FROM devices WHERE ip_address = ?"
                : "SELECT COUNT(*) FROM devices WHERE ip_address = ? AND device_id <> ?";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, ipAddress.trim());
            if (excludeDeviceId != null) {
                ps.setString(2, excludeDeviceId.trim());
            }
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }

    public boolean macAddressExists(String macAddress, String excludeDeviceId) throws SQLException {
        if (macAddress == null || macAddress.isBlank()) {
            return false;
        }
        String normalized = DeviceValidator.normalizeMacAddress(macAddress);
        String sql = excludeDeviceId == null
                ? "SELECT COUNT(*) FROM devices WHERE UPPER(mac_address) = ?"
                : "SELECT COUNT(*) FROM devices WHERE UPPER(mac_address) = ? AND device_id <> ?";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, normalized);
            if (excludeDeviceId != null) {
                ps.setString(2, excludeDeviceId.trim());
            }
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }

    /** Preserved backward-compatible overload (without MAC). */
    public void addDevice(String id, String name, String ip,
                          String type, String status) throws SQLException {
        addDevice(id, name, null, ip, type, status);
    }

    public void addDevice(String id, String name, String macAddress, String ip,
                          String type, String status) throws SQLException {
        String cleanId = id == null ? "" : id.trim();
        String cleanName = name == null ? "" : name.trim();
        String cleanIp = ip == null ? "" : ip.trim();
        String cleanType = (type == null || type.isBlank()) ? "Other" : type.trim();
        String authStatus = normalizeAuthorizationStatus(status);
        String cleanMac = (macAddress == null || macAddress.isBlank())
                ? null
                : DeviceValidator.normalizeMacAddress(macAddress);

        if (cleanId.isEmpty() || cleanName.isEmpty() || cleanIp.isEmpty()) {
            throw new IllegalArgumentException("Device ID, Device Name, and IP Address are required.");
        }
        if (cleanId.length() > 20) {
            throw new IllegalArgumentException("Device ID must be 20 characters or fewer.");
        }
        if (!DeviceValidator.isValidIpv4(cleanIp)) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + cleanIp);
        }
        if (deviceIdExists(cleanId)) {
            throw new IllegalArgumentException("A device with ID '" + cleanId + "' already exists.");
        }
        if (ipAddressExists(cleanIp, null)) {
            throw new IllegalArgumentException("A device with IP address '" + cleanIp + "' is already registered.");
        }
        if (cleanMac != null && macAddressExists(cleanMac, null)) {
            throw new IllegalArgumentException("A device with MAC address '" + cleanMac + "' is already registered.");
        }

        String sql = """
            INSERT INTO devices
            (device_id, device_name, mac_address, ip_address, device_type,
             status, authorization_status, connection_status,
             enforcement_mode, enforcement_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Offline', 'MONITORING_ONLY', 'ENFORCEMENT_PENDING')
            """;

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, cleanId);
            ps.setString(2, cleanName);
            if (cleanMac != null) {
                ps.setString(3, cleanMac);
            } else {
                ps.setNull(3, Types.VARCHAR);
            }
            ps.setString(4, cleanIp);
            ps.setString(5, cleanType);
            ps.setString(6, authStatus);
            ps.setString(7, authStatus);
            ps.executeUpdate();
            AppLogger.info("DEVICES", "Registered device " + cleanId + " (" + cleanIp
                    + (cleanMac != null ? ", MAC=" + cleanMac : "") + ") as " + authStatus);
        }
    }

    /** Preserved backward-compatible overload (without MAC). */
    public boolean updateDevice(String id, String name, String ip,
                                String type, String status) throws SQLException {
        DeviceRecord existing = findById(id);
        String existingMac = existing != null ? existing.macAddress : null;
        return updateDevice(id, name, existingMac, ip, type, status);
    }

    public boolean updateDevice(String id, String name, String macAddress, String ip,
                                String type, String status) throws SQLException {
        String cleanId = id == null ? "" : id.trim();
        String cleanName = name == null ? "" : name.trim();
        String cleanIp = ip == null ? "" : ip.trim();
        String cleanType = (type == null || type.isBlank()) ? "Other" : type.trim();
        String authStatus = normalizeAuthorizationStatus(status);
        String cleanMac = (macAddress == null || macAddress.isBlank())
                ? null
                : DeviceValidator.normalizeMacAddress(macAddress);

        if (cleanId.isEmpty() || cleanName.isEmpty() || cleanIp.isEmpty()) {
            throw new IllegalArgumentException("Device ID, Device Name, and IP Address are required.");
        }
        if (!DeviceValidator.isValidIpv4(cleanIp)) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + cleanIp);
        }
        if (ipAddressExists(cleanIp, cleanId)) {
            throw new IllegalArgumentException("Another device already uses IP address '" + cleanIp + "'.");
        }
        if (cleanMac != null && macAddressExists(cleanMac, cleanId)) {
            throw new IllegalArgumentException("Another device already uses MAC address '" + cleanMac + "'.");
        }

        String sql = """
            UPDATE devices
            SET device_name = ?, mac_address = ?, ip_address = ?, device_type = ?,
                status = ?, authorization_status = ?
            WHERE device_id = ?
            """;

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, cleanName);
            if (cleanMac != null) {
                ps.setString(2, cleanMac);
            } else {
                ps.setNull(2, Types.VARCHAR);
            }
            ps.setString(3, cleanIp);
            ps.setString(4, cleanType);
            ps.setString(5, authStatus);
            ps.setString(6, authStatus);
            ps.setString(7, cleanId);
            boolean updated = ps.executeUpdate() > 0;
            if (updated) {
                AppLogger.info("DEVICES", "Updated device " + cleanId + " (" + cleanIp + ") -> " + authStatus);
            }
            return updated;
        }
    }

    public boolean updateAuthorizationStatus(String deviceId, String authorizationStatus) throws SQLException {
        String authStatus = normalizeAuthorizationStatus(authorizationStatus);
        String sql = "UPDATE devices SET authorization_status = ?, status = ? WHERE device_id = ?";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, authStatus);
            ps.setString(2, authStatus);
            ps.setString(3, deviceId.trim());
            boolean updated = ps.executeUpdate() > 0;
            if (updated) {
                AppLogger.security("DEVICES", "Changed authorization of " + deviceId + " to " + authStatus);
            }
            return updated;
        }
    }

    public boolean updateEnforcementState(String deviceId, String enforcementMode,
                                          String enforcementStatus, String response,
                                          String errorDetails) throws SQLException {
        String sql = """
            UPDATE devices
            SET enforcement_mode = ?,
                enforcement_status = ?,
                enforcement_updated_at = NOW(),
                enforcement_response = ?,
                enforcement_error = ?
            WHERE device_id = ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, truncate(enforcementMode, 40));
            ps.setString(2, truncate(enforcementStatus, 30));
            if (response != null && !response.isBlank()) {
                ps.setString(3, truncate(response, 255));
            } else {
                ps.setNull(3, Types.VARCHAR);
            }
            if (errorDetails != null && !errorDetails.isBlank()) {
                ps.setString(4, truncate(errorDetails, 255));
            } else {
                ps.setNull(4, Types.VARCHAR);
            }
            ps.setString(5, deviceId.trim());
            return ps.executeUpdate() > 0;
        }
    }

    public boolean updateMacIfMissing(String ipAddress, String macAddress) {
        if (ipAddress == null || ipAddress.isBlank() || macAddress == null || macAddress.isBlank()) {
            return false;
        }
        try {
            String normalized = DeviceValidator.normalizeMacAddress(macAddress);
            String sql = """
                UPDATE devices
                SET mac_address = ?
                WHERE ip_address = ? AND (mac_address IS NULL OR mac_address = '')
                """;
            try (Connection con = DatabaseConnection.getConnection();
                 PreparedStatement ps = con.prepareStatement(sql)) {
                ps.setString(1, normalized);
                ps.setString(2, ipAddress.trim());
                return ps.executeUpdate() > 0;
            }
        } catch (Exception ignored) {
            return false;
        }
    }

    public List<String[]> getAllDevices() throws SQLException {
        List<String[]> devices = new ArrayList<>();
        for (DeviceRecord record : getAllDeviceRecords()) {
            devices.add(new String[]{
                    record.deviceId,
                    record.deviceName,
                    record.ipAddress,
                    record.deviceType,
                    record.authorizationStatus
            });
        }
        return devices;
    }

    public List<DeviceRecord> getAllDeviceRecords() throws SQLException {
        List<DeviceRecord> records = new ArrayList<>();
        String sql = """
            SELECT device_id, device_name, mac_address, ip_address, device_type,
                   authorization_status, status, connection_status,
                   enforcement_mode, enforcement_status, enforcement_updated_at,
                   enforcement_response, enforcement_error, last_seen, created_at
            FROM devices
            ORDER BY device_id ASC
            """;

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                records.add(mapRecord(rs));
            }
        }
        return records;
    }

    public DeviceRecord findById(String deviceId) throws SQLException {
        if (deviceId == null || deviceId.isBlank()) {
            return null;
        }
        String sql = """
            SELECT device_id, device_name, mac_address, ip_address, device_type,
                   authorization_status, status, connection_status,
                   enforcement_mode, enforcement_status, enforcement_updated_at,
                   enforcement_response, enforcement_error, last_seen, created_at
            FROM devices
            WHERE device_id = ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, deviceId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? mapRecord(rs) : null;
            }
        }
    }

    public DeviceRecord findByIp(String ipAddress) throws SQLException {
        if (ipAddress == null || ipAddress.isBlank()) {
            return null;
        }
        String sql = """
            SELECT device_id, device_name, mac_address, ip_address, device_type,
                   authorization_status, status, connection_status,
                   enforcement_mode, enforcement_status, enforcement_updated_at,
                   enforcement_response, enforcement_error, last_seen, created_at
            FROM devices
            WHERE ip_address = ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, ipAddress.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? mapRecord(rs) : null;
            }
        }
    }

    public boolean deleteDevice(String id) throws SQLException {
        String sql = "DELETE FROM devices WHERE device_id = ?";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, id.trim());
            boolean deleted = ps.executeUpdate() > 0;
            if (deleted) {
                AppLogger.info("DEVICES", "Deleted device: " + id);
            }
            return deleted;
        }
    }

    public int countOnlineDevices() throws SQLException {
        String sql = "SELECT COUNT(*) FROM devices WHERE connection_status = 'Online'";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    public int countByAuthorization(String authStatus) throws SQLException {
        if ("Blocked".equalsIgnoreCase(authStatus) || "Unauthorized".equalsIgnoreCase(authStatus)) {
            return countUnauthorizedDevices();
        }
        String sql = "SELECT COUNT(*) FROM devices WHERE authorization_status = ?";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, authStatus);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        }
    }

    public int countUnauthorizedDevices() throws SQLException {
        String sql = "SELECT COUNT(*) FROM devices WHERE LOWER(authorization_status) IN ('blocked', 'unauthorized', 'suspended')";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    public static boolean isUnauthorizedStatus(String status) {
        if (status == null) return false;
        String s = status.trim();
        return "Blocked".equalsIgnoreCase(s)
                || "Unauthorized".equalsIgnoreCase(s)
                || "Suspended".equalsIgnoreCase(s);
    }

    public static String toDisplayAuthorization(String rawStatus) {
        if (rawStatus == null) {
            return "UNVERIFIED";
        }
        String s = rawStatus.trim();
        if ("Suspended".equalsIgnoreCase(s)) {
            return "SUSPENDED";
        }
        if ("Blocked".equalsIgnoreCase(s)) {
            return "BLOCKED";
        }
        if ("Unauthorized".equalsIgnoreCase(s)) {
            return "UNAUTHORIZED";
        }
        if ("Authorized".equalsIgnoreCase(s)) {
            return "AUTHORIZED";
        }
        return s.toUpperCase();
    }

    private static DeviceRecord mapRecord(ResultSet rs) throws SQLException {
        String auth = rs.getString("authorization_status");
        if (auth == null || auth.isBlank()) {
            auth = rs.getString("status");
        }
        String conn = rs.getString("connection_status");
        String enfMode = rs.getString("enforcement_mode");
        String enfStatus = rs.getString("enforcement_status");

        return new DeviceRecord(
                rs.getString("device_id"),
                rs.getString("device_name"),
                rs.getString("mac_address"),
                rs.getString("ip_address"),
                rs.getString("device_type"),
                auth != null ? auth : "Unverified",
                conn != null && !conn.isBlank() ? conn : "Offline",
                enfMode != null && !enfMode.isBlank() ? enfMode : "MONITORING_ONLY",
                enfStatus != null && !enfStatus.isBlank() ? enfStatus : "MONITORING_ONLY",
                rs.getTimestamp("enforcement_updated_at"),
                rs.getString("enforcement_response"),
                rs.getString("enforcement_error"),
                rs.getTimestamp("last_seen"),
                rs.getTimestamp("created_at")
        );
    }

    private static String normalizeAuthorizationStatus(String status) {
        if (status == null) {
            return "Authorized";
        }
        String trimmed = status.trim();
        if ("Unauthorized".equalsIgnoreCase(trimmed)) {
            return "Unauthorized";
        }
        if ("Blocked".equalsIgnoreCase(trimmed)) {
            return "Blocked";
        }
        if ("Suspended".equalsIgnoreCase(trimmed)) {
            return "Suspended";
        }
        if ("Authorized".equalsIgnoreCase(trimmed)) {
            return "Authorized";
        }
        if ("Unverified".equalsIgnoreCase(trimmed)) {
            return "Unverified";
        }
        throw new IllegalArgumentException(
                "Authorization status must be 'Authorized', 'Unauthorized', 'Suspended', 'Blocked', or 'Unverified'.");
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return null;
        return s.length() <= maxLen ? s : s.substring(0, maxLen - 3) + "...";
    }
}
