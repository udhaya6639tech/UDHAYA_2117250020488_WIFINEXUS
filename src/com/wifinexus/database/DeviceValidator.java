package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.regex.Pattern;

public class DeviceValidator {

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)$"
    );

    private static final Pattern MAC_PATTERN = Pattern.compile(
            "^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"
    );

    public static boolean isValidIpv4(String ipAddress) {
        return ipAddress != null && IPV4_PATTERN.matcher(ipAddress.trim()).matches();
    }

    public static boolean isValidMacAddress(String macAddress) {
        return macAddress != null && MAC_PATTERN.matcher(macAddress.trim()).matches();
    }

    public static String normalizeMacAddress(String macAddress) {
        if (macAddress == null || macAddress.isBlank()) {
            return null;
        }
        String trimmed = macAddress.trim();
        if (!MAC_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid MAC address format (expected AA:BB:CC:DD:EE:FF): " + trimmed);
        }
        return trimmed.replace('-', ':').toUpperCase();
    }

    /**
     * Checks whether the given IP belongs to an explicitly Authorized device.
     * Offline or Blocked devices are NEVER accidentally treated as Authorized
     * unless authorization_status is explicitly 'Authorized'.
     */
    public static boolean isRegisteredDevice(String ipAddress) {
        return "Authorized".equalsIgnoreCase(getAuthorizationStatus(ipAddress));
    }

    public static boolean isAuthorizedDevice(String ipAddress) {
        return isRegisteredDevice(ipAddress);
    }

    public static boolean isBlockedDevice(String ipAddress) {
        return isUnauthorizedDevice(ipAddress);
    }

    public static boolean isUnauthorizedDevice(String ipAddress) {
        String st = getAuthorizationStatus(ipAddress);
        return "Unauthorized".equalsIgnoreCase(st) || "Blocked".equalsIgnoreCase(st);
    }

    /**
     * Returns one of: "Authorized", "Unauthorized", "Unverified", or "Unregistered".
     * Preserves full compatibility with existing MySQL rows stored as 'Blocked'.
     */
    public static String getAuthorizationStatus(String ipAddress) {
        if (!isValidIpv4(ipAddress)) {
            return "Unregistered";
        }

        String sql = "SELECT authorization_status, status FROM devices WHERE ip_address = ?";
        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setString(1, ipAddress.trim());

            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) {
                    return "Unregistered";
                }

                String authStatus = result.getString("authorization_status");
                String legacyStatus = result.getString("status");

                if (authStatus != null && !authStatus.isBlank()) {
                    if ("Blocked".equalsIgnoreCase(authStatus)
                            || "Unauthorized".equalsIgnoreCase(authStatus)
                            || "Blocked".equalsIgnoreCase(legacyStatus)
                            || "Unauthorized".equalsIgnoreCase(legacyStatus)) {
                        return "Unauthorized";
                    }
                    if ("Authorized".equalsIgnoreCase(authStatus)) {
                        return "Authorized";
                    }
                    return "Unverified";
                }

                if ("Blocked".equalsIgnoreCase(legacyStatus) || "Unauthorized".equalsIgnoreCase(legacyStatus)) {
                    return "Unauthorized";
                }
                if ("Authorized".equalsIgnoreCase(legacyStatus)) {
                    return "Authorized";
                }
                return "Unverified";
            }
        } catch (SQLException e) {
            AppLogger.error("VALIDATOR", "Device validation failed for IP " + ipAddress, e);
            return "Unregistered";
        }
    }

    public static void main(String[] args) {
        String testIP = args.length > 0 ? args[0] : "127.0.0.1";
        String status = getAuthorizationStatus(testIP);
        System.out.println("IP " + testIP + " -> " + status + " (authorized=" + isRegisteredDevice(testIP) + ")");
    }
}
