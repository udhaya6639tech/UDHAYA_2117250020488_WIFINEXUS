package com.wifinexus.access;

import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DeviceValidator;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.concurrent.TimeUnit;

/**
 * Advanced WPA2-Enterprise / FreeRADIUS + RFC 5176 CoA Disconnect-Request adapter.
 *
 * Manages MAC/identity rejection policies in FreeRADIUS `radcheck` via PreparedStatement
 * and sends live Disconnect-Request packets through `radclient` to terminate active
 * Wi-Fi sessions on RADIUS-capable enterprise APs (OpenWrt, UniFi, Omada, MikroTik, Cisco).
 */
public class RadiusAccessControlAdapter implements NetworkAccessController {

    private final String radiusDbUrl;
    private final String radiusDbUser;
    private final String nasIp;
    private final int coaPort;
    private final String radclientPath;

    public RadiusAccessControlAdapter() {
        this.radiusDbUrl = AppConfig.getRadiusDbUrl();
        this.radiusDbUser = AppConfig.getRadiusDbUser();
        this.nasIp = AppConfig.getRadiusNasIp();
        this.coaPort = AppConfig.getRadiusCoaPort();
        this.radclientPath = AppConfig.getRadclientPath();
    }

    @Override
    public AccessControlMode getMode() {
        return AccessControlMode.WPA2_ENTERPRISE_RADIUS;
    }

    @Override
    public String getAdapterName() {
        return "WPA2-Enterprise / FreeRADIUS + CoA";
    }

    @Override
    public String getAccessPointType() {
        return "WPA2_ENTERPRISE_RADIUS";
    }

    @Override
    public String getAccessPointSummary() {
        return "FreeRADIUS NAS " + (nasIp.isBlank() ? "(unconfigured)" : nasIp + ":" + coaPort);
    }

    @Override
    public String getManagementHost() {
        return nasIp;
    }

    @Override
    public boolean supportsRealEnforcement() {
        return true;
    }

    @Override
    public EnforcementResult blockDevice(DeviceTarget target) {
        if (target == null || !target.hasMacAddress() || !DeviceValidator.isValidMacAddress(target.macAddress)) {
            return EnforcementResult.failed(getMode(), "Valid MAC address required",
                    "RADIUS MAC/CoA enforcement requires a valid MAC address (AA:BB:CC:DD:EE:FF).");
        }
        String radiusIdentity = DeviceValidator.normalizeMacAddress(target.macAddress).replace(":", "").toLowerCase();

        try (Connection con = openRadiusConnection()) {
            // Remove existing Auth-Type rule and insert Auth-Type := Reject
            try (PreparedStatement del = con.prepareStatement(
                    "DELETE FROM radcheck WHERE username = ? AND attribute = 'Auth-Type'")) {
                del.setString(1, radiusIdentity);
                del.executeUpdate();
            }
            try (PreparedStatement ins = con.prepareStatement(
                    "INSERT INTO radcheck (username, attribute, op, value) VALUES (?, 'Auth-Type', ':=', 'Reject')")) {
                ins.setString(1, radiusIdentity);
                ins.executeUpdate();
            }

            if (!isRejectedInRadcheck(con, radiusIdentity)) {
                return EnforcementResult.failed(getMode(), "RADIUS policy not verified",
                        "Inserted Reject rule could not be read back from radcheck for " + radiusIdentity);
            }

            // Send live RFC 5176 CoA Disconnect-Request if NAS IP + secret configured
            String coaDetail = sendCoaDisconnect(target);
            String summary = "Confirmed in FreeRADIUS radcheck (Auth-Type := Reject for " + radiusIdentity + "); " + coaDetail;
            AppLogger.security("AP-RADIUS", summary);
            return EnforcementResult.enforcedBlock(getMode(), summary);

        } catch (Exception e) {
            AppLogger.error("AP-RADIUS", "RADIUS block failed for " + target, e);
            return EnforcementResult.failed(getMode(), "RADIUS enforcement error", e.getMessage());
        }
    }

    @Override
    public EnforcementResult allowDevice(DeviceTarget target) {
        if (target == null || !target.hasMacAddress() || !DeviceValidator.isValidMacAddress(target.macAddress)) {
            return EnforcementResult.failed(getMode(), "Valid MAC address required",
                    "RADIUS MAC allow requires a valid MAC address (AA:BB:CC:DD:EE:FF).");
        }
        String radiusIdentity = DeviceValidator.normalizeMacAddress(target.macAddress).replace(":", "").toLowerCase();

        try (Connection con = openRadiusConnection()) {
            try (PreparedStatement del = con.prepareStatement(
                    "DELETE FROM radcheck WHERE username = ? AND attribute = 'Auth-Type' AND value = 'Reject'")) {
                del.setString(1, radiusIdentity);
                del.executeUpdate();
            }

            if (isRejectedInRadcheck(con, radiusIdentity)) {
                return EnforcementResult.failed(getMode(), "RADIUS Reject rule still present",
                        "Verification failed: Reject policy still active for " + radiusIdentity);
            }

            String summary = "Confirmed in FreeRADIUS radcheck: Reject policy removed for " + radiusIdentity;
            AppLogger.security("AP-RADIUS", summary);
            return EnforcementResult.enforcedAllow(getMode(), summary);

        } catch (Exception e) {
            AppLogger.error("AP-RADIUS", "RADIUS allow failed for " + target, e);
            return EnforcementResult.failed(getMode(), "RADIUS allow error", e.getMessage());
        }
    }

    @Override
    public EnforcementResult verifyDeviceAccess(DeviceTarget target) {
        if (target == null || !target.hasMacAddress() || !DeviceValidator.isValidMacAddress(target.macAddress)) {
            return EnforcementResult.failed(getMode(), "Missing MAC address", "MAC address required to query FreeRADIUS.");
        }
        String radiusIdentity = DeviceValidator.normalizeMacAddress(target.macAddress).replace(":", "").toLowerCase();
        try (Connection con = openRadiusConnection()) {
            if (isRejectedInRadcheck(con, radiusIdentity)) {
                return EnforcementResult.enforcedBlock(getMode(),
                        "Verified in FreeRADIUS: Auth-Type := Reject active for " + radiusIdentity);
            }
            return EnforcementResult.enforcedAllow(getMode(),
                    "Verified in FreeRADIUS: No Reject rule for " + radiusIdentity);
        } catch (Exception e) {
            return EnforcementResult.failed(getMode(), "RADIUS verification failed", e.getMessage());
        }
    }

    @Override
    public boolean testAccessPointConnection(StringBuilder details) {
        try (Connection con = openRadiusConnection()) {
            boolean radclientExists = new File(radclientPath).canExecute();
            if (details != null) {
                details.append("Connected to FreeRADIUS database: ").append(con.getCatalog())
                        .append("\nNAS CoA target: ").append(nasIp.isBlank() ? "Not configured" : nasIp + ":" + coaPort)
                        .append("\nradclient binary: ").append(radclientExists ? radclientPath + " (OK)" : "Not installed");
            }
            return true;
        } catch (Exception e) {
            if (details != null) {
                details.append("FreeRADIUS connection failed: ").append(e.getMessage());
            }
            return false;
        }
    }

    private Connection openRadiusConnection() throws Exception {
        if (radiusDbUrl == null || radiusDbUrl.isBlank()) {
            throw new IllegalStateException("FreeRADIUS DB URL (ap.radius.db.url) is not configured.");
        }
        return DriverManager.getConnection(radiusDbUrl, radiusDbUser, AppConfig.getRadiusDbPassword());
    }

    private boolean isRejectedInRadcheck(Connection con, String username) throws Exception {
        String sql = "SELECT COUNT(*) FROM radcheck WHERE username = ? AND attribute = 'Auth-Type' AND value = 'Reject'";
        try (PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }

    private String sendCoaDisconnect(DeviceTarget target) throws Exception {
        String secret = AppConfig.getRadiusCoaSecret();
        if (nasIp == null || nasIp.isBlank() || secret == null || secret.isBlank()) {
            return "CoA Disconnect skipped (NAS IP or CoA secret not configured; takes effect on re-auth)";
        }
        File rc = new File(radclientPath);
        if (!rc.canExecute()) {
            throw new IllegalStateException("radclient not found at " + radclientPath + " (install freeradius-utils)");
        }

        String callingStation = DeviceValidator.normalizeMacAddress(target.macAddress).replace(":", "-");
        String payload = "Calling-Station-Id = \"" + callingStation + "\"\n"
                + (target.ipAddress != null && !target.ipAddress.isBlank()
                ? "Framed-IP-Address = " + target.ipAddress + "\n" : "");

        ProcessBuilder pb = new ProcessBuilder(
                radclientPath, "-x", nasIp + ":" + coaPort, "disconnect", secret
        );
        pb.redirectErrorStream(true);
        Process p = pb.start();
        try (OutputStream os = p.getOutputStream()) {
            os.write(payload.getBytes(StandardCharsets.UTF_8));
            os.flush();
        }
        StringBuilder out = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                out.append(line).append(' ');
            }
        }
        boolean done = p.waitFor(8, TimeUnit.SECONDS);
        if (!done) {
            p.destroyForcibly();
            throw new IllegalStateException("RADIUS CoA Disconnect-Request timed out contacting " + nasIp + ":" + coaPort);
        }
        String text = out.toString();
        if (p.exitValue() == 0 && text.contains("Disconnect-ACK")) {
            return "CoA Disconnect-ACK confirmed by NAS " + nasIp;
        }
        throw new IllegalStateException("CoA Disconnect was not acknowledged by NAS " + nasIp + ": " + text.trim());
    }
}
