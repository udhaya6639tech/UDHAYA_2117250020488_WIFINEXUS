package com.wifinexus.access;

import com.wifinexus.config.AppConfig;

/**
 * Honest monitoring-only adapter for the Samsung Galaxy A16 5G mobile hotspot.
 *
 * Technical reality: Android / Samsung One UI mobile hotspots do not expose any
 * external REST, SSH, SNMP, TR-069, or RADIUS CoA management interface that allows
 * Java, Nmap, MySQL, or ESP32 to remotely disconnect or block/unblock Wi-Fi clients.
 * This adapter never fakes ENFORCED_BLOCK or ENFORCED_ALLOW.
 */
public class SamsungHotspotMonitoringAdapter implements NetworkAccessController {

    private static final String UNSUPPORTED_REASON =
            "Samsung Galaxy A16 5G (Android/One UI) mobile hotspot does not expose an external "
                    + "MAC-filtering, deauthentication, SSH, HTTP, or RADIUS API. "
                    + "Device status was saved in MySQL only. To enforce real Wi-Fi blocking/unblocking, "
                    + "use a compatible OpenWrt/hostapd router (e.g. GL.iNet GL-MT3000/GL-AR750S, TP-Link Archer OpenWrt, MikroTik) "
                    + "or a WPA2-Enterprise RADIUS-capable access point.";

    private final String gatewayIp;

    public SamsungHotspotMonitoringAdapter(String gatewayIp) {
        this.gatewayIp = gatewayIp != null ? gatewayIp : "Dynamic";
    }

    @Override
    public AccessControlMode getMode() {
        return AccessControlMode.MONITORING_ONLY;
    }

    @Override
    public String getAdapterName() {
        return "Samsung Mobile Hotspot (Monitoring Only)";
    }

    @Override
    public String getAccessPointType() {
        return "SAMSUNG_HOTSPOT";
    }

    @Override
    public String getAccessPointSummary() {
        return AppConfig.getApName() + " (SSID: " + AppConfig.getApSsid()
                + ", Gateway: " + gatewayIp + ") — Monitoring Only";
    }

    @Override
    public String getManagementHost() {
        return gatewayIp;
    }

    @Override
    public boolean supportsRealEnforcement() {
        return false;
    }

    @Override
    public EnforcementResult blockDevice(DeviceTarget target) {
        return EnforcementResult.monitoringOnly(
                "No AP disconnect sent (Samsung hotspot lacks external enforcement API)",
                UNSUPPORTED_REASON
        );
    }

    @Override
    public EnforcementResult allowDevice(DeviceTarget target) {
        return EnforcementResult.monitoringOnly(
                "No AP restore sent (Samsung hotspot lacks external enforcement API)",
                UNSUPPORTED_REASON
        );
    }

    @Override
    public EnforcementResult verifyDeviceAccess(DeviceTarget target) {
        return EnforcementResult.monitoringOnly(
                "Cannot query client ACL on Samsung mobile hotspot",
                UNSUPPORTED_REASON
        );
    }

    @Override
    public boolean testAccessPointConnection(StringBuilder details) {
        if (details != null) {
            details.append("Mode: MONITORING_ONLY\n")
                    .append("Access Point: ").append(getAccessPointSummary()).append("\n")
                    .append("Enforcement Supported: NO\n\n")
                    .append(UNSUPPORTED_REASON);
        }
        return false;
    }
}
