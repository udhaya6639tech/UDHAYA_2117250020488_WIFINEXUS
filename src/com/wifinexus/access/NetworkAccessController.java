package com.wifinexus.access;

/**
 * Modular interface for bidirectional Wi-Fi access control across different
 * access point architectures (OpenWrt/hostapd MAC filtering, WPA2-Enterprise
 * FreeRADIUS + CoA, or Samsung mobile hotspot monitoring-only mode).
 *
 * Implementations MUST ONLY return ENFORCED_BLOCK or ENFORCED_ALLOW after
 * receiving genuine verification from the access point.
 */
public interface NetworkAccessController {

    AccessControlMode getMode();

    String getAdapterName();

    String getAccessPointType();

    String getAccessPointSummary();

    String getManagementHost();

    boolean supportsRealEnforcement();

    EnforcementResult blockDevice(DeviceTarget target);

    EnforcementResult allowDevice(DeviceTarget target);

    EnforcementResult verifyDeviceAccess(DeviceTarget target);

    boolean testAccessPointConnection(StringBuilder details);
}
