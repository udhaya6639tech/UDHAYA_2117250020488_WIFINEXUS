package com.wifinexus.access;

public enum AccessControlMode {
    MONITORING_ONLY("Samsung Hotspot / Monitoring Only"),
    ANDROID_HOTSPOT_COMPANION("WIFINEXUS Android Hotspot Controller APK"),
    ROUTER_MAC_FILTER("Router / AP MAC Filtering (OpenWrt / hostapd)"),
    WPA2_ENTERPRISE_RADIUS("WPA2-Enterprise / FreeRADIUS + CoA");

    private final String label;

    AccessControlMode(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }
}
