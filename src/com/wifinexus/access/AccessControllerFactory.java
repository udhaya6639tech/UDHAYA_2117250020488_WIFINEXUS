package com.wifinexus.access;

import com.wifinexus.config.AppConfig;
import com.wifinexus.network.NetworkDeviceScanner;

/**
 * Automatically identifies and instantiates the active NetworkAccessController
 * based on configuration and available access-point / companion capabilities.
 */
public final class AccessControllerFactory {

    private AccessControllerFactory() {
    }

    public static NetworkAccessController createActiveController() {
        String configuredMode = AppConfig.getApMode().trim().toLowerCase();

        switch (configuredMode) {
            case "android_companion", "android", "phone_companion" -> {
                return new AndroidHotspotCompanionAdapter();
            }
            case "router_mac_filter", "router", "openwrt" -> {
                return new RouterMacFilterAdapter();
            }
            case "radius", "wpa2_enterprise", "wpa2_enterprise_radius" -> {
                return new RadiusAccessControlAdapter();
            }
            case "monitoring_only", "samsung_hotspot", "hotspot" -> {
                return new SamsungHotspotMonitoringAdapter(detectGatewaySafe());
            }
            default -> {
                // AUTO mode priority:
                // 1. Router MAC Filter if explicitly configured
                boolean routerConfigured = !AppConfig.getRouterUrl().isBlank() || !AppConfig.getRouterHost().isBlank();
                if (routerConfigured) {
                    return new RouterMacFilterAdapter();
                }
                // 2. WPA2-Enterprise RADIUS if explicitly configured
                boolean radiusConfigured = !AppConfig.getRadiusDbUrl().isBlank();
                if (radiusConfigured) {
                    return new RadiusAccessControlAdapter();
                }
                // 3. Paired Android Hotspot Controller APK if pairing token is configured
                boolean androidPaired = !AppConfig.getAndroidToken().isBlank();
                if (androidPaired) {
                    return new AndroidHotspotCompanionAdapter();
                }
                // 4. Default for unpaired Samsung Galaxy A16 5G mobile hotspot: Monitoring-Only
                return new SamsungHotspotMonitoringAdapter(detectGatewaySafe());
            }
        }
    }

    private static String detectGatewaySafe() {
        try {
            NetworkDeviceScanner.NetworkContext ctx = NetworkDeviceScanner.detectNetworkContext("auto");
            return ctx.gatewayIp;
        } catch (Exception e) {
            return "Unknown";
        }
    }
}
