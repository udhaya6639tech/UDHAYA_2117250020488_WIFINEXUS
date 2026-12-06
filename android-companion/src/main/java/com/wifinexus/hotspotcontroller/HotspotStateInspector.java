package com.wifinexus.hotspotcontroller;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.util.Enumeration;

/**
 * Inspects live hotspot interface state and honest OS enforcement capabilities
 * using strictly documented Android / Java APIs.
 */
public final class HotspotStateInspector {

    public static final class HotspotInfo {
        public final boolean hotspotActive;
        public final String interfaceName;
        public final String gatewayIp;
        public final int prefixLength;
        public final boolean hasTetherPrivileged;
        public final String deviceModel;
        public final String androidVersion;
        public final int apiLevel;
        public final String capabilityCode;
        public final String capabilityExplanation;

        public HotspotInfo(boolean hotspotActive, String interfaceName, String gatewayIp,
                           int prefixLength, boolean hasTetherPrivileged, String deviceModel,
                           String androidVersion, int apiLevel, String capabilityCode,
                           String capabilityExplanation) {
            this.hotspotActive = hotspotActive;
            this.interfaceName = interfaceName;
            this.gatewayIp = gatewayIp;
            this.prefixLength = prefixLength;
            this.hasTetherPrivileged = hasTetherPrivileged;
            this.deviceModel = deviceModel;
            this.androidVersion = androidVersion;
            this.apiLevel = apiLevel;
            this.capabilityCode = capabilityCode;
            this.capabilityExplanation = capabilityExplanation;
        }
    }

    private HotspotStateInspector() {
    }

    public static HotspotInfo inspect(Context context) {
        boolean hotspotActive = false;
        String hotspotIface = "none";
        String hotspotIp = "Unavailable";
        int prefix = 24;

        String fallbackIface = "none";
        String fallbackIp = "Unavailable";

        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                NetworkInterface nif = interfaces.nextElement();
                if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) {
                    continue;
                }
                String name = nif.getName().toLowerCase();
                for (InterfaceAddress ifAddr : nif.getInterfaceAddresses()) {
                    InetAddress addr = ifAddr.getAddress();
                    if (!(addr instanceof Inet4Address) || addr.isLoopbackAddress() || addr.isLinkLocalAddress()) {
                        continue;
                    }
                    String ip = addr.getHostAddress();
                    if (isLikelyHotspotInterface(name, ip)) {
                        hotspotActive = true;
                        hotspotIface = nif.getName();
                        hotspotIp = ip;
                        prefix = ifAddr.getNetworkPrefixLength();
                        break;
                    } else if ("none".equals(fallbackIface)) {
                        fallbackIface = nif.getName();
                        fallbackIp = ip;
                    }
                }
                if (hotspotActive) {
                    break;
                }
            }
        } catch (Exception ignored) {
        }

        if (!hotspotActive && !"none".equals(fallbackIface)) {
            hotspotIface = fallbackIface;
            hotspotIp = fallbackIp;
        }

        boolean hasPrivileged = context.checkSelfPermission("android.permission.TETHER_PRIVILEGED")
                == PackageManager.PERMISSION_GRANTED;

        String capCode = hasPrivileged ? "PRIVILEGED_SYSTEM_CAPABLE" : "MONITORING_ONLY_ANDROID_RESTRICTED";
        String explanation = hasPrivileged
                ? "System TETHER_PRIVILEGED permission detected."
                : "Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ") restricts "
                  + "android.permission.TETHER_PRIVILEGED to OEM/system apps. Third-party APKs on "
                  + Build.MANUFACTURER + " " + Build.MODEL + " cannot directly disconnect individual "
                  + "hotspot clients or modify Samsung One UI SoftAP MAC blocklists. "
                  + "This app provides authenticated status sync, owner alert notifications, and "
                  + "one-tap access to Samsung Mobile Hotspot Settings.";

        return new HotspotInfo(
                hotspotActive,
                hotspotIface,
                hotspotIp,
                prefix,
                hasPrivileged,
                Build.MANUFACTURER + " " + Build.MODEL,
                Build.VERSION.RELEASE,
                Build.VERSION.SDK_INT,
                capCode,
                explanation
        );
    }

    private static boolean isLikelyHotspotInterface(String ifaceName, String ip) {
        // Samsung One UI typically names SoftAP interface swlan0 or ap0; AOSP uses wlan1/wlan2/ap0
        if (ifaceName.startsWith("swlan") || ifaceName.startsWith("ap") || ifaceName.contains("softap")) {
            return true;
        }
        if (ifaceName.equals("wlan1") || ifaceName.equals("wlan2")) {
            return true;
        }
        // Standard Android tethering subnets
        return ip != null && (ip.startsWith("192.168.43.") || ip.startsWith("10.44."));
    }
}
