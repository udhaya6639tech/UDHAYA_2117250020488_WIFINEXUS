package com.wifinexus.access;

public final class DeviceTarget {
    public final String deviceId;
    public final String deviceName;
    public final String ipAddress;
    public final String macAddress;
    public final String deviceType;

    public DeviceTarget(String deviceId, String deviceName, String ipAddress,
                        String macAddress, String deviceType) {
        this.deviceId = deviceId;
        this.deviceName = deviceName;
        this.ipAddress = ipAddress;
        this.macAddress = macAddress;
        this.deviceType = deviceType;
    }

    public boolean hasMacAddress() {
        return macAddress != null && !macAddress.isBlank();
    }

    @Override
    public String toString() {
        return (deviceId != null ? deviceId : "UNREGISTERED")
                + " [" + (ipAddress != null ? ipAddress : "?")
                + (hasMacAddress() ? ", MAC=" + macAddress : "") + "]";
    }
}
