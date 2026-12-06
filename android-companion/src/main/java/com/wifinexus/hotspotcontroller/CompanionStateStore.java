package com.wifinexus.hotspotcontroller;

import android.content.Context;
import android.content.SharedPreferences;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import android.util.Base64;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Thread-safe persistent pairing token, tracked device list, and operation log.
 */
public final class CompanionStateStore {

    public static final int DEFAULT_PORT = 8765;
    private static final String PREFS_NAME = "wifinexus_companion_prefs";
    private static final String KEY_TOKEN = "pairing_token";
    private static final String KEY_PAIRED_IP = "paired_desktop_ip";
    private static final String KEY_LAST_RESULT = "last_result";
    private static final String KEY_LAST_ENFORCEMENT_STATUS = "last_enforcement_status";
    private static final String KEY_LAST_REASON = "last_reason";
    private static final String TOKEN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    public static final class TrackedDevice {
        public final String deviceId;
        public final String name;
        public final String ip;
        public final String mac;
        public String authorizationStatus; // AUTHORIZED or UNAUTHORIZED
        public String enforcementStatus;   // MONITORING_ONLY, ENFORCEMENT_FAILED, etc.
        public String source;
        public String updatedAt;

        public TrackedDevice(String deviceId, String name, String ip, String mac,
                             String authorizationStatus, String enforcementStatus,
                             String source, String updatedAt) {
            this.deviceId = deviceId;
            this.name = name;
            this.ip = ip;
            this.mac = mac;
            this.authorizationStatus = authorizationStatus;
            this.enforcementStatus = enforcementStatus;
            this.source = source;
            this.updatedAt = updatedAt;
        }
    }

    private static CompanionStateStore instance;
    private final SharedPreferences prefs;
    private final Map<String, TrackedDevice> devices = new LinkedHashMap<>();
    private final List<String> logs = new ArrayList<>();
    private final SimpleDateFormat fmt = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private CompanionStateStore(Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        if (prefs.getString(KEY_TOKEN, null) == null) {
            regenerateToken();
        }
    }

    public static synchronized CompanionStateStore get(Context context) {
        if (instance == null) {
            instance = new CompanionStateStore(context);
        }
        return instance;
    }

    public synchronized String getPairingToken() {
        String token = prefs.getString(KEY_TOKEN, null);
        if (token == null || token.isEmpty()) {
            token = regenerateToken();
        }
        return token;
    }

    public synchronized String regenerateToken() {
        SecureRandom rng = new SecureRandom();
        StringBuilder sb = new StringBuilder(20);
        for (int i = 0; i < 20; i++) {
            sb.append(TOKEN_ALPHABET.charAt(rng.nextInt(TOKEN_ALPHABET.length())));
        }
        String token = sb.toString();
        prefs.edit().putString(KEY_TOKEN, token).remove(KEY_PAIRED_IP).apply();
        addLog("Generated new pairing token. Update token in WIFINEXUS Desktop.");
        return token;
    }

    public synchronized boolean verifySignedRequest(String tokenHeader, String timestampHeader,
                                                    String commandHeader, String body, String signatureHeader) {
        if (tokenHeader == null || timestampHeader == null || commandHeader == null || signatureHeader == null) {
            return false;
        }
        String expectedToken = getPairingToken();
        if (!MessageDigest.isEqual(
                expectedToken.getBytes(StandardCharsets.UTF_8),
                tokenHeader.getBytes(StandardCharsets.UTF_8))) {
            return false;
        }
        try {
            long reqTime = Long.parseLong(timestampHeader.trim());
            long skew = Math.abs(System.currentTimeMillis() - reqTime);
            if (skew > 300_000L) {
                addLog("Rejected command with expired timestamp skew (" + skew + " ms)");
                return false;
            }
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(expectedToken.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String canonical = timestampHeader.trim() + ":" + commandHeader.trim() + ":" + body;
            String computed = Base64.encodeToString(
                    mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
            return MessageDigest.isEqual(
                    computed.getBytes(StandardCharsets.UTF_8),
                    signatureHeader.trim().getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            return false;
        }
    }

    public synchronized void recordPairedDesktop(String desktopIp) {
        if (desktopIp != null && !desktopIp.isEmpty()) {
            prefs.edit().putString(KEY_PAIRED_IP, desktopIp).apply();
        }
    }

    public synchronized String getPairedDesktopIp() {
        return prefs.getString(KEY_PAIRED_IP, "Not paired yet");
    }

    public synchronized void upsertDevice(String deviceId, String name, String ip, String mac,
                                          String authStatus, String enforcementStatus, String source) {
        String key = (ip != null && !ip.isEmpty()) ? ip : deviceId;
        if (key == null || key.isEmpty()) return;
        String now = fmt.format(new Date());
        devices.put(key, new TrackedDevice(
                deviceId != null ? deviceId : "-",
                (name != null && !name.isEmpty()) ? name : "Device " + key,
                ip != null ? ip : "-",
                (mac != null && !mac.isEmpty()) ? mac : "Restricted (Android 10+)",
                authStatus,
                enforcementStatus,
                source,
                now
        ));
    }

    public synchronized List<TrackedDevice> getTrackedDevices() {
        return new ArrayList<>(devices.values());
    }

    public synchronized void recordLastEnforcement(String status, String message, String reason) {
        prefs.edit()
                .putString(KEY_LAST_ENFORCEMENT_STATUS, status)
                .putString(KEY_LAST_RESULT, message)
                .putString(KEY_LAST_REASON, reason != null ? reason : "")
                .apply();
        addLog("[" + status + "] " + message);
    }

    public synchronized String getLastEnforcementStatus() {
        return prefs.getString(KEY_LAST_ENFORCEMENT_STATUS, "MONITORING_ONLY");
    }

    public synchronized String getLastResult() {
        return prefs.getString(KEY_LAST_RESULT, "Waiting for WIFINEXUS Desktop connection...");
    }

    public synchronized String getLastReason() {
        return prefs.getString(KEY_LAST_REASON, "");
    }

    public synchronized void addLog(String message) {
        String entry = "[" + fmt.format(new Date()) + "] " + message;
        if (logs.size() >= 100) {
            logs.remove(0);
        }
        logs.add(entry);
    }

    public synchronized List<String> getLogs() {
        return new ArrayList<>(logs);
    }
}
