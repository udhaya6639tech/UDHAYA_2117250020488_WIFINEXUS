package com.wifinexus.hotspotcontroller;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Authenticated HTTP/JSON command server running on the Samsung phone.
 * Only accepts requests signed with the paired WIFINEXUS Desktop token + HMAC-SHA256.
 */
public class HotspotCommandServer {

    public interface Listener {
        void onStateChanged();
        void onUnauthorizedDeviceAlert(String deviceName, String ip, String mac);
        void onDeviceAuthorized(String ip);
    }

    private final Context context;
    private final int port;
    private final Listener listener;
    private final CompanionStateStore store;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile ServerSocket serverSocket;
    private volatile ExecutorService pool;

    public HotspotCommandServer(Context context, int port, Listener listener) {
        this.context = context.getApplicationContext();
        this.port = port;
        this.listener = listener;
        this.store = CompanionStateStore.get(context);
    }

    public boolean isRunning() {
        return running.get();
    }

    public int getPort() {
        return port;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        pool = Executors.newCachedThreadPool();
        Thread acceptThread = new Thread(this::acceptLoop, "WIFINEXUS-ANDROID-HTTP");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        ServerSocket ss = serverSocket;
        serverSocket = null;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
            }
        }
        ExecutorService exec = pool;
        pool = null;
        if (exec != null) {
            exec.shutdownNow();
        }
        store.addLog("Companion server stopped.");
        notifyUi();
    }

    private void acceptLoop() {
        try (ServerSocket ss = new ServerSocket()) {
            ss.setReuseAddress(true);
            ss.bind(new InetSocketAddress("0.0.0.0", port));
            serverSocket = ss;
            store.addLog("Companion server listening on port " + port);
            notifyUi();

            while (running.get() && !ss.isClosed()) {
                Socket client = ss.accept();
                ExecutorService exec = pool;
                if (exec != null && !exec.isShutdown()) {
                    exec.submit(() -> handleClient(client));
                } else {
                    client.close();
                }
            }
        } catch (IOException e) {
            if (running.get()) {
                store.addLog("Server error: " + e.getMessage());
            }
        } finally {
            running.set(false);
            notifyUi();
        }
    }

    private void handleClient(Socket socket) {
        String remoteIp = socket.getInetAddress() != null ? socket.getInetAddress().getHostAddress() : "unknown";
        try (Socket s = socket) {
            s.setSoTimeout(6000);
            BufferedInputStream in = new BufferedInputStream(s.getInputStream());

            // Read HTTP headers up to \r\n\r\n
            byte[] buf = new byte[16384];
            int total = 0;
            int headerEnd = -1;
            while (total < buf.length) {
                int b = in.read();
                if (b == -1) break;
                buf[total++] = (byte) b;
                if (total >= 4
                        && buf[total - 4] == '\r' && buf[total - 3] == '\n'
                        && buf[total - 2] == '\r' && buf[total - 1] == '\n') {
                    headerEnd = total;
                    break;
                }
            }
            if (headerEnd < 0) {
                sendJson(socket.getOutputStream(), 400, "{\"error\":\"Malformed HTTP request\"}");
                return;
            }

            String headerBlock = new String(buf, 0, headerEnd, StandardCharsets.UTF_8);
            String[] lines = headerBlock.split("\r\n");
            if (lines.length == 0) {
                sendJson(socket.getOutputStream(), 400, "{\"error\":\"Empty request\"}");
                return;
            }

            String[] reqLine = lines[0].split(" ");
            String method = reqLine.length > 0 ? reqLine[0] : "";
            String path = reqLine.length > 1 ? reqLine[1] : "/";

            Map<String, String> headers = new HashMap<>();
            for (int i = 1; i < lines.length; i++) {
                int idx = lines[i].indexOf(':');
                if (idx > 0) {
                    headers.put(
                            lines[i].substring(0, idx).trim().toLowerCase(Locale.US),
                            lines[i].substring(idx + 1).trim()
                    );
                }
            }

            int contentLength = 0;
            try {
                if (headers.containsKey("content-length")) {
                    contentLength = Math.min(65536, Math.max(0, Integer.parseInt(headers.get("content-length"))));
                }
            } catch (NumberFormatException ignored) {
            }

            byte[] bodyBytes = new byte[contentLength];
            int readSoFar = 0;
            while (readSoFar < contentLength) {
                int r = in.read(bodyBytes, readSoFar, contentLength - readSoFar);
                if (r == -1) break;
                readSoFar += r;
            }
            String body = new String(bodyBytes, 0, readSoFar, StandardCharsets.UTF_8);

            if (!"POST".equalsIgnoreCase(method) || !"/api/command".equals(path)) {
                sendJson(socket.getOutputStream(), 404, "{\"error\":\"Unsupported endpoint\"}");
                return;
            }

            String token = headers.get("x-wifinexus-token");
            String timestamp = headers.get("x-wifinexus-timestamp");
            String cmdHeader = headers.get("x-wifinexus-command");
            String signature = headers.get("x-wifinexus-signature");

            if (!store.verifySignedRequest(token, timestamp, cmdHeader, body, signature)) {
                store.addLog("Rejected unauthorized request from " + remoteIp);
                notifyUi();
                sendJson(socket.getOutputStream(), 401,
                        "{\"error\":\"Unauthorized: invalid pairing token or HMAC signature\"}");
                return;
            }

            store.recordPairedDesktop(remoteIp);
            String responseJson = dispatchCommand(remoteIp, body);
            sendJson(socket.getOutputStream(), 200, responseJson);

        } catch (Exception e) {
            store.addLog("Client error (" + remoteIp + "): " + e.getMessage());
        }
    }

    private String dispatchCommand(String remoteIp, String body) {
        try {
            JSONObject req = new JSONObject(body);
            String command = req.optString("command", "").trim().toUpperCase(Locale.US);
            JSONObject payload = req.optJSONObject("payload");
            if (payload == null) payload = new JSONObject();

            HotspotStateInspector.HotspotInfo info = HotspotStateInspector.inspect(context);

            switch (command) {
                case "GET_HOTSPOT_STATUS": {
                    JSONObject res = new JSONObject();
                    res.put("ok", true);
                    res.put("paired", true);
                    res.put("hotspot_active", info.hotspotActive);
                    res.put("hotspot_interface", info.interfaceName);
                    res.put("hotspot_ip", info.gatewayIp);
                    res.put("device_model", info.deviceModel);
                    res.put("android_version", info.androidVersion + " (API " + info.apiLevel + ")");
                    res.put("enforcement_capability", info.capabilityCode);
                    res.put("capability_explanation", info.capabilityExplanation);
                    res.put("last_result", store.getLastResult());
                    store.addLog("RX GET_HOTSPOT_STATUS from " + remoteIp);
                    notifyUi();
                    return res.toString();
                }

                case "GET_CONNECTED_DEVICES": {
                    JSONArray arr = new JSONArray();
                    // Include paired desktop & tracked devices
                    List<CompanionStateStore.TrackedDevice> tracked = store.getTrackedDevices();
                    for (CompanionStateStore.TrackedDevice d : tracked) {
                        JSONObject item = new JSONObject();
                        item.put("device_id", d.deviceId);
                        item.put("name", d.name);
                        item.put("ip", d.ip);
                        item.put("mac", d.mac);
                        item.put("status", d.authorizationStatus);
                        item.put("enforcement_status", d.enforcementStatus);
                        item.put("source", d.source);
                        arr.put(item);
                    }
                    JSONObject res = new JSONObject();
                    res.put("ok", true);
                    res.put("hotspot_active", info.hotspotActive);
                    res.put("devices", arr);
                    res.put("discovery_note",
                            "Android 10+ SELinux restricts /proc/net/arp and TetheringEventCallback.onClientsChanged to system apps. "
                                    + "Showing synchronized WIFINEXUS hotspot devices.");
                    store.addLog("RX GET_CONNECTED_DEVICES from " + remoteIp + " (" + arr.length() + " tracked)");
                    notifyUi();
                    return res.toString();
                }

                case "MARK_UNAUTHORIZED":
                case "DISCONNECT_DEVICE": {
                    String devId = payload.optString("device_id", "-");
                    String name = payload.optString("name", "Unknown Device");
                    String ip = payload.optString("ip", "");
                    String mac = payload.optString("mac", "");
                    String type = payload.optString("type", "");

                    // Infrastructure safety check on phone side too
                    if (ip.equals(info.gatewayIp) || ip.equals(remoteIp) || "ESP32".equalsIgnoreCase(type)) {
                        String err = "Safety protection refused disconnecting infrastructure device (" + ip + ")";
                        store.recordLastEnforcement("ENFORCEMENT_FAILED", err, err);
                        notifyUi();
                        JSONObject fail = new JSONObject();
                        fail.put("ok", false);
                        fail.put("verified", false);
                        fail.put("enforcement_status", "ENFORCEMENT_FAILED");
                        fail.put("message", err);
                        fail.put("reason", err);
                        return fail.toString();
                    }

                    // Honest Android capability check: third-party APK cannot obtain TETHER_PRIVILEGED
                    String msg = "Device '" + name + "' (" + ip + ") marked UNAUTHORIZED on phone. "
                            + "Owner alert notification raised with Hotspot Settings shortcut.";
                    String reason = info.capabilityExplanation;

                    store.upsertDevice(devId, name, ip, mac, "UNAUTHORIZED", "MONITORING_ONLY", "Desktop Command");
                    store.recordLastEnforcement("MONITORING_ONLY", msg, reason);

                    if (listener != null) {
                        listener.onUnauthorizedDeviceAlert(name, ip, mac);
                    }
                    notifyUi();

                    JSONObject res = new JSONObject();
                    res.put("ok", true);
                    res.put("verified", false);
                    res.put("enforcement_status", "MONITORING_ONLY");
                    res.put("message", msg);
                    res.put("reason", reason);
                    return res.toString();
                }

                case "AUTHORIZE_DEVICE":
                case "RESTORE_DEVICE_ACCESS": {
                    String devId = payload.optString("device_id", "-");
                    String name = payload.optString("name", "Device");
                    String ip = payload.optString("ip", "");
                    String mac = payload.optString("mac", "");

                    String msg = "Device '" + name + "' (" + ip + ") marked AUTHORIZED on phone.";
                    String reason = "Android OS restricts programmatic SoftAP allowlist modification to system apps (TETHER_PRIVILEGED). "
                            + "If manually blocked in Samsung Hotspot Settings earlier, remove it there to restore access.";

                    store.upsertDevice(devId, name, ip, mac, "AUTHORIZED", "MONITORING_ONLY", "Desktop Command");
                    store.recordLastEnforcement("MONITORING_ONLY", msg, reason);

                    if (listener != null) {
                        listener.onDeviceAuthorized(ip);
                    }
                    notifyUi();

                    JSONObject res = new JSONObject();
                    res.put("ok", true);
                    res.put("verified", false);
                    res.put("enforcement_status", "MONITORING_ONLY");
                    res.put("message", msg);
                    res.put("reason", reason);
                    return res.toString();
                }

                case "GET_ENFORCEMENT_RESULT": {
                    JSONObject res = new JSONObject();
                    res.put("ok", true);
                    res.put("verified", false);
                    res.put("enforcement_status", store.getLastEnforcementStatus());
                    res.put("message", store.getLastResult());
                    res.put("reason", store.getLastReason().isEmpty() ? info.capabilityExplanation : store.getLastReason());
                    store.addLog("RX GET_ENFORCEMENT_RESULT from " + remoteIp);
                    notifyUi();
                    return res.toString();
                }

                default: {
                    JSONObject res = new JSONObject();
                    res.put("ok", false);
                    res.put("verified", false);
                    res.put("enforcement_status", "ENFORCEMENT_FAILED");
                    res.put("message", "Unknown command: " + command);
                    res.put("reason", "Supported commands: GET_HOTSPOT_STATUS, GET_CONNECTED_DEVICES, "
                            + "MARK_UNAUTHORIZED, AUTHORIZE_DEVICE, DISCONNECT_DEVICE, RESTORE_DEVICE_ACCESS, GET_ENFORCEMENT_RESULT");
                    return res.toString();
                }
            }
        } catch (Exception e) {
            return "{\"ok\":false,\"verified\":false,\"enforcement_status\":\"ENFORCEMENT_FAILED\",\"message\":\""
                    + e.getMessage().replace("\"", "'") + "\"}";
        }
    }

    private void sendJson(OutputStream out, int statusCode, String json) throws IOException {
        byte[] payload = json.getBytes(StandardCharsets.UTF_8);
        String reason = statusCode == 200 ? "OK"
                : (statusCode == 401 ? "Unauthorized" : (statusCode == 404 ? "Not Found" : "Bad Request"));
        String header = "HTTP/1.1 " + statusCode + " " + reason + "\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + payload.length + "\r\n"
                + "Connection: close\r\n\r\n";
        out.write(header.getBytes(StandardCharsets.UTF_8));
        out.write(payload);
        out.flush();
    }

    private void notifyUi() {
        if (listener != null) {
            listener.onStateChanged();
        }
    }
}
