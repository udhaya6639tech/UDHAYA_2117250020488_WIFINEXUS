package com.wifinexus.network;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;

/**
 * Thread-safe cloud-side relay state for the outbound HTTPS Laptop Bridge Agent.
 *
 * Why this exists:
 *  A cloud-hosted Java backend (Render / Railway / Docker) cannot directly reach an
 *  ESP32 controller or run Nmap on a private mobile hotspot subnet (e.g., 10.44.22.0/24).
 *  Instead, the laptop-side bridge agent connects OUTBOUND over HTTPS with
 *  X-WIFINEXUS-BRIDGE-TOKEN, pushes real ESP32 / Nmap telemetry, and picks up queued
 *  commands (SAFE, ALERT, PING, NETWORK_SCAN) to execute on the physical LAN.
 *
 * Honesty guarantee:
 *  If no authenticated bridge heartbeat arrives within BRIDGE_STALE_MS (15 seconds),
 *  the bridge and ESP32 are strictly reported as DISCONNECTED / OFFLINE.
 */
public final class BridgeRelayState {

    public static final long BRIDGE_STALE_MS = 15_000L;

    public static final class BridgeTelemetry {
        public final String agentHost;
        public final long lastSyncEpochMs;
        public final String lastSyncIso;

        // Real ESP32 telemetry from laptop TCP port 5000
        public final boolean tcpServerRunning;
        public final int tcpPort;
        public final boolean esp32Connected;
        public final String esp32Ip;
        public final String lastHeartbeat;
        public final String lastCommand;
        public final List<String> esp32Events;

        // Real local network context from laptop
        public final String interfaceName;
        public final String localIp;
        public final String gatewayIp;
        public final String scanSubnet;

        // Real AP summary from laptop
        public final String apMode;
        public final String apAdapter;
        public final String apSummary;
        public final boolean apSupportsEnforcement;

        public BridgeTelemetry(String agentHost, long lastSyncEpochMs,
                               boolean tcpServerRunning, int tcpPort, boolean esp32Connected,
                               String esp32Ip, String lastHeartbeat, String lastCommand,
                               List<String> esp32Events,
                               String interfaceName, String localIp, String gatewayIp, String scanSubnet,
                               String apMode, String apAdapter, String apSummary, boolean apSupportsEnforcement) {
            this.agentHost = agentHost;
            this.lastSyncEpochMs = lastSyncEpochMs;
            this.lastSyncIso = Instant.ofEpochMilli(lastSyncEpochMs).toString();
            this.tcpServerRunning = tcpServerRunning;
            this.tcpPort = tcpPort;
            this.esp32Connected = esp32Connected;
            this.esp32Ip = esp32Ip;
            this.lastHeartbeat = lastHeartbeat;
            this.lastCommand = lastCommand;
            this.esp32Events = esp32Events != null ? List.copyOf(esp32Events) : List.of();
            this.interfaceName = interfaceName;
            this.localIp = localIp;
            this.gatewayIp = gatewayIp;
            this.scanSubnet = scanSubnet;
            this.apMode = apMode;
            this.apAdapter = apAdapter;
            this.apSummary = apSummary;
            this.apSupportsEnforcement = apSupportsEnforcement;
        }
    }

    public static final class BridgeScanHost {
        public final String ipAddress;
        public final String hostname;
        public final String macAddress;

        public BridgeScanHost(String ipAddress, String hostname, String macAddress) {
            this.ipAddress = ipAddress;
            this.hostname = hostname;
            this.macAddress = macAddress;
        }
    }

    public static final class BridgeScanSnapshot {
        public final String timestamp;
        public final String message;
        public final String interfaceName;
        public final String localIp;
        public final String gatewayIp;
        public final String scanSubnet;
        public final List<BridgeScanHost> hosts;

        public BridgeScanSnapshot(String timestamp, String message,
                                  String interfaceName, String localIp, String gatewayIp, String scanSubnet,
                                  List<BridgeScanHost> hosts) {
            this.timestamp = timestamp;
            this.message = message;
            this.interfaceName = interfaceName;
            this.localIp = localIp;
            this.gatewayIp = gatewayIp;
            this.scanSubnet = scanSubnet;
            this.hosts = hosts != null ? List.copyOf(hosts) : List.of();
        }
    }

    public static final class QueuedCommand {
        public final String commandId;
        public final String type; // ESP32_COMMAND | NETWORK_SCAN
        public final String payload; // SAFE | ALERT | PING | auto
        public final long createdMs;

        public QueuedCommand(String commandId, String type, String payload) {
            this.commandId = commandId;
            this.type = type;
            this.payload = payload;
            this.createdMs = System.currentTimeMillis();
        }
    }

    public static final class CommandOutcome {
        public final String commandId;
        public final boolean success;
        public final String message;
        public final String detail;

        public CommandOutcome(String commandId, boolean success, String message, String detail) {
            this.commandId = commandId;
            this.success = success;
            this.message = message;
            this.detail = detail;
        }
    }

    private static volatile BridgeTelemetry latestTelemetry;
    private static volatile BridgeScanSnapshot latestScan;
    private static final ConcurrentLinkedQueue<QueuedCommand> pendingCommands = new ConcurrentLinkedQueue<>();
    private static final ConcurrentHashMap<String, CompletableFuture<CommandOutcome>> inflightFutures = new ConcurrentHashMap<>();

    private BridgeRelayState() {
    }

    public static void updateTelemetry(BridgeTelemetry telemetry) {
        latestTelemetry = telemetry;
    }

    public static BridgeTelemetry getLatestTelemetry() {
        return latestTelemetry;
    }

    public static boolean isBridgeOnline() {
        BridgeTelemetry t = latestTelemetry;
        return t != null && (System.currentTimeMillis() - t.lastSyncEpochMs) <= BRIDGE_STALE_MS;
    }

    public static void updateScanSnapshot(BridgeScanSnapshot snapshot) {
        latestScan = snapshot;
    }

    public static BridgeScanSnapshot getLatestScanSnapshot() {
        return latestScan;
    }

    public static List<QueuedCommand> drainPendingCommands() {
        List<QueuedCommand> out = new ArrayList<>();
        QueuedCommand cmd;
        long now = System.currentTimeMillis();
        while ((cmd = pendingCommands.poll()) != null) {
            if (now - cmd.createdMs <= 60_000L) {
                out.add(cmd);
            }
        }
        return out;
    }

    public static CommandOutcome dispatchAndAwait(String type, String payload, long timeoutSeconds) {
        if (!isBridgeOnline()) {
            return new CommandOutcome("", false, "Laptop Bridge Agent is DISCONNECTED.", "Start start-laptop-bridge.sh on your Ubuntu laptop.");
        }
        String id = UUID.randomUUID().toString();
        CompletableFuture<CommandOutcome> future = new CompletableFuture<>();
        inflightFutures.put(id, future);
        pendingCommands.offer(new QueuedCommand(id, type, payload));
        try {
            return future.get(timeoutSeconds, TimeUnit.SECONDS);
        } catch (Exception e) {
            return new CommandOutcome(id, false,
                    "Timed out waiting for Laptop Bridge Agent response (" + timeoutSeconds + "s).",
                    e.getMessage());
        } finally {
            inflightFutures.remove(id);
        }
    }

    /**
     * Fire-and-forget enqueue (e.g., syncing SAFE/ALERT after a device authorization change).
     */
    public static void enqueueAsync(String type, String payload) {
        if (!isBridgeOnline()) {
            return;
        }
        pendingCommands.offer(new QueuedCommand(UUID.randomUUID().toString(), type, payload));
    }

    public static void completeCommand(CommandOutcome outcome) {
        if (outcome == null || outcome.commandId == null) {
            return;
        }
        CompletableFuture<CommandOutcome> f = inflightFutures.remove(outcome.commandId);
        if (f != null) {
            f.complete(outcome);
        }
    }

    public static List<String> getSafeEvents() {
        BridgeTelemetry t = latestTelemetry;
        return t != null ? t.esp32Events : Collections.emptyList();
    }
}
