package com.wifinexus.network;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DeviceStatusUpdater;
import com.wifinexus.database.DeviceValidator;
import com.wifinexus.database.Esp32CommandDAO;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.database.ServerSecurityMonitor;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

public class WifinexusTcpServer {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final long ACK_TIMEOUT_MS = 3000L;

    private static final Object esp32Lock = new Object();
    private static final Object commandTxLock = new Object();

    public static final class CommandExecutionResult {
        public final long commandId;
        public final String command;
        public final String esp32Ip;
        public final boolean sent;
        public final boolean acknowledged;
        public final boolean deduplicated;
        public final String deliveryStatus;
        public final String ackMessage;
        public final String errorDetails;
        public final long latencyMs;

        public CommandExecutionResult(long commandId, String command, String esp32Ip,
                                      boolean sent, boolean acknowledged, boolean deduplicated,
                                      String deliveryStatus, String ackMessage,
                                      String errorDetails, long latencyMs) {
            this.commandId = commandId;
            this.command = command;
            this.esp32Ip = esp32Ip;
            this.sent = sent;
            this.acknowledged = acknowledged;
            this.deduplicated = deduplicated;
            this.deliveryStatus = deliveryStatus;
            this.ackMessage = ackMessage;
            this.errorDetails = errorDetails;
            this.latencyMs = latencyMs;
        }
    }

    private static final class PendingCommand {
        final long commandId;
        final String command;
        final long sentAtMs;
        final CompletableFuture<String> ackFuture = new CompletableFuture<>();

        PendingCommand(long commandId, String command, long sentAtMs) {
            this.commandId = commandId;
            this.command = command;
            this.sentAtMs = sentAtMs;
        }
    }

    private static volatile ExecutorService threadPool;
    private static final AtomicBoolean serverStarted = new AtomicBoolean(false);
    private static volatile ServerSocket activeServerSocket;

    private static volatile Socket esp32Socket;
    private static volatile PrintWriter esp32Writer;
    private static volatile Thread activeReaderThread;
    private static volatile String connectedEsp32Ip;
    private static volatile String lastHeartbeatTime = "Never";
    private static volatile String lastCommandSent = "None";
    private static volatile String lastCommandStatus = "IDLE";
    private static volatile String lastAcknowledgedCommand = "None";
    private static volatile String lastAckTime = "Never";
    private static volatile String lastAckMessage = "None";
    private static volatile Boolean confirmedAlertActive = null;
    private static volatile Boolean confirmedBuzzerActive = null;
    private static volatile PendingCommand pendingCommand = null;
    private static volatile String lastServerError = null;
    private static volatile int activePort = 5000;

    private static final List<String> esp32EventLog = new ArrayList<>();
    private static final CopyOnWriteArrayList<Runnable> statusListeners = new CopyOnWriteArrayList<>();
    private static volatile java.util.Set<String> bridgeAuthorizedIps = null;
    private static volatile Boolean bridgeGlobalSafe = null;

    public static void setBridgeCloudState(java.util.Set<String> authorizedIps, boolean globalSafe) {
        bridgeAuthorizedIps = authorizedIps != null ? java.util.Set.copyOf(authorizedIps) : null;
        bridgeGlobalSafe = globalSafe;
    }

    public static void clearBridgeCloudState() {
        bridgeAuthorizedIps = null;
        bridgeGlobalSafe = null;
    }

    public static void addStatusListener(Runnable listener) {
        if (listener != null) {
            statusListeners.add(listener);
        }
    }

    public static void removeStatusListener(Runnable listener) {
        if (listener != null) {
            statusListeners.remove(listener);
        }
    }

    private static void notifyStatusListeners() {
        for (Runnable r : statusListeners) {
            try {
                r.run();
            } catch (Exception ignored) {
                // Listener exceptions must not crash TCP server threads
            }
        }
    }

    private static void appendEsp32Event(String event) {
        String entry = "[" + LocalDateTime.now().format(TIME_FMT) + "] " + event;
        synchronized (esp32EventLog) {
            if (esp32EventLog.size() >= 200) {
                esp32EventLog.remove(0);
            }
            esp32EventLog.add(entry);
        }
        notifyStatusListeners();
    }

    public static List<String> getEsp32EventLog() {
        synchronized (esp32EventLog) {
            return new ArrayList<>(esp32EventLog);
        }
    }

    public static boolean isRunning() {
        return serverStarted.get();
    }

    public static int getPort() {
        return activePort;
    }

    public static String getLastServerError() {
        return lastServerError;
    }

    public static boolean isEsp32Connected() {
        synchronized (esp32Lock) {
            return esp32Writer != null && esp32Socket != null && !esp32Socket.isClosed();
        }
    }

    public static String getConnectedEsp32Ip() {
        return connectedEsp32Ip;
    }

    public static String getLastHeartbeatTime() {
        return lastHeartbeatTime;
    }

    public static String getLastCommandSent() {
        return lastCommandSent;
    }

    public static String getLastCommandStatus() {
        return lastCommandStatus;
    }

    public static String getLastAcknowledgedCommand() {
        return lastAcknowledgedCommand;
    }

    public static String getLastAckTime() {
        return lastAckTime;
    }

    public static String getLastAckMessage() {
        return lastAckMessage;
    }

    public static Boolean getConfirmedAlertActive() {
        return confirmedAlertActive;
    }

    public static Boolean getConfirmedBuzzerActive() {
        return confirmedBuzzerActive;
    }

    /**
     * Starts the TCP server on a background daemon thread so Swing never blocks.
     */
    public static void startServer() {
        if (!serverStarted.compareAndSet(false, true)) {
            AppLogger.info("TCP-SERVER", "TCP Server is already running on port " + activePort);
            return;
        }

        activePort = AppConfig.getTcpPort();
        lastServerError = null;
        threadPool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "WIFINEXUS-TCP-WORKER");
            t.setDaemon(true);
            return t;
        });

        Thread serverThread = new Thread(WifinexusTcpServer::runServer, "WIFINEXUS-TCP-SERVER");
        serverThread.setDaemon(true);
        serverThread.start();
    }

    /**
     * Gracefully stops the TCP server and disconnects any active ESP32 socket.
     */
    public static void stopServer() {
        if (!serverStarted.compareAndSet(true, false)) {
            return;
        }

        AppLogger.info("TCP-SERVER", "Shutting down TCP server...");

        ServerSocket ss = activeServerSocket;
        activeServerSocket = null;
        if (ss != null && !ss.isClosed()) {
            try {
                ss.close();
            } catch (IOException ignored) {
                // Ignore close exception
            }
        }

        synchronized (esp32Lock) {
            if (esp32Socket != null && !esp32Socket.isClosed()) {
                try {
                    esp32Socket.close();
                } catch (IOException ignored) {
                    // Ignore
                }
            }
            esp32Socket = null;
            esp32Writer = null;
            activeReaderThread = null;
            connectedEsp32Ip = null;
            confirmedAlertActive = null;
            confirmedBuzzerActive = null;
            lastCommandStatus = "DISCONNECTED";
        }

        ExecutorService pool = threadPool;
        threadPool = null;
        if (pool != null) {
            pool.shutdownNow();
        }

        appendEsp32Event("TCP server stopped.");
    }

    /**
     * Backward-compatible entry point. Transmits the command and waits for
     * real ESP32 hardware acknowledgement (ACK:ALERT / ACK:SAFE / STATUS:...).
     */
    public static boolean sendCommandToESP32(String command) {
        CommandExecutionResult res = sendCommandWithAck(command, "SYSTEM");
        return res.acknowledged || (res.sent && "PING".equalsIgnoreCase(res.command));
    }

    /**
     * Sends a line-delimited command to the connected ESP32, awaits real hardware
     * acknowledgement over TCP, updates confirmed GPIO LED/buzzer state ONLY after
     * acknowledgement, and records delivery/ACK/failure telemetry in MySQL.
     */
    public static CommandExecutionResult sendCommandWithAck(String command, String triggerSource) {
        if (command == null || command.isBlank()) {
            return new CommandExecutionResult(-1, "", "", false, false, false,
                    "FAILED", null, "Command is empty", 0);
        }

        String normalized = command.trim().toUpperCase();
        String source = (triggerSource == null || triggerSource.isBlank()) ? "SYSTEM" : triggerSource.trim();
        boolean isAuto = source.toUpperCase().startsWith("AUTO");

        // Never block the ESP32 reader thread waiting on its own readLine() loop
        if (Thread.currentThread() == activeReaderThread) {
            ExecutorService pool = threadPool;
            if (pool != null && !pool.isShutdown()) {
                pool.submit(() -> sendCommandWithAck(normalized, source));
            }
            return new CommandExecutionResult(-1, normalized, connectedEsp32Ip != null ? connectedEsp32Ip : "",
                    true, false, false, "DISPATCHED_ASYNC", null, null, 0);
        }

        synchronized (commandTxLock) {
            String targetIp;
            synchronized (esp32Lock) {
                if (esp32Writer == null || esp32Socket == null || esp32Socket.isClosed()) {
                    AppLogger.warn("ESP32", "Cannot send '" + normalized + "' [" + source + "]: ESP32 is not connected.");
                    lastCommandStatus = "DISCONNECTED";
                    if (bridgeAuthorizedIps == null) {
                        Esp32CommandDAO.logCommandDispatch("DISCONNECTED", normalized, source,
                                "NOT_CONNECTED", "ESP32 hardware is not connected to TCP port " + activePort);
                    }
                    return new CommandExecutionResult(-1, normalized, "", false, false, false,
                            "NOT_CONNECTED", null, "ESP32 hardware is not connected to TCP port " + activePort, 0);
                }
                targetIp = connectedEsp32Ip != null ? connectedEsp32Ip : "UNKNOWN";
            }

            // Prevent duplicate automatic ALERT/SAFE floods every 30s when ESP32 has already acknowledged that exact state
            if (isAuto && "ACKNOWLEDGED".equals(lastCommandStatus)) {
                if ("ALERT".equals(normalized) && Boolean.TRUE.equals(confirmedAlertActive)) {
                    return new CommandExecutionResult(-1, normalized, targetIp, true, true, true,
                            "ACKNOWLEDGED", lastAckMessage, null, 0);
                }
                if ("SAFE".equals(normalized) && Boolean.FALSE.equals(confirmedAlertActive)) {
                    return new CommandExecutionResult(-1, normalized, targetIp, true, true, true,
                            "ACKNOWLEDGED", lastAckMessage, null, 0);
                }
            }

            boolean expectsAck = "ALERT".equals(normalized) || "THREAT".equals(normalized)
                    || "SAFE".equals(normalized) || "STATUS".equals(normalized);

            long cmdId = -1L;
            if (bridgeAuthorizedIps == null) {
                cmdId = Esp32CommandDAO.logCommandDispatch(
                        targetIp, normalized, source,
                        expectsAck ? "PENDING_ACK" : "SENT", null
                );
            }

            long startMs = System.currentTimeMillis();
            PendingCommand pending = expectsAck ? new PendingCommand(cmdId, normalized, startMs) : null;

            synchronized (esp32Lock) {
                if (esp32Writer == null || esp32Socket == null || esp32Socket.isClosed()) {
                    if (bridgeAuthorizedIps == null) {
                        Esp32CommandDAO.markCommandFailed(cmdId, "NOT_CONNECTED", "ESP32 disconnected before write");
                    }
                    lastCommandStatus = "DISCONNECTED";
                    return new CommandExecutionResult(cmdId, normalized, targetIp, false, false, false,
                            "NOT_CONNECTED", null, "ESP32 disconnected before write", 0);
                }

                pendingCommand = pending;
                lastCommandSent = normalized + " (" + LocalDateTime.now().format(TIME_FMT) + ")";
                lastCommandStatus = expectsAck ? "PENDING_ACK" : "SENT";

                esp32Writer.println(normalized);
                esp32Writer.flush();

                if (esp32Writer.checkError()) {
                    pendingCommand = null;
                    AppLogger.error("ESP32", "Failed to transmit '" + normalized + "' to ESP32 (" + targetIp + ").");
                    esp32Writer = null;
                    try {
                        esp32Socket.close();
                    } catch (IOException ignored) {
                        // Ignore
                    }
                    esp32Socket = null;
                    connectedEsp32Ip = null;
                    confirmedAlertActive = null;
                    confirmedBuzzerActive = null;
                    lastCommandStatus = "FAILED";
                    if (bridgeAuthorizedIps == null) {
                        Esp32CommandDAO.markCommandFailed(cmdId, "FAILED", "TCP socket write error");
                    }
                    appendEsp32Event("TX FAILED -> " + normalized + " (socket error)");
                    return new CommandExecutionResult(cmdId, normalized, targetIp, false, false, false,
                            "FAILED", null, "TCP socket write error", System.currentTimeMillis() - startMs);
                }
            }

            AppLogger.security("ESP32", "Sent command to ESP32 (" + targetIp + "): " + normalized
                    + " [trigger=" + source + ", cmdId=" + cmdId + ", status=" + lastCommandStatus + "]");
            appendEsp32Event("TX -> " + normalized + " [" + source + "]" + (expectsAck ? " (awaiting ACK)" : ""));

            if (!expectsAck) {
                return new CommandExecutionResult(cmdId, normalized, targetIp, true, false, false,
                        "SENT", "No ACK required by ESP32 firmware for PING", null,
                        System.currentTimeMillis() - startMs);
            }

            // Wait for real hardware ACK from ESP32 reader thread
            try {
                String ackReply = pending.ackFuture.get(ACK_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                long latency = System.currentTimeMillis() - startMs;
                return new CommandExecutionResult(cmdId, normalized, targetIp, true, true, false,
                        "ACKNOWLEDGED", ackReply, null, latency);
            } catch (TimeoutException te) {
                if (pendingCommand == pending) {
                    pendingCommand = null;
                }
                long latency = System.currentTimeMillis() - startMs;
                lastCommandStatus = "TIMEOUT";
                String err = "ESP32 did not acknowledge " + normalized + " within " + ACK_TIMEOUT_MS + "ms";
                AppLogger.warn("ESP32", err + " (cmdId=" + cmdId + ")");
                if (bridgeAuthorizedIps == null) {
                    Esp32CommandDAO.markCommandFailed(cmdId, "TIMEOUT", err);
                }
                appendEsp32Event("ACK TIMEOUT -> " + normalized + " (" + ACK_TIMEOUT_MS + "ms)");
                return new CommandExecutionResult(cmdId, normalized, targetIp, true, false, false,
                        "TIMEOUT", null, err, latency);
            } catch (Exception e) {
                if (pendingCommand == pending) {
                    pendingCommand = null;
                }
                long latency = System.currentTimeMillis() - startMs;
                lastCommandStatus = "FAILED";
                String err = "ACK wait interrupted for " + normalized + ": " + e.getMessage();
                if (bridgeAuthorizedIps == null) {
                    Esp32CommandDAO.markCommandFailed(cmdId, "FAILED", err);
                }
                return new CommandExecutionResult(cmdId, normalized, targetIp, true, false, false,
                        "FAILED", null, err, latency);
            }
        }
    }

    private static void handleEsp32Reply(String deviceIP, String trimmed) {
        String upper = trimmed.toUpperCase();
        String nowStr = LocalDateTime.now().format(TIME_FMT);
        PendingCommand pending = pendingCommand;

        if ("ACK:ALERT".equals(upper) || "ACK:THREAT".equals(upper)) {
            confirmedAlertActive = Boolean.TRUE;
            confirmedBuzzerActive = Boolean.TRUE;
            lastAcknowledgedCommand = "ALERT (" + nowStr + ")";
            lastAckTime = nowStr;
            lastAckMessage = trimmed;
            lastCommandStatus = "ACKNOWLEDGED";
            if (pending != null && ("ALERT".equals(pending.command) || "THREAT".equals(pending.command))) {
                long latency = System.currentTimeMillis() - pending.sentAtMs;
                pendingCommand = null;
                if (bridgeAuthorizedIps == null) {
                    Esp32CommandDAO.markCommandAcknowledged(pending.commandId, trimmed, "ON", "OFF", "ON", latency);
                }
                pending.ackFuture.complete(trimmed);
                AppLogger.security("ESP32", "Hardware CONFIRMED ALERT from " + deviceIP + " (" + trimmed
                        + ", Red LED GPIO19=ON, Buzzer GPIO23=ON, latency=" + latency + "ms)");
                appendEsp32Event("RX <- " + trimmed + " [CONFIRMED: Red LED ON, Buzzer GPIO23 ON, " + latency + "ms]");
            } else {
                appendEsp32Event("RX <- " + trimmed + " [CONFIRMED: Red LED ON, Buzzer GPIO23 ON]");
            }
            return;
        }

        if ("ACK:SAFE".equals(upper)) {
            confirmedAlertActive = Boolean.FALSE;
            confirmedBuzzerActive = Boolean.FALSE;
            lastAcknowledgedCommand = "SAFE (" + nowStr + ")";
            lastAckTime = nowStr;
            lastAckMessage = trimmed;
            lastCommandStatus = "ACKNOWLEDGED";
            if (pending != null && "SAFE".equals(pending.command)) {
                long latency = System.currentTimeMillis() - pending.sentAtMs;
                pendingCommand = null;
                if (bridgeAuthorizedIps == null) {
                    Esp32CommandDAO.markCommandAcknowledged(pending.commandId, trimmed, "OFF", "ON", "OFF", latency);
                }
                pending.ackFuture.complete(trimmed);
                AppLogger.security("ESP32", "Hardware CONFIRMED SAFE from " + deviceIP + " (" + trimmed
                        + ", Green LED GPIO18=ON, Red LED=OFF, Buzzer GPIO23=OFF, latency=" + latency + "ms)");
                appendEsp32Event("RX <- " + trimmed + " [CONFIRMED: Green LED ON, Buzzer OFF, " + latency + "ms]");
            } else {
                appendEsp32Event("RX <- " + trimmed + " [CONFIRMED: Green LED ON, Buzzer OFF]");
            }
            return;
        }

        if (upper.startsWith("STATUS:")) {
            boolean alertOn = upper.contains("ALERT=1");
            boolean buzzerOn = upper.contains("BUZZER=1");
            confirmedAlertActive = alertOn;
            confirmedBuzzerActive = buzzerOn;
            lastAcknowledgedCommand = "STATUS (" + nowStr + ")";
            lastAckTime = nowStr;
            lastAckMessage = trimmed;
            lastCommandStatus = "ACKNOWLEDGED";
            if (pending != null && "STATUS".equals(pending.command)) {
                long latency = System.currentTimeMillis() - pending.sentAtMs;
                pendingCommand = null;
                if (bridgeAuthorizedIps == null) {
                    Esp32CommandDAO.markCommandAcknowledged(
                            pending.commandId, trimmed,
                            alertOn ? "ON" : "OFF",
                            alertOn ? "OFF" : "ON",
                            buzzerOn ? "ON" : "OFF",
                            latency
                    );
                }
                pending.ackFuture.complete(trimmed);
                appendEsp32Event("RX <- " + trimmed + " [TELEMETRY CONFIRMED, " + latency + "ms]");
            } else {
                appendEsp32Event("RX <- " + trimmed);
            }
            return;
        }

        AppLogger.info("ESP32", "Message from " + deviceIP + ": " + trimmed);
        appendEsp32Event("RX <- " + trimmed);
    }

    private static void runServer() {
        AppLogger.info("TCP-SERVER", "Starting WIFINEXUS TCP Server on port " + activePort + "...");

        try (ServerSocket serverSocket = new ServerSocket()) {
            serverSocket.setReuseAddress(true);
            serverSocket.bind(new InetSocketAddress(activePort));
            activeServerSocket = serverSocket;

            AppLogger.info("TCP-SERVER", "TCP Server listening on 0.0.0.0:" + activePort + " (waiting for ESP32)");
            appendEsp32Event("TCP Server started on port " + activePort + ". Waiting for ESP32...");

            while (serverStarted.get() && !serverSocket.isClosed()) {
                Socket clientSocket;
                try {
                    clientSocket = serverSocket.accept();
                } catch (SocketException se) {
                    if (!serverStarted.get()) {
                        break; // Normal shutdown
                    }
                    throw se;
                }

                String deviceIP = clientSocket.getInetAddress().getHostAddress();
                AppLogger.info("TCP-SERVER", "Incoming TCP connection from " + deviceIP);

                String authStatus;
                java.util.Set<String> cloudAllowed = bridgeAuthorizedIps;
                if (cloudAllowed != null) {
                    authStatus = cloudAllowed.contains(deviceIP) ? "Authorized" : "Unauthorized";
                } else {
                    ServerSecurityMonitor.recordConnection(
                            deviceIP,
                            "CONNECTION_ATTEMPT",
                            "Device attempted to connect to WIFINEXUS TCP server"
                    );
                    authStatus = DeviceValidator.getAuthorizationStatus(deviceIP);
                }

                if ("Authorized".equalsIgnoreCase(authStatus)) {
                    AppLogger.info("TCP-SERVER", "Authorized device accepted: " + deviceIP);

                    if (cloudAllowed == null) {
                        ServerSecurityMonitor.recordConnection(
                                deviceIP,
                                "AUTHORIZED",
                                "Authorized device connected successfully"
                        );
                        DeviceStatusUpdater.updateConnectionStatus(deviceIP, "Online");
                    }

                    ExecutorService pool = threadPool;
                    if (pool != null && !pool.isShutdown()) {
                        pool.submit(() -> handleDevice(clientSocket));
                    } else {
                        clientSocket.close();
                    }

                } else {
                    String alertType = "UNAUTHORIZED DEVICE";
                    String description = "Unauthorized".equalsIgnoreCase(authStatus)
                            ? "Unauthorized device attempted TCP server access on port " + activePort
                            : "Unregistered or unverified device attempted TCP server access on port " + activePort;

                    AppLogger.security("TCP-SERVER", alertType + " rejected: " + deviceIP);

                    if (cloudAllowed == null) {
                        ServerSecurityMonitor.recordConnection(
                                deviceIP,
                                "UNAUTHORIZED",
                                description
                        );
                        SecurityAlertManager.generateAlertIfNotDuplicate(deviceIP, alertType, description);
                    }
                    ExecutorService pool = threadPool;
                    if (pool != null && !pool.isShutdown()) {
                        pool.submit(() -> sendCommandWithAck("ALERT", "AUTO_TCP_REJECT:" + deviceIP));
                    }
                    appendEsp32Event("Rejected unauthorized TCP client: " + deviceIP + " (" + authStatus + ")");

                    try {
                        clientSocket.close();
                    } catch (IOException ignored) {
                        // Ignore
                    }
                }
            }
        } catch (IOException e) {
            if (serverStarted.get()) {
                lastServerError = e.getMessage();
                AppLogger.error("TCP-SERVER", "TCP Server error on port " + activePort, e);
                appendEsp32Event("TCP Server error: " + e.getMessage());
            }
        } finally {
            serverStarted.set(false);
            activeServerSocket = null;
            notifyStatusListeners();
        }
    }

    private static void handleDevice(Socket socket) {
        String deviceIP = socket.getInetAddress().getHostAddress();
        PrintWriter writer = null;
        int heartbeatTimeoutMs = Math.max(5000, AppConfig.getHeartbeatTimeoutMs());

        try (socket) {
            socket.setSoTimeout(heartbeatTimeoutMs);
            socket.setKeepAlive(true);

            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8)
            );
            writer = new PrintWriter(
                    socket.getOutputStream(), true, StandardCharsets.UTF_8
            );

            // Replace any stale ESP32 connection cleanly
            synchronized (esp32Lock) {
                if (esp32Socket != null && esp32Socket != socket && !esp32Socket.isClosed()) {
                    try {
                        esp32Socket.close();
                    } catch (IOException ignored) {
                        // Ignore
                    }
                }
                esp32Socket = socket;
                esp32Writer = writer;
                activeReaderThread = Thread.currentThread();
                connectedEsp32Ip = deviceIP;
                confirmedAlertActive = null;
                confirmedBuzzerActive = null;
                lastCommandStatus = "CONNECTED_SYNCING";
            }

            AppLogger.info("ESP32", "ESP32 controller connected from " + deviceIP);
            appendEsp32Event("ESP32 connected from " + deviceIP);

            // Dispatch initial state sync asynchronously so this reader thread IMMEDIATELY
            // enters readLine() and receives ACK:ALERT / ACK:SAFE without blocking!
            ExecutorService pool = threadPool;
            if (pool != null && !pool.isShutdown()) {
                pool.submit(() -> {
                    Boolean cloudSafe = bridgeGlobalSafe;
                    if (cloudSafe != null) {
                        sendCommandWithAck(cloudSafe ? "SAFE" : "ALERT", "ESP32_CONNECT_SYNC:" + deviceIP);
                    } else {
                        AccessControlService.evaluateAndSyncEsp32State("ESP32 connected (" + deviceIP + ")");
                    }
                });
            }

            String message;
            while (serverStarted.get() && (message = reader.readLine()) != null) {
                String trimmed = message.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }

                if ("PING".equalsIgnoreCase(trimmed)) {
                    synchronized (esp32Lock) {
                        if (esp32Writer == writer) {
                            writer.println("PONG");
                            writer.flush();
                        }
                    }
                    lastHeartbeatTime = LocalDateTime.now().format(TIME_FMT);
                    if (bridgeAuthorizedIps == null) {
                        DeviceStatusUpdater.updateConnectionStatus(deviceIP, "Online");
                    }
                    AppLogger.info("ESP32", "Heartbeat PING received from " + deviceIP + " -> PONG sent");
                    appendEsp32Event("RX <- PING | TX -> PONG");
                } else {
                    lastHeartbeatTime = LocalDateTime.now().format(TIME_FMT);
                    handleEsp32Reply(deviceIP, trimmed);
                }
            }

            AppLogger.info("ESP32", "ESP32 connection closed by peer: " + deviceIP);
            appendEsp32Event("ESP32 disconnected (" + deviceIP + ")");

        } catch (SocketTimeoutException e) {
            AppLogger.warn("ESP32", "Heartbeat timeout (" + heartbeatTimeoutMs + "ms) for " + deviceIP);
            appendEsp32Event("Heartbeat timeout for " + deviceIP);
        } catch (IOException e) {
            if (serverStarted.get()) {
                AppLogger.warn("ESP32", "Device disconnected (" + deviceIP + "): " + e.getMessage());
                appendEsp32Event("Disconnected (" + deviceIP + "): " + e.getMessage());
            }
        } finally {
            PendingCommand orphan = pendingCommand;
            if (orphan != null) {
                orphan.ackFuture.completeExceptionally(new IOException("ESP32 disconnected before ACK"));
                pendingCommand = null;
            }
            synchronized (esp32Lock) {
                if (esp32Writer == writer) {
                    esp32Writer = null;
                    esp32Socket = null;
                    activeReaderThread = null;
                    connectedEsp32Ip = null;
                    confirmedAlertActive = null;
                    confirmedBuzzerActive = null;
                    lastCommandStatus = "DISCONNECTED";
                }
            }
            // Mark connection Offline WITHOUT altering authorization_status
            if (bridgeAuthorizedIps == null) {
                DeviceStatusUpdater.updateConnectionStatus(deviceIP, "Offline");
            }
            notifyStatusListeners();
        }
    }

    public static void main(String[] args) {
        startServer();
        try {
            Thread.sleep(Long.MAX_VALUE);
        } catch (InterruptedException ignored) {
            stopServer();
        }
    }
}
