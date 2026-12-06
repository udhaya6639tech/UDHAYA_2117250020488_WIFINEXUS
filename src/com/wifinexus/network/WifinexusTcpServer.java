package com.wifinexus.network;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DeviceStatusUpdater;
import com.wifinexus.database.DeviceValidator;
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
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public class WifinexusTcpServer {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final Object esp32Lock = new Object();

    private static volatile ExecutorService threadPool;
    private static final AtomicBoolean serverStarted = new AtomicBoolean(false);
    private static volatile ServerSocket activeServerSocket;

    private static volatile Socket esp32Socket;
    private static volatile PrintWriter esp32Writer;
    private static volatile String connectedEsp32Ip;
    private static volatile String lastHeartbeatTime = "Never";
    private static volatile String lastCommandSent = "None";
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
            connectedEsp32Ip = null;
        }

        ExecutorService pool = threadPool;
        threadPool = null;
        if (pool != null) {
            pool.shutdownNow();
        }

        appendEsp32Event("TCP server stopped.");
    }

    /**
     * Sends a line-delimited command (e.g., SAFE, ALERT, PING) to the connected ESP32.
     */
    public static boolean sendCommandToESP32(String command) {
        if (command == null || command.isBlank()) {
            return false;
        }

        String normalized = command.trim().toUpperCase();
        synchronized (esp32Lock) {
            if (esp32Writer == null || esp32Socket == null || esp32Socket.isClosed()) {
                AppLogger.warn("ESP32", "Cannot send '" + normalized + "': ESP32 is not connected.");
                return false;
            }

            esp32Writer.println(normalized);
            esp32Writer.flush();

            if (esp32Writer.checkError()) {
                AppLogger.error("ESP32", "Failed to transmit '" + normalized + "' to ESP32 (" + connectedEsp32Ip + ").");
                esp32Writer = null;
                try {
                    esp32Socket.close();
                } catch (IOException ignored) {
                    // Ignore
                }
                esp32Socket = null;
                connectedEsp32Ip = null;
                appendEsp32Event("Transmission failed for command: " + normalized);
                return false;
            }

            lastCommandSent = normalized + " (" + LocalDateTime.now().format(TIME_FMT) + ")";
            AppLogger.security("ESP32", "Sent command to ESP32 (" + connectedEsp32Ip + "): " + normalized);
            appendEsp32Event("TX -> " + normalized);
            return true;
        }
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
                    sendCommandToESP32("ALERT");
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
                connectedEsp32Ip = deviceIP;
            }

            AppLogger.info("ESP32", "ESP32 controller connected from " + deviceIP);
            appendEsp32Event("ESP32 connected from " + deviceIP);

            // Sync ESP32 immediately with overall global security state
            // (sends SAFE ONLY if no blocked devices or unresolved alerts exist; otherwise ALERT)
            Boolean cloudSafe = bridgeGlobalSafe;
            if (cloudSafe != null) {
                sendCommandToESP32(cloudSafe ? "SAFE" : "ALERT");
            } else {
                AccessControlService.evaluateAndSyncEsp32State("ESP32 connected (" + deviceIP + ")");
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
                    AppLogger.info("ESP32", "Message from " + deviceIP + ": " + trimmed);
                    appendEsp32Event("RX <- " + trimmed);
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
            synchronized (esp32Lock) {
                if (esp32Writer == writer) {
                    esp32Writer = null;
                    esp32Socket = null;
                    connectedEsp32Ip = null;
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
