package com.wifinexus.network;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.access.DeviceTarget;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DeviceDAO;
import com.wifinexus.database.DeviceStatusUpdater;
import com.wifinexus.database.DeviceValidator;
import com.wifinexus.database.SecurityAlertManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class NetworkDeviceScanner {

    public static final class NetworkContext {
        public final String interfaceName;
        public final String localIp;
        public final String gatewayIp;
        public final String detectedCidr;
        public final String effectiveScanSubnet;
        public final boolean cappedToSlash24;

        public NetworkContext(String interfaceName, String localIp, String gatewayIp,
                              String detectedCidr, String effectiveScanSubnet, boolean cappedToSlash24) {
            this.interfaceName = interfaceName;
            this.localIp = localIp;
            this.gatewayIp = gatewayIp;
            this.detectedCidr = detectedCidr;
            this.effectiveScanSubnet = effectiveScanSubnet;
            this.cappedToSlash24 = cappedToSlash24;
        }
    }

    public static final class DetectedDevice {
        public final String ipAddress;
        public final String hostname;
        public final String macAddress;
        public final boolean isGateway;
        public final boolean isLocalHost;
        public final boolean registered;
        public final String registeredDeviceId;
        public final String registeredDeviceName;
        public final String authorizationStatus;
        public final boolean alertGenerated;

        public DetectedDevice(String ipAddress, String hostname, String macAddress,
                              boolean isGateway, boolean isLocalHost, boolean registered,
                              String registeredDeviceId, String registeredDeviceName,
                              String authorizationStatus, boolean alertGenerated) {
            this.ipAddress = ipAddress;
            this.hostname = hostname;
            this.macAddress = macAddress;
            this.isGateway = isGateway;
            this.isLocalHost = isLocalHost;
            this.registered = registered;
            this.registeredDeviceId = registeredDeviceId;
            this.registeredDeviceName = registeredDeviceName;
            this.authorizationStatus = authorizationStatus;
            this.alertGenerated = alertGenerated;
        }
    }

    public static final class ScanResult {
        public final boolean success;
        public final String message;
        public final NetworkContext context;
        public final List<DetectedDevice> detectedDevices;
        public final int unauthorizedCount;
        public final int blockedCount;
        public final int authorizedCount;
        public final long durationMs;
        public final String timestamp;

        public ScanResult(boolean success, String message, NetworkContext context,
                          List<DetectedDevice> detectedDevices, int unauthorizedCount,
                          int blockedCount, int authorizedCount, long durationMs, String timestamp) {
            this.success = success;
            this.message = message;
            this.context = context;
            this.detectedDevices = detectedDevices;
            this.unauthorizedCount = unauthorizedCount;
            this.blockedCount = blockedCount;
            this.authorizedCount = authorizedCount;
            this.durationMs = durationMs;
            this.timestamp = timestamp;
        }
    }

    private static final Pattern REPORT_IP_PAREN = Pattern.compile("\\((\\d{1,3}(?:\\.\\d{1,3}){3})\\)");
    private static final Pattern REPORT_IP_BARE = Pattern.compile("Nmap scan report for\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})$");
    private static final Pattern MAC_PATTERN = Pattern.compile("MAC Address:\\s+([0-9A-Fa-f:]{17})(?:\\s+\\((.*)\\))?");
    private static final Pattern VALID_SUBNET_PATTERN = Pattern.compile("^[0-9]{1,3}(?:\\.[0-9]{1,3}){3}(?:/(?:[1-9]|[12][0-9]|3[0-2]))?$");
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static final Set<String> alertedDevices = ConcurrentHashMap.newKeySet();
    private static final AtomicBoolean scanInProgress = new AtomicBoolean(false);
    private static volatile ScanResult lastScanResult = null;

    private static ScheduledExecutorService scheduler;
    private static ScheduledFuture<?> autoScanFuture;

    /**
     * Dynamically detects active network interface, local IP, default gateway,
     * and target scan subnet without hardcoded IP addresses.
     */
    public static NetworkContext detectNetworkContext(String overrideSubnet) {
        String detectedGateway = detectDefaultGateway();
        String configuredGateway = AppConfig.getGatewayIp();
        String gatewayIp = (!"auto".equalsIgnoreCase(configuredGateway) && DeviceValidator.isValidIpv4(configuredGateway))
                ? configuredGateway
                : detectedGateway;

        String bestIface = "unknown";
        String bestLocalIp = null;
        int bestPrefix = 24;

        try {
            String routeSourceIp = detectDefaultRouteSourceIp();
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                NetworkInterface nif = interfaces.nextElement();
                if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) {
                    continue;
                }
                for (InterfaceAddress ifAddr : nif.getInterfaceAddresses()) {
                    InetAddress addr = ifAddr.getAddress();
                    if (!(addr instanceof Inet4Address) || addr.isLoopbackAddress() || addr.isLinkLocalAddress()) {
                        continue;
                    }
                    String ip = addr.getHostAddress();
                    int prefix = ifAddr.getNetworkPrefixLength();
                    if (prefix <= 0 || prefix > 32) {
                        prefix = 24;
                    }

                    // Prefer interface matching default route source IP
                    if (routeSourceIp != null && routeSourceIp.equals(ip)) {
                        bestIface = nif.getName();
                        bestLocalIp = ip;
                        bestPrefix = prefix;
                        break;
                    }
                    if (bestLocalIp == null || nif.getName().startsWith("wl")) {
                        bestIface = nif.getName();
                        bestLocalIp = ip;
                        bestPrefix = prefix;
                    }
                }
                if (routeSourceIp != null && routeSourceIp.equals(bestLocalIp)) {
                    break;
                }
            }
        } catch (Exception e) {
            AppLogger.warn("SCANNER", "Could not enumerate network interfaces: " + e.getMessage());
        }

        String detectedCidr = (bestLocalIp != null)
                ? computeNetworkCidr(bestLocalIp, bestPrefix)
                : "127.0.0.1/32";

        boolean capped = false;
        String effectiveSubnet;
        String chosenOverride = (overrideSubnet != null && !overrideSubnet.isBlank())
                ? overrideSubnet.trim()
                : AppConfig.getScanSubnet();

        if (!"auto".equalsIgnoreCase(chosenOverride) && VALID_SUBNET_PATTERN.matcher(chosenOverride).matches()) {
            effectiveSubnet = chosenOverride;
        } else if (bestLocalIp != null) {
            if (bestPrefix < 24) {
                // Wider subnets (/16, /21) contain thousands of hosts; cap default auto-scan to local /24
                effectiveSubnet = computeNetworkCidr(bestLocalIp, 24);
                capped = true;
            } else {
                effectiveSubnet = detectedCidr;
            }
        } else {
            effectiveSubnet = "127.0.0.1/32";
        }

        return new NetworkContext(
                bestIface,
                bestLocalIp != null ? bestLocalIp : "Unknown",
                gatewayIp != null ? gatewayIp : "Unknown",
                detectedCidr,
                effectiveSubnet,
                capped
        );
    }

    private static String computeNetworkCidr(String ipv4, int prefixLength) {
        String[] octets = ipv4.split("\\.");
        if (octets.length != 4) {
            return ipv4 + "/24";
        }
        int ipInt = 0;
        for (int i = 0; i < 4; i++) {
            ipInt = (ipInt << 8) | (Integer.parseInt(octets[i]) & 0xFF);
        }
        int mask = prefixLength == 0 ? 0 : (0xFFFFFFFF << (32 - prefixLength));
        int network = ipInt & mask;
        return String.format("%d.%d.%d.%d/%d",
                (network >>> 24) & 0xFF,
                (network >>> 16) & 0xFF,
                (network >>> 8) & 0xFF,
                network & 0xFF,
                prefixLength);
    }

    private static String detectDefaultGateway() {
        try {
            ProcessBuilder pb = new ProcessBuilder("ip", "route", "show", "default");
            pb.redirectErrorStream(true);
            Process process = pb.start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line = reader.readLine();
                process.waitFor(3, TimeUnit.SECONDS);
                if (line != null) {
                    Matcher m = Pattern.compile("via\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})").matcher(line);
                    if (m.find()) {
                        return m.group(1);
                    }
                }
            }
        } catch (Exception ignored) {
            // Non-Linux or ip command unavailable
        }
        return null;
    }

    private static String detectDefaultRouteSourceIp() {
        try {
            ProcessBuilder pb = new ProcessBuilder("ip", "route", "show", "default");
            pb.redirectErrorStream(true);
            Process process = pb.start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line = reader.readLine();
                process.waitFor(3, TimeUnit.SECONDS);
                if (line != null) {
                    Matcher m = Pattern.compile("src\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})").matcher(line);
                    if (m.find()) {
                        return m.group(1);
                    }
                }
            }
        } catch (Exception ignored) {
            // Ignore
        }
        return null;
    }

    /**
     * Backward-compatible entry point.
     */
    public static void scanNetwork() {
        scanNetworkDetailed(null);
    }

    public static boolean isScanInProgress() {
        return scanInProgress.get();
    }

    public static ScanResult getLastScanResult() {
        return lastScanResult;
    }

    public static void clearAlertCache() {
        alertedDevices.clear();
    }

    public static void clearAlertCacheForIp(String ipAddress) {
        if (ipAddress != null) {
            alertedDevices.remove(ipAddress.trim());
        }
    }

    /**
     * Executes an Nmap discovery scan against the active or configured subnet,
     * checks each discovered IP against MySQL, updates online status for authorized
     * devices, generates deduplicated security alerts for blocked or unregistered
     * hosts, and notifies the ESP32 controller.
     */
    public static ScanResult scanNetworkDetailed(String overrideSubnet) {
        if (!scanInProgress.compareAndSet(false, true)) {
            return new ScanResult(
                    false,
                    "A network scan is already running. Please wait for it to finish.",
                    detectNetworkContext(overrideSubnet),
                    lastScanResult != null ? lastScanResult.detectedDevices : Collections.emptyList(),
                    0, 0, 0, 0,
                    LocalDateTime.now().format(TIME_FMT)
            );
        }

        long startMs = System.currentTimeMillis();
        NetworkContext context = detectNetworkContext(overrideSubnet);
        String timestamp = LocalDateTime.now().format(TIME_FMT);

        try {
            if (!VALID_SUBNET_PATTERN.matcher(context.effectiveScanSubnet).matches()) {
                String msg = "Invalid scan subnet: " + context.effectiveScanSubnet;
                AppLogger.warn("SCANNER", msg);
                ScanResult fail = new ScanResult(false, msg, context, Collections.emptyList(), 0, 0, 0, 0, timestamp);
                lastScanResult = fail;
                return fail;
            }

            String nmapPath = AppConfig.getNmapPath();
            File nmapFile = new File(nmapPath);
            if (!nmapFile.exists() || !nmapFile.canExecute()) {
                String msg = "Nmap executable not found at " + nmapPath + ". Install with: sudo apt install nmap";
                AppLogger.error("SCANNER", msg);
                ScanResult fail = new ScanResult(false, msg, context, Collections.emptyList(), 0, 0, 0, 0, timestamp);
                lastScanResult = fail;
                return fail;
            }

            AppLogger.info("SCANNER", "Starting Nmap discovery scan on " + context.effectiveScanSubnet
                    + " (interface=" + context.interfaceName + ", local=" + context.localIp
                    + ", gateway=" + context.gatewayIp + ")");

            ProcessBuilder builder = new ProcessBuilder(
                    nmapPath,
                    "-sn",
                    "-T4",
                    "--max-retries", "2",
                    "--host-timeout", "3s",
                    context.effectiveScanSubnet
            );
            builder.redirectErrorStream(true);

            Process process = builder.start();
            Map<String, String[]> rawHosts = new LinkedHashMap<>(); // ip -> [hostname, mac]
            String currentIp = null;

            int timeoutSec = Math.max(10, AppConfig.getScanTimeoutSeconds());
            List<String> outputLines = new ArrayList<>();

            Thread readerThread = new Thread(() -> {
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        synchronized (outputLines) {
                            outputLines.add(line);
                        }
                    }
                } catch (Exception ignored) {
                    // Process closed or interrupted
                }
            }, "WIFINEXUS-NMAP-READER");
            readerThread.setDaemon(true);
            readerThread.start();

            boolean finished = process.waitFor(timeoutSec, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                readerThread.join(1000);
                String msg = "Nmap scan timed out after " + timeoutSec + " seconds on " + context.effectiveScanSubnet;
                AppLogger.warn("SCANNER", msg);
                ScanResult fail = new ScanResult(false, msg, context, Collections.emptyList(),
                        0, 0, 0, System.currentTimeMillis() - startMs, timestamp);
                lastScanResult = fail;
                return fail;
            }

            readerThread.join(2000);
            int exitCode = process.exitValue();

            if (exitCode != 0) {
                String msg = "Nmap exited with code " + exitCode + ". Check network connectivity or Nmap permissions.";
                AppLogger.error("SCANNER", msg);
                ScanResult fail = new ScanResult(false, msg, context, Collections.emptyList(),
                        0, 0, 0, System.currentTimeMillis() - startMs, timestamp);
                lastScanResult = fail;
                return fail;
            }

            synchronized (outputLines) {
                for (String line : outputLines) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("Nmap scan report for")) {
                        Matcher parenMatcher = REPORT_IP_PAREN.matcher(trimmed);
                        if (parenMatcher.find()) {
                            String ip = parenMatcher.group(1);
                            String hostname = trimmed
                                    .substring("Nmap scan report for".length(), parenMatcher.start())
                                    .trim();
                            currentIp = ip;
                            rawHosts.put(ip, new String[]{hostname.isEmpty() ? "-" : hostname, "-"});
                        } else {
                            Matcher bareMatcher = REPORT_IP_BARE.matcher(trimmed);
                            if (bareMatcher.find()) {
                                currentIp = bareMatcher.group(1);
                                rawHosts.put(currentIp, new String[]{"-", "-"});
                            }
                        }
                    } else if (currentIp != null && trimmed.startsWith("MAC Address:")) {
                        Matcher macMatcher = MAC_PATTERN.matcher(trimmed);
                        if (macMatcher.find()) {
                            String mac = macMatcher.group(1);
                            String vendor = macMatcher.group(2);
                            String macDisplay = (vendor != null && !vendor.isBlank())
                                    ? mac + " (" + vendor + ")"
                                    : mac;
                            String[] info = rawHosts.get(currentIp);
                            if (info != null) {
                                info[1] = macDisplay;
                            }
                        }
                    }
                }
            }

            DeviceDAO deviceDAO = new DeviceDAO();
            List<DetectedDevice> detectedList = new ArrayList<>();
            int authorizedCount = 0;
            int blockedCount = 0;
            int unauthorizedCount = 0;
            boolean triggerEspAlert = false;

            for (Map.Entry<String, String[]> entry : rawHosts.entrySet()) {
                String ip = entry.getKey();
                String hostname = entry.getValue()[0];
                String mac = entry.getValue()[1];

                // Fallback to Linux ARP/neighbor table if Nmap (non-root) did not report MAC
                String cleanMac = null;
                if (mac != null && !"-".equals(mac)) {
                    Matcher macOnly = Pattern.compile("([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})").matcher(mac);
                    if (macOnly.find()) {
                        cleanMac = macOnly.group(1).toUpperCase();
                    }
                } else {
                    cleanMac = AccessControlService.lookupMacFromLocalArp(ip);
                    if (cleanMac != null) {
                        mac = cleanMac + " (ARP)";
                    }
                }

                boolean isGateway = ip.equals(context.gatewayIp);
                boolean isLocal = ip.equals(context.localIp);

                DeviceDAO.DeviceRecord record = null;
                try {
                    record = deviceDAO.findByIp(ip);
                    if (record != null && cleanMac != null && (record.macAddress == null || record.macAddress.isBlank())) {
                        deviceDAO.updateMacIfMissing(ip, cleanMac);
                    }
                } catch (Exception dbEx) {
                    AppLogger.error("SCANNER", "DB lookup failed for IP " + ip, dbEx);
                }

                boolean registered = record != null;
                String regId = registered ? record.deviceId : "-";
                String regName = registered ? record.deviceName : "-";
                String authStatus;
                boolean alertGenerated = false;

                if (registered && DeviceDAO.isUnauthorizedStatus(record.authorizationStatus)) {
                    authStatus = "UNAUTHORIZED (" + record.enforcementStatus + ")";
                    blockedCount++;
                    triggerEspAlert = true;
                    if (alertedDevices.add("UNAUTH_REG:" + ip)) {
                        try {
                            DeviceTarget target = new DeviceTarget(
                                    record.deviceId, record.deviceName, ip,
                                    record.macAddress != null ? record.macAddress : cleanMac,
                                    record.deviceType
                            );
                            AccessControlService.markDeviceUnauthorized(target, "scanner");
                            alertGenerated = true;
                        } catch (Exception enfEx) {
                            alertGenerated = SecurityAlertManager.generateAlertIfNotDuplicate(
                                    ip,
                                    "UNAUTHORIZED DEVICE",
                                    "Unauthorized device '" + record.deviceName + "' (" + record.deviceId + ") detected on network"
                            );
                        }
                    }
                } else if (registered && "Authorized".equalsIgnoreCase(record.authorizationStatus)) {
                    authStatus = "AUTHORIZED";
                    authorizedCount++;
                    alertedDevices.remove("UNAUTH:" + ip);
                    alertedDevices.remove("UNAUTH_REG:" + ip);
                    DeviceStatusUpdater.updateConnectionStatus(ip, "Online");
                } else if (isGateway) {
                    authStatus = "Gateway (Hotspot)";
                } else if (isLocal) {
                    authStatus = "Local Host";
                } else {
                    authStatus = registered ? record.authorizationStatus : "Unregistered";
                    unauthorizedCount++;
                    triggerEspAlert = true;
                    if (alertedDevices.add("UNAUTH:" + ip)) {
                        AccessControlService.handleUnregisteredDevice(
                                ip, cleanMac, hostname, context.effectiveScanSubnet
                        );
                        alertGenerated = true;
                    }
                }

                detectedList.add(new DetectedDevice(
                        ip, hostname, mac, isGateway, isLocal,
                        registered, regId, regName, authStatus, alertGenerated
                ));
            }

            // Always sync ESP32 LED with overall global security state
            AccessControlService.evaluateAndSyncEsp32State(
                    triggerEspAlert ? "Network scan detected unauthorized/blocked device" : "Network scan completed"
            );

            long elapsed = System.currentTimeMillis() - startMs;
            String summary = String.format(
                    "Scan complete (%d host(s) reachable on %s in %.1fs: %d authorized, %d unauthorized, %d unregistered).",
                    detectedList.size(), context.effectiveScanSubnet, elapsed / 1000.0,
                    authorizedCount, blockedCount, unauthorizedCount
            );
            AppLogger.info("SCANNER", summary);

            ScanResult result = new ScanResult(
                    true, summary, context, detectedList,
                    unauthorizedCount, blockedCount, authorizedCount, elapsed, timestamp
            );
            lastScanResult = result;
            return result;

        } catch (Exception e) {
            AppLogger.error("SCANNER", "Network scan failed", e);
            ScanResult fail = new ScanResult(
                    false, "Network scan failed: " + e.getMessage(), context,
                    Collections.emptyList(), 0, 0, 0,
                    System.currentTimeMillis() - startMs, timestamp
            );
            lastScanResult = fail;
            return fail;
        } finally {
            scanInProgress.set(false);
        }
    }

    public static synchronized void startAutoScan(int intervalSeconds, String overrideSubnet, Consumer<ScanResult> onComplete) {
        stopAutoScan();
        int safeInterval = Math.max(15, intervalSeconds);
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "WIFINEXUS-AUTO-SCANNER");
            t.setDaemon(true);
            return t;
        });
        autoScanFuture = scheduler.scheduleWithFixedDelay(() -> {
            ScanResult res = scanNetworkDetailed(overrideSubnet);
            if (onComplete != null) {
                try {
                    onComplete.accept(res);
                } catch (Exception ignored) {
                    // Protect scheduler loop
                }
            }
        }, 0, safeInterval, TimeUnit.SECONDS);
        AppLogger.info("SCANNER", "Scheduled automatic network scan every " + safeInterval + "s.");
    }

    public static synchronized void stopAutoScan() {
        if (autoScanFuture != null) {
            autoScanFuture.cancel(true);
            autoScanFuture = null;
        }
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
            AppLogger.info("SCANNER", "Automatic network scanning stopped.");
        }
    }

    public static boolean isAutoScanRunning() {
        return autoScanFuture != null && !autoScanFuture.isCancelled();
    }

    public static void main(String[] args) {
        String subnet = args.length > 0 ? args[0] : null;
        ScanResult result = scanNetworkDetailed(subnet);
        System.out.println(result.message);
        for (DetectedDevice d : result.detectedDevices) {
            System.out.printf("  %-15s | %-20s | %-18s | reg=%s%n",
                    d.ipAddress, d.authorizationStatus, d.hostname, d.registeredDeviceId);
        }
    }
}
