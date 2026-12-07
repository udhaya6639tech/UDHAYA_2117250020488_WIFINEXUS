package com.wifinexus.hotspot;

import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.intelligence.NetworkSecurityMonitor;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Central Background Manager for Live Hotspot Connected Device Monitoring.
 *
 * Orchestrates:
 *   1. Loading historical sessions from MySQL as HISTORICAL (never LIVE)
 *   2. Periodic polling of HotspotDeviceDiscoveryService off the Swing EDT
 *   3. Automatic MySQL verification via DeviceAuthorizationMatcher
 *   4. State transition tracking (LIVE / OFFLINE / HISTORICAL / UNKNOWN) via HotspotClientRepository
 *   5. Persistent session & connection/disconnection event recording via DeviceConnectionHistoryDAO
 *   6. 12-step automated unauthorized response via UnauthorizedDeviceResponseService
 *   7. Synchronizing live unauthorized hotspot counts with NetworkRiskEngine / NetworkSecurityMonitor
 */
public final class LiveConnectedDeviceManager {

    public static final class HotspotMonitoringSnapshot {
        public final HotspotDeviceDiscoveryService.DiscoveryResult discovery;
        public final HotspotClientRepository.LiveDeviceCounts counts;
        public final List<HotspotClientRepository.HotspotClientRecord> allRecords;
        public final List<HotspotClientRepository.HotspotClientRecord> liveUnauthorized;
        public final List<UnauthorizedDeviceResponseService.AdminNotification> recentNotifications;
        public final boolean databaseReachable;

        public HotspotMonitoringSnapshot(HotspotDeviceDiscoveryService.DiscoveryResult discovery,
                                         HotspotClientRepository.LiveDeviceCounts counts,
                                         List<HotspotClientRepository.HotspotClientRecord> allRecords,
                                         List<HotspotClientRepository.HotspotClientRecord> liveUnauthorized,
                                         List<UnauthorizedDeviceResponseService.AdminNotification> recentNotifications,
                                         boolean databaseReachable) {
            this.discovery = discovery;
            this.counts = counts;
            this.allRecords = Collections.unmodifiableList(allRecords);
            this.liveUnauthorized = Collections.unmodifiableList(liveUnauthorized);
            this.recentNotifications = Collections.unmodifiableList(recentNotifications);
            this.databaseReachable = databaseReachable;
        }
    }

    private static final HotspotDeviceDiscoveryService discoveryService = new HotspotDeviceDiscoveryService();
    private static final HotspotClientRepository repository = new HotspotClientRepository();
    private static final UnauthorizedDeviceResponseService responseService = new UnauthorizedDeviceResponseService();

    private static final AtomicBoolean running = new AtomicBoolean(false);
    private static final AtomicBoolean initializedHistory = new AtomicBoolean(false);
    private static final AtomicBoolean pollBusy = new AtomicBoolean(false);
    private static final CopyOnWriteArrayList<Consumer<HotspotMonitoringSnapshot>> listeners = new CopyOnWriteArrayList<>();

    private static volatile ScheduledExecutorService executor;
    private static volatile ScheduledFuture<?> pollTask;
    private static volatile HotspotMonitoringSnapshot latestSnapshot;

    private LiveConnectedDeviceManager() {
    }

    public static HotspotDeviceDiscoveryService getDiscoveryService() {
        return discoveryService;
    }

    public static HotspotClientRepository getRepository() {
        return repository;
    }

    public static UnauthorizedDeviceResponseService getResponseService() {
        return responseService;
    }

    public static HotspotMonitoringSnapshot getLatestSnapshot() {
        return latestSnapshot;
    }

    public static void addListener(Consumer<HotspotMonitoringSnapshot> listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public static void removeListener(Consumer<HotspotMonitoringSnapshot> listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }

    /**
     * Returns the count of currently LIVE verified unauthorized hotspot clients
     * (used by NetworkRiskEngine so unauthorized hotspot clients immediately increase network risk).
     */
    public static int getLiveUnauthorizedCount() {
        HotspotMonitoringSnapshot snap = latestSnapshot;
        return (snap != null && snap.counts != null) ? snap.counts.unauthorizedDevices : 0;
    }

    public static int getLiveSuspendedOrBlockedCount() {
        HotspotMonitoringSnapshot snap = latestSnapshot;
        if (snap == null || snap.counts == null) return 0;
        return snap.counts.suspendedDevices + snap.counts.previouslyBlockedDevices;
    }

    public static List<String> getLiveUnauthorizedIps() {
        HotspotMonitoringSnapshot snap = latestSnapshot;
        if (snap == null || snap.liveUnauthorized == null) return List.of();
        List<String> ips = new ArrayList<>();
        for (HotspotClientRepository.HotspotClientRecord r : snap.liveUnauthorized) {
            if (r.ipAddress != null && !r.ipAddress.isBlank()) {
                ips.add(r.ipAddress);
            }
        }
        return ips;
    }

    public static synchronized void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        int intervalSec = Math.max(5, AppConfig.getInt("hotspot.monitor.interval.seconds",
                "WIFINEXUS_HOTSPOT_MONITOR_SECONDS", 15));

        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "WIFINEXUS-HOTSPOT-MONITOR");
            t.setDaemon(true);
            return t;
        });

        pollTask = executor.scheduleWithFixedDelay(
                () -> {
                    try {
                        pollNow();
                    } catch (Throwable t) {
                        AppLogger.error("HOTSPOT-MGR", "Hotspot monitoring cycle error", t);
                    }
                },
                3,
                intervalSec,
                TimeUnit.SECONDS
        );

        AppLogger.info("HOTSPOT-MGR",
                "LiveConnectedDeviceManager started (interval=" + intervalSec + "s, daemon thread).");
    }

    public static synchronized void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (pollTask != null) {
            pollTask.cancel(false);
            pollTask = null;
        }
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
        AppLogger.info("HOTSPOT-MGR", "LiveConnectedDeviceManager stopped.");
    }

    public static void requestAsyncPoll() {
        ScheduledExecutorService exec = executor;
        if (exec != null && !exec.isShutdown()) {
            exec.submit(LiveConnectedDeviceManager::pollNow);
        } else {
            Thread t = new Thread(LiveConnectedDeviceManager::pollNow, "WIFINEXUS-HOTSPOT-ONCE");
            t.setDaemon(true);
            t.start();
        }
    }

    /**
     * Executes one full synchronous hotspot discovery, database verification,
     * lifecycle transition persistence, and automated unauthorized response cycle.
     */
    public static HotspotMonitoringSnapshot pollNow() {
        if (!pollBusy.compareAndSet(false, true)) {
            return latestSnapshot;
        }
        try {
            // Seed prior persisted sessions ONCE as HISTORICAL (never LIVE!)
            if (initializedHistory.compareAndSet(false, true)) {
                DeviceConnectionHistoryDAO.ensureHotspotTablesReady();
                repository.seedHistoricalRecords(DeviceConnectionHistoryDAO.loadHistoricalSessions());
            }

            int prevLiveUnauth = getLiveUnauthorizedCount();

            // 1. Discover clients from genuine authorized hotspot data source
            HotspotDeviceDiscoveryService.DiscoveryResult discovery = discoveryService.discover();

            // 2. Load fresh MySQL registry & behaviour snapshot
            DeviceAuthorizationMatcher.RegistrySnapshot registry = DeviceAuthorizationMatcher.loadRegistrySnapshot();

            // 3. Match every discovered client against MySQL
            List<DeviceAuthorizationMatcher.MatchResult> matched = new ArrayList<>();
            if (discovery.authoritativeDataAvailable) {
                for (HotspotDeviceDiscoveryService.RawDiscoveredClient raw : discovery.clients) {
                    matched.add(DeviceAuthorizationMatcher.match(raw, registry));
                }
            }

            // 4. Reconcile repository (LIVE / OFFLINE / HISTORICAL / UNKNOWN)
            List<HotspotClientRepository.LifecycleTransition> transitions =
                    repository.reconcilePoll(discovery, matched, registry);

            // 5. Persist transitions & handle disconnections
            for (HotspotClientRepository.LifecycleTransition tr : transitions) {
                DeviceConnectionHistoryDAO.upsertClientSession(tr.record);
                DeviceConnectionHistoryDAO.recordConnectionEvent(
                        tr.record.sessionKey,
                        tr.record.deviceName,
                        tr.record.macAddress,
                        tr.record.ipAddress,
                        tr.eventType,
                        tr.record.authorizationStatus,
                        tr.record.riskPercentage,
                        tr.record.dataSource,
                        tr.details
                );
                if ("DISCONNECTED".equals(tr.eventType)) {
                    responseService.onClientDisconnected(tr.record.sessionKey);
                }
            }

            // 6. Execute 12-step automated response for every live UNAUTHORIZED device
            List<HotspotClientRepository.HotspotClientRecord> liveUnauthList = repository.getLiveUnauthorizedDevices();
            for (HotspotClientRepository.HotspotClientRecord unauth : liveUnauthList) {
                responseService.respondToUnauthorizedClient(unauth, repository, false);
            }

            // 7. Build immutable snapshot with exact 7 live counts
            HotspotClientRepository.LiveDeviceCounts counts = repository.computeCounts();
            HotspotMonitoringSnapshot snapshot = new HotspotMonitoringSnapshot(
                    discovery,
                    counts,
                    repository.getAllRecords(),
                    repository.getLiveUnauthorizedDevices(),
                    responseService.getRecentNotifications(),
                    registry.databaseReachable
            );
            latestSnapshot = snapshot;

            // 8. Refresh overall Network Risk if live unauthorized count changed
            if (counts.unauthorizedDevices != prevLiveUnauth) {
                NetworkSecurityMonitor.requestAsyncRefresh(
                        "Live hotspot unauthorized count changed: " + prevLiveUnauth + " -> " + counts.unauthorizedDevices);
            }

            // 9. Notify UI listeners
            for (Consumer<HotspotMonitoringSnapshot> listener : listeners) {
                try {
                    listener.accept(snapshot);
                } catch (Exception ignored) {
                }
            }

            return snapshot;
        } finally {
            pollBusy.set(false);
        }
    }

    /**
     * Resets in-memory state cleanly (for verification suites).
     */
    public static synchronized void resetInMemoryStateForTest() {
        repository.clearAll();
        initializedHistory.set(false);
        latestSnapshot = null;
    }
}
