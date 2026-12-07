package com.wifinexus.intelligence;

import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.network.NetworkDeviceScanner;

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
 * Real-Time Background Network Security Intelligence Monitor.
 *
 * Uses a single daemon ScheduledExecutorService so all MySQL queries,
 * statistical behaviour checks, device risk scoring, alert evaluations,
 * and history writes run strictly off the Swing Event Dispatch Thread (EDT)
 * and never interfere with the existing ESP32 TCP server socket.
 */
public final class NetworkSecurityMonitor {

    public static final class IntelligenceSnapshot {
        public final NetworkSafetyCalculator.SafetyReport safetyReport;
        public final NetworkRiskEngine.NetworkRiskAssessment riskAssessment;
        public final List<DeviceRiskEvaluator.DeviceRiskProfile> deviceProfiles;
        public final NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviourReport;
        public final ThreatImpactCalculator.ThreatImpactReport threatImpact;
        public final List<SecurityRecommendationEngine.SecurityRecommendation> recommendations;
        public final RiskAlertManager.AlertEvaluationResult lastAlertEvaluation;
        public final long persistedHistoryId;
        public final String triggerReason;

        public IntelligenceSnapshot(NetworkSafetyCalculator.SafetyReport safetyReport,
                                    NetworkRiskEngine.NetworkRiskAssessment riskAssessment,
                                    List<DeviceRiskEvaluator.DeviceRiskProfile> deviceProfiles,
                                    NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviourReport,
                                    ThreatImpactCalculator.ThreatImpactReport threatImpact,
                                    List<SecurityRecommendationEngine.SecurityRecommendation> recommendations,
                                    RiskAlertManager.AlertEvaluationResult lastAlertEvaluation,
                                    long persistedHistoryId,
                                    String triggerReason) {
            this.safetyReport = safetyReport;
            this.riskAssessment = riskAssessment;
            this.deviceProfiles = Collections.unmodifiableList(deviceProfiles);
            this.behaviourReport = behaviourReport;
            this.threatImpact = threatImpact;
            this.recommendations = Collections.unmodifiableList(recommendations);
            this.lastAlertEvaluation = lastAlertEvaluation;
            this.persistedHistoryId = persistedHistoryId;
            this.triggerReason = triggerReason;
        }
    }

    private static final AtomicBoolean running = new AtomicBoolean(false);
    private static final AtomicBoolean evaluationInProgress = new AtomicBoolean(false);
    private static final CopyOnWriteArrayList<Consumer<IntelligenceSnapshot>> listeners = new CopyOnWriteArrayList<>();

    private static volatile ScheduledExecutorService executor;
    private static volatile ScheduledFuture<?> periodicTask;
    private static volatile IntelligenceSnapshot latestSnapshot;
    private static volatile long lastPersistedEpochMs = 0L;
    private static volatile double lastPersistedRisk = -1.0;

    // Persist at least every 60 seconds during steady state, or immediately when risk shifts by >= 0.5%
    private static final long MIN_STEADY_PERSIST_INTERVAL_MS = 60_000L;

    private NetworkSecurityMonitor() {
    }

    public static void addListener(Consumer<IntelligenceSnapshot> listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public static void removeListener(Consumer<IntelligenceSnapshot> listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }

    public static IntelligenceSnapshot getLatestSnapshot() {
        return latestSnapshot;
    }

    public static boolean isRunning() {
        return running.get();
    }

    /**
     * Starts the background risk & security intelligence monitor (default 30s interval).
     */
    public static synchronized void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        int intervalSec = Math.max(10, AppConfig.getInt("risk.monitor.interval.seconds",
                "WIFINEXUS_RISK_MONITOR_SECONDS", 30));

        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "WIFINEXUS-RISK-MONITOR");
            t.setDaemon(true);
            return t;
        });

        periodicTask = executor.scheduleWithFixedDelay(
                () -> {
                    try {
                        evaluateNow(false, "Scheduled Monitor Cycle");
                    } catch (Throwable t) {
                        AppLogger.error("INTELLIGENCE", "Monitor cycle error", t);
                    }
                },
                2,
                intervalSec,
                TimeUnit.SECONDS
        );

        AppLogger.info("INTELLIGENCE",
                "NetworkSecurityMonitor started (interval=" + intervalSec + "s, daemon thread).");
    }

    /**
     * Gracefully stops the background monitor thread.
     */
    public static synchronized void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (periodicTask != null) {
            periodicTask.cancel(false);
            periodicTask = null;
        }
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
        AppLogger.info("INTELLIGENCE", "NetworkSecurityMonitor stopped.");
    }

    /**
     * Triggers a non-blocking immediate background evaluation (safe to call from EDT or TCP/AccessControl threads).
     */
    public static void requestAsyncRefresh(String triggerReason) {
        ScheduledExecutorService exec = executor;
        if (exec != null && !exec.isShutdown()) {
            exec.submit(() -> evaluateNow(true, triggerReason));
        } else {
            Thread t = new Thread(() -> evaluateNow(true, triggerReason), "WIFINEXUS-RISK-ONCE");
            t.setDaemon(true);
            t.start();
        }
    }

    /**
     * Runs a complete live security intelligence & risk scoring cycle synchronously.
     *
     * @param forcePersistHistory if true, always persists a snapshot to MySQL history;
     *                            if false, persists when score changes or after steady-state interval.
     * @param triggerReason       human-readable reason for audit/logging
     * @return the newly computed IntelligenceSnapshot
     */
    public static IntelligenceSnapshot evaluateNow(boolean forcePersistHistory, String triggerReason) {
        if (!evaluationInProgress.compareAndSet(false, true)) {
            return latestSnapshot;
        }
        try {
            // 1. Fetch previous persisted reading BEFORE calculating new score
            NetworkSecurityHistory.PreviousReading prevReading = NetworkSecurityHistory.getLatestReading();
            Double prevRisk = prevReading != null ? prevReading.riskPercentage : null;

            // 2. Run behaviour analysis (rule-based & statistical)
            NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviour = NetworkBehaviourAnalyzer.analyze();

            // 3. Evaluate all device risk & trust scores
            List<DeviceRiskEvaluator.DeviceRiskProfile> devices = DeviceRiskEvaluator.evaluateAll(behaviour);

            // 4. Evaluate weighted 6-indicator network risk
            NetworkRiskEngine.NetworkRiskAssessment assessment = NetworkRiskEngine.evaluate(behaviour, devices);

            // 5. Calculate Network Safety Percentage & trend
            NetworkSafetyCalculator.SafetyReport safety = NetworkSafetyCalculator.calculate(assessment, prevReading);

            // 6. Calculate per-incident threat impact & top contributor
            ThreatImpactCalculator.ThreatImpactReport impact =
                    ThreatImpactCalculator.calculate(assessment, devices, behaviour);

            // 7. Generate evidence-backed security recommendations
            List<SecurityRecommendationEngine.SecurityRecommendation> recs =
                    SecurityRecommendationEngine.generate(assessment, devices, behaviour);

            // 8. Evaluate configurable risk alert thresholds (deduplicated)
            RiskAlertManager.AlertEvaluationResult alertResult =
                    RiskAlertManager.evaluateAndRecord(assessment, prevRisk);

            // 9. Persist snapshot to MySQL history tables when changed, forced, or interval elapsed
            long nowMs = System.currentTimeMillis();
            boolean shouldPersist = assessment.dataAvailable && (
                    forcePersistHistory
                            || lastPersistedRisk < 0.0
                            || Math.abs(assessment.riskPercentage - lastPersistedRisk) >= 0.5
                            || (nowMs - lastPersistedEpochMs) >= MIN_STEADY_PERSIST_INTERVAL_MS
            );

            long historyId = -1L;
            if (shouldPersist) {
                historyId = NetworkSecurityHistory.saveEvaluationSnapshot(safety, assessment, devices, recs);
                if (historyId > 0) {
                    lastPersistedEpochMs = nowMs;
                    lastPersistedRisk = assessment.riskPercentage;
                }
            }

            IntelligenceSnapshot snapshot = new IntelligenceSnapshot(
                    safety,
                    assessment,
                    devices,
                    behaviour,
                    impact,
                    recs,
                    alertResult,
                    historyId,
                    triggerReason != null ? triggerReason : "Manual Evaluation"
            );
            latestSnapshot = snapshot;

            // Notify UI / observers safely
            for (Consumer<IntelligenceSnapshot> listener : listeners) {
                try {
                    listener.accept(snapshot);
                } catch (Exception ignored) {
                }
            }

            return snapshot;
        } finally {
            evaluationInProgress.set(false);
        }
    }

    /**
     * Convenience helper summarizing active Wi-Fi interface and subnet context for display.
     */
    public static String getLiveNetworkContextSummary() {
        try {
            NetworkDeviceScanner.NetworkContext ctx = NetworkDeviceScanner.detectNetworkContext("auto");
            return ctx.interfaceName + " | IP " + ctx.localIp + " | GW " + ctx.gatewayIp + " | " + ctx.effectiveScanSubnet;
        } catch (Exception e) {
            return "Network context unavailable";
        }
    }
}
