package com.wifinexus.intelligence;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Automated Security Recommendation Engine.
 *
 * Generates actionable, evidence-backed security recommendations strictly
 * tied to real observed conditions in MySQL, device risk profiles, behaviour
 * findings, and hardware/AP telemetry. Every recommendation explains WHY it
 * was generated.
 */
public final class SecurityRecommendationEngine {

    public static final class SecurityRecommendation {
        public final String priority;      // CRITICAL, HIGH, MEDIUM, LOW, INFO
        public final String category;
        public final String title;
        public final String explanation;
        public final String targetDevice;

        public SecurityRecommendation(String priority, String category, String title,
                                      String explanation, String targetDevice) {
            this.priority = priority;
            this.category = category;
            this.title = title;
            this.explanation = explanation;
            this.targetDevice = targetDevice;
        }
    }

    private SecurityRecommendationEngine() {
    }

    public static List<SecurityRecommendation> generate(
            NetworkRiskEngine.NetworkRiskAssessment assessment,
            List<DeviceRiskEvaluator.DeviceRiskProfile> devices,
            NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviour) {

        List<SecurityRecommendation> recs = new ArrayList<>();

        if (assessment == null || !assessment.dataAvailable) {
            recs.add(new SecurityRecommendation(
                    "CRITICAL",
                    "Database Telemetry",
                    "Restore MySQL Database Connectivity",
                    "Generated because WIFINEXUS cannot reach the local MySQL database; risk scoring is paused in INSUFFICIENT DATA state.",
                    "MySQL Server"
            ));
            return recs;
        }

        // 1. Unauthorized / Unregistered devices
        if (assessment.unauthorizedDeviceCount > 0) {
            List<String> targets = new ArrayList<>();
            if (devices != null) {
                for (DeviceRiskEvaluator.DeviceRiskProfile d : devices) {
                    String auth = d.authorizationStatus.toUpperCase(Locale.ROOT);
                    if (auth.contains("UNAUTHORIZED") || auth.contains("UNREGISTERED") || auth.contains("BLOCKED")) {
                        targets.add(d.ipAddress);
                    }
                }
            }
            String targetStr = targets.isEmpty() ? "Unauthorized Host(s)" : String.join(", ", targets);
            String blockHint = assessment.apSupportsBlocking
                    ? "Use Wi-Fi Devices -> Mark Unauthorized to trigger AP disconnection."
                    : "AP blocking is unavailable on the current hotspot; disconnect unknown clients directly on the hotspot host or rotate the Wi-Fi password.";
            recs.add(new SecurityRecommendation(
                    "CRITICAL",
                    "Unauthorized Access",
                    "Investigate " + assessment.unauthorizedDeviceCount + " Unauthorized/Unregistered Device(s)",
                    "Generated because " + assessment.unauthorizedDeviceCount
                            + " device(s) are unauthorized or unregistered in MySQL (" + targetStr + "). " + blockHint,
                    targetStr
            ));
        }

        // 2. Unresolved Security Alerts / Open Incidents
        if (assessment.unresolvedAlertCount > 0) {
            recs.add(new SecurityRecommendation(
                    assessment.unresolvedAlertCount >= 5 ? "CRITICAL" : "HIGH",
                    "Incident Response",
                    "Investigate and Resolve " + assessment.unresolvedAlertCount + " Open Security Alert(s)",
                    "Generated because " + assessment.unresolvedAlertCount
                            + " unresolved alert(s) across " + assessment.uniqueAlertSourceCount
                            + " unique IP(s) are increasing network risk and keeping ESP32 in ALERT state.",
                    assessment.uniqueAlertSourceCount + " IP(s)"
            ));
        }

        // 3. Repeated Authentication Failures
        if (behaviour != null && behaviour.totalAuthFailures24h > 0) {
            recs.add(new SecurityRecommendation(
                    behaviour.totalAuthFailures24h >= 3 ? "HIGH" : "MEDIUM",
                    "Authentication Security",
                    "Audit " + behaviour.totalAuthFailures24h + " Recent Authentication Failure(s)",
                    "Generated because " + behaviour.totalAuthFailures24h
                            + " failed login or authentication attempts were recorded in logs/session. Verify admin account security and review password strength.",
                    "Admin / Auth"
            ));
        }

        // 4. Suspicious or Abnormal Behaviour Findings
        if (behaviour != null && behaviour.findings != null) {
            for (NetworkBehaviourAnalyzer.BehaviourFinding f : behaviour.findings) {
                if ("Abnormal Connection Frequency".equals(f.category)
                        || "Sudden Behaviour Change".equals(f.category)) {
                    recs.add(new SecurityRecommendation(
                            "HIGH".equals(f.severity) ? "HIGH" : "MEDIUM",
                            "Behaviour Anomaly",
                            "Inspect Abnormal Traffic on " + f.ipAddress,
                            "Generated by " + f.methodLabel + " detector: " + f.explanation,
                            f.ipAddress
                    ));
                }
            }
        }

        // 5. High-risk individual devices or missing MAC/employee associations
        if (devices != null) {
            int missingMacCount = 0;
            int unassignedEmpCount = 0;
            for (DeviceRiskEvaluator.DeviceRiskProfile d : devices) {
                if (d.riskPercentage >= 60.0 && d.registered) {
                    recs.add(new SecurityRecommendation(
                            "HIGH",
                            "High-Risk Device",
                            "Review High-Risk Device: " + d.deviceName + " (" + String.format(Locale.ROOT, "%.1f%%", d.riskPercentage) + ")",
                            "Generated because device risk reached " + String.format(Locale.ROOT, "%.1f%%", d.riskPercentage)
                                    + " (" + d.explanation + "). Action: " + d.recommendedAction,
                            d.ipAddress
                    ));
                }
                if (d.registered && ("-".equals(d.macAddress) || d.macAddress == null || d.macAddress.isBlank())) {
                    missingMacCount++;
                }
                if (d.registered && "Unassigned".equals(d.employeeName)
                        && !"ESP32".equalsIgnoreCase(d.deviceType)
                        && !"Router".equalsIgnoreCase(d.deviceType)) {
                    unassignedEmpCount++;
                }
            }

            if (missingMacCount > 0) {
                recs.add(new SecurityRecommendation(
                        "LOW",
                        "Asset Identity",
                        "Record MAC Addresses for " + missingMacCount + " Registered Device(s)",
                        "Generated because " + missingMacCount
                                + " registered device(s) lack a stored MAC address. Recording MACs improves local ARP correlation (note: MAC alone does not cryptographically prove identity).",
                        missingMacCount + " Device(s)"
                ));
            }

            if (unassignedEmpCount > 0) {
                recs.add(new SecurityRecommendation(
                        "LOW",
                        "Asset Governance",
                        "Link Employee Owners to " + unassignedEmpCount + " Corporate Device(s)",
                        "Generated because " + unassignedEmpCount
                                + " registered device(s) have no employee association in MySQL, reducing incident accountability.",
                        unassignedEmpCount + " Device(s)"
                ));
            }
        }

        // 6. Hardware & Enforcement Health
        if (!assessment.esp32Connected) {
            recs.add(new SecurityRecommendation(
                    "MEDIUM",
                    "IoT Hardware Sensor",
                    "Verify ESP32 Security Controller Connection",
                    "Generated because no ESP32 controller is currently connected to TCP port "
                            + com.wifinexus.network.WifinexusTcpServer.getPort()
                            + ". Confirm the ESP32 is powered on and connected to the active Wi-Fi network.",
                    "ESP32 Controller"
            ));
        }

        if (!assessment.apSupportsBlocking) {
            recs.add(new SecurityRecommendation(
                    "INFO",
                    "Access Point Capability",
                    "AP Enforcement Mode: BLOCKING UNAVAILABLE (Monitoring Only)",
                    "Generated because the current access point (e.g., Samsung Galaxy A16 5G hotspot) does not expose an automated client-blocking API. Real-time detection, alerting, and ESP32 LED/buzzer warnings remain active; pair a managed AP/router or companion controller for automated client disconnection.",
                    "Access Point"
            ));
        }

        if (recs.isEmpty()) {
            recs.add(new SecurityRecommendation(
                    "INFO",
                    "Posture Nominal",
                    "All Monitored Security Indicators Are Healthy",
                    "Generated because 0 unauthorized devices, 0 unresolved alerts, and 0 behavioural anomalies were detected across live telemetry.",
                    "Entire Network"
            ));
        }

        return recs;
    }
}
