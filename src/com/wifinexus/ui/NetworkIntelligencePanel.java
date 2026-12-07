package com.wifinexus.ui;

import com.wifinexus.intelligence.AutomaticDefenseEngine;
import com.wifinexus.intelligence.DeviceRiskEvaluator;
import com.wifinexus.intelligence.NetworkBehaviourAnalyzer;
import com.wifinexus.intelligence.NetworkRiskEngine;
import com.wifinexus.intelligence.NetworkSafetyCalculator;
import com.wifinexus.intelligence.NetworkSecurityHistory;
import com.wifinexus.intelligence.NetworkSecurityMonitor;
import com.wifinexus.intelligence.ThreatImpactCalculator;
import com.wifinexus.intelligence.SecurityRecommendationEngine;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.awt.geom.Arc2D;
import java.awt.geom.Path2D;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * Pure Java Swing + Java2D Network Security Intelligence & Risk Scoring View.
 *
 * Renders:
 *  - Large Java2D radial gauges for Network Safety % and Network Risk %
 *  - Security Classification, Data Confidence, Trend, Last Calculation Time & AP Defense status
 *  - Java2D Weighted Risk Breakdown bar visualization (6 indicators)
 *  - Java2D Historical Risk & Safety Trend chart (Hourly / Daily / Weekly / Monthly)
 *  - Tabbed real-time tables for Device Risk, Threat Impact, Behaviour Analysis,
 *    Security Recommendations, and Risk Alert / Evaluation History
 */
public class NetworkIntelligencePanel extends JPanel {

    private static final Color BACKGROUND = new Color(11, 16, 28);
    private static final Color SIDEBAR = new Color(17, 25, 42);
    private static final Color PANEL = new Color(24, 34, 54);
    private static final Color PANEL_ALT = new Color(30, 42, 66);
    private static final Color BORDER_COLOR = new Color(45, 63, 94);
    private static final Color CYAN = new Color(0, 212, 232);
    private static final Color BLUE = new Color(90, 165, 255);
    private static final Color GREEN = new Color(46, 213, 130);
    private static final Color AMBER = new Color(255, 193, 74);
    private static final Color ORANGE = new Color(255, 140, 66);
    private static final Color RED = new Color(255, 82, 99);
    private static final Color WHITE = new Color(236, 243, 252);
    private static final Color MUTED = new Color(148, 166, 192);

    private final boolean isAdmin;

    // Custom Java2D visualization panels
    private final RadialGaugePanel safetyGauge;
    private final RadialGaugePanel riskGauge;
    private final WeightedBreakdownChartPanel breakdownChart;
    private final HistoryTrendChartPanel trendChart;

    // Summary & metadata labels
    private JLabel classificationBadge;
    private JLabel confidenceBadge;
    private JLabel trendLabel;
    private JLabel previousSafetyLabel;
    private JLabel lastCalcLabel;
    private JLabel defenseCapabilityLabel;
    private JLabel topContributorBanner;
    private JLabel periodComparisonLabel;
    private JButton recalcButton;
    private JComboBox<NetworkSecurityHistory.TimePeriod> periodSelector;

    // Tables
    private DefaultTableModel deviceRiskModel;
    private DefaultTableModel threatImpactModel;
    private DefaultTableModel behaviourModel;
    private DefaultTableModel recommendationsModel;
    private DefaultTableModel riskAlertHistoryModel;
    private DefaultTableModel riskEvalHistoryModel;

    private final Consumer<NetworkSecurityMonitor.IntelligenceSnapshot> monitorListener;

    public NetworkIntelligencePanel(boolean isAdmin) {
        this.isAdmin = isAdmin;

        setLayout(new BorderLayout(12, 12));
        setBackground(BACKGROUND);

        safetyGauge = new RadialGaugePanel("NETWORK SAFETY", true);
        riskGauge = new RadialGaugePanel("NETWORK RISK", false);
        breakdownChart = new WeightedBreakdownChartPanel();
        trendChart = new HistoryTrendChartPanel();

        // Top section: Gauges + Status Summary + Charts
        JPanel topStack = new JPanel();
        topStack.setLayout(new BoxLayout(topStack, BoxLayout.Y_AXIS));
        topStack.setBackground(BACKGROUND);

        topStack.add(createHeroRow());
        topStack.add(Box.createVerticalStrut(10));
        topStack.add(createChartsRow());

        // Bottom section: Tabbed intelligence tables
        JTabbedPane tabs = createIntelligenceTabs();

        add(topStack, BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);

        monitorListener = snapshot -> SwingUtilities.invokeLater(() -> {
            applySnapshot(snapshot);
            loadHistoryAsync();
        });
        NetworkSecurityMonitor.addListener(monitorListener);

        // Apply cached snapshot immediately if available, then trigger background load
        NetworkSecurityMonitor.IntelligenceSnapshot existing = NetworkSecurityMonitor.getLatestSnapshot();
        if (existing != null) {
            applySnapshot(existing);
            loadHistoryAsync();
        } else {
            refreshNowAsync(false);
        }
    }

    public void cleanup() {
        NetworkSecurityMonitor.removeListener(monitorListener);
    }

    // =========================================================================
    // TOP HERO ROW (GAUGES + CLASSIFICATION + CONTROLS)
    // =========================================================================

    private JPanel createHeroRow() {
        JPanel row = new JPanel(new BorderLayout(12, 0));
        row.setBackground(BACKGROUND);
        row.setPreferredSize(new Dimension(0, 178));
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 185));

        JPanel gauges = new JPanel(new GridLayout(1, 2, 12, 0));
        gauges.setBackground(BACKGROUND);
        gauges.setPreferredSize(new Dimension(380, 175));
        gauges.add(safetyGauge);
        gauges.add(riskGauge);

        // Right Status & Metadata Card
        JPanel metaCard = new JPanel(new BorderLayout(10, 8));
        metaCard.setBackground(PANEL);
        metaCard.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                BorderFactory.createEmptyBorder(12, 16, 12, 16)
        ));

        // Top row of metaCard: Classification badge + action buttons
        JPanel headerRow = new JPanel(new BorderLayout(10, 0));
        headerRow.setBackground(PANEL);

        JPanel badgePair = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        badgePair.setBackground(PANEL);

        classificationBadge = new JLabel("CALCULATING...");
        classificationBadge.setFont(new Font("SansSerif", Font.BOLD, 15));
        classificationBadge.setOpaque(true);
        classificationBadge.setBackground(PANEL_ALT);
        classificationBadge.setForeground(CYAN);
        classificationBadge.setBorder(BorderFactory.createEmptyBorder(5, 12, 5, 12));

        confidenceBadge = new JLabel("CONFIDENCE: CHECKING");
        confidenceBadge.setFont(new Font("SansSerif", Font.BOLD, 11));
        confidenceBadge.setForeground(MUTED);

        badgePair.add(classificationBadge);
        badgePair.add(confidenceBadge);

        JPanel btnGroup = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        btnGroup.setBackground(PANEL);

        recalcButton = createStyledButton("RECALCULATE NOW", new Color(0, 145, 175), Color.WHITE);
        recalcButton.addActionListener(e -> refreshNowAsync(true));

        JButton weightsBtn = createStyledButton("WEIGHTS", PANEL_ALT, WHITE);
        weightsBtn.addActionListener(e -> openWeightsDialog());

        btnGroup.add(recalcButton);
        if (isAdmin) {
            btnGroup.add(weightsBtn);
        }

        headerRow.add(badgePair, BorderLayout.WEST);
        headerRow.add(btnGroup, BorderLayout.EAST);

        // Middle metadata grid
        JPanel infoGrid = new JPanel(new GridLayout(2, 2, 12, 4));
        infoGrid.setBackground(PANEL);

        previousSafetyLabel = createMetaLabel("Previous Safety: Loading...");
        trendLabel = createMetaLabel("Trend: Calculating...");
        lastCalcLabel = createMetaLabel("Last Calculated: Pending...");
        defenseCapabilityLabel = createMetaLabel("Auto-Defense: " + AutomaticDefenseEngine.describeDefenseCapability());
        defenseCapabilityLabel.setForeground(AMBER);

        infoGrid.add(previousSafetyLabel);
        infoGrid.add(trendLabel);
        infoGrid.add(lastCalcLabel);
        infoGrid.add(defenseCapabilityLabel);

        // Bottom Top Contributor Banner
        topContributorBanner = new JLabel("Primary Risk Driver: Evaluating live MySQL telemetry...");
        topContributorBanner.setForeground(CYAN);
        topContributorBanner.setFont(new Font("SansSerif", Font.BOLD, 12));
        topContributorBanner.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, BORDER_COLOR),
                BorderFactory.createEmptyBorder(6, 0, 0, 0)
        ));

        metaCard.add(headerRow, BorderLayout.NORTH);
        metaCard.add(infoGrid, BorderLayout.CENTER);
        metaCard.add(topContributorBanner, BorderLayout.SOUTH);

        row.add(gauges, BorderLayout.WEST);
        row.add(metaCard, BorderLayout.CENTER);
        return row;
    }

    // =========================================================================
    // MIDDLE CHARTS ROW (WEIGHTED BREAKDOWN + HISTORICAL TREND)
    // =========================================================================

    private JPanel createChartsRow() {
        JPanel row = new JPanel(new GridLayout(1, 2, 12, 0));
        row.setBackground(BACKGROUND);
        row.setPreferredSize(new Dimension(0, 210));
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 215));

        // Left: Weighted Risk Breakdown Card
        JPanel breakdownCard = new JPanel(new BorderLayout(6, 6));
        breakdownCard.setBackground(PANEL);
        breakdownCard.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                BorderFactory.createEmptyBorder(10, 12, 10, 12)
        ));
        JLabel bTitle = new JLabel("WEIGHTED RISK BREAKDOWN (6 INDICATORS = 100%)");
        bTitle.setForeground(CYAN);
        bTitle.setFont(new Font("SansSerif", Font.BOLD, 12));
        breakdownCard.add(bTitle, BorderLayout.NORTH);
        breakdownCard.add(breakdownChart, BorderLayout.CENTER);

        // Right: Historical Risk Trend Card
        JPanel trendCard = new JPanel(new BorderLayout(6, 6));
        trendCard.setBackground(PANEL);
        trendCard.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                BorderFactory.createEmptyBorder(10, 12, 10, 12)
        ));

        JPanel trendTop = new JPanel(new BorderLayout(8, 0));
        trendTop.setBackground(PANEL);
        JLabel tTitle = new JLabel("HISTORICAL SAFETY & RISK TREND");
        tTitle.setForeground(CYAN);
        tTitle.setFont(new Font("SansSerif", Font.BOLD, 12));

        periodSelector = new JComboBox<>(NetworkSecurityHistory.TimePeriod.values());
        periodSelector.setFont(new Font("SansSerif", Font.BOLD, 11));
        periodSelector.addActionListener(e -> loadHistoryAsync());

        trendTop.add(tTitle, BorderLayout.WEST);
        trendTop.add(periodSelector, BorderLayout.EAST);

        periodComparisonLabel = new JLabel("Loading historical comparison...");
        periodComparisonLabel.setForeground(MUTED);
        periodComparisonLabel.setFont(new Font("SansSerif", Font.PLAIN, 11));

        trendCard.add(trendTop, BorderLayout.NORTH);
        trendCard.add(trendChart, BorderLayout.CENTER);
        trendCard.add(periodComparisonLabel, BorderLayout.SOUTH);

        row.add(breakdownCard);
        row.add(trendCard);
        return row;
    }

    // =========================================================================
    // BOTTOM TABBED INTELLIGENCE WORKSPACE
    // =========================================================================

    private JTabbedPane createIntelligenceTabs() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.setBackground(SIDEBAR);
        tabs.setForeground(WHITE);
        tabs.setFont(new Font("SansSerif", Font.BOLD, 12));

        // Tab 1: Device Risk Overview
        JPanel devPanel = new JPanel(new BorderLayout(6, 6));
        devPanel.setBackground(PANEL);
        devPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JLabel idNote = new JLabel(DeviceRiskEvaluator.IDENTITY_HONESTY_NOTE);
        idNote.setForeground(AMBER);
        idNote.setFont(new Font("SansSerif", Font.ITALIC, 11));

        deviceRiskModel = createReadOnlyModel(new String[]{
                "DEVICE ID", "NAME", "IP ADDRESS", "MAC", "EMPLOYEE",
                "AUTH STATUS", "RISK %", "TRUST %", "LEVEL",
                "OPEN ALERTS", "ENFORCEMENT", "LAST SEEN", "RECOMMENDED ACTION"
        });
        JTable devTable = new JTable(deviceRiskModel);
        styleRiskTable(devTable, 5, 8);
        devPanel.add(idNote, BorderLayout.NORTH);
        devPanel.add(createStyledScrollPane(devTable), BorderLayout.CENTER);
        tabs.addTab("Device Risk Overview", devPanel);

        // Tab 2: Threat Impact Analysis
        JPanel impactPanel = new JPanel(new BorderLayout(6, 6));
        impactPanel.setBackground(PANEL);
        impactPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        threatImpactModel = createReadOnlyModel(new String[]{
                "THREAT / SOURCE", "TARGET ENTITY", "SEVERITY", "RISK IMPACT %", "STATUS", "DETAILS", "OBSERVED AT"
        });
        JTable impactTable = new JTable(threatImpactModel);
        styleRiskTable(impactTable, 2, 4);
        impactPanel.add(createStyledScrollPane(impactTable), BorderLayout.CENTER);
        tabs.addTab("Threat Impact Analysis", impactPanel);

        // Tab 3: Behaviour Analysis (Rule-Based & Statistical)
        JPanel behavPanel = new JPanel(new BorderLayout(6, 6));
        behavPanel.setBackground(PANEL);
        behavPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JLabel methodLabel = new JLabel(NetworkBehaviourAnalyzer.METHODOLOGY_NOTE);
        methodLabel.setForeground(CYAN);
        methodLabel.setFont(new Font("SansSerif", Font.ITALIC, 11));

        behaviourModel = createReadOnlyModel(new String[]{
                "CATEGORY", "HOST / IP", "SEVERITY", "DETECTOR METHOD", "EVENTS", "SCORE IMPACT", "EXPLANATION", "TIME"
        });
        JTable behavTable = new JTable(behaviourModel);
        styleRiskTable(behavTable, 2, -1);
        behavPanel.add(methodLabel, BorderLayout.NORTH);
        behavPanel.add(createStyledScrollPane(behavTable), BorderLayout.CENTER);
        tabs.addTab("Behaviour Analysis", behavPanel);

        // Tab 4: Security Recommendations
        JPanel recPanel = new JPanel(new BorderLayout(6, 6));
        recPanel.setBackground(PANEL);
        recPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        recommendationsModel = createReadOnlyModel(new String[]{
                "PRIORITY", "CATEGORY", "RECOMMENDATION", "WHY GENERATED (EVIDENCE)", "TARGET"
        });
        JTable recTable = new JTable(recommendationsModel);
        styleRiskTable(recTable, 0, -1);
        recPanel.add(createStyledScrollPane(recTable), BorderLayout.CENTER);
        tabs.addTab("Security Recommendations", recPanel);

        // Tab 5: Risk Alerts & History Log
        JPanel histPanel = new JPanel(new GridLayout(1, 2, 10, 0));
        histPanel.setBackground(PANEL);
        histPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JPanel alertHistBox = new JPanel(new BorderLayout(4, 4));
        alertHistBox.setBackground(PANEL);
        JLabel ahLbl = new JLabel("RISK THRESHOLD ALERTS (risk_alert_history)");
        ahLbl.setForeground(AMBER);
        ahLbl.setFont(new Font("SansSerif", Font.BOLD, 11));
        riskAlertHistoryModel = createReadOnlyModel(new String[]{
                "ID", "SEVERITY", "THRESHOLD", "RISK %", "PREV %", "INCIDENT", "TRIGGERED AT"
        });
        JTable ahTable = new JTable(riskAlertHistoryModel);
        styleRiskTable(ahTable, 1, -1);
        alertHistBox.add(ahLbl, BorderLayout.NORTH);
        alertHistBox.add(createStyledScrollPane(ahTable), BorderLayout.CENTER);

        JPanel evalHistBox = new JPanel(new BorderLayout(4, 4));
        evalHistBox.setBackground(PANEL);
        JLabel ehLbl = new JLabel("RECENT EVALUATIONS (network_risk_history)");
        ehLbl.setForeground(CYAN);
        ehLbl.setFont(new Font("SansSerif", Font.BOLD, 11));
        riskEvalHistoryModel = createReadOnlyModel(new String[]{
                "ID", "SAFETY %", "RISK %", "LEVEL", "TREND", "UNAUTH", "ALERTS", "TIME"
        });
        JTable ehTable = new JTable(riskEvalHistoryModel);
        styleRiskTable(ehTable, 3, -1);
        evalHistBox.add(ehLbl, BorderLayout.NORTH);
        evalHistBox.add(createStyledScrollPane(ehTable), BorderLayout.CENTER);

        histPanel.add(alertHistBox);
        histPanel.add(evalHistBox);
        tabs.addTab("Risk Alerts & History", histPanel);

        return tabs;
    }

    // =========================================================================
    // ASYNC DATA REFRESH & SNAPSHOT RENDERING
    // =========================================================================

    public void refreshNowAsync(boolean forcePersist) {
        if (recalcButton != null) {
            recalcButton.setEnabled(false);
            recalcButton.setText("CALCULATING...");
        }
        new SwingWorker<NetworkSecurityMonitor.IntelligenceSnapshot, Void>() {
            @Override
            protected NetworkSecurityMonitor.IntelligenceSnapshot doInBackground() {
                return NetworkSecurityMonitor.evaluateNow(forcePersist, "Dashboard Manual Refresh");
            }

            @Override
            protected void done() {
                if (recalcButton != null) {
                    recalcButton.setEnabled(true);
                    recalcButton.setText("RECALCULATE NOW");
                }
                try {
                    NetworkSecurityMonitor.IntelligenceSnapshot snap = get();
                    if (snap != null) {
                        applySnapshot(snap);
                    }
                    loadHistoryAsync();
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    public void loadHistoryAsync() {
        NetworkSecurityHistory.TimePeriod selected = periodSelector != null
                ? (NetworkSecurityHistory.TimePeriod) periodSelector.getSelectedItem()
                : NetworkSecurityHistory.TimePeriod.HOURLY;

        new SwingWorker<Object[], Void>() {
            @Override
            protected Object[] doInBackground() {
                List<NetworkSecurityHistory.RiskHistoryPoint> periodPts =
                        NetworkSecurityHistory.getHistoryByPeriod(selected);
                NetworkSecurityHistory.PeriodComparison comp =
                        NetworkSecurityHistory.compareSecurityPeriods(selected);
                List<NetworkSecurityHistory.RiskAlertRecord> riskAlerts =
                        NetworkSecurityHistory.getRecentRiskAlerts(60);
                List<NetworkSecurityHistory.RiskHistoryPoint> recentEvals =
                        NetworkSecurityHistory.getRecentHistory(60);
                return new Object[]{periodPts, comp, riskAlerts, recentEvals};
            }

            @Override
            @SuppressWarnings("unchecked")
            protected void done() {
                try {
                    Object[] res = get();
                    List<NetworkSecurityHistory.RiskHistoryPoint> pts =
                            (List<NetworkSecurityHistory.RiskHistoryPoint>) res[0];
                    NetworkSecurityHistory.PeriodComparison comp =
                            (NetworkSecurityHistory.PeriodComparison) res[1];
                    List<NetworkSecurityHistory.RiskAlertRecord> alerts =
                            (List<NetworkSecurityHistory.RiskAlertRecord>) res[2];
                    List<NetworkSecurityHistory.RiskHistoryPoint> evals =
                            (List<NetworkSecurityHistory.RiskHistoryPoint>) res[3];

                    trendChart.setPoints(pts);
                    periodComparisonLabel.setText(comp.summary);
                    if (comp.available) {
                        periodComparisonLabel.setForeground(comp.deltaSafety > 0.5 ? GREEN
                                : (comp.deltaSafety < -0.5 ? RED : CYAN));
                    } else {
                        periodComparisonLabel.setForeground(MUTED);
                    }

                    riskAlertHistoryModel.setRowCount(0);
                    for (NetworkSecurityHistory.RiskAlertRecord a : alerts) {
                        riskAlertHistoryModel.addRow(new Object[]{
                                a.alertId,
                                a.severity,
                                ">" + a.thresholdCrossed + "%",
                                String.format(Locale.ROOT, "%.1f%%", a.currentRisk),
                                a.previousRisk >= 0 ? String.format(Locale.ROOT, "%.1f%%", a.previousRisk) : "-",
                                a.incidentCreated ? "Created" : "Logged",
                                a.triggeredAt != null ? a.triggeredAt.toString() : "-"
                        });
                    }

                    riskEvalHistoryModel.setRowCount(0);
                    for (NetworkSecurityHistory.RiskHistoryPoint h : evals) {
                        riskEvalHistoryModel.addRow(new Object[]{
                                h.historyId,
                                String.format(Locale.ROOT, "%.1f%%", h.safetyPercentage),
                                String.format(Locale.ROOT, "%.1f%%", h.riskPercentage),
                                h.classification,
                                h.trend,
                                h.unauthorizedCount,
                                h.criticalThreats,
                                h.calculatedAt != null ? h.calculatedAt.toString() : "-"
                        });
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    public void applySnapshot(NetworkSecurityMonitor.IntelligenceSnapshot snap) {
        if (snap == null) return;
        NetworkSafetyCalculator.SafetyReport safety = snap.safetyReport;
        NetworkRiskEngine.NetworkRiskAssessment risk = snap.riskAssessment;

        // 1. Update Java2D gauges
        if (safety.dataAvailable) {
            safetyGauge.setValue(safety.safetyPercentage, safety.classification, true);
            riskGauge.setValue(safety.riskPercentage, safety.classification, true);
        } else {
            safetyGauge.setValue(-1.0, NetworkRiskEngine.CLASS_INSUFFICIENT, false);
            riskGauge.setValue(-1.0, NetworkRiskEngine.CLASS_INSUFFICIENT, false);
        }

        // 2. Classification & confidence badges
        Color tierColor = colorForClassification(safety.classification);
        classificationBadge.setText("CLASSIFICATION: " + safety.classification);
        classificationBadge.setForeground(tierColor);
        classificationBadge.setBackground(new Color(tierColor.getRed(), tierColor.getGreen(), tierColor.getBlue(), 40));

        confidenceBadge.setText("DATA CONFIDENCE: " + safety.dataConfidence);
        confidenceBadge.setForeground("HIGH".equals(safety.dataConfidence) ? GREEN
                : ("MEDIUM".equals(safety.dataConfidence) ? CYAN : AMBER));

        previousSafetyLabel.setText("Previous Safety: " + safety.formattedPreviousSafety());
        String trendArrow = "IMPROVING".equals(safety.trend) ? "▲ "
                : ("DEGRADING".equals(safety.trend) ? "▼ " : "▬ ");
        trendLabel.setText("Safety Trend: " + trendArrow + safety.trend);
        trendLabel.setForeground("IMPROVING".equals(safety.trend) ? GREEN
                : ("DEGRADING".equals(safety.trend) ? RED : WHITE));

        lastCalcLabel.setText("Last Calculation: " + safety.formattedTimestamp());

        String capText = AutomaticDefenseEngine.describeDefenseCapability();
        defenseCapabilityLabel.setText("Auto-Defense: " + capText);
        defenseCapabilityLabel.setForeground(risk.apSupportsBlocking ? GREEN : AMBER);

        topContributorBanner.setText(snap.threatImpact != null ? snap.threatImpact.headline : risk.summaryReason);
        topContributorBanner.setForeground(risk.riskPercentage > 40.0 ? RED : (risk.riskPercentage > 20.0 ? AMBER : GREEN));

        // 3. Update Weighted Breakdown Java2D chart
        breakdownChart.setContributors(risk.contributors);

        // 4. Populate Device Risk table
        deviceRiskModel.setRowCount(0);
        for (DeviceRiskEvaluator.DeviceRiskProfile d : snap.deviceProfiles) {
            deviceRiskModel.addRow(new Object[]{
                    d.deviceId,
                    d.deviceName,
                    d.ipAddress,
                    d.macAddress,
                    d.employeeName,
                    d.authorizationStatus,
                    String.format(Locale.ROOT, "%.1f%%", d.riskPercentage),
                    String.format(Locale.ROOT, "%.1f%%", d.trustPercentage),
                    d.classification,
                    d.unresolvedIncidents + " (" + d.totalHistoricalAlerts + " total)",
                    d.enforcementDisplay,
                    d.lastSeen,
                    d.recommendedAction
            });
        }

        // 5. Populate Threat Impact table
        threatImpactModel.setRowCount(0);
        if (snap.threatImpact != null) {
            for (ThreatImpactCalculator.ThreatImpactItem item : snap.threatImpact.items) {
                threatImpactModel.addRow(new Object[]{
                        item.sourceType,
                        item.targetEntity,
                        item.severity,
                        String.format(Locale.ROOT, "+%.2f%%", item.estimatedRiskImpact),
                        item.status,
                        item.summary,
                        item.timestamp
                });
            }
        }

        // 6. Populate Behaviour Analysis table
        behaviourModel.setRowCount(0);
        if (snap.behaviourReport != null && snap.behaviourReport.findings != null) {
            for (NetworkBehaviourAnalyzer.BehaviourFinding f : snap.behaviourReport.findings) {
                behaviourModel.addRow(new Object[]{
                        f.category,
                        f.ipAddress,
                        f.severity,
                        f.methodLabel,
                        f.eventCount,
                        String.format(Locale.ROOT, "+%.1f", f.scoreImpact),
                        f.explanation,
                        f.observedAt
                });
            }
        }

        // 7. Populate Security Recommendations table
        recommendationsModel.setRowCount(0);
        for (SecurityRecommendationEngine.SecurityRecommendation r : snap.recommendations) {
            recommendationsModel.addRow(new Object[]{
                    r.priority,
                    r.category,
                    r.title,
                    r.explanation,
                    r.targetDevice
            });
        }
    }

    private void openWeightsDialog() {
        NetworkRiskEngine.RiskWeights cur = NetworkRiskEngine.getWeights();
        JSpinner sUnauth = new JSpinner(new SpinnerNumberModel((int) Math.round(cur.unauthorizedDevices), 0, 100, 5));
        JSpinner sThreat = new JSpinner(new SpinnerNumberModel((int) Math.round(cur.criticalThreats), 0, 100, 5));
        JSpinner sSusp = new JSpinner(new SpinnerNumberModel((int) Math.round(cur.suspiciousBehaviour), 0, 100, 5));
        JSpinner sAuth = new JSpinner(new SpinnerNumberModel((int) Math.round(cur.authFailures), 0, 100, 5));
        JSpinner sAbn = new JSpinner(new SpinnerNumberModel((int) Math.round(cur.abnormalPatterns), 0, 100, 5));
        JSpinner sHealth = new JSpinner(new SpinnerNumberModel((int) Math.round(cur.systemHealth), 0, 100, 5));

        JPanel form = new JPanel(new GridLayout(0, 2, 10, 8));
        form.add(new JLabel("Unauthorized Devices Weight (%):")); form.add(sUnauth);
        form.add(new JLabel("Critical Threats Weight (%):")); form.add(sThreat);
        form.add(new JLabel("Suspicious Behaviour Weight (%):")); form.add(sSusp);
        form.add(new JLabel("Authentication Failures Weight (%):")); form.add(sAuth);
        form.add(new JLabel("Abnormal Connections Weight (%):")); form.add(sAbn);
        form.add(new JLabel("System Security Health Weight (%):")); form.add(sHealth);

        int choice = JOptionPane.showConfirmDialog(
                this, form, "Configure Network Risk Weights (Auto-Normalized to 100%)",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (choice == JOptionPane.OK_OPTION) {
            NetworkRiskEngine.setWeights(new NetworkRiskEngine.RiskWeights(
                    ((Number) sUnauth.getValue()).doubleValue(),
                    ((Number) sThreat.getValue()).doubleValue(),
                    ((Number) sSusp.getValue()).doubleValue(),
                    ((Number) sAuth.getValue()).doubleValue(),
                    ((Number) sAbn.getValue()).doubleValue(),
                    ((Number) sHealth.getValue()).doubleValue()
            ));
            refreshNowAsync(true);
        }
    }

    // =========================================================================
    // CUSTOM JAVA2D VISUALIZATIONS
    // =========================================================================

    private static Color colorForClassification(String cls) {
        if (cls == null) return MUTED;
        return switch (cls.toUpperCase(Locale.ROOT)) {
            case "SAFE" -> GREEN;
            case "LOW" -> CYAN;
            case "MEDIUM" -> AMBER;
            case "HIGH" -> ORANGE;
            case "CRITICAL" -> RED;
            default -> MUTED;
        };
    }

    /**
     * Pure Java2D antialiased radial arc gauge for Safety % or Risk %.
     */
    private static final class RadialGaugePanel extends JPanel {
        private final String title;
        private final boolean isSafetyGauge;
        private double value = -1.0;
        private String statusText = "LOADING";
        private boolean available = false;

        RadialGaugePanel(String title, boolean isSafetyGauge) {
            this.title = title;
            this.isSafetyGauge = isSafetyGauge;
            setBackground(PANEL);
            setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1));
            setPreferredSize(new Dimension(180, 170));
        }

        void setValue(double val, String status, boolean dataAvailable) {
            this.value = val;
            this.statusText = status != null ? status : "INSUFFICIENT DATA";
            this.available = dataAvailable;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                int w = getWidth();
                int h = getHeight();

                // Title
                g2.setFont(new Font("SansSerif", Font.BOLD, 11));
                g2.setColor(MUTED);
                FontMetrics tfm = g2.getFontMetrics();
                g2.drawString(title, (w - tfm.stringWidth(title)) / 2, 20);

                // Arc geometry
                int size = Math.min(w - 34, h - 54);
                int cx = (w - size) / 2;
                int cy = 28;
                float strokeW = Math.max(10f, size * 0.11f);

                // Background track arc (240 degrees sweep from 210 deg to -30 deg)
                g2.setStroke(new BasicStroke(strokeW, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.setColor(new Color(40, 54, 82));
                g2.draw(new Arc2D.Double(cx, cy, size, size, 210, -240, Arc2D.OPEN));

                Color arcColor;
                if (!available) {
                    arcColor = MUTED;
                } else if (isSafetyGauge) {
                    arcColor = value >= 80.0 ? GREEN : (value >= 60.0 ? CYAN : (value >= 40.0 ? AMBER : RED));
                } else {
                    arcColor = colorForClassification(statusText);
                }

                if (available) {
                    double clamped = Math.max(0.0, Math.min(100.0, value));
                    double sweep = -(clamped / 100.0) * 240.0;
                    g2.setColor(arcColor);
                    g2.draw(new Arc2D.Double(cx, cy, size, size, 210, sweep, Arc2D.OPEN));
                }

                // Center numeric percentage or INSUFFICIENT DATA
                String bigText = available ? String.format(Locale.ROOT, "%.1f%%", value) : "N/A";
                g2.setFont(new Font("SansSerif", Font.BOLD, available ? 24 : 18));
                g2.setColor(available ? WHITE : AMBER);
                FontMetrics bfm = g2.getFontMetrics();
                g2.drawString(bigText, (w - bfm.stringWidth(bigText)) / 2, cy + size / 2 + 8);

                // Bottom tier label
                String sub = available ? statusText : "INSUFFICIENT DATA";
                g2.setFont(new Font("SansSerif", Font.BOLD, 10));
                g2.setColor(arcColor);
                FontMetrics sfm = g2.getFontMetrics();
                g2.drawString(sub, (w - sfm.stringWidth(sub)) / 2, h - 12);
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Pure Java2D horizontal bar chart for the 6 weighted risk indicators.
     */
    private static final class WeightedBreakdownChartPanel extends JPanel {
        private List<NetworkRiskEngine.RiskContributor> contributors = List.of();

        WeightedBreakdownChartPanel() {
            setBackground(PANEL);
        }

        void setContributors(List<NetworkRiskEngine.RiskContributor> list) {
            this.contributors = list != null ? new ArrayList<>(list) : List.of();
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                int w = getWidth();
                int h = getHeight();
                if (contributors.isEmpty()) {
                    g2.setColor(MUTED);
                    g2.setFont(new Font("SansSerif", Font.PLAIN, 12));
                    g2.drawString("Awaiting weighted risk breakdown...", 12, h / 2);
                    return;
                }

                int count = contributors.size();
                int rowH = Math.max(22, (h - 8) / count);
                int labelW = Math.min(185, (int) (w * 0.42));
                int valueW = 92;
                int barX = labelW + 8;
                int barW = Math.max(50, w - barX - valueW - 8);

                for (int i = 0; i < count; i++) {
                    NetworkRiskEngine.RiskContributor c = contributors.get(i);
                    int y = 4 + i * rowH;

                    // Indicator label + weight
                    g2.setFont(new Font("SansSerif", Font.PLAIN, 11));
                    g2.setColor(WHITE);
                    String lbl = c.indicatorName + " (" + (int) Math.round(c.weightPercent) + "%)";
                    if (lbl.length() > 30) lbl = lbl.substring(0, 29) + "…";
                    g2.drawString(lbl, 4, y + rowH / 2 + 4);

                    // Bar background track
                    int bh = Math.max(10, rowH - 10);
                    int by = y + (rowH - bh) / 2;
                    g2.setColor(new Color(38, 52, 78));
                    g2.fillRoundRect(barX, by, barW, bh, 6, 6);

                    // Filled raw-score bar (scaled to 0-100%)
                    int fillW = (int) Math.round((Math.max(0.0, Math.min(100.0, c.rawScore)) / 100.0) * barW);
                    Color barCol = c.rawScore <= 20.0 ? GREEN
                            : (c.rawScore <= 40.0 ? CYAN : (c.rawScore <= 60.0 ? AMBER : RED));
                    if (fillW > 0) {
                        g2.setColor(barCol);
                        g2.fillRoundRect(barX, by, Math.max(4, fillW), bh, 6, 6);
                    }

                    // Right contribution text (+XX.X% pts)
                    g2.setFont(new Font("SansSerif", Font.BOLD, 11));
                    g2.setColor(barCol);
                    String valTxt = String.format(Locale.ROOT, "+%.1f%% (%.0f)", c.weightedContribution, c.rawScore);
                    g2.drawString(valTxt, barX + barW + 8, y + rowH / 2 + 4);
                }
            } finally {
                g2.dispose();
            }
        }
    }

    /**
     * Pure Java2D time-series trend chart displaying Historical Safety % (green) & Risk % (red).
     */
    private static final class HistoryTrendChartPanel extends JPanel {
        private List<NetworkSecurityHistory.RiskHistoryPoint> points = List.of();

        HistoryTrendChartPanel() {
            setBackground(PANEL);
        }

        void setPoints(List<NetworkSecurityHistory.RiskHistoryPoint> pts) {
            this.points = pts != null ? new ArrayList<>(pts) : List.of();
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

                int w = getWidth();
                int h = getHeight();
                int padL = 36;
                int padR = 14;
                int padT = 16;
                int padB = 26;
                int plotW = Math.max(40, w - padL - padR);
                int plotH = Math.max(40, h - padT - padB);

                // Horizontal grid lines (0%, 25%, 50%, 75%, 100%)
                g2.setFont(new Font("SansSerif", Font.PLAIN, 9));
                for (int pct = 0; pct <= 100; pct += 25) {
                    int gy = padT + plotH - (int) Math.round((pct / 100.0) * plotH);
                    g2.setColor(new Color(40, 54, 80));
                    g2.drawLine(padL, gy, padL + plotW, gy);
                    g2.setColor(MUTED);
                    g2.drawString(pct + "%", 4, gy + 3);
                }

                // Legend
                g2.setFont(new Font("SansSerif", Font.BOLD, 10));
                g2.setColor(GREEN);
                g2.drawString("● Safety %", padL + 6, 11);
                g2.setColor(RED);
                g2.drawString("● Risk %", padL + 84, 11);

                if (points.isEmpty()) {
                    g2.setColor(MUTED);
                    g2.setFont(new Font("SansSerif", Font.ITALIC, 11));
                    g2.drawString("No historical snapshots in selected period yet.", padL + 16, padT + plotH / 2);
                    return;
                }

                int n = points.size();
                int[] xs = new int[n];
                int[] safetyYs = new int[n];
                int[] riskYs = new int[n];

                for (int i = 0; i < n; i++) {
                    NetworkSecurityHistory.RiskHistoryPoint pt = points.get(i);
                    xs[i] = (n == 1)
                            ? padL + plotW / 2
                            : padL + (int) Math.round(((double) i / (n - 1)) * plotW);
                    safetyYs[i] = padT + plotH - (int) Math.round((clamp(pt.safetyPercentage) / 100.0) * plotH);
                    riskYs[i] = padT + plotH - (int) Math.round((clamp(pt.riskPercentage) / 100.0) * plotH);
                }

                if (n >= 2) {
                    // Subtle safety gradient fill
                    Path2D.Double area = new Path2D.Double();
                    area.moveTo(xs[0], padT + plotH);
                    for (int i = 0; i < n; i++) area.lineTo(xs[i], safetyYs[i]);
                    area.lineTo(xs[n - 1], padT + plotH);
                    area.closePath();
                    g2.setPaint(new GradientPaint(0, padT, new Color(46, 213, 130, 55),
                            0, padT + plotH, new Color(46, 213, 130, 5)));
                    g2.fill(area);

                    // Draw Safety polyline
                    g2.setStroke(new BasicStroke(2.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g2.setColor(GREEN);
                    for (int i = 0; i < n - 1; i++) {
                        g2.drawLine(xs[i], safetyYs[i], xs[i + 1], safetyYs[i + 1]);
                    }

                    // Draw Risk polyline
                    g2.setColor(RED);
                    for (int i = 0; i < n - 1; i++) {
                        g2.drawLine(xs[i], riskYs[i], xs[i + 1], riskYs[i + 1]);
                    }
                }

                // Draw point markers & sparse X-axis labels
                int labelStep = Math.max(1, n / 5);
                g2.setFont(new Font("SansSerif", Font.PLAIN, 9));
                for (int i = 0; i < n; i++) {
                    g2.setColor(GREEN);
                    g2.fillOval(xs[i] - 3, safetyYs[i] - 3, 6, 6);
                    g2.setColor(RED);
                    g2.fillOval(xs[i] - 3, riskYs[i] - 3, 6, 6);

                    if (i == 0 || i == n - 1 || i % labelStep == 0) {
                        String lbl = points.get(i).periodLabel;
                        if (lbl != null && lbl.length() > 11) {
                            lbl = lbl.substring(lbl.length() - 11);
                        }
                        g2.setColor(MUTED);
                        int lx = Math.max(padL, Math.min(w - 58, xs[i] - 18));
                        g2.drawString(lbl != null ? lbl : "", lx, h - 8);
                    }
                }
            } finally {
                g2.dispose();
            }
        }

        private static double clamp(double v) {
            return Math.max(0.0, Math.min(100.0, v));
        }
    }

    // =========================================================================
    // HELPER STYLING METHODS
    // =========================================================================

    private JLabel createMetaLabel(String text) {
        JLabel lbl = new JLabel(text);
        lbl.setForeground(WHITE);
        lbl.setFont(new Font("SansSerif", Font.PLAIN, 12));
        return lbl;
    }

    private JButton createStyledButton(String text, Color bg, Color fg) {
        JButton button = new JButton(text);
        button.setBackground(bg);
        button.setForeground(fg);
        button.setFont(new Font("SansSerif", Font.BOLD, 11));
        button.setFocusPainted(false);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(6, 12, 6, 12));
        return button;
    }

    private DefaultTableModel createReadOnlyModel(String[] cols) {
        return new DefaultTableModel(cols, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
    }

    private JScrollPane createStyledScrollPane(JComponent view) {
        JScrollPane sp = new JScrollPane(view);
        sp.getViewport().setBackground(PANEL);
        sp.setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1));
        return sp;
    }

    private void styleRiskTable(JTable table, int colA, int colB) {
        table.setBackground(PANEL);
        table.setForeground(WHITE);
        table.setGridColor(new Color(44, 58, 84));
        table.setRowHeight(28);
        table.setFont(new Font("SansSerif", Font.PLAIN, 12));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setSelectionBackground(new Color(22, 95, 130));
        table.setSelectionForeground(Color.WHITE);
        table.setFillsViewportHeight(true);

        table.getTableHeader().setBackground(SIDEBAR);
        table.getTableHeader().setForeground(CYAN);
        table.getTableHeader().setFont(new Font("SansSerif", Font.BOLD, 11));
        table.getTableHeader().setReorderingAllowed(false);

        table.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable tbl, Object value,
                                                           boolean isSelected, boolean hasFocus,
                                                           int row, int column) {
                Component c = super.getTableCellRendererComponent(tbl, value, isSelected, hasFocus, row, column);
                if (!isSelected) {
                    c.setBackground(row % 2 == 0 ? PANEL : new Color(28, 39, 61));
                    c.setForeground(WHITE);
                    if (column == colA || column == colB) {
                        String t = value == null ? "" : value.toString().trim().toUpperCase(Locale.ROOT);
                        if (t.contains("CRITICAL") || t.contains("HIGH") || t.contains("UNAUTHORIZED")
                                || t.contains("UNREGISTERED") || t.contains("UNRESOLVED") || t.contains("BLOCKED")) {
                            c.setBackground(new Color(105, 32, 42));
                            c.setForeground(new Color(255, 190, 195));
                        } else if (t.equals("SAFE") || t.equals("AUTHORIZED") || t.equals("INFO")) {
                            c.setBackground(new Color(22, 85, 62));
                            c.setForeground(new Color(165, 255, 205));
                        } else if (t.contains("MEDIUM") || t.contains("LOW") || t.contains("UNVERIFIED")) {
                            c.setBackground(new Color(88, 64, 20));
                            c.setForeground(AMBER);
                        }
                    }
                }
                return c;
            }
        });
    }
}
