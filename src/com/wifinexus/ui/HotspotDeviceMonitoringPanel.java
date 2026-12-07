package com.wifinexus.ui;

import com.wifinexus.hotspot.DeviceAuthorizationMatcher;
import com.wifinexus.hotspot.DeviceConnectionHistoryDAO;
import com.wifinexus.hotspot.HotspotClientRepository;
import com.wifinexus.hotspot.HotspotDeviceDiscoveryService;
import com.wifinexus.hotspot.LiveConnectedDeviceManager;
import com.wifinexus.hotspot.UnauthorizedDeviceResponseService;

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
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.sql.Timestamp;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Pure Java 21 Swing Panel for Live Hotspot Connected Device Detection
 * and Automatic MySQL Registration Verification.
 *
 * Displays:
 *  - Honest Hotspot Data Source Status & Samsung Galaxy A16 5G Limitation Banner
 *  - All 7 Live Device Count KPI cards (ONLY verified current clients in Live Connected count)
 *  - Prominent Unauthorized Devices alert section with repeat-attempt tracking & enforcement status
 *  - Full filterable device table clearly distinguishing LIVE, OFFLINE, HISTORICAL, and UNKNOWN
 *  - Connection/Disconnection/Reconnection History & Administrator Notifications tabs
 */
public class HotspotDeviceMonitoringPanel extends JPanel {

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
    private final Runnable onPairAndroidRequested;
    private final BiConsumer<String, String> onRegisterDeviceRequested;

    // Top Data Source & Limitation Banner
    private JLabel dataSourceTitleLabel;
    private JLabel dataSourceDetailLabel;
    private JLabel adminAlertBannerLabel;
    private JPanel adminAlertBannerPanel;
    private JButton refreshButton;

    // 7 Live Device Count KPI Labels
    private JLabel liveTotalVal;
    private JLabel safeVal;
    private JLabel unauthVal;
    private JLabel suspendedVal;
    private JLabel blockedVal;
    private JLabel unknownVal;
    private JLabel offlineVal;

    // Filter & Tables
    private JComboBox<String> stateFilterCombo;
    private DefaultTableModel unauthorizedModel;
    private JTable unauthorizedTable;
    private DefaultTableModel allDevicesModel;
    private JTable allDevicesTable;
    private DefaultTableModel historyEventsModel;
    private DefaultTableModel adminNotifModel;

    private volatile LiveConnectedDeviceManager.HotspotMonitoringSnapshot lastSnapshot;
    private final Consumer<LiveConnectedDeviceManager.HotspotMonitoringSnapshot> managerListener;

    public HotspotDeviceMonitoringPanel(boolean isAdmin,
                                        Runnable onPairAndroidRequested,
                                        BiConsumer<String, String> onRegisterDeviceRequested) {
        this.isAdmin = isAdmin;
        this.onPairAndroidRequested = onPairAndroidRequested;
        this.onRegisterDeviceRequested = onRegisterDeviceRequested;

        setLayout(new BorderLayout(10, 10));
        setBackground(BACKGROUND);

        JPanel topStack = new JPanel();
        topStack.setLayout(new BoxLayout(topStack, BoxLayout.Y_AXIS));
        topStack.setBackground(BACKGROUND);

        topStack.add(createDataSourceBanner());
        topStack.add(Box.createVerticalStrut(8));
        topStack.add(createSevenKpiStrip());
        topStack.add(Box.createVerticalStrut(8));
        topStack.add(createAdminAlertBanner());

        JSplitPane centerSplit = new JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                createProminentUnauthorizedPanel(),
                createMainTabs()
        );
        centerSplit.setResizeWeight(0.28);
        centerSplit.setDividerLocation(165);
        centerSplit.setBackground(BACKGROUND);
        centerSplit.setBorder(BorderFactory.createEmptyBorder());

        add(topStack, BorderLayout.NORTH);
        add(centerSplit, BorderLayout.CENTER);

        managerListener = snap -> SwingUtilities.invokeLater(() -> {
            applySnapshot(snap);
            loadHistoryEventsAsync();
        });
        LiveConnectedDeviceManager.addListener(managerListener);

        LiveConnectedDeviceManager.HotspotMonitoringSnapshot cached = LiveConnectedDeviceManager.getLatestSnapshot();
        if (cached != null) {
            applySnapshot(cached);
            loadHistoryEventsAsync();
        } else {
            refreshNowAsync();
        }
    }

    public void cleanup() {
        LiveConnectedDeviceManager.removeListener(managerListener);
    }

    // =========================================================================
    // TOP HONEST DATA SOURCE & SAMSUNG LIMITATION BANNER
    // =========================================================================

    private JPanel createDataSourceBanner() {
        JPanel banner = new JPanel(new BorderLayout(10, 6));
        banner.setBackground(PANEL);
        banner.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 4, 0, 0, AMBER),
                BorderFactory.createEmptyBorder(10, 14, 10, 14)
        ));

        JPanel textCol = new JPanel(new GridLayout(2, 1, 2, 3));
        textCol.setBackground(PANEL);

        dataSourceTitleLabel = new JLabel("HOTSPOT DATA SOURCE: Probing authorized Samsung Galaxy A16 5G adapters...");
        dataSourceTitleLabel.setForeground(AMBER);
        dataSourceTitleLabel.setFont(new Font("SansSerif", Font.BOLD, 12));

        dataSourceDetailLabel = new JLabel(HotspotDeviceDiscoveryService.SAMSUNG_LIMITATION_MESSAGE);
        dataSourceDetailLabel.setForeground(MUTED);
        dataSourceDetailLabel.setFont(new Font("SansSerif", Font.PLAIN, 11));

        textCol.add(dataSourceTitleLabel);
        textCol.add(dataSourceDetailLabel);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.setBackground(PANEL);

        refreshButton = createStyledButton("REFRESH NOW", new Color(0, 145, 175), Color.WHITE);
        refreshButton.addActionListener(e -> refreshNowAsync());

        JButton pairBtn = createStyledButton("PAIR ANDROID COMPANION", new Color(48, 95, 165), Color.WHITE);
        pairBtn.addActionListener(e -> {
            if (onPairAndroidRequested != null) {
                onPairAndroidRequested.run();
            }
        });

        JButton infoBtn = createStyledButton("DATA SOURCE INFO", PANEL_ALT, WHITE);
        infoBtn.addActionListener(e -> showDataSourceInfoDialog());

        buttons.add(refreshButton);
        if (isAdmin && onPairAndroidRequested != null) {
            buttons.add(pairBtn);
        }
        buttons.add(infoBtn);

        banner.add(textCol, BorderLayout.CENTER);
        banner.add(buttons, BorderLayout.EAST);
        return banner;
    }

    // =========================================================================
    // 7 LIVE DEVICE COUNT KPI CARDS
    // =========================================================================

    private JPanel createSevenKpiStrip() {
        JPanel strip = new JPanel(new GridLayout(1, 7, 8, 0));
        strip.setBackground(BACKGROUND);
        strip.setMaximumSize(new Dimension(Integer.MAX_VALUE, 74));

        liveTotalVal = createKpiValueLabel("0");
        safeVal = createKpiValueLabel("0");
        unauthVal = createKpiValueLabel("0");
        suspendedVal = createKpiValueLabel("0");
        blockedVal = createKpiValueLabel("0");
        unknownVal = createKpiValueLabel("0");
        offlineVal = createKpiValueLabel("0");

        strip.add(createMiniCard("LIVE CLIENTS", liveTotalVal, CYAN));
        strip.add(createMiniCard("SAFE (APPROVED)", safeVal, GREEN));
        strip.add(createMiniCard("UNAUTHORIZED", unauthVal, RED));
        strip.add(createMiniCard("SUSPENDED", suspendedVal, ORANGE));
        strip.add(createMiniCard("BLOCKED", blockedVal, new Color(215, 70, 120)));
        strip.add(createMiniCard("UNKNOWN ID", unknownVal, AMBER));
        strip.add(createMiniCard("OFFLINE", offlineVal, MUTED));

        return strip;
    }

    private JPanel createAdminAlertBanner() {
        adminAlertBannerPanel = new JPanel(new BorderLayout(8, 0));
        adminAlertBannerPanel.setBackground(new Color(95, 24, 34));
        adminAlertBannerPanel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(RED, 1),
                BorderFactory.createEmptyBorder(7, 12, 7, 12)
        ));
        adminAlertBannerLabel = new JLabel("No unauthorized live hotspot devices currently active.");
        adminAlertBannerLabel.setForeground(new Color(255, 210, 214));
        adminAlertBannerLabel.setFont(new Font("SansSerif", Font.BOLD, 12));
        adminAlertBannerPanel.add(adminAlertBannerLabel, BorderLayout.CENTER);
        adminAlertBannerPanel.setVisible(false);
        return adminAlertBannerPanel;
    }

    // =========================================================================
    // PROMINENT UNAUTHORIZED DEVICES PANEL
    // =========================================================================

    private JPanel createProminentUnauthorizedPanel() {
        JPanel panel = new JPanel(new BorderLayout(8, 6));
        panel.setBackground(PANEL);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(145, 45, 58), 1),
                BorderFactory.createEmptyBorder(8, 12, 8, 12)
        ));

        JPanel hdr = new JPanel(new BorderLayout(8, 0));
        hdr.setBackground(PANEL);
        JLabel title = new JLabel("PROMINENT UNAUTHORIZED LIVE HOTSPOT DEVICES");
        title.setForeground(RED);
        title.setFont(new Font("SansSerif", Font.BOLD, 12));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        actions.setBackground(PANEL);
        if (isAdmin && onRegisterDeviceRequested != null) {
            JButton regBtn = createStyledButton("REGISTER / AUTHORIZE SELECTED", new Color(36, 132, 92), Color.WHITE);
            regBtn.addActionListener(e -> triggerRegisterSelectedUnauthorized());
            actions.add(regBtn);
        }
        hdr.add(title, BorderLayout.WEST);
        hdr.add(actions, BorderLayout.EAST);

        unauthorizedModel = createReadOnlyModel(new String[]{
                "DEVICE NAME", "MAC ADDRESS", "IP ADDRESS", "FIRST DETECTED",
                "LAST DETECTED", "ATTEMPTS", "RISK %", "ENFORCEMENT STATUS", "NOTES"
        });
        unauthorizedTable = new JTable(unauthorizedModel);
        styleTable(unauthorizedTable, 6, 7);

        panel.add(hdr, BorderLayout.NORTH);
        panel.add(createStyledScrollPane(unauthorizedTable), BorderLayout.CENTER);
        return panel;
    }

    // =========================================================================
    // MAIN TABS (ALL HOTSPOT DEVICES / CONNECTION HISTORY / NOTIFICATIONS)
    // =========================================================================

    private JTabbedPane createMainTabs() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.setBackground(SIDEBAR);
        tabs.setForeground(WHITE);
        tabs.setFont(new Font("SansSerif", Font.BOLD, 12));

        // Tab 1: All Hotspot Devices (LIVE / OFFLINE / HISTORICAL / UNKNOWN)
        JPanel devicesTab = new JPanel(new BorderLayout(8, 6));
        devicesTab.setBackground(PANEL);
        devicesTab.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JPanel filterBar = new JPanel(new BorderLayout(8, 0));
        filterBar.setBackground(PANEL);

        JPanel leftFilter = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        leftFilter.setBackground(PANEL);
        JLabel fLbl = new JLabel("Connection State Filter:");
        fLbl.setForeground(MUTED);
        fLbl.setFont(new Font("SansSerif", Font.BOLD, 11));
        stateFilterCombo = new JComboBox<>(new String[]{"ALL", "LIVE", "OFFLINE", "HISTORICAL", "UNKNOWN"});
        stateFilterCombo.addActionListener(e -> renderAllDevicesTable());
        leftFilter.add(fLbl);
        leftFilter.add(stateFilterCombo);

        JLabel warnLbl = new JLabel(DeviceAuthorizationMatcher.MAC_SECURITY_WARNING);
        warnLbl.setForeground(AMBER);
        warnLbl.setFont(new Font("SansSerif", Font.ITALIC, 11));

        filterBar.add(leftFilter, BorderLayout.WEST);

        allDevicesModel = createReadOnlyModel(new String[]{
                "DEVICE NAME", "MAC ADDRESS", "IP ADDRESS", "CONN STATUS",
                "FIRST DETECTED", "LAST DETECTED", "EMPLOYEE", "REGISTRATION",
                "AUTH STATUS", "TRUST %", "RISK %"
        });
        allDevicesTable = new JTable(allDevicesModel);
        styleTable(allDevicesTable, 3, 8);

        devicesTab.add(filterBar, BorderLayout.NORTH);
        devicesTab.add(createStyledScrollPane(allDevicesTable), BorderLayout.CENTER);
        devicesTab.add(warnLbl, BorderLayout.SOUTH);
        tabs.addTab("Hotspot Devices (Live / Offline / Historical / Unknown)", devicesTab);

        // Tab 2: Connection & Disconnection History
        JPanel histTab = new JPanel(new BorderLayout(6, 6));
        histTab.setBackground(PANEL);
        histTab.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        historyEventsModel = createReadOnlyModel(new String[]{
                "EVENT ID", "EVENT TYPE", "DEVICE NAME", "MAC", "IP ADDRESS",
                "AUTH STATUS", "RISK %", "DATA SOURCE", "DETAILS", "TIME"
        });
        JTable histTable = new JTable(historyEventsModel);
        styleTable(histTable, 1, 5);
        histTab.add(createStyledScrollPane(histTable), BorderLayout.CENTER);
        tabs.addTab("Connection & Disconnection History", histTab);

        // Tab 3: Administrator Notifications
        JPanel notifTab = new JPanel(new BorderLayout(6, 6));
        notifTab.setBackground(PANEL);
        notifTab.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        adminNotifModel = createReadOnlyModel(new String[]{
                "TIME", "DEVICE", "ATTEMPT #", "RISK %", "ENFORCEMENT", "NOTIFICATION"
        });
        JTable notifTable = new JTable(adminNotifModel);
        styleTable(notifTable, 4, -1);
        notifTab.add(createStyledScrollPane(notifTable), BorderLayout.CENTER);
        tabs.addTab("Administrator Notifications", notifTab);

        return tabs;
    }

    // =========================================================================
    // ASYNC REFRESH & RENDERING
    // =========================================================================

    public void refreshNowAsync() {
        if (refreshButton != null) {
            refreshButton.setEnabled(false);
            refreshButton.setText("POLLING...");
        }
        new SwingWorker<LiveConnectedDeviceManager.HotspotMonitoringSnapshot, Void>() {
            @Override
            protected LiveConnectedDeviceManager.HotspotMonitoringSnapshot doInBackground() {
                return LiveConnectedDeviceManager.pollNow();
            }

            @Override
            protected void done() {
                if (refreshButton != null) {
                    refreshButton.setEnabled(true);
                    refreshButton.setText("REFRESH NOW");
                }
                try {
                    LiveConnectedDeviceManager.HotspotMonitoringSnapshot snap = get();
                    if (snap != null) {
                        applySnapshot(snap);
                    }
                    loadHistoryEventsAsync();
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    public void loadHistoryEventsAsync() {
        new SwingWorker<List<DeviceConnectionHistoryDAO.ConnectionEventRecord>, Void>() {
            @Override
            protected List<DeviceConnectionHistoryDAO.ConnectionEventRecord> doInBackground() {
                return DeviceConnectionHistoryDAO.getRecentEvents(150);
            }

            @Override
            protected void done() {
                try {
                    List<DeviceConnectionHistoryDAO.ConnectionEventRecord> events = get();
                    historyEventsModel.setRowCount(0);
                    for (DeviceConnectionHistoryDAO.ConnectionEventRecord ev : events) {
                        historyEventsModel.addRow(new Object[]{
                                ev.eventId,
                                ev.eventType,
                                ev.deviceName,
                                ev.macAddress != null ? ev.macAddress : "-",
                                ev.ipAddress != null ? ev.ipAddress : "-",
                                ev.authorizationStatus,
                                String.format(Locale.ROOT, "%.1f%%", ev.riskPercentage),
                                ev.dataSource,
                                ev.details != null ? ev.details : "-",
                                ev.eventTime != null ? ev.eventTime.toString() : "-"
                        });
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    public void applySnapshot(LiveConnectedDeviceManager.HotspotMonitoringSnapshot snap) {
        if (snap == null) return;
        this.lastSnapshot = snap;

        // 1. Update Data Source Banner honestly
        HotspotDeviceDiscoveryService.DiscoveryResult disc = snap.discovery;
        if (disc != null && disc.authoritativeDataAvailable) {
            dataSourceTitleLabel.setText("AUTHORITATIVE HOTSPOT SOURCE ACTIVE: " + disc.activeSourceName
                    + "  |  Last Poll: " + disc.discoveredAt);
            dataSourceTitleLabel.setForeground(GREEN);
            dataSourceDetailLabel.setText(disc.statusMessage);
            dataSourceDetailLabel.setForeground(WHITE);
        } else {
            dataSourceTitleLabel.setText("NO AUTHORITATIVE HOTSPOT DATA SOURCE CONNECTED  |  Last Checked: "
                    + (disc != null ? disc.discoveredAt : "Never"));
            dataSourceTitleLabel.setForeground(AMBER);
            dataSourceDetailLabel.setText(disc != null ? disc.statusMessage
                    : HotspotDeviceDiscoveryService.SAMSUNG_LIMITATION_MESSAGE);
            dataSourceDetailLabel.setForeground(MUTED);
        }

        // 2. Update 7 Live Device Counts
        HotspotClientRepository.LiveDeviceCounts c = snap.counts;
        if (c != null) {
            liveTotalVal.setText(String.valueOf(c.totalLiveConnected));
            safeVal.setText(String.valueOf(c.registeredApprovedSafe));
            unauthVal.setText(String.valueOf(c.unauthorizedDevices));
            suspendedVal.setText(String.valueOf(c.suspendedDevices));
            blockedVal.setText(String.valueOf(c.previouslyBlockedDevices));
            unknownVal.setText(String.valueOf(c.unknownIdentityDevices));
            offlineVal.setText(String.valueOf(c.offlineDevices));
        }

        // 3. Prominent Unauthorized Devices Table + Admin Alert Banner
        unauthorizedModel.setRowCount(0);
        for (HotspotClientRepository.HotspotClientRecord u : snap.liveUnauthorized) {
            unauthorizedModel.addRow(new Object[]{
                    u.deviceName,
                    u.macAddress != null ? u.macAddress : "Unavailable",
                    u.ipAddress != null ? u.ipAddress : "Unavailable",
                    formatTs(u.firstDetected),
                    formatTs(u.lastDetected),
                    u.unauthorizedAttempts,
                    String.format(Locale.ROOT, "%.1f%%", u.riskPercentage),
                    u.enforcementStatus,
                    u.notes != null ? u.notes : "-"
            });
        }

        if (!snap.liveUnauthorized.isEmpty()) {
            HotspotClientRepository.HotspotClientRecord first = snap.liveUnauthorized.get(0);
            adminAlertBannerLabel.setText("ADMIN ALERT: " + snap.liveUnauthorized.size()
                    + " UNAUTHORIZED live hotspot device(s) detected! Latest: "
                    + first.deviceName + " (" + (first.ipAddress != null ? first.ipAddress : first.macAddress)
                    + ", Risk " + String.format(Locale.ROOT, "%.1f%%", first.riskPercentage)
                    + ") | " + first.enforcementStatus);
            adminAlertBannerPanel.setVisible(true);
        } else {
            adminAlertBannerPanel.setVisible(false);
        }

        // 4. All Devices Table (respecting state filter)
        renderAllDevicesTable();

        // 5. Administrator Notifications Tab
        adminNotifModel.setRowCount(0);
        for (UnauthorizedDeviceResponseService.AdminNotification n : snap.recentNotifications) {
            adminNotifModel.addRow(new Object[]{
                    n.timestamp,
                    n.deviceLabel,
                    "#" + n.attemptNumber,
                    String.format(Locale.ROOT, "%.1f%%", n.riskPercentage),
                    n.enforcementOutcome,
                    n.message
            });
        }
    }

    private void renderAllDevicesTable() {
        allDevicesModel.setRowCount(0);
        LiveConnectedDeviceManager.HotspotMonitoringSnapshot snap = lastSnapshot;
        if (snap == null) return;

        String filter = stateFilterCombo != null ? String.valueOf(stateFilterCombo.getSelectedItem()) : "ALL";
        for (HotspotClientRepository.HotspotClientRecord r : snap.allRecords) {
            if (!"ALL".equalsIgnoreCase(filter) && !r.connectionState.name().equalsIgnoreCase(filter)) {
                continue;
            }
            allDevicesModel.addRow(new Object[]{
                    r.deviceName,
                    r.macAddress != null ? r.macAddress : "-",
                    r.ipAddress != null ? r.ipAddress : "-",
                    r.connectionState.name(),
                    formatTs(r.firstDetected),
                    formatTs(r.lastDetected),
                    r.employeeName,
                    r.registrationStatus,
                    r.authorizationStatus,
                    String.format(Locale.ROOT, "%.1f%%", r.trustScore),
                    String.format(Locale.ROOT, "%.1f%%", r.riskPercentage)
            });
        }
    }

    private void triggerRegisterSelectedUnauthorized() {
        int row = unauthorizedTable.getSelectedRow();
        if (row == -1) {
            JOptionPane.showMessageDialog(this, "Select an unauthorized hotspot device row first.",
                    "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }
        int modelRow = unauthorizedTable.convertRowIndexToModel(row);
        String mac = String.valueOf(unauthorizedModel.getValueAt(modelRow, 1));
        String ip = String.valueOf(unauthorizedModel.getValueAt(modelRow, 2));
        if ("Unavailable".equalsIgnoreCase(mac) || "-".equals(mac)) mac = null;
        if ("Unavailable".equalsIgnoreCase(ip) || "-".equals(ip)) ip = null;
        if (onRegisterDeviceRequested != null) {
            onRegisterDeviceRequested.accept(ip, mac);
        }
    }

    private void showDataSourceInfoDialog() {
        LiveConnectedDeviceManager.HotspotMonitoringSnapshot snap = lastSnapshot;
        StringBuilder sb = new StringBuilder();
        sb.append("WIFINEXUS Hotspot Connected Device Data Sources\n");
        sb.append("===================================================\n\n");
        sb.append("Current Status: ").append(snap != null && snap.discovery != null
                ? snap.discovery.statusMessage : "Not polled yet").append("\n\n");
        sb.append("Samsung Galaxy A16 5G Technical Reality:\n");
        sb.append(HotspotDeviceDiscoveryService.SAMSUNG_LIMITATION_MESSAGE).append("\n\n");
        sb.append("Supported Authorized Data Source Adapters:\n");
        sb.append("  1. WIFINEXUS Android Hotspot Companion (HMAC-SHA256 paired API)\n");
        sb.append("  2. Authorized USB/ADB Tether Neighbor Query (swlan0/ap0 on hotspot phone)\n");
        sb.append("  3. Pluggable HotspotClientDataSource (custom managed AP / OpenWrt / RADIUS)\n\n");
        sb.append(DeviceAuthorizationMatcher.MAC_SECURITY_WARNING);

        JOptionPane.showMessageDialog(this, sb.toString(),
                "Hotspot Data Source Capabilities & Limitations",
                JOptionPane.INFORMATION_MESSAGE);
    }

    // =========================================================================
    // UI HELPERS
    // =========================================================================

    private static String formatTs(Timestamp ts) {
        return ts != null ? ts.toString() : "Never";
    }

    private JLabel createKpiValueLabel(String val) {
        JLabel l = new JLabel(val);
        l.setFont(new Font("SansSerif", Font.BOLD, 22));
        return l;
    }

    private JPanel createMiniCard(String title, JLabel val, Color color) {
        JPanel p = new JPanel(new GridLayout(2, 1, 2, 2));
        p.setBackground(PANEL);
        p.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 3, 0, 0, color),
                BorderFactory.createEmptyBorder(8, 10, 8, 8)
        ));
        JLabel h = new JLabel(title);
        h.setForeground(MUTED);
        h.setFont(new Font("SansSerif", Font.BOLD, 10));
        val.setForeground(color);
        p.add(h);
        p.add(val);
        return p;
    }

    private JButton createStyledButton(String text, Color bg, Color fg) {
        JButton b = new JButton(text);
        b.setBackground(bg);
        b.setForeground(fg);
        b.setFont(new Font("SansSerif", Font.BOLD, 11));
        b.setFocusPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setBorder(BorderFactory.createEmptyBorder(6, 12, 6, 12));
        return b;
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

    private void styleTable(JTable table, int colA, int colB) {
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
                        if (t.contains("UNAUTHORIZED") || t.equals("BLOCKED") || t.contains("REPEAT_UNAUTHORIZED")) {
                            c.setBackground(new Color(105, 32, 42));
                            c.setForeground(new Color(255, 190, 195));
                        } else if (t.equals("SAFE") || t.equals("LIVE") || t.equals("CONNECTED") || t.equals("RECONNECTED")) {
                            c.setBackground(new Color(22, 85, 62));
                            c.setForeground(new Color(165, 255, 205));
                        } else if (t.equals("SUSPENDED") || t.equals("UNKNOWN") || t.contains("UNAVAILABLE")
                                || t.equals("DISCONNECTED")) {
                            c.setBackground(new Color(88, 64, 20));
                            c.setForeground(AMBER);
                        } else if (t.equals("OFFLINE") || t.equals("HISTORICAL")) {
                            c.setBackground(new Color(45, 55, 76));
                            c.setForeground(MUTED);
                        }
                    }
                }
                return c;
            }
        });
    }
}
