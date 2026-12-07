package com.wifinexus.ui;

import com.wifinexus.Main;
import com.wifinexus.access.AccessControlService;
import com.wifinexus.access.AndroidHotspotCompanionAdapter;
import com.wifinexus.access.DeviceTarget;
import com.wifinexus.access.EnforcementResult;
import com.wifinexus.access.EnforcementState;
import com.wifinexus.access.NetworkAccessController;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.AdminManager;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.database.DeviceDAO;
import com.wifinexus.database.DeviceValidator;
import com.wifinexus.database.EnforcementAuditDAO;
import com.wifinexus.database.SecurityAlertLogger;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.database.ServerSecurityMonitor;
import com.wifinexus.hotspot.LiveConnectedDeviceManager;
import com.wifinexus.intelligence.NetworkSafetyCalculator;
import com.wifinexus.intelligence.NetworkSecurityMonitor;
import com.wifinexus.network.NetworkDeviceScanner;
import com.wifinexus.network.WifinexusTcpServer;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.regex.Pattern;

public class Dashboard extends JFrame {

    // Modern Dark Cybersecurity Palette
    private static final Color BACKGROUND = new Color(11, 16, 28);
    private static final Color SIDEBAR = new Color(17, 25, 42);
    private static final Color PANEL = new Color(24, 34, 54);
    private static final Color PANEL_ALT = new Color(30, 42, 66);
    private static final Color BORDER_COLOR = new Color(45, 63, 94);
    private static final Color CYAN = new Color(0, 212, 232);
    private static final Color BLUE = new Color(90, 165, 255);
    private static final Color GREEN = new Color(46, 213, 130);
    private static final Color AMBER = new Color(255, 193, 74);
    private static final Color RED = new Color(255, 82, 99);
    private static final Color WHITE = new Color(236, 243, 252);
    private static final Color MUTED = new Color(148, 166, 192);

    private final boolean isAdmin;
    private final String currentAdmin;
    private final DeviceDAO deviceDAO = new DeviceDAO();

    private final CardLayout cardLayout = new CardLayout();
    private final JPanel content = new JPanel(cardLayout);
    private final Map<String, JButton> navButtons = new LinkedHashMap<>();

    // Header & Bottom bar indicators
    private JLabel securityStatus;
    private JLabel esp32HeaderBadge;
    private JLabel apModeHeaderBadge;
    private JLabel footerEsp32Label;
    private JLabel apEnforcementBannerLabel;

    // Overview KPI labels
    private JLabel onlineValue;
    private JLabel alertValue;
    private JLabel connectionValue;
    private JLabel databaseValue;
    private JLabel safetyPercentValue;
    private JLabel riskPercentValue;
    private JLabel riskClassValue;
    private JLabel safetyTrendValue;

    // Dedicated Network Security Intelligence & Hotspot Monitoring views
    private NetworkIntelligencePanel intelligencePanel;
    private HotspotDeviceMonitoringPanel hotspotPanel;

    // Table Models
    private DefaultTableModel overviewLogModel;
    private DefaultTableModel serverLogModel;
    private DefaultTableModel deviceModel;
    private DefaultTableModel networkDetectedModel;
    private DefaultTableModel alertModel;
    private DefaultTableModel dbTablesModel;
    private DefaultTableModel adminUsersModel;

    // Network Monitor controls
    private JLabel netIfaceLabel;
    private JLabel netLocalIpLabel;
    private JLabel netGatewayLabel;
    private JLabel netDetectedCidrLabel;
    private JLabel netScanStatusLabel;
    private JTextField targetSubnetField;
    private JButton scanNowButton;
    private JButton autoScanButton;
    private JTable networkTable;

    // Alerts filter
    private JComboBox<String> alertFilterCombo;

    // Server Monitor labels
    private JLabel srvStateLabel;
    private JLabel srvPortLabel;
    private JLabel srvEsp32Label;
    private JLabel srvHeartbeatLabel;
    private JButton startServerButton;
    private JButton stopServerButton;

    // ESP32 Control page widgets
    private JLabel espConnStateValue;
    private JLabel espIpValue;
    private JLabel espHeartbeatValue;
    private JLabel espLastCmdValue;
    private JTextArea espConsoleArea;

    // Database Monitor widgets
    private JLabel dbConnBadge;
    private JLabel dbVersionValue;
    private JLabel dbLatencyValue;
    private JLabel dbUrlValue;
    private JLabel dbUserValue;
    private JLabel dbConfigSourceValue;

    // Application Logs widgets
    private JTextArea appLogsArea;
    private JComboBox<String> logLevelFilter;

    // Refresh & lifecycle state
    private final Timer refreshTimer;
    private final AtomicBoolean overviewRefreshBusy = new AtomicBoolean(false);
    private final Runnable tcpStatusListener;
    private final Consumer<AppLogger.LogEntry> appLogListener;
    private final Consumer<NetworkSecurityMonitor.IntelligenceSnapshot> intelligenceListener;
    private boolean loggingOut = false;

    public Dashboard(boolean isAdmin) {
        this(isAdmin, isAdmin ? "admin" : "viewer");
    }

    public Dashboard(boolean isAdmin, String adminUsername) {
        this.isAdmin = isAdmin;
        this.currentAdmin = (adminUsername == null || adminUsername.isBlank()) ? "admin" : adminUsername.trim();

        setTitle("WIFINEXUS | Corporate Wi-Fi Security Operations Center");
        Main.applyWindowIcon(this);
        setSize(1340, 820);
        setMinimumSize(new Dimension(1060, 680));
        setLocationRelativeTo(null);
        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);

        getContentPane().setBackground(BACKGROUND);
        setLayout(new BorderLayout());

        add(createSidebar(), BorderLayout.WEST);
        add(createMainArea(), BorderLayout.CENTER);
        add(createSecurityControls(), BorderLayout.SOUTH);

        // Live listeners
        tcpStatusListener = () -> SwingUtilities.invokeLater(this::refreshTcpAndEsp32Indicators);
        WifinexusTcpServer.addStatusListener(tcpStatusListener);

        appLogListener = entry -> SwingUtilities.invokeLater(this::refreshApplicationLogsView);
        AppLogger.addListener(appLogListener);

        intelligenceListener = snap -> SwingUtilities.invokeLater(() -> applyIntelligenceToOverview(snap));
        NetworkSecurityMonitor.addListener(intelligenceListener);
        NetworkSecurityMonitor.start();
        LiveConnectedDeviceManager.start();

        // Clean shutdown when closing Dashboard window
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosed(WindowEvent e) {
                cleanupUiResources();
                if (!loggingOut) {
                    LiveConnectedDeviceManager.stop();
                    NetworkSecurityMonitor.stop();
                    NetworkDeviceScanner.stopAutoScan();
                    WifinexusTcpServer.stopServer();
                    System.exit(0);
                }
            }
        });

        // Initial async loads
        showPage("overview");
        refreshAccessPointBanner();
        refreshTcpAndEsp32Indicators();
        refreshNetworkContextLabels();
        refreshApplicationLogsView();
        NetworkSecurityMonitor.IntelligenceSnapshot cachedSnap = NetworkSecurityMonitor.getLatestSnapshot();
        if (cachedSnap != null) {
            applyIntelligenceToOverview(cachedSnap);
        } else {
            NetworkSecurityMonitor.requestAsyncRefresh("Dashboard startup");
        }

        // Auto-refresh every 5 seconds off-EDT
        refreshTimer = new Timer(5000, e -> {
            loadOverviewAndLogsAsync();
            loadAlertsAsync();
            refreshTcpAndEsp32Indicators();
        });
        refreshTimer.start();
    }

    private void cleanupUiResources() {
        if (refreshTimer != null) {
            refreshTimer.stop();
        }
        WifinexusTcpServer.removeStatusListener(tcpStatusListener);
        AppLogger.removeListener(appLogListener);
        NetworkSecurityMonitor.removeListener(intelligenceListener);
        if (intelligencePanel != null) {
            intelligencePanel.cleanup();
        }
        if (hotspotPanel != null) {
            hotspotPanel.cleanup();
        }
    }

    // =========================================================================
    // SIDEBAR
    // =========================================================================

    private JPanel createSidebar() {
        JPanel sidebar = new JPanel();
        sidebar.setPreferredSize(new Dimension(235, 0));
        sidebar.setBackground(SIDEBAR);
        sidebar.setLayout(new BoxLayout(sidebar, BoxLayout.Y_AXIS));
        sidebar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 0, 1, BORDER_COLOR),
                BorderFactory.createEmptyBorder(22, 14, 18, 14)
        ));

        JLabel logo = new JLabel("WIFINEXUS");
        logo.setFont(new Font("SansSerif", Font.BOLD, 24));
        logo.setForeground(CYAN);
        logo.setAlignmentX(Component.LEFT_ALIGNMENT);

        JLabel subtitle = new JLabel("SECURITY OPERATIONS CENTER");
        subtitle.setForeground(MUTED);
        subtitle.setFont(new Font("SansSerif", Font.BOLD, 10));
        subtitle.setAlignmentX(Component.LEFT_ALIGNMENT);

        sidebar.add(logo);
        sidebar.add(Box.createVerticalStrut(4));
        sidebar.add(subtitle);
        sidebar.add(Box.createVerticalStrut(26));

        addNavButton(sidebar, "OVERVIEW", "overview");
        addNavButton(sidebar, "RISK INTELLIGENCE", "intelligence");
        addNavButton(sidebar, "HOTSPOT CLIENTS", "hotspot");
        addNavButton(sidebar, "WI-FI DEVICES", "devices");
        addNavButton(sidebar, "NETWORK MONITOR", "network");
        addNavButton(sidebar, "SECURITY ALERTS", "alerts");
        addNavButton(sidebar, "SERVER MONITOR", "server");
        addNavButton(sidebar, "ESP32 CONTROLS", "esp32");
        addNavButton(sidebar, "DATABASE MONITOR", "database");
        addNavButton(sidebar, "APPLICATION LOGS", "applogs");
        addNavButton(sidebar, "ADMIN & STAFF", "admin");

        sidebar.add(Box.createVerticalGlue());

        JLabel adminBadge = new JLabel("Signed in: " + currentAdmin + (isAdmin ? " (Admin)" : " (Viewer)"));
        adminBadge.setForeground(MUTED);
        adminBadge.setFont(new Font("SansSerif", Font.PLAIN, 11));
        adminBadge.setAlignmentX(Component.LEFT_ALIGNMENT);
        sidebar.add(adminBadge);
        sidebar.add(Box.createVerticalStrut(10));

        JButton logoutButton = createStyledButton("LOGOUT", new Color(165, 42, 56), Color.WHITE);
        logoutButton.setMaximumSize(new Dimension(205, 40));
        logoutButton.setAlignmentX(Component.LEFT_ALIGNMENT);
        logoutButton.addActionListener(e -> performLogout());

        sidebar.add(logoutButton);
        sidebar.add(Box.createVerticalStrut(12));

        JLabel footer = new JLabel("WIFINEXUS v2.0 | MySQL + ESP32");
        footer.setForeground(new Color(100, 118, 145));
        footer.setFont(new Font("SansSerif", Font.PLAIN, 10));
        footer.setAlignmentX(Component.LEFT_ALIGNMENT);
        sidebar.add(footer);

        return sidebar;
    }

    private void addNavButton(JPanel sidebar, String text, String page) {
        JButton button = new JButton(text);
        button.setMaximumSize(new Dimension(205, 40));
        button.setPreferredSize(new Dimension(205, 40));
        button.setAlignmentX(Component.LEFT_ALIGNMENT);
        button.setHorizontalAlignment(SwingConstants.LEFT);
        button.setBackground(SIDEBAR);
        button.setForeground(WHITE);
        button.setFont(new Font("SansSerif", Font.BOLD, 12));
        button.setFocusPainted(false);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(8, 14, 8, 10));

        button.addActionListener(e -> showPage(page));

        navButtons.put(page, button);
        sidebar.add(button);
        sidebar.add(Box.createVerticalStrut(6));
    }

    private void performLogout() {
        int choice = JOptionPane.showConfirmDialog(
                this,
                "Are you sure you want to logout?",
                "Admin Logout",
                JOptionPane.YES_NO_OPTION
        );
        if (choice == JOptionPane.YES_OPTION) {
            AppLogger.security("AUTH", "Administrator logged out: " + currentAdmin);
            loggingOut = true;
            cleanupUiResources();
            dispose();
            SwingUtilities.invokeLater(() -> new AdminLogin().setVisible(true));
        }
    }

    // =========================================================================
    // MAIN CONTENT AREA
    // =========================================================================

    private JPanel createMainArea() {
        JPanel main = new JPanel(new BorderLayout(14, 14));
        main.setBackground(BACKGROUND);
        main.setBorder(BorderFactory.createEmptyBorder(18, 22, 16, 22));

        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setBackground(BACKGROUND);

        JLabel heading = new JLabel("CORPORATE WI-FI SECURITY DASHBOARD");
        heading.setForeground(WHITE);
        heading.setFont(new Font("SansSerif", Font.BOLD, 21));

        JPanel statusGroup = new JPanel(new FlowLayout(FlowLayout.RIGHT, 14, 0));
        statusGroup.setBackground(BACKGROUND);

        apModeHeaderBadge = new JLabel("● AP: DETECTING...");
        apModeHeaderBadge.setForeground(AMBER);
        apModeHeaderBadge.setFont(new Font("SansSerif", Font.BOLD, 12));

        esp32HeaderBadge = new JLabel("● ESP32: DISCONNECTED");
        esp32HeaderBadge.setForeground(MUTED);
        esp32HeaderBadge.setFont(new Font("SansSerif", Font.BOLD, 12));

        securityStatus = new JLabel("● NETWORK SAFE");
        securityStatus.setForeground(GREEN);
        securityStatus.setFont(new Font("SansSerif", Font.BOLD, 13));

        statusGroup.add(apModeHeaderBadge);
        statusGroup.add(esp32HeaderBadge);
        statusGroup.add(securityStatus);

        header.add(heading, BorderLayout.WEST);
        header.add(statusGroup, BorderLayout.EAST);
        main.add(header, BorderLayout.NORTH);

        content.setBackground(BACKGROUND);
        content.add(createOverviewPage(), "overview");
        intelligencePanel = new NetworkIntelligencePanel(isAdmin);
        content.add(intelligencePanel, "intelligence");
        hotspotPanel = new HotspotDeviceMonitoringPanel(
                isAdmin,
                this::openAndroidPhonePairingDialog,
                (ip, mac) -> openAddDeviceDialog(ip, mac)
        );
        content.add(hotspotPanel, "hotspot");
        content.add(createDevicesPage(), "devices");
        content.add(createNetworkMonitorPage(), "network");
        content.add(createAlertsPage(), "alerts");
        content.add(createServerPage(), "server");
        content.add(createEsp32Page(), "esp32");
        content.add(createDatabasePage(), "database");
        content.add(createApplicationLogsPage(), "applogs");
        content.add(createAdminAndStaffPage(), "admin");

        main.add(content, BorderLayout.CENTER);
        return main;
    }

    // =========================================================================
    // 1. OVERVIEW PAGE
    // =========================================================================

    private JPanel createOverviewPage() {
        JPanel page = new JPanel(new BorderLayout(14, 16));
        page.setBackground(BACKGROUND);

        JPanel kpiStack = new JPanel(new GridLayout(2, 4, 14, 12));
        kpiStack.setBackground(BACKGROUND);

        onlineValue = createValueLabel("0");
        alertValue = createValueLabel("0");
        connectionValue = createValueLabel("0");
        databaseValue = createValueLabel("CHECKING");

        safetyPercentValue = createValueLabel("CALC...");
        riskPercentValue = createValueLabel("CALC...");
        riskClassValue = createValueLabel("CHECKING");
        safetyTrendValue = createValueLabel("LOADING");

        kpiStack.add(createCard("NETWORK SAFETY %", safetyPercentValue, GREEN));
        kpiStack.add(createCard("NETWORK RISK %", riskPercentValue, RED));
        kpiStack.add(createCard("SECURITY LEVEL", riskClassValue, CYAN));
        kpiStack.add(createCard("SAFETY TREND", safetyTrendValue, AMBER));

        kpiStack.add(createCard("ONLINE DEVICES", onlineValue, CYAN));
        kpiStack.add(createCard("OPEN SECURITY ALERTS", alertValue, RED));
        kpiStack.add(createCard("SERVER CONNECTIONS", connectionValue, BLUE));
        kpiStack.add(createCard("DATABASE STATUS", databaseValue, GREEN));

        JPanel activity = createTablePanel("RECENT TCP SERVER & SECURITY ACTIVITY");

        overviewLogModel = createReadOnlyModel(new String[]{"ID", "IP ADDRESS", "STATUS", "DESCRIPTION", "TIME"});
        JTable table = new JTable(overviewLogModel);
        styleTable(table, 2, -1);

        JPanel quickBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 4));
        quickBar.setBackground(PANEL);

        JButton openIntelBtn = createStyledButton("OPEN RISK INTELLIGENCE", new Color(46, 138, 110), Color.WHITE);
        openIntelBtn.addActionListener(e -> showPage("intelligence"));

        JButton quickScanBtn = createStyledButton("SCAN NETWORK NOW", new Color(0, 145, 175), Color.WHITE);
        quickScanBtn.addActionListener(e -> {
            showPage("network");
            triggerNetworkScanAsync();
        });

        JButton refreshBtn = createStyledButton("REFRESH OVERVIEW", PANEL_ALT, WHITE);
        refreshBtn.addActionListener(e -> {
            loadOverviewAndLogsAsync();
            NetworkSecurityMonitor.requestAsyncRefresh("Overview Refresh Button");
        });

        quickBar.add(openIntelBtn);
        quickBar.add(quickScanBtn);
        quickBar.add(refreshBtn);

        activity.add(createStyledScrollPane(table), BorderLayout.CENTER);
        activity.add(quickBar, BorderLayout.SOUTH);

        page.add(kpiStack, BorderLayout.NORTH);
        page.add(activity, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // 2. WI-FI DEVICES PAGE (ADMINISTRATOR REGISTRY)
    // =========================================================================

    private JPanel createDevicesPage() {
        JPanel page = new JPanel(new BorderLayout(12, 12));
        page.setBackground(BACKGROUND);

        // Top Access-Point Enforcement Capability Banner
        JPanel apBanner = new JPanel(new BorderLayout(10, 6));
        apBanner.setBackground(PANEL);
        apBanner.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 4, 0, 0, AMBER),
                BorderFactory.createEmptyBorder(10, 14, 10, 14)
        ));

        apEnforcementBannerLabel = new JLabel("Detecting access point enforcement capabilities...");
        apEnforcementBannerLabel.setForeground(AMBER);
        apEnforcementBannerLabel.setFont(new Font("SansSerif", Font.BOLD, 12));

        JPanel apBannerBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        apBannerBtns.setBackground(PANEL);

        JButton pairPhoneBtn = createStyledButton("PAIR ANDROID PHONE", new Color(0, 145, 175), Color.WHITE);
        JButton testApBtn = createStyledButton("TEST AP / PHONE", PANEL_ALT, WHITE);
        JButton auditBtn = createStyledButton("ENFORCEMENT AUDIT", PANEL_ALT, WHITE);
        JButton apGuideBtn = createStyledButton("COMPATIBLE APs", new Color(48, 95, 165), Color.WHITE);

        pairPhoneBtn.addActionListener(e -> openAndroidPhonePairingDialog());
        testApBtn.addActionListener(e -> testAccessPointConnectionAsync());
        auditBtn.addActionListener(e -> showEnforcementAuditDialog());
        apGuideBtn.addActionListener(e -> showCompatibleApGuideDialog());

        if (isAdmin) {
            apBannerBtns.add(pairPhoneBtn);
        }
        apBannerBtns.add(testApBtn);
        apBannerBtns.add(auditBtn);
        apBannerBtns.add(apGuideBtn);

        apBanner.add(apEnforcementBannerLabel, BorderLayout.CENTER);
        apBanner.add(apBannerBtns, BorderLayout.EAST);

        JPanel panel = createTablePanel("WI-FI DEVICE REGISTRY & NETWORK ACCESS ENFORCEMENT");

        JPanel topControls = new JPanel(new BorderLayout(10, 6));
        topControls.setBackground(PANEL);

        JLabel legend = new JLabel(
                "Authorization (AUTHORIZED / UNAUTHORIZED) is tracked separately from Network Enforcement (NETWORK ENFORCEMENT SUCCESSFUL / FAILED / MONITORING ONLY)."
        );
        legend.setForeground(MUTED);
        legend.setFont(new Font("SansSerif", Font.PLAIN, 11));

        JPanel searchPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        searchPanel.setBackground(PANEL);
        JLabel filterLbl = new JLabel("Show:");
        filterLbl.setForeground(MUTED);
        JComboBox<String> deviceFilterCombo = new JComboBox<>(new String[]{"ALL DEVICES", "AUTHORIZED", "UNAUTHORIZED DEVICES"});
        JLabel searchLbl = new JLabel("Search:");
        searchLbl.setForeground(MUTED);
        JTextField searchField = new JTextField(14);
        styleInputField(searchField);
        searchPanel.add(filterLbl);
        searchPanel.add(deviceFilterCombo);
        searchPanel.add(searchLbl);
        searchPanel.add(searchField);

        topControls.add(legend, BorderLayout.WEST);
        topControls.add(searchPanel, BorderLayout.EAST);

        deviceModel = createReadOnlyModel(new String[]{
                "DEVICE ID", "DEVICE NAME", "MAC ADDRESS", "IP ADDRESS", "TYPE",
                "AUTHORIZATION", "NETWORK ENFORCEMENT", "CONNECTION",
                "LAST SEEN", "ENFORCEMENT RESULT", "ERROR DETAILS"
        });
        JTable table = new JTable(deviceModel);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        int[] widths = {85, 130, 130, 110, 75, 110, 175, 85, 130, 260, 260};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        TableRowSorter<DefaultTableModel> sorter = new TableRowSorter<>(deviceModel);
        table.setRowSorter(sorter);
        styleTable(table, 5, 6);

        Runnable applyDeviceFilters = () -> {
            String text = searchField.getText().trim();
            String selectedFilter = String.valueOf(deviceFilterCombo.getSelectedItem());
            java.util.List<RowFilter<DefaultTableModel, Object>> filters = new java.util.ArrayList<>();
            if (!text.isEmpty()) {
                filters.add(RowFilter.regexFilter("(?i)" + Pattern.quote(text)));
            }
            if ("AUTHORIZED".equals(selectedFilter)) {
                filters.add(RowFilter.regexFilter("^AUTHORIZED$", 5));
            } else if ("UNAUTHORIZED DEVICES".equals(selectedFilter)) {
                filters.add(RowFilter.regexFilter("^UNAUTHORIZED$", 5));
            }
            sorter.setRowFilter(filters.isEmpty() ? null : RowFilter.andFilter(filters));
        };

        deviceFilterCombo.addActionListener(e -> applyDeviceFilters.run());
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { applyDeviceFilters.run(); }
            public void removeUpdate(DocumentEvent e) { applyDeviceFilters.run(); }
            public void changedUpdate(DocumentEvent e) { applyDeviceFilters.run(); }
        });

        JPanel centerWrap = new JPanel(new BorderLayout(0, 10));
        centerWrap.setBackground(PANEL);
        centerWrap.add(topControls, BorderLayout.NORTH);
        centerWrap.add(createStyledScrollPane(table), BorderLayout.CENTER);
        panel.add(centerWrap, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 6));
        buttons.setBackground(PANEL);

        JButton addBtn = createStyledButton("ADD DEVICE", new Color(0, 145, 175), Color.WHITE);
        JButton editBtn = createStyledButton("EDIT", new Color(48, 95, 165), Color.WHITE);
        JButton authorizeBtn = createStyledButton("AUTHORIZE", new Color(0, 155, 95), Color.WHITE);
        JButton markUnauthBtn = createStyledButton("MARK UNAUTHORIZED", new Color(195, 42, 52), Color.WHITE);
        JButton verifyBtn = createStyledButton("VERIFY ENFORCEMENT", new Color(155, 105, 25), Color.WHITE);
        JButton deleteBtn = createStyledButton("DELETE", new Color(125, 38, 48), Color.WHITE);
        JButton refreshBtn = createStyledButton("REFRESH", PANEL_ALT, WHITE);

        addBtn.addActionListener(e -> openAddDeviceDialog(null, null));
        editBtn.addActionListener(e -> editSelectedDevice(table));
        authorizeBtn.addActionListener(e -> enforceSelectedDeviceAction(table, false));
        markUnauthBtn.addActionListener(e -> enforceSelectedDeviceAction(table, true));
        verifyBtn.addActionListener(e -> verifySelectedDeviceApState(table));
        deleteBtn.addActionListener(e -> deleteSelectedDevice(table));
        refreshBtn.addActionListener(e -> {
            refreshAccessPointBanner();
            loadDevicesAsync();
        });

        if (isAdmin) {
            buttons.add(addBtn);
            buttons.add(editBtn);
            buttons.add(authorizeBtn);
            buttons.add(markUnauthBtn);
            buttons.add(verifyBtn);
            buttons.add(deleteBtn);
        }
        buttons.add(refreshBtn);

        panel.add(buttons, BorderLayout.SOUTH);
        page.add(apBanner, BorderLayout.NORTH);
        page.add(panel, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // 3. NETWORK MONITOR PAGE (NMAP DISCOVERY)
    // =========================================================================

    private JPanel createNetworkMonitorPage() {
        JPanel page = new JPanel(new BorderLayout(12, 12));
        page.setBackground(BACKGROUND);

        // Top network info strip
        JPanel infoGrid = new JPanel(new GridLayout(1, 4, 12, 12));
        infoGrid.setBackground(BACKGROUND);

        netIfaceLabel = createSmallValueLabel("Detecting...");
        netLocalIpLabel = createSmallValueLabel("Detecting...");
        netGatewayLabel = createSmallValueLabel("Detecting...");
        netDetectedCidrLabel = createSmallValueLabel("Detecting...");

        infoGrid.add(createCompactCard("ACTIVE INTERFACE", netIfaceLabel, CYAN));
        infoGrid.add(createCompactCard("LOCAL HOST IP", netLocalIpLabel, BLUE));
        infoGrid.add(createCompactCard("HOTSPOT GATEWAY", netGatewayLabel, GREEN));
        infoGrid.add(createCompactCard("DETECTED SUBNET", netDetectedCidrLabel, AMBER));

        JPanel panel = createTablePanel("DETECTED NETWORK DEVICES (NMAP DISCOVERY VS. MYSQL REGISTRY)");

        JPanel controlStrip = new JPanel(new BorderLayout(10, 8));
        controlStrip.setBackground(PANEL);

        JLabel limitationNote = new JLabel(
                "<html><span style='color:#94A6C0'>Mobile Hotspot Note: Nmap discovers reachable devices and checks them against MySQL to trigger alerts/ESP32. "
                        + "Java cannot directly disconnect Wi-Fi clients from a consumer mobile hotspot, and devices with strict firewalls or AP isolation may not reply to probes.</span></html>"
        );
        limitationNote.setFont(new Font("SansSerif", Font.PLAIN, 11));

        JPanel subnetBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        subnetBar.setBackground(PANEL);

        JLabel targetLbl = new JLabel("Target Subnet (CIDR or 'auto'):");
        targetLbl.setForeground(WHITE);
        targetSubnetField = new JTextField(AppConfig.getScanSubnet(), 16);
        styleInputField(targetSubnetField);

        scanNowButton = createStyledButton("SCAN NETWORK NOW", new Color(0, 145, 175), Color.WHITE);
        autoScanButton = createStyledButton("START AUTO-SCAN (30s)", new Color(40, 120, 85), Color.WHITE);
        JButton refreshNetInfoBtn = createStyledButton("DETECT SUBNET", PANEL_ALT, WHITE);

        scanNowButton.addActionListener(e -> triggerNetworkScanAsync());
        autoScanButton.addActionListener(e -> toggleAutoScan());
        refreshNetInfoBtn.addActionListener(e -> refreshNetworkContextLabels());

        subnetBar.add(targetLbl);
        subnetBar.add(targetSubnetField);
        subnetBar.add(scanNowButton);
        subnetBar.add(autoScanButton);
        subnetBar.add(refreshNetInfoBtn);

        controlStrip.add(limitationNote, BorderLayout.NORTH);
        controlStrip.add(subnetBar, BorderLayout.SOUTH);

        networkDetectedModel = createReadOnlyModel(new String[]{
                "DETECTED IP", "HOSTNAME", "MAC / VENDOR",
                "IN REGISTRY", "REGISTERED DEVICE", "SECURITY STATUS"
        });
        networkTable = new JTable(networkDetectedModel);
        styleTable(networkTable, 5, -1);

        JPanel centerWrap = new JPanel(new BorderLayout(0, 10));
        centerWrap.setBackground(PANEL);
        centerWrap.add(controlStrip, BorderLayout.NORTH);
        centerWrap.add(createStyledScrollPane(networkTable), BorderLayout.CENTER);
        panel.add(centerWrap, BorderLayout.CENTER);

        JPanel bottomBar = new JPanel(new BorderLayout(10, 4));
        bottomBar.setBackground(PANEL);

        netScanStatusLabel = new JLabel("Ready. Click 'SCAN NETWORK NOW' to discover active hosts on the subnet.");
        netScanStatusLabel.setForeground(MUTED);
        netScanStatusLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));

        JPanel bottomButtons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 4));
        bottomButtons.setBackground(PANEL);

        JButton registerSelectedBtn = createStyledButton("REGISTER SELECTED IP", new Color(48, 95, 165), Color.WHITE);
        registerSelectedBtn.addActionListener(e -> registerSelectedDetectedDevice());

        JButton resetCacheBtn = createStyledButton("RESET ALERT DEDUP CACHE", PANEL_ALT, WHITE);
        resetCacheBtn.addActionListener(e -> {
            NetworkDeviceScanner.clearAlertCache();
            netScanStatusLabel.setText("Alert deduplication cache cleared. Next scan will re-evaluate all detected devices.");
        });

        if (isAdmin) {
            bottomButtons.add(registerSelectedBtn);
            bottomButtons.add(resetCacheBtn);
        }

        bottomBar.add(netScanStatusLabel, BorderLayout.WEST);
        bottomBar.add(bottomButtons, BorderLayout.EAST);
        panel.add(bottomBar, BorderLayout.SOUTH);

        page.add(infoGrid, BorderLayout.NORTH);
        page.add(panel, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // 4. SECURITY ALERTS PAGE
    // =========================================================================

    private JPanel createAlertsPage() {
        JPanel page = new JPanel(new BorderLayout(12, 12));
        page.setBackground(BACKGROUND);

        JPanel panel = createTablePanel("SECURITY ALERT CENTER");

        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
        filterBar.setBackground(PANEL);
        JLabel filterLbl = new JLabel("Filter Status:");
        filterLbl.setForeground(MUTED);
        alertFilterCombo = new JComboBox<>(new String[]{"ALL", "Unresolved", "Resolved"});
        alertFilterCombo.addActionListener(e -> loadAlertsAsync());
        filterBar.add(filterLbl);
        filterBar.add(alertFilterCombo);

        alertModel = createReadOnlyModel(new String[]{
                "ALERT ID", "DEVICE IP", "ALERT TYPE", "DESCRIPTION",
                "TIME", "STATUS", "RESOLVED BY"
        });
        JTable table = new JTable(alertModel);
        styleTable(table, 2, 5);

        JPanel centerWrap = new JPanel(new BorderLayout(0, 8));
        centerWrap.setBackground(PANEL);
        centerWrap.add(filterBar, BorderLayout.NORTH);
        centerWrap.add(createStyledScrollPane(table), BorderLayout.CENTER);
        panel.add(centerWrap, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 6));
        buttons.setBackground(PANEL);

        JButton resolveBtn = createStyledButton("RESOLVE SELECTED", new Color(0, 155, 95), Color.WHITE);
        JButton resolveAllBtn = createStyledButton("RESOLVE ALL OPEN & MARK SAFE", new Color(48, 95, 165), Color.WHITE);
        JButton refreshBtn = createStyledButton("REFRESH ALERTS", PANEL_ALT, WHITE);

        resolveBtn.addActionListener(e -> resolveSelectedAlert(table));
        resolveAllBtn.addActionListener(e -> resolveAllOpenAlerts());
        refreshBtn.addActionListener(e -> loadAlertsAsync());

        if (isAdmin) {
            buttons.add(resolveBtn);
            buttons.add(resolveAllBtn);
        }
        buttons.add(refreshBtn);

        panel.add(buttons, BorderLayout.SOUTH);
        page.add(panel, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // 5. SERVER MONITOR PAGE (PROPERLY WIRED!)
    // =========================================================================

    private JPanel createServerPage() {
        JPanel page = new JPanel(new BorderLayout(12, 12));
        page.setBackground(BACKGROUND);

        JPanel statusRow = new JPanel(new GridLayout(1, 4, 12, 12));
        statusRow.setBackground(BACKGROUND);

        srvStateLabel = createSmallValueLabel("CHECKING");
        srvPortLabel = createSmallValueLabel(String.valueOf(WifinexusTcpServer.getPort()));
        srvEsp32Label = createSmallValueLabel("DISCONNECTED");
        srvHeartbeatLabel = createSmallValueLabel("Never");

        statusRow.add(createCompactCard("TCP SERVER STATE", srvStateLabel, GREEN));
        statusRow.add(createCompactCard("LISTENING PORT", srvPortLabel, CYAN));
        statusRow.add(createCompactCard("ESP32 CONTROLLER", srvEsp32Label, BLUE));
        statusRow.add(createCompactCard("LAST HEARTBEAT", srvHeartbeatLabel, AMBER));

        JPanel panel = createTablePanel("TCP SERVER CONNECTION LOGS (server_security_logs)");

        serverLogModel = createReadOnlyModel(new String[]{"ID", "IP ADDRESS", "STATUS", "DESCRIPTION", "TIME"});
        JTable table = new JTable(serverLogModel);
        styleTable(table, 2, -1);

        panel.add(createStyledScrollPane(table), BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 6));
        buttons.setBackground(PANEL);

        startServerButton = createStyledButton("START TCP SERVER", new Color(0, 155, 95), Color.WHITE);
        stopServerButton = createStyledButton("STOP TCP SERVER", new Color(175, 45, 58), Color.WHITE);
        JButton refreshBtn = createStyledButton("REFRESH LOGS", PANEL_ALT, WHITE);

        startServerButton.addActionListener(e -> {
            WifinexusTcpServer.startServer();
            refreshTcpAndEsp32Indicators();
        });
        stopServerButton.addActionListener(e -> {
            WifinexusTcpServer.stopServer();
            refreshTcpAndEsp32Indicators();
        });
        refreshBtn.addActionListener(e -> {
            loadOverviewAndLogsAsync();
            refreshTcpAndEsp32Indicators();
        });

        if (isAdmin) {
            buttons.add(startServerButton);
            buttons.add(stopServerButton);
        }
        buttons.add(refreshBtn);

        panel.add(buttons, BorderLayout.SOUTH);
        page.add(statusRow, BorderLayout.NORTH);
        page.add(panel, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // 6. ESP32 CONTROLS PAGE
    // =========================================================================

    private JPanel createEsp32Page() {
        JPanel page = new JPanel(new BorderLayout(12, 12));
        page.setBackground(BACKGROUND);

        JPanel cards = new JPanel(new GridLayout(1, 4, 12, 12));
        cards.setBackground(BACKGROUND);

        espConnStateValue = createSmallValueLabel("DISCONNECTED");
        espIpValue = createSmallValueLabel("None");
        espHeartbeatValue = createSmallValueLabel("Never");
        espLastCmdValue = createSmallValueLabel("None");

        cards.add(createCompactCard("ESP32 LINK", espConnStateValue, CYAN));
        cards.add(createCompactCard("CONNECTED IP", espIpValue, BLUE));
        cards.add(createCompactCard("LAST HEARTBEAT", espHeartbeatValue, GREEN));
        cards.add(createCompactCard("LAST COMMAND", espLastCmdValue, AMBER));

        JPanel centerPanel = createTablePanel("ESP32 HARDWARE COMMUNICATION & TELEMETRY CONSOLE");

        JLabel wiringNote = new JLabel(
                "Hardware Mapping (ESP32 DevKit V1): Green LED = GPIO 18 | Red LED = GPIO 19 | OLED I2C = GPIO 21 (SDA) / GPIO 22 (SCL) @ 0x3C | TCP Port " + AppConfig.getTcpPort()
        );
        wiringNote.setForeground(MUTED);
        wiringNote.setFont(new Font("SansSerif", Font.PLAIN, 12));

        espConsoleArea = new JTextArea();
        espConsoleArea.setEditable(false);
        espConsoleArea.setBackground(new Color(12, 18, 30));
        espConsoleArea.setForeground(new Color(155, 240, 200));
        espConsoleArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        espConsoleArea.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel consoleWrap = new JPanel(new BorderLayout(0, 8));
        consoleWrap.setBackground(PANEL);
        consoleWrap.add(wiringNote, BorderLayout.NORTH);
        consoleWrap.add(createStyledScrollPane(espConsoleArea), BorderLayout.CENTER);
        centerPanel.add(consoleWrap, BorderLayout.CENTER);

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 6));
        controls.setBackground(PANEL);

        JButton sendSafeBtn = createStyledButton("SEND SAFE (Green LED ON, Red LED OFF)", new Color(0, 155, 95), Color.WHITE);
        JButton sendAlertBtn = createStyledButton("SEND ALERT (Red LED ON, Green LED OFF)", new Color(195, 42, 52), Color.WHITE);
        JButton pingBtn = createStyledButton("SEND STATUS CHECK", new Color(48, 95, 165), Color.WHITE);
        JButton refreshBtn = createStyledButton("REFRESH", PANEL_ALT, WHITE);

        sendSafeBtn.addActionListener(e -> sendEsp32CommandAsync("SAFE", "Administrator sent SAFE command via ESP32 Controls"));
        sendAlertBtn.addActionListener(e -> sendEsp32CommandAsync("ALERT", "Administrator triggered ALERT via ESP32 Controls"));
        pingBtn.addActionListener(e -> sendEsp32CommandAsync("STATUS", "Administrator requested ESP32 status check"));
        refreshBtn.addActionListener(e -> refreshTcpAndEsp32Indicators());

        if (isAdmin) {
            controls.add(sendSafeBtn);
            controls.add(sendAlertBtn);
            controls.add(pingBtn);
        }
        controls.add(refreshBtn);

        centerPanel.add(controls, BorderLayout.SOUTH);
        page.add(cards, BorderLayout.NORTH);
        page.add(centerPanel, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // 7. DATABASE MONITOR PAGE (LIVE DIAGNOSTICS)
    // =========================================================================

    private JPanel createDatabasePage() {
        JPanel page = new JPanel(new BorderLayout(12, 12));
        page.setBackground(BACKGROUND);

        JPanel infoCards = new JPanel(new GridLayout(2, 3, 12, 12));
        infoCards.setBackground(BACKGROUND);

        dbConnBadge = createSmallValueLabel("CHECKING...");
        dbVersionValue = createSmallValueLabel("-");
        dbLatencyValue = createSmallValueLabel("-");
        dbUrlValue = createSmallValueLabel("-");
        dbUserValue = createSmallValueLabel("-");
        dbConfigSourceValue = createSmallValueLabel("-");

        infoCards.add(createCompactCard("CONNECTION STATUS", dbConnBadge, GREEN));
        infoCards.add(createCompactCard("MYSQL SERVER", dbVersionValue, CYAN));
        infoCards.add(createCompactCard("QUERY LATENCY", dbLatencyValue, AMBER));
        infoCards.add(createCompactCard("JDBC URL (MASKED)", dbUrlValue, BLUE));
        infoCards.add(createCompactCard("DATABASE USER", dbUserValue, WHITE));
        infoCards.add(createCompactCard("CONFIG SOURCE", dbConfigSourceValue, MUTED));

        JPanel panel = createTablePanel("WIFINEXUS DATABASE TABLES & ROW COUNTS");

        dbTablesModel = createReadOnlyModel(new String[]{"TABLE / VIEW", "PURPOSE", "ROW COUNT", "STATUS"});
        JTable table = new JTable(dbTablesModel);
        styleTable(table, 3, -1);

        panel.add(createStyledScrollPane(table), BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 6));
        buttons.setBackground(PANEL);

        JButton testBtn = createStyledButton("TEST CONNECTION", new Color(0, 145, 175), Color.WHITE);
        JButton verifySchemaBtn = createStyledButton("VERIFY SCHEMA", new Color(48, 95, 165), Color.WHITE);
        JButton refreshBtn = createStyledButton("REFRESH STATS", PANEL_ALT, WHITE);

        testBtn.addActionListener(e -> loadDatabaseMonitorAsync(true));
        verifySchemaBtn.addActionListener(e -> {
            new SwingWorker<Void, Void>() {
                @Override
                protected Void doInBackground() {
                    DatabaseConnection.ensureSchemaReady();
                    return null;
                }
                @Override
                protected void done() {
                    loadDatabaseMonitorAsync(false);
                    JOptionPane.showMessageDialog(Dashboard.this, "Schema verification completed. Check Application Logs for details.");
                }
            }.execute();
        });
        refreshBtn.addActionListener(e -> loadDatabaseMonitorAsync(false));

        buttons.add(testBtn);
        if (isAdmin) {
            buttons.add(verifySchemaBtn);
        }
        buttons.add(refreshBtn);

        panel.add(buttons, BorderLayout.SOUTH);
        page.add(infoCards, BorderLayout.NORTH);
        page.add(panel, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // 8. APPLICATION LOGS PAGE
    // =========================================================================

    private JPanel createApplicationLogsPage() {
        JPanel page = new JPanel(new BorderLayout(12, 12));
        page.setBackground(BACKGROUND);

        JPanel panel = createTablePanel("LIVE APPLICATION & SECURITY EVENT LOGS");

        JPanel topBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
        topBar.setBackground(PANEL);
        JLabel lbl = new JLabel("Log Level Filter:");
        lbl.setForeground(MUTED);
        logLevelFilter = new JComboBox<>(new String[]{"ALL", "SECURITY", "WARN", "ERROR", "INFO"});
        logLevelFilter.addActionListener(e -> refreshApplicationLogsView());
        topBar.add(lbl);
        topBar.add(logLevelFilter);

        appLogsArea = new JTextArea();
        appLogsArea.setEditable(false);
        appLogsArea.setBackground(new Color(12, 18, 30));
        appLogsArea.setForeground(WHITE);
        appLogsArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        appLogsArea.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel centerWrap = new JPanel(new BorderLayout(0, 8));
        centerWrap.setBackground(PANEL);
        centerWrap.add(topBar, BorderLayout.NORTH);
        centerWrap.add(createStyledScrollPane(appLogsArea), BorderLayout.CENTER);
        panel.add(centerWrap, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 6));
        buttons.setBackground(PANEL);

        JButton exportBtn = createStyledButton("EXPORT LOGS", new Color(0, 145, 175), Color.WHITE);
        JButton clearBtn = createStyledButton("CLEAR LOG BUFFER", new Color(175, 45, 58), Color.WHITE);
        JButton refreshBtn = createStyledButton("REFRESH", PANEL_ALT, WHITE);

        exportBtn.addActionListener(e -> exportLogsToFile());
        clearBtn.addActionListener(e -> {
            AppLogger.clear();
            AppLogger.info("LOGS", "Application log view cleared by " + currentAdmin);
            refreshApplicationLogsView();
        });
        refreshBtn.addActionListener(e -> refreshApplicationLogsView());

        buttons.add(exportBtn);
        buttons.add(clearBtn);
        buttons.add(refreshBtn);

        panel.add(buttons, BorderLayout.SOUTH);
        page.add(panel, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // 9. ADMIN & STAFF PAGE
    // =========================================================================

    private JPanel createAdminAndStaffPage() {
        JPanel page = new JPanel(new BorderLayout(12, 12));
        page.setBackground(BACKGROUND);

        JPanel adminPanel = createTablePanel("ADMINISTRATOR ACCOUNTS (admins)");
        adminUsersModel = createReadOnlyModel(new String[]{"ADMIN ID", "USERNAME", "CREATED AT"});
        JTable adminTable = new JTable(adminUsersModel);
        styleTable(adminTable, -1, -1);

        adminPanel.add(createStyledScrollPane(adminTable), BorderLayout.CENTER);

        JPanel adminBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 6));
        adminBtns.setBackground(PANEL);
        JButton addAdminBtn = createStyledButton("REGISTER NEW ADMIN", new Color(0, 145, 175), Color.WHITE);
        JButton refreshAdminsBtn = createStyledButton("REFRESH ADMINS", PANEL_ALT, WHITE);

        addAdminBtn.addActionListener(e -> {
            if (AdminSetup.showSetupDialog(this, true)) {
                loadAdminsAsync();
            }
        });
        refreshAdminsBtn.addActionListener(e -> loadAdminsAsync());

        if (isAdmin) {
            adminBtns.add(addAdminBtn);
        }
        adminBtns.add(refreshAdminsBtn);
        adminPanel.add(adminBtns, BorderLayout.SOUTH);

        EmployeePanel employeePanel = new EmployeePanel();

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, adminPanel, employeePanel);
        split.setDividerLocation(240);
        split.setResizeWeight(0.35);
        split.setBackground(BACKGROUND);
        split.setBorder(null);

        page.add(split, BorderLayout.CENTER);
        return page;
    }

    // =========================================================================
    // BOTTOM ESP32 QUICK CONTROL BAR
    // =========================================================================

    private JPanel createSecurityControls() {
        JPanel panel = new JPanel(new BorderLayout(12, 0));
        panel.setBackground(new Color(18, 26, 43));
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, BORDER_COLOR),
                BorderFactory.createEmptyBorder(8, 18, 8, 18)
        ));

        footerEsp32Label = new JLabel("ESP32 TCP Port " + WifinexusTcpServer.getPort() + " | Waiting for hardware connection...");
        footerEsp32Label.setForeground(MUTED);
        footerEsp32Label.setFont(new Font("SansSerif", Font.PLAIN, 12));
        panel.add(footerEsp32Label, BorderLayout.WEST);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        right.setBackground(panel.getBackground());

        if (isAdmin) {
            JButton safeButton = createStyledButton("SEND SAFE", new Color(0, 155, 95), Color.WHITE);
            JButton alertButton = createStyledButton("SEND ALERT", new Color(195, 42, 52), Color.WHITE);

            safeButton.addActionListener(e ->
                    sendEsp32CommandAsync("SAFE", "Administrator marked the network as safe"));
            alertButton.addActionListener(e ->
                    sendEsp32CommandAsync("ALERT", "Administrator triggered a manual security alert"));

            right.add(safeButton);
            right.add(alertButton);
        } else {
            JLabel viewOnly = new JLabel("VIEW ONLY - ADMIN ACCESS REQUIRED");
            viewOnly.setForeground(MUTED);
            viewOnly.setFont(new Font("SansSerif", Font.BOLD, 12));
            right.add(viewOnly);
        }

        panel.add(right, BorderLayout.EAST);
        return panel;
    }

    // =========================================================================
    // NAVIGATION
    // =========================================================================

    private void showPage(String page) {
        cardLayout.show(content, page);

        for (Map.Entry<String, JButton> entry : navButtons.entrySet()) {
            boolean active = entry.getKey().equals(page);
            JButton btn = entry.getValue();
            btn.setBackground(active ? new Color(26, 46, 74) : SIDEBAR);
            btn.setForeground(active ? CYAN : WHITE);
            btn.setBorder(active
                    ? BorderFactory.createCompoundBorder(
                            BorderFactory.createMatteBorder(0, 3, 0, 0, CYAN),
                            BorderFactory.createEmptyBorder(8, 11, 8, 10))
                    : BorderFactory.createEmptyBorder(8, 14, 8, 10));
        }

        switch (page) {
            case "overview" -> loadOverviewAndLogsAsync();
            case "intelligence" -> {
                if (intelligencePanel != null) {
                    intelligencePanel.refreshNowAsync(false);
                }
            }
            case "hotspot" -> {
                if (hotspotPanel != null) {
                    hotspotPanel.refreshNowAsync();
                }
            }
            case "devices" -> {
                refreshAccessPointBanner();
                loadDevicesAsync();
            }
            case "network" -> refreshNetworkContextLabels();
            case "alerts" -> loadAlertsAsync();
            case "server" -> {
                loadOverviewAndLogsAsync();
                refreshTcpAndEsp32Indicators();
            }
            case "esp32" -> refreshTcpAndEsp32Indicators();
            case "database" -> loadDatabaseMonitorAsync(false);
            case "applogs" -> refreshApplicationLogsView();
            case "admin" -> loadAdminsAsync();
            default -> {
            }
        }
    }

    // =========================================================================
    // ASYNC DATA LOADERS (NEVER BLOCK SWING EDT)
    // =========================================================================

    private void applyIntelligenceToOverview(NetworkSecurityMonitor.IntelligenceSnapshot snap) {
        if (snap == null || snap.safetyReport == null || safetyPercentValue == null) {
            return;
        }
        NetworkSafetyCalculator.SafetyReport s = snap.safetyReport;
        if (!s.dataAvailable) {
            safetyPercentValue.setText("NO DATA");
            safetyPercentValue.setForeground(AMBER);
            riskPercentValue.setText("NO DATA");
            riskPercentValue.setForeground(AMBER);
            riskClassValue.setText("INSUFFICIENT");
            riskClassValue.setForeground(AMBER);
            safetyTrendValue.setText("OFFLINE");
            safetyTrendValue.setForeground(AMBER);
            return;
        }
        safetyPercentValue.setText(s.formattedSafety());
        safetyPercentValue.setForeground(s.safetyPercentage >= 80.0 ? GREEN : (s.safetyPercentage >= 60.0 ? CYAN : (s.safetyPercentage >= 40.0 ? AMBER : RED)));

        riskPercentValue.setText(s.formattedRisk());
        riskPercentValue.setForeground(s.riskPercentage <= 20.0 ? GREEN : (s.riskPercentage <= 40.0 ? CYAN : (s.riskPercentage <= 60.0 ? AMBER : RED)));

        riskClassValue.setText(s.classification);
        riskClassValue.setForeground("SAFE".equals(s.classification) ? GREEN
                : ("LOW".equals(s.classification) ? CYAN
                : ("MEDIUM".equals(s.classification) ? AMBER : RED)));

        String arrow = "IMPROVING".equals(s.trend) ? "▲ " : ("DEGRADING".equals(s.trend) ? "▼ " : "▬ ");
        safetyTrendValue.setText(arrow + s.trend);
        safetyTrendValue.setForeground("IMPROVING".equals(s.trend) ? GREEN
                : ("DEGRADING".equals(s.trend) ? RED : CYAN));
    }

    private void loadOverviewAndLogsAsync() {
        if (!overviewRefreshBusy.compareAndSet(false, true)) {
            return;
        }

        new SwingWorker<Object[], Void>() {
            @Override
            protected Object[] doInBackground() {
                try {
                    int online = deviceDAO.countOnlineDevices();
                    AccessControlService.GlobalSecurityState globalState = AccessControlService.getGlobalSecurityState();
                    int totalConnections = ServerSecurityMonitor.getTotalLogCount();
                    List<Object[]> logs = ServerSecurityMonitor.getRecentLogs(100);
                    return new Object[]{true, online, globalState, totalConnections, logs, null};
                } catch (Exception e) {
                    return new Object[]{false, 0, null, 0, List.of(), e.getMessage()};
                }
            }

            @Override
            @SuppressWarnings("unchecked")
            protected void done() {
                overviewRefreshBusy.set(false);
                try {
                    Object[] res = get();
                    boolean ok = (Boolean) res[0];
                    if (ok) {
                        int online = (Integer) res[1];
                        AccessControlService.GlobalSecurityState gs =
                                (AccessControlService.GlobalSecurityState) res[2];
                        int totalConns = (Integer) res[3];
                        List<Object[]> logs = (List<Object[]>) res[4];

                        onlineValue.setText(String.valueOf(online));
                        alertValue.setText(String.valueOf(gs != null ? Math.max(0, gs.unresolvedAlerts) : 0));
                        connectionValue.setText(String.valueOf(totalConns));
                        databaseValue.setText("CONNECTED");
                        databaseValue.setForeground(GREEN);

                        if (gs != null && !gs.safe) {
                            securityStatus.setText("● " + gs.summary);
                            securityStatus.setForeground(RED);
                        } else {
                            securityStatus.setText("● NETWORK SAFE");
                            securityStatus.setForeground(GREEN);
                        }

                        overviewLogModel.setRowCount(0);
                        serverLogModel.setRowCount(0);
                        for (Object[] row : logs) {
                            overviewLogModel.addRow(row);
                            serverLogModel.addRow(row);
                        }
                    } else {
                        databaseValue.setText("OFFLINE");
                        databaseValue.setForeground(RED);
                    }
                } catch (Exception ignored) {
                    databaseValue.setText("ERROR");
                    databaseValue.setForeground(RED);
                }
            }
        }.execute();
    }

    private void loadDevicesAsync() {
        if (deviceModel == null) return;
        new SwingWorker<List<DeviceDAO.DeviceRecord>, Void>() {
            private String error;

            @Override
            protected List<DeviceDAO.DeviceRecord> doInBackground() {
                try {
                    return deviceDAO.getAllDeviceRecords();
                } catch (SQLException e) {
                    error = e.getMessage();
                    return List.of();
                }
            }

            @Override
            protected void done() {
                try {
                    if (error != null) {
                        AppLogger.error("UI", "Failed loading devices: " + error);
                        return;
                    }
                    List<DeviceDAO.DeviceRecord> records = get();
                    deviceModel.setRowCount(0);
                    for (DeviceDAO.DeviceRecord r : records) {
                        String enfDisplay = formatEnforcementDisplay(r.enforcementStatus);
                        String enfResp = (r.enforcementResponse != null && !r.enforcementResponse.isBlank())
                                ? r.enforcementResponse
                                : ("MONITORING_ONLY".equalsIgnoreCase(r.enforcementStatus)
                                        ? EnforcementResult.MSG_MONITORING_ONLY
                                        : "Not yet enforced");
                        deviceModel.addRow(new Object[]{
                                r.deviceId,
                                r.deviceName,
                                r.macAddress != null && !r.macAddress.isBlank() ? r.macAddress : "-",
                                r.ipAddress,
                                r.deviceType,
                                DeviceDAO.toDisplayAuthorization(r.authorizationStatus),
                                enfDisplay,
                                r.connectionStatus,
                                r.lastSeen != null ? r.lastSeen.toString() : "Never",
                                enfResp,
                                r.enforcementError != null && !r.enforcementError.isBlank() ? r.enforcementError : "-"
                        });
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void loadAlertsAsync() {
        if (alertModel == null) return;
        String filter = alertFilterCombo != null ? String.valueOf(alertFilterCombo.getSelectedItem()) : "ALL";
        new SwingWorker<List<Object[]>, Void>() {
            @Override
            protected List<Object[]> doInBackground() {
                try {
                    return SecurityAlertManager.getAlerts(filter, 200);
                } catch (SQLException e) {
                    AppLogger.error("UI", "Failed loading alerts", e);
                    return List.of();
                }
            }

            @Override
            protected void done() {
                try {
                    List<Object[]> rows = get();
                    alertModel.setRowCount(0);
                    for (Object[] row : rows) {
                        alertModel.addRow(row);
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void loadDatabaseMonitorAsync(boolean showPopup) {
        new SwingWorker<Object[], Void>() {
            @Override
            protected Object[] doInBackground() {
                DatabaseConnection.DatabaseHealth health = DatabaseConnection.testConnection();
                Map<String, Integer> counts = new LinkedHashMap<>();
                if (health.connected) {
                    try {
                        counts = DatabaseConnection.getTableRowCounts();
                    } catch (SQLException e) {
                        AppLogger.error("DATABASE", "Could not fetch table counts", e);
                    }
                }
                return new Object[]{health, counts};
            }

            @Override
            @SuppressWarnings("unchecked")
            protected void done() {
                try {
                    Object[] res = get();
                    DatabaseConnection.DatabaseHealth health = (DatabaseConnection.DatabaseHealth) res[0];
                    Map<String, Integer> counts = (Map<String, Integer>) res[1];

                    dbConnBadge.setText(health.connected ? "CONNECTED" : "DISCONNECTED");
                    dbConnBadge.setForeground(health.connected ? GREEN : RED);
                    dbVersionValue.setText(health.serverVersion);
                    dbLatencyValue.setText(health.latencyMs + " ms");
                    dbUrlValue.setText(health.sanitizedUrl);
                    dbUserValue.setText(health.username);
                    dbConfigSourceValue.setText(AppConfig.getConfigSourceDescription());

                    dbTablesModel.setRowCount(0);
                    addDbRow("devices", "Registered Wi-Fi devices (MAC, AUTHORIZED/UNAUTHORIZED & AP enforcement)", counts.get("devices"));
                    addDbRow("security_alerts", "Detected unauthorized device alerts", counts.get("security_alerts"));
                    addDbRow("enforcement_audit_logs", "Bidirectional Wi-Fi AP enforcement & verification logs", counts.get("enforcement_audit_logs"));
                    addDbRow("access_point_config", "Active Access Point mode & capabilities metadata", counts.get("access_point_config"));
                    addDbRow("admins (view: admin_users)", "Administrator accounts (PBKDF2 hashed)", counts.get("admins"));
                    addDbRow("server_security_logs (view: connection_logs)", "TCP server connection audit logs", counts.get("server_security_logs"));
                    addDbRow("employees", "Corporate employee directory", counts.get("employees"));
                    addDbRow("network_risk_history", "Historical Network Safety % & Risk % evaluations", counts.get("network_risk_history"));
                    addDbRow("device_risk_history", "Per-device risk & trust score history", counts.get("device_risk_history"));
                    addDbRow("risk_contributors", "Weighted 6-indicator risk contribution breakdown", counts.get("risk_contributors"));
                    addDbRow("security_recommendations", "Evidence-backed automated security recommendations", counts.get("security_recommendations"));
                    addDbRow("risk_alert_history", "Configurable threshold risk escalation alerts", counts.get("risk_alert_history"));
                    addDbRow("hotspot_client_sessions", "Hotspot client sessions (LIVE / OFFLINE / HISTORICAL / UNKNOWN)", counts.get("hotspot_client_sessions"));
                    addDbRow("hotspot_connection_events", "Hotspot connection, disconnection & unauthorized attempt timeline", counts.get("hotspot_connection_events"));

                    if (showPopup) {
                        if (health.connected) {
                            JOptionPane.showMessageDialog(
                                    Dashboard.this,
                                    "MySQL connection succeeded!\nServer: " + health.serverVersion
                                            + "\nDatabase: " + health.catalog
                                            + "\nLatency: " + health.latencyMs + " ms",
                                    "Database Connection OK",
                                    JOptionPane.INFORMATION_MESSAGE
                            );
                        } else {
                            JOptionPane.showMessageDialog(
                                    Dashboard.this,
                                    "MySQL connection failed:\n" + health.errorMessage,
                                    "Database Connection Error",
                                    JOptionPane.ERROR_MESSAGE
                            );
                        }
                    }
                } catch (Exception ignored) {
                }
            }

            private void addDbRow(String name, String purpose, Integer count) {
                String countText = (count == null || count < 0) ? "N/A" : String.valueOf(count);
                String statusText = (count != null && count >= 0) ? "OK" : "UNAVAILABLE";
                dbTablesModel.addRow(new Object[]{name, purpose, countText, statusText});
            }
        }.execute();
    }

    private void loadAdminsAsync() {
        if (adminUsersModel == null) return;
        new SwingWorker<List<String[]>, Void>() {
            @Override
            protected List<String[]> doInBackground() {
                try {
                    return AdminManager.getAllAdmins();
                } catch (SQLException e) {
                    AppLogger.error("UI", "Could not load admins", e);
                    return List.of();
                }
            }

            @Override
            protected void done() {
                try {
                    adminUsersModel.setRowCount(0);
                    for (String[] row : get()) {
                        adminUsersModel.addRow(row);
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    // =========================================================================
    // ACCESS POINT BANNER & ENFORCEMENT DIALOGS
    // =========================================================================

    private void refreshAccessPointBanner() {
        new SwingWorker<NetworkAccessController, Void>() {
            @Override
            protected NetworkAccessController doInBackground() {
                return AccessControlService.getController();
            }

            @Override
            protected void done() {
                try {
                    NetworkAccessController ctrl = get();
                    if (ctrl == null) return;
                    if (ctrl.supportsRealEnforcement()) {
                        apModeHeaderBadge.setText("● AP: " + ctrl.getMode().name());
                        apModeHeaderBadge.setForeground(GREEN);
                        if (apEnforcementBannerLabel != null) {
                            apEnforcementBannerLabel.setText(
                                    "ACTIVE NETWORK ENFORCEMENT | " + ctrl.getAdapterName() + " — " + ctrl.getAccessPointSummary()
                            );
                            apEnforcementBannerLabel.setForeground(GREEN);
                        }
                    } else {
                        apModeHeaderBadge.setText("● AP: MONITORING ONLY");
                        apModeHeaderBadge.setForeground(AMBER);
                        if (apEnforcementBannerLabel != null) {
                            apEnforcementBannerLabel.setText(
                                    EnforcementResult.MSG_MONITORING_ONLY + "  |  " + ctrl.getAccessPointSummary()
                            );
                            apEnforcementBannerLabel.setForeground(AMBER);
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void testAccessPointConnectionAsync() {
        new SwingWorker<String, Void>() {
            private boolean ok;

            @Override
            protected String doInBackground() {
                NetworkAccessController ctrl = AccessControlService.reloadController();
                StringBuilder details = new StringBuilder();
                ok = ctrl.testAccessPointConnection(details);
                return details.toString();
            }

            @Override
            protected void done() {
                refreshAccessPointBanner();
                try {
                    String details = get();
                    JOptionPane.showMessageDialog(
                            Dashboard.this,
                            details,
                            ok ? "Access Point Enforcement Ready" : "Access Point Status",
                            ok ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE
                    );
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(Dashboard.this, "AP test failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void showEnforcementAuditDialog() {
        new SwingWorker<List<Object[]>, Void>() {
            private String err;

            @Override
            protected List<Object[]> doInBackground() {
                try {
                    return EnforcementAuditDAO.getRecentEnforcementLogs(150);
                } catch (SQLException e) {
                    err = e.getMessage();
                    return List.of();
                }
            }

            @Override
            protected void done() {
                if (err != null) {
                    JOptionPane.showMessageDialog(Dashboard.this, "Could not load enforcement audit logs:\n" + err, "Database Error", JOptionPane.ERROR_MESSAGE);
                    return;
                }
                try {
                    DefaultTableModel auditModel = createReadOnlyModel(new String[]{
                            "ID", "DEVICE ID", "IP", "MAC", "ACTION", "MODE",
                            "ENFORCEMENT STATUS", "AP RESPONSE", "ERROR DETAILS", "ACTOR", "TIME"
                    });
                    for (Object[] row : get()) {
                        auditModel.addRow(row);
                    }
                    JTable auditTable = new JTable(auditModel);
                    auditTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
                    int[] w = {45, 80, 105, 125, 105, 130, 145, 240, 240, 75, 130};
                    for (int i = 0; i < w.length; i++) {
                        auditTable.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
                    }
                    styleTable(auditTable, 6, -1);
                    JScrollPane sp = createStyledScrollPane(auditTable);
                    sp.setPreferredSize(new Dimension(1020, 440));
                    JOptionPane.showMessageDialog(
                            Dashboard.this, sp, "Bidirectional Wi-Fi Enforcement Audit Log", JOptionPane.PLAIN_MESSAGE
                    );
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private static String formatEnforcementDisplay(String raw) {
        if (raw == null || raw.isBlank()) {
            return "MONITORING ONLY";
        }
        return switch (raw.trim().toUpperCase()) {
            case "ENFORCED_BLOCK" -> "NETWORK ENFORCEMENT SUCCESSFUL (DENIED)";
            case "ENFORCED_ALLOW" -> "NETWORK ENFORCEMENT SUCCESSFUL (PERMITTED)";
            case "ENFORCEMENT_FAILED" -> "NETWORK ENFORCEMENT FAILED";
            case "ENFORCEMENT_PENDING" -> "ENFORCEMENT PENDING";
            default -> "MONITORING ONLY";
        };
    }

    private void openAndroidPhonePairingDialog() {
        JTextField hostField = new JTextField(AppConfig.getAndroidHost(), 16);
        JTextField portField = new JTextField(String.valueOf(AppConfig.getAndroidPort()), 8);
        JTextField tokenField = new JTextField(AppConfig.getAndroidToken(), 22);

        JPanel form = new JPanel(new GridLayout(4, 2, 10, 10));
        form.setBackground(SIDEBAR);
        form.add(new JLabel("Phone IP (or 'auto' for hotspot gateway):"));
        form.add(hostField);
        form.add(new JLabel("Android Companion Port:"));
        form.add(portField);
        form.add(new JLabel("Pairing Token (from Android APK screen):"));
        form.add(tokenField);
        form.add(new JLabel("Mode:"));
        JLabel modeNote = new JLabel("Sets ap.mode=android_companion and verifies HMAC pairing");
        modeNote.setForeground(CYAN);
        form.add(modeNote);

        int opt = JOptionPane.showConfirmDialog(
                this,
                form,
                "Pair WIFINEXUS Android Hotspot Controller (Samsung Galaxy A16 5G)",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );
        if (opt != JOptionPane.OK_OPTION) {
            return;
        }

        String host = hostField.getText().trim();
        String portStr = portField.getText().trim();
        String token = tokenField.getText().trim();
        if (host.isEmpty()) host = "auto";

        int port;
        try {
            port = Integer.parseInt(portStr);
            if (port < 1024 || port > 65535) throw new NumberFormatException();
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(this, "Enter a valid port between 1024 and 65535.", "Invalid Port", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (token.length() < 8) {
            JOptionPane.showMessageDialog(this, "Enter the pairing token shown in the WIFINEXUS Android app (at least 8 characters).", "Invalid Token", JOptionPane.WARNING_MESSAGE);
            return;
        }

        final String finalHost = host;
        final int finalPort = port;
        new SwingWorker<String, Void>() {
            private boolean pairedOk;

            @Override
            protected String doInBackground() {
                AppConfig.setAndSaveRuntimeProperty("ap.mode", "android_companion");
                AppConfig.setAndSaveRuntimeProperty("ap.android.host", finalHost);
                AppConfig.setAndSaveRuntimeProperty("ap.android.port", String.valueOf(finalPort));
                AppConfig.setAndSaveRuntimeProperty("ap.android.token", token);
                NetworkAccessController ctrl = AccessControlService.reloadController();
                StringBuilder details = new StringBuilder();
                pairedOk = ctrl.testAccessPointConnection(details);
                if (pairedOk && ctrl instanceof AndroidHotspotCompanionAdapter android) {
                    try {
                        List<AndroidHotspotCompanionAdapter.PhoneConnectedClient> clients = android.fetchConnectedDevices();
                        details.append("\nReported Hotspot Clients: ").append(clients.size());
                    } catch (Exception ignored) {
                    }
                }
                return details.toString();
            }

            @Override
            protected void done() {
                refreshAccessPointBanner();
                try {
                    String details = get();
                    JOptionPane.showMessageDialog(
                            Dashboard.this,
                            details,
                            pairedOk ? "Android Phone Paired Successfully" : "Android Pairing Check Failed",
                            pairedOk ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.WARNING_MESSAGE
                    );
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(Dashboard.this, "Pairing error: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void showCompatibleApGuideDialog() {
        String guide = """
                Why Samsung Galaxy A16 5G Hotspot Runs in MONITORING ONLY Mode:
                • Android / Samsung One UI mobile hotspots do not expose any external API
                  (HTTP, SSH, SNMP, TR-069, or RADIUS) for blocking or disconnecting Wi-Fi clients.
                • WIFINEXUS never fakes network blocking — devices marked Blocked on a phone
                  hotspot remain in MONITORING_ONLY status until enforced by a compatible AP.

                Compatible Access Points for Real Bidirectional Blocking & Unblocking:
                1. OpenWrt Router (Recommended for Home / Lab Demo):
                   • Examples: GL.iNet GL-MT3000 (Beryl AX), GL-AR750S, TP-Link Archer A7/C7 (OpenWrt)
                   • Set in config.properties:
                       ap.mode=router_mac_filter
                       ap.router.transport=ubus_http   (or ssh with key auth)
                       ap.router.host=192.168.8.1
                       ap.router.wireless.iface=wlan0
                       ap.router.uci.section=default_radio0
                     (Pass router password via env WIFINEXUS_AP_PASSWORD)

                2. WPA2-Enterprise / FreeRADIUS + CoA (Corporate Deployment):
                   • Compatible APs: OpenWrt, Ubiquiti UniFi, TP-Link Omada, MikroTik, Cisco/Aruba
                   • Set in config.properties:
                       ap.mode=radius
                       ap.radius.db.url=jdbc:mysql://localhost:3306/radius
                       ap.radius.nas.ip=<AP_IP>
                       ap.radius.coa.port=3799
                     (Pass secrets via env WIFINEXUS_RADIUS_DB_PASSWORD & WIFINEXUS_RADIUS_COA_SECRET)
                """;
        JTextArea area = new JTextArea(guide);
        area.setEditable(false);
        area.setBackground(new Color(14, 21, 35));
        area.setForeground(WHITE);
        area.setFont(new Font("Monospaced", Font.PLAIN, 12));
        area.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        JScrollPane sp = createStyledScrollPane(area);
        sp.setPreferredSize(new Dimension(740, 400));
        JOptionPane.showMessageDialog(
                this, sp, "Compatible Access Points for Bidirectional Wi-Fi Enforcement", JOptionPane.PLAIN_MESSAGE
        );
    }

    // =========================================================================
    // DEVICE CRUD & BIDIRECTIONAL ENFORCEMENT ACTIONS
    // =========================================================================

    private void openAddDeviceDialog(String prefillIp, String prefillMac) {
        if (!isAdmin) return;

        JTextField idField = new JTextField();
        JTextField nameField = new JTextField();
        JTextField macField = new JTextField(prefillMac != null ? prefillMac : "");
        JTextField ipField = new JTextField(prefillIp != null ? prefillIp : "");
        JComboBox<String> typeCombo = new JComboBox<>(new String[]{"ESP32", "Laptop", "Mobile", "Server", "IoT", "Other"});
        typeCombo.setEditable(true);
        JComboBox<String> statusCombo = new JComboBox<>(new String[]{"Authorized", "Unauthorized", "Suspended", "Blocked"});

        JPanel form = new JPanel(new GridLayout(6, 2, 10, 10));
        form.setBackground(SIDEBAR);
        form.add(new JLabel("Device ID (unique, e.g. DEV001):"));
        form.add(idField);
        form.add(new JLabel("Device Name:"));
        form.add(nameField);
        form.add(new JLabel("MAC Address (AA:BB:CC:DD:EE:FF, optional):"));
        form.add(macField);
        form.add(new JLabel("IPv4 Address:"));
        form.add(ipField);
        form.add(new JLabel("Device Type:"));
        form.add(typeCombo);
        form.add(new JLabel("Authorization Status:"));
        form.add(statusCombo);

        int result = JOptionPane.showConfirmDialog(
                this, form, "Register Wi-Fi Device", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE
        );
        if (result != JOptionPane.OK_OPTION) return;

        String id = idField.getText().trim();
        String name = nameField.getText().trim();
        String mac = macField.getText().trim();
        String ip = ipField.getText().trim();
        String type = String.valueOf(typeCombo.getSelectedItem()).trim();
        String authStatus = String.valueOf(statusCombo.getSelectedItem());

        if (id.isEmpty() || name.isEmpty() || ip.isEmpty() || type.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Please fill in Device ID, Name, IP, and Type.", "Validation Error", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (!DeviceValidator.isValidIpv4(ip)) {
            JOptionPane.showMessageDialog(this, "Please enter a valid IPv4 address (e.g. 10.44.22.150).", "Invalid IP", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (!mac.isEmpty() && !DeviceValidator.isValidMacAddress(mac)) {
            JOptionPane.showMessageDialog(this, "Invalid MAC address format. Expected AA:BB:CC:DD:EE:FF.", "Invalid MAC", JOptionPane.WARNING_MESSAGE);
            return;
        }

        new SwingWorker<EnforcementResult, Void>() {
            private String error;

            @Override
            protected EnforcementResult doInBackground() {
                try {
                    String resolvedMac = !mac.isEmpty() ? mac : AccessControlService.lookupMacFromLocalArp(ip);
                    deviceDAO.addDevice(id, name, resolvedMac, ip, type, authStatus);
                    DeviceTarget target = new DeviceTarget(id, name, ip, resolvedMac, type);
                    if (DeviceDAO.isUnauthorizedStatus(authStatus)) {
                        EnforcementResult enf = AccessControlService.markDeviceUnauthorized(target, currentAdmin);
                        if ("Suspended".equalsIgnoreCase(authStatus) || "Blocked".equalsIgnoreCase(authStatus)) {
                            deviceDAO.updateAuthorizationStatus(id, authStatus);
                        }
                        LiveConnectedDeviceManager.requestAsyncPoll();
                        return enf;
                    } else {
                        EnforcementResult enf = AccessControlService.authorizeDevice(target, currentAdmin);
                        LiveConnectedDeviceManager.requestAsyncPoll();
                        return enf;
                    }
                } catch (Exception ex) {
                    error = ex.getMessage();
                    return null;
                }
            }

            @Override
            protected void done() {
                try {
                    EnforcementResult enf = get();
                    if (error != null) {
                        JOptionPane.showMessageDialog(Dashboard.this, "Device registration failed:\n" + error, "Error", JOptionPane.ERROR_MESSAGE);
                    } else {
                        showEnforcementResultDialog("Device Registered (" + authStatus + ")", name, enf);
                        loadDevicesAsync();
                        loadAlertsAsync();
                        loadOverviewAndLogsAsync();
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void editSelectedDevice(JTable table) {
        if (!isAdmin) return;
        int selected = table.getSelectedRow();
        if (selected == -1) {
            JOptionPane.showMessageDialog(this, "Please select a device to edit.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }

        int row = table.convertRowIndexToModel(selected);
        String id = String.valueOf(deviceModel.getValueAt(row, 0));
        String existingMac = String.valueOf(deviceModel.getValueAt(row, 2));
        if ("-".equals(existingMac)) existingMac = "";

        JTextField nameField = new JTextField(String.valueOf(deviceModel.getValueAt(row, 1)));
        JTextField macField = new JTextField(existingMac);
        JTextField ipField = new JTextField(String.valueOf(deviceModel.getValueAt(row, 3)));
        JTextField typeField = new JTextField(String.valueOf(deviceModel.getValueAt(row, 4)));
        JComboBox<String> authCombo = new JComboBox<>(new String[]{"Authorized", "Unauthorized", "Suspended", "Blocked"});

        String currentAuth = String.valueOf(deviceModel.getValueAt(row, 5));
        if ("SUSPENDED".equalsIgnoreCase(currentAuth)) {
            authCombo.setSelectedItem("Suspended");
        } else if ("BLOCKED".equalsIgnoreCase(currentAuth)) {
            authCombo.setSelectedItem("Blocked");
        } else if (DeviceDAO.isUnauthorizedStatus(currentAuth)) {
            authCombo.setSelectedItem("Unauthorized");
        } else {
            authCombo.setSelectedItem("Authorized");
        }

        JPanel form = new JPanel(new GridLayout(6, 2, 10, 10));
        form.setBackground(SIDEBAR);
        form.add(new JLabel("Device ID:"));
        form.add(new JLabel(id));
        form.add(new JLabel("Device Name:"));
        form.add(nameField);
        form.add(new JLabel("MAC Address (AA:BB:CC:DD:EE:FF):"));
        form.add(macField);
        form.add(new JLabel("IPv4 Address:"));
        form.add(ipField);
        form.add(new JLabel("Device Type:"));
        form.add(typeField);
        form.add(new JLabel("Authorization Status:"));
        form.add(authCombo);

        int result = JOptionPane.showConfirmDialog(
                this, form, "Edit Device - " + id, JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE
        );
        if (result != JOptionPane.OK_OPTION) return;

        String name = nameField.getText().trim();
        String mac = macField.getText().trim();
        String ip = ipField.getText().trim();
        String type = typeField.getText().trim();
        String authStatus = String.valueOf(authCombo.getSelectedItem());

        if (name.isEmpty() || ip.isEmpty() || type.isEmpty() || !DeviceValidator.isValidIpv4(ip)) {
            JOptionPane.showMessageDialog(this, "Enter valid device name, type, and IPv4 address.", "Validation Error", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (!mac.isEmpty() && !DeviceValidator.isValidMacAddress(mac)) {
            JOptionPane.showMessageDialog(this, "Invalid MAC address format. Expected AA:BB:CC:DD:EE:FF.", "Invalid MAC", JOptionPane.WARNING_MESSAGE);
            return;
        }

        new SwingWorker<EnforcementResult, Void>() {
            private String error;

            @Override
            protected EnforcementResult doInBackground() {
                try {
                    String resolvedMac = !mac.isEmpty() ? mac : AccessControlService.lookupMacFromLocalArp(ip);
                    deviceDAO.updateDevice(id, name, resolvedMac, ip, type, authStatus);
                    DeviceTarget target = new DeviceTarget(id, name, ip, resolvedMac, type);
                    if (DeviceDAO.isUnauthorizedStatus(authStatus)) {
                        EnforcementResult enf = AccessControlService.markDeviceUnauthorized(target, currentAdmin);
                        if ("Suspended".equalsIgnoreCase(authStatus) || "Blocked".equalsIgnoreCase(authStatus)) {
                            deviceDAO.updateAuthorizationStatus(id, authStatus);
                        }
                        LiveConnectedDeviceManager.requestAsyncPoll();
                        return enf;
                    } else {
                        EnforcementResult enf = AccessControlService.authorizeDevice(target, currentAdmin);
                        LiveConnectedDeviceManager.requestAsyncPoll();
                        return enf;
                    }
                } catch (Exception ex) {
                    error = ex.getMessage();
                    return null;
                }
            }

            @Override
            protected void done() {
                try {
                    EnforcementResult enf = get();
                    if (error != null) {
                        JOptionPane.showMessageDialog(Dashboard.this, "Device update failed:\n" + error, "Error", JOptionPane.ERROR_MESSAGE);
                    } else {
                        showEnforcementResultDialog("Device Updated (" + authStatus + ")", name, enf);
                        loadDevicesAsync();
                        loadAlertsAsync();
                        loadOverviewAndLogsAsync();
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void enforceSelectedDeviceAction(JTable table, boolean block) {
        if (!isAdmin) return;
        int selected = table.getSelectedRow();
        if (selected == -1) {
            JOptionPane.showMessageDialog(this, "Select a device first.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }

        int row = table.convertRowIndexToModel(selected);
        String id = String.valueOf(deviceModel.getValueAt(row, 0));
        String name = String.valueOf(deviceModel.getValueAt(row, 1));
        String mac = String.valueOf(deviceModel.getValueAt(row, 2));
        if ("-".equals(mac)) mac = null;
        String ip = String.valueOf(deviceModel.getValueAt(row, 3));
        String type = String.valueOf(deviceModel.getValueAt(row, 4));

        DeviceTarget target = new DeviceTarget(id, name, ip, mac, type);

        new SwingWorker<EnforcementResult, Void>() {
            private String error;

            @Override
            protected EnforcementResult doInBackground() {
                try {
                    return block
                            ? AccessControlService.markDeviceUnauthorized(target, currentAdmin)
                            : AccessControlService.authorizeDevice(target, currentAdmin);
                } catch (Exception ex) {
                    error = ex.getMessage();
                    return null;
                }
            }

            @Override
            protected void done() {
                try {
                    EnforcementResult enf = get();
                    if (error != null) {
                        JOptionPane.showMessageDialog(Dashboard.this, "Action failed:\n" + error, "Error", JOptionPane.ERROR_MESSAGE);
                    } else {
                        showEnforcementResultDialog(
                                block ? "Mark Device Unauthorized Result" : "Authorize Device Result", name, enf);
                        loadDevicesAsync();
                        loadAlertsAsync();
                        loadOverviewAndLogsAsync();
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void verifySelectedDeviceApState(JTable table) {
        int selected = table.getSelectedRow();
        if (selected == -1) {
            JOptionPane.showMessageDialog(this, "Select a device to verify on the access point.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }
        int row = table.convertRowIndexToModel(selected);
        String id = String.valueOf(deviceModel.getValueAt(row, 0));
        String name = String.valueOf(deviceModel.getValueAt(row, 1));
        String mac = String.valueOf(deviceModel.getValueAt(row, 2));
        if ("-".equals(mac)) mac = null;
        String ip = String.valueOf(deviceModel.getValueAt(row, 3));
        String type = String.valueOf(deviceModel.getValueAt(row, 4));
        DeviceTarget target = new DeviceTarget(id, name, ip, mac, type);

        new SwingWorker<EnforcementResult, Void>() {
            private String error;

            @Override
            protected EnforcementResult doInBackground() {
                try {
                    return AccessControlService.verifyDeviceEnforcement(target, currentAdmin);
                } catch (Exception ex) {
                    error = ex.getMessage();
                    return null;
                }
            }

            @Override
            protected void done() {
                try {
                    EnforcementResult enf = get();
                    if (error != null) {
                        JOptionPane.showMessageDialog(Dashboard.this, "Verification failed:\n" + error, "Error", JOptionPane.ERROR_MESSAGE);
                    } else {
                        showEnforcementResultDialog("Access Point Verification", name, enf);
                        loadDevicesAsync();
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void showEnforcementResultDialog(String title, String deviceName, EnforcementResult enf) {
        if (enf == null) return;
        StringBuilder msg = new StringBuilder();
        msg.append("Device: ").append(deviceName).append("\n");
        msg.append("Enforcement Status: ").append(enf.state.name()).append("\n");
        msg.append("Result: ").append(enf.displayStatus).append("\n");
        msg.append("Mode: ").append(enf.mode.getLabel()).append("\n");
        if (enf.apResponse != null && !enf.apResponse.isBlank()) {
            msg.append("\nAP Response: ").append(enf.apResponse);
        }
        if (enf.errorDetails != null && !enf.errorDetails.isBlank()) {
            msg.append("\n\nDetails: ").append(enf.errorDetails);
        }
        int msgType = enf.verified
                ? JOptionPane.INFORMATION_MESSAGE
                : (enf.state == com.wifinexus.access.EnforcementState.MONITORING_ONLY
                        ? JOptionPane.WARNING_MESSAGE
                        : JOptionPane.ERROR_MESSAGE);
        JOptionPane.showMessageDialog(this, msg.toString(), title, msgType);
    }

    private void deleteSelectedDevice(JTable table) {
        if (!isAdmin) return;
        int selected = table.getSelectedRow();
        if (selected == -1) {
            JOptionPane.showMessageDialog(this, "Please select a device to delete.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }

        int row = table.convertRowIndexToModel(selected);
        String id = String.valueOf(deviceModel.getValueAt(row, 0));
        String name = String.valueOf(deviceModel.getValueAt(row, 1));

        int confirm = JOptionPane.showConfirmDialog(
                this,
                "Delete registered device '" + name + "' (" + id + ")?",
                "Confirm Device Deletion",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE
        );
        if (confirm != JOptionPane.YES_OPTION) return;

        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() {
                try {
                    deviceDAO.deleteDevice(id);
                    AccessControlService.evaluateAndSyncEsp32State("Deleted device " + id);
                    return null;
                } catch (Exception ex) {
                    return ex.getMessage();
                }
            }

            @Override
            protected void done() {
                try {
                    String err = get();
                    if (err != null) {
                        JOptionPane.showMessageDialog(Dashboard.this, "Deletion failed:\n" + err, "Error", JOptionPane.ERROR_MESSAGE);
                    } else {
                        JOptionPane.showMessageDialog(Dashboard.this, "Device deleted successfully!", "Deleted", JOptionPane.INFORMATION_MESSAGE);
                        loadDevicesAsync();
                        loadOverviewAndLogsAsync();
                    }
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    // =========================================================================
    // NETWORK SCANNING ACTIONS
    // =========================================================================

    private void refreshNetworkContextLabels() {
        String target = targetSubnetField != null ? targetSubnetField.getText().trim() : "auto";
        new SwingWorker<NetworkDeviceScanner.NetworkContext, Void>() {
            @Override
            protected NetworkDeviceScanner.NetworkContext doInBackground() {
                return NetworkDeviceScanner.detectNetworkContext(target);
            }

            @Override
            protected void done() {
                try {
                    NetworkDeviceScanner.NetworkContext ctx = get();
                    netIfaceLabel.setText(ctx.interfaceName);
                    netLocalIpLabel.setText(ctx.localIp);
                    netGatewayLabel.setText(ctx.gatewayIp);
                    netDetectedCidrLabel.setText(ctx.effectiveScanSubnet + (ctx.cappedToSlash24 ? " (/24 cap)" : ""));
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void triggerNetworkScanAsync() {
        if (NetworkDeviceScanner.isScanInProgress()) {
            netScanStatusLabel.setText("Scan already in progress...");
            return;
        }

        String target = targetSubnetField.getText().trim();
        scanNowButton.setEnabled(false);
        netScanStatusLabel.setForeground(CYAN);
        netScanStatusLabel.setText("Running Nmap discovery scan in background...");

        new SwingWorker<NetworkDeviceScanner.ScanResult, Void>() {
            @Override
            protected NetworkDeviceScanner.ScanResult doInBackground() {
                return NetworkDeviceScanner.scanNetworkDetailed(target);
            }

            @Override
            protected void done() {
                scanNowButton.setEnabled(true);
                try {
                    applyScanResultToUi(get());
                } catch (Exception ex) {
                    netScanStatusLabel.setForeground(RED);
                    netScanStatusLabel.setText("Scan failed: " + ex.getMessage());
                }
            }
        }.execute();
    }

    private void applyScanResultToUi(NetworkDeviceScanner.ScanResult result) {
        if (result == null) return;

        if (result.context != null) {
            netIfaceLabel.setText(result.context.interfaceName);
            netLocalIpLabel.setText(result.context.localIp);
            netGatewayLabel.setText(result.context.gatewayIp);
            netDetectedCidrLabel.setText(result.context.effectiveScanSubnet
                    + (result.context.cappedToSlash24 ? " (/24 cap)" : ""));
        }

        netScanStatusLabel.setForeground(result.success ? GREEN : RED);
        netScanStatusLabel.setText("[" + result.timestamp + "] " + result.message);

        networkDetectedModel.setRowCount(0);
        for (NetworkDeviceScanner.DetectedDevice d : result.detectedDevices) {
            String regDisplay = d.registered ? (d.registeredDeviceName + " (" + d.registeredDeviceId + ")") : "Not Registered";
            networkDetectedModel.addRow(new Object[]{
                    d.ipAddress,
                    d.hostname,
                    d.macAddress,
                    d.registered ? "Registered" : "Detected Only",
                    regDisplay,
                    d.authorizationStatus
            });
        }

        loadOverviewAndLogsAsync();
        loadAlertsAsync();
        loadDevicesAsync();
    }

    private void toggleAutoScan() {
        if (NetworkDeviceScanner.isAutoScanRunning()) {
            NetworkDeviceScanner.stopAutoScan();
            autoScanButton.setText("START AUTO-SCAN (30s)");
            autoScanButton.setBackground(new Color(40, 120, 85));
            netScanStatusLabel.setForeground(MUTED);
            netScanStatusLabel.setText("Automatic background scanning stopped.");
        } else {
            String target = targetSubnetField.getText().trim();
            int interval = AppConfig.getAutoScanIntervalSeconds();
            NetworkDeviceScanner.startAutoScan(interval, target,
                    res -> SwingUtilities.invokeLater(() -> applyScanResultToUi(res)));
            autoScanButton.setText("STOP AUTO-SCAN");
            autoScanButton.setBackground(new Color(175, 45, 58));
            netScanStatusLabel.setForeground(CYAN);
            netScanStatusLabel.setText("Automatic background scanning active (every " + interval + "s).");
        }
    }

    private void registerSelectedDetectedDevice() {
        int selected = networkTable.getSelectedRow();
        if (selected == -1) {
            JOptionPane.showMessageDialog(this, "Select a detected IP row first.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }
        int modelRow = networkTable.convertRowIndexToModel(selected);
        String ip = String.valueOf(networkDetectedModel.getValueAt(modelRow, 0));
        String rawMac = String.valueOf(networkDetectedModel.getValueAt(modelRow, 2));
        String extractedMac = null;
        if (rawMac != null && rawMac.length() >= 17) {
            String candidate = rawMac.substring(0, 17);
            if (DeviceValidator.isValidMacAddress(candidate)) {
                extractedMac = candidate;
            }
        }
        openAddDeviceDialog(ip, extractedMac);
    }

    // =========================================================================
    // ALERT RESOLUTION ACTIONS
    // =========================================================================

    private void resolveSelectedAlert(JTable table) {
        if (!isAdmin) return;
        int selected = table.getSelectedRow();
        if (selected == -1) {
            JOptionPane.showMessageDialog(this, "Select an alert to resolve.", "No Selection", JOptionPane.WARNING_MESSAGE);
            return;
        }

        int row = table.convertRowIndexToModel(selected);
        int alertId = Integer.parseInt(String.valueOf(alertModel.getValueAt(row, 0)));
        String deviceIp = String.valueOf(alertModel.getValueAt(row, 1));

        new SwingWorker<AccessControlService.GlobalSecurityState, Void>() {
            @Override
            protected AccessControlService.GlobalSecurityState doInBackground() throws Exception {
                SecurityAlertManager.resolveAlert(alertId, currentAdmin);
                NetworkDeviceScanner.clearAlertCacheForIp(deviceIp);
                return AccessControlService.evaluateAndSyncEsp32State("Resolved alert #" + alertId);
            }

            @Override
            protected void done() {
                loadAlertsAsync();
                loadOverviewAndLogsAsync();
            }
        }.execute();
    }

    private void resolveAllOpenAlerts() {
        if (!isAdmin) return;
        int confirm = JOptionPane.showConfirmDialog(
                this,
                "Mark all open security alerts as Resolved?\n(ESP32 will switch to SAFE only if no UNAUTHORIZED devices remain.)",
                "Resolve All Alerts",
                JOptionPane.YES_NO_OPTION
        );
        if (confirm != JOptionPane.YES_OPTION) return;

        new SwingWorker<Object[], Void>() {
            @Override
            protected Object[] doInBackground() throws Exception {
                int count = SecurityAlertManager.resolveAllUnresolved(currentAdmin);
                NetworkDeviceScanner.clearAlertCache();
                AccessControlService.GlobalSecurityState gs =
                        AccessControlService.evaluateAndSyncEsp32State("Resolved all open alerts");
                return new Object[]{count, gs};
            }

            @Override
            protected void done() {
                try {
                    Object[] res = get();
                    int count = (Integer) res[0];
                    AccessControlService.GlobalSecurityState gs = (AccessControlService.GlobalSecurityState) res[1];
                    String msg = "Resolved " + count + " open alert(s).\nGlobal Security State: " + gs.summary;
                    JOptionPane.showMessageDialog(Dashboard.this, msg);
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(Dashboard.this, "Failed to resolve alerts: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
                }
                loadAlertsAsync();
                loadOverviewAndLogsAsync();
            }
        }.execute();
    }

    // =========================================================================
    // ESP32 & LOGS ACTIONS
    // =========================================================================

    private void sendEsp32CommandAsync(String command, String description) {
        new SwingWorker<Object[], Void>() {
            private String targetIp;

            @Override
            protected Object[] doInBackground() {
                if ("SAFE".equalsIgnoreCase(command)) {
                    AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
                    if (!gs.safe) {
                        return new Object[]{"BLOCKED_BY_GLOBAL_STATE", gs.summary};
                    }
                }
                targetIp = WifinexusTcpServer.getConnectedEsp32Ip();
                boolean sent = WifinexusTcpServer.sendCommandToESP32(command);
                if (sent && ("SAFE".equalsIgnoreCase(command) || "ALERT".equalsIgnoreCase(command))) {
                    SecurityAlertLogger.logAction(
                            targetIp != null ? targetIp : "ESP32",
                            command.toUpperCase(),
                            description,
                            currentAdmin
                    );
                }
                return new Object[]{sent ? "SENT" : "DISCONNECTED", null};
            }

            @Override
            protected void done() {
                try {
                    Object[] res = get();
                    String outcome = String.valueOf(res[0]);
                    if ("BLOCKED_BY_GLOBAL_STATE".equals(outcome)) {
                        JOptionPane.showMessageDialog(
                                Dashboard.this,
                                "Cannot send SAFE while active threats remain:\n" + res[1]
                                        + "\n\nAuthorize/remove unauthorized devices and resolve open security alerts first.",
                                "Global Security State Active",
                                JOptionPane.WARNING_MESSAGE
                        );
                    } else if ("SENT".equals(outcome)) {
                        loadAlertsAsync();
                        loadOverviewAndLogsAsync();
                    } else {
                        JOptionPane.showMessageDialog(
                                Dashboard.this,
                                "ESP32 is not currently connected to TCP port " + WifinexusTcpServer.getPort() + ".\n"
                                        + "Verify the ESP32 is powered on, connected to the mobile hotspot, and registered as Authorized in MySQL.",
                                "ESP32 Disconnected",
                                JOptionPane.WARNING_MESSAGE
                        );
                    }
                    refreshTcpAndEsp32Indicators();
                } catch (Exception ignored) {
                }
            }
        }.execute();
    }

    private void refreshTcpAndEsp32Indicators() {
        boolean running = WifinexusTcpServer.isRunning();
        boolean connected = WifinexusTcpServer.isEsp32Connected();
        String espIp = WifinexusTcpServer.getConnectedEsp32Ip();
        String hb = WifinexusTcpServer.getLastHeartbeatTime();
        String lastCmd = WifinexusTcpServer.getLastCommandSent();

        esp32HeaderBadge.setText(connected ? "● ESP32: CONNECTED (" + espIp + ")" : "● ESP32: DISCONNECTED");
        esp32HeaderBadge.setForeground(connected ? GREEN : AMBER);

        footerEsp32Label.setText(
                "TCP Server: " + (running ? "RUNNING (Port " + WifinexusTcpServer.getPort() + ")" : "STOPPED")
                        + "  |  ESP32: " + (connected ? "ONLINE (" + espIp + ")" : "OFFLINE")
                        + "  |  Last Heartbeat: " + hb
        );

        if (srvStateLabel != null) {
            srvStateLabel.setText(running ? "RUNNING" : "STOPPED");
            srvStateLabel.setForeground(running ? GREEN : RED);
            srvPortLabel.setText(String.valueOf(WifinexusTcpServer.getPort()));
            srvEsp32Label.setText(connected ? "ONLINE (" + espIp + ")" : "DISCONNECTED");
            srvEsp32Label.setForeground(connected ? GREEN : AMBER);
            srvHeartbeatLabel.setText(hb);
            startServerButton.setEnabled(!running);
            stopServerButton.setEnabled(running);
        }

        if (espConnStateValue != null) {
            espConnStateValue.setText(connected ? "CONNECTED" : "DISCONNECTED");
            espConnStateValue.setForeground(connected ? GREEN : AMBER);
            espIpValue.setText(connected && espIp != null ? espIp : "None");
            espHeartbeatValue.setText(hb);
            espLastCmdValue.setText(lastCmd);

            StringBuilder sb = new StringBuilder();
            for (String line : WifinexusTcpServer.getEsp32EventLog()) {
                sb.append(line).append('\n');
            }
            espConsoleArea.setText(sb.toString());
            espConsoleArea.setCaretPosition(espConsoleArea.getDocument().getLength());
        }
    }

    private void refreshApplicationLogsView() {
        if (appLogsArea == null) return;
        String filter = logLevelFilter != null ? String.valueOf(logLevelFilter.getSelectedItem()) : "ALL";
        StringBuilder sb = new StringBuilder();
        for (AppLogger.LogEntry entry : AppLogger.getEntries()) {
            if ("ALL".equalsIgnoreCase(filter) || entry.level.equalsIgnoreCase(filter)) {
                sb.append(entry.formatted()).append('\n');
            }
        }
        appLogsArea.setText(sb.toString());
        appLogsArea.setCaretPosition(appLogsArea.getDocument().getLength());
    }

    private void exportLogsToFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File("wifinexus-application.log"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                Files.writeString(chooser.getSelectedFile().toPath(), appLogsArea.getText(), StandardCharsets.UTF_8);
                JOptionPane.showMessageDialog(this, "Logs exported to:\n" + chooser.getSelectedFile().getAbsolutePath());
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Export failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    // =========================================================================
    // UI COMPONENT HELPERS
    // =========================================================================

    private DefaultTableModel createReadOnlyModel(String[] columns) {
        return new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
    }

    private JPanel createCard(String title, JLabel value, Color color) {
        JPanel panel = new JPanel(new GridLayout(2, 1, 4, 8));
        panel.setBackground(PANEL);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 4, 0, 0, color),
                BorderFactory.createEmptyBorder(16, 18, 16, 14)
        ));

        JLabel heading = new JLabel(title);
        heading.setForeground(MUTED);
        heading.setFont(new Font("SansSerif", Font.BOLD, 11));
        value.setForeground(color);

        panel.add(heading);
        panel.add(value);
        return panel;
    }

    private JPanel createCompactCard(String title, JLabel value, Color color) {
        JPanel panel = new JPanel(new GridLayout(2, 1, 4, 4));
        panel.setBackground(PANEL);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 3, 0, 0, color),
                BorderFactory.createEmptyBorder(10, 14, 10, 12)
        ));

        JLabel heading = new JLabel(title);
        heading.setForeground(MUTED);
        heading.setFont(new Font("SansSerif", Font.BOLD, 10));
        value.setForeground(color);

        panel.add(heading);
        panel.add(value);
        return panel;
    }

    private JLabel createValueLabel(String value) {
        JLabel label = new JLabel(value);
        label.setFont(new Font("SansSerif", Font.BOLD, 26));
        return label;
    }

    private JLabel createSmallValueLabel(String value) {
        JLabel label = new JLabel(value);
        label.setFont(new Font("SansSerif", Font.BOLD, 14));
        return label;
    }

    private JPanel createTablePanel(String title) {
        JPanel panel = new JPanel(new BorderLayout(10, 12));
        panel.setBackground(PANEL);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                BorderFactory.createEmptyBorder(14, 14, 14, 14)
        ));

        JLabel heading = new JLabel(title);
        heading.setForeground(CYAN);
        heading.setFont(new Font("SansSerif", Font.BOLD, 14));
        panel.add(heading, BorderLayout.NORTH);
        return panel;
    }

    private JButton createStyledButton(String text, Color bg, Color fg) {
        JButton button = new JButton(text);
        button.setBackground(bg);
        button.setForeground(fg);
        button.setFont(new Font("SansSerif", Font.BOLD, 12));
        button.setFocusPainted(false);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(8, 14, 8, 14));
        return button;
    }

    private void styleInputField(JTextField field) {
        field.setBackground(new Color(14, 21, 35));
        field.setForeground(WHITE);
        field.setCaretColor(CYAN);
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR, 1),
                BorderFactory.createEmptyBorder(4, 8, 4, 8)
        ));
    }

    private JScrollPane createStyledScrollPane(Component view) {
        JScrollPane sp = new JScrollPane(view);
        sp.getViewport().setBackground(PANEL);
        sp.setBorder(BorderFactory.createLineBorder(BORDER_COLOR, 1));
        return sp;
    }

    private void styleTable(JTable table, int primaryBadgeCol, int secondaryBadgeCol) {
        table.setBackground(PANEL);
        table.setForeground(WHITE);
        table.setGridColor(new Color(44, 58, 84));
        table.setRowHeight(30);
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
            public Component getTableCellRendererComponent(
                    JTable tbl, Object value, boolean isSelected,
                    boolean hasFocus, int row, int column) {

                Component c = super.getTableCellRendererComponent(
                        tbl, value, isSelected, hasFocus, row, column);

                if (!isSelected) {
                    c.setBackground(row % 2 == 0 ? PANEL : new Color(28, 39, 61));
                    c.setForeground(WHITE);

                    if (column == primaryBadgeCol || column == secondaryBadgeCol) {
                        String text = value == null ? "" : value.toString().trim().toUpperCase();
                        if (text.contains("UNAUTHORIZED") || text.contains("DENIED")
                                || text.contains("ENFORCEMENT FAILED") || text.equals("ENFORCED_BLOCK")
                                || text.equals("ENFORCEMENT_FAILED") || text.contains("BLOCKED")
                                || text.equals("ALERT") || text.equals("UNRESOLVED") || text.equals("UNAVAILABLE")) {
                            c.setBackground(new Color(105, 32, 42));
                            c.setForeground(new Color(255, 190, 195));
                        } else if (text.equals("AUTHORIZED") || text.contains("ENFORCEMENT SUCCESSFUL (PERMITTED)")
                                || text.equals("ENFORCED_ALLOW") || text.equals("ONLINE") || text.equals("SAFE")
                                || text.equals("RESOLVED") || text.equals("OK")) {
                            c.setBackground(new Color(22, 85, 62));
                            c.setForeground(new Color(165, 255, 205));
                        } else if (text.contains("MONITORING ONLY") || text.equals("MONITORING_ONLY")
                                || text.equals("UNREGISTERED") || text.equals("UNVERIFIED") || text.equals("OFFLINE")) {
                            c.setBackground(new Color(88, 64, 20));
                            c.setForeground(AMBER);
                        } else if (text.contains("PENDING") || text.contains("GATEWAY")
                                || text.contains("LOCAL") || text.contains("ATTEMPT")) {
                            c.setForeground(CYAN);
                        }
                    }
                }
                return c;
            }
        });
    }

    public static void main(String[] args) {
        Main.applyDarkThemeDefaults();
        SwingUtilities.invokeLater(() -> new AdminLogin().setVisible(true));
    }
}
