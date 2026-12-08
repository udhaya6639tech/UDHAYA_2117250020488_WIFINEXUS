package com.wifinexus;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.AdminManager;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.hotspot.LiveConnectedDeviceManager;
import com.wifinexus.intelligence.NetworkSecurityMonitor;
import com.wifinexus.network.NetworkDeviceScanner;
import com.wifinexus.network.WifinexusBridgeAgent;
import com.wifinexus.network.WifinexusTcpServer;
import com.wifinexus.network.WifinexusWebApiServer;
import com.wifinexus.soc.SocDashboardServer;
import com.wifinexus.ui.AdminLogin;

import javax.swing.ImageIcon;
import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.awt.Color;
import java.awt.Font;
import java.net.URL;

public class Main {

    public static void main(String[] args) {
        boolean headlessMode = false;
        boolean bridgeMode = false;
        if (args != null) {
            for (String arg : args) {
                if ("--headless".equalsIgnoreCase(arg) || "--api-only".equalsIgnoreCase(arg)) {
                    headlessMode = true;
                } else if ("--bridge".equalsIgnoreCase(arg)) {
                    bridgeMode = true;
                }
            }
        }

        AppConfig.load();
        String modeLabel = bridgeMode
                ? " (Laptop Bridge Agent Mode)..."
                : (headlessMode ? " (Headless Cloud/API Backend Mode)..." : "...");
        AppLogger.info("MAIN", "Starting WIFINEXUS Corporate Wi-Fi Security System" + modeLabel);
        AppLogger.info("MAIN", "Configuration source: " + AppConfig.getConfigSourceDescription());

        // Register clean shutdown hook for TCP server, Web API, SOC Dashboard, bridge agent, scanner, and JDBC pool
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            AppLogger.info("MAIN", "Shutdown signal received. Stopping WIFINEXUS services...");
            LiveConnectedDeviceManager.stop();
            NetworkSecurityMonitor.stop();
            WifinexusBridgeAgent.stopAgent();
            NetworkDeviceScanner.stopAutoScan();
            SocDashboardServer.stopServer();
            WifinexusWebApiServer.stopServer();
            WifinexusTcpServer.stopServer();
            DatabaseConnection.clearPool();
        }, "WIFINEXUS-SHUTDOWN"));

        if (bridgeMode) {
            String cloudUrl = AppConfig.getBridgeCloudUrl();
            String bridgeToken = AppConfig.getBridgeToken();
            if (cloudUrl.isBlank() || bridgeToken.isBlank()) {
                AppLogger.error("BRIDGE", "WIFINEXUS_CLOUD_URL and WIFINEXUS_BRIDGE_TOKEN must be set to start --bridge mode.");
                System.exit(1);
                return;
            }
            WifinexusBridgeAgent.startAgent(cloudUrl, bridgeToken, true);
            AppLogger.info("MAIN", "Laptop Bridge Agent running (TCP port " + AppConfig.getTcpPort()
                    + " + Nmap -> " + cloudUrl + "). Press Ctrl+C to stop.");
            try {
                Thread.sleep(Long.MAX_VALUE);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            return;
        }

        if (headlessMode) {
            // Bind HTTP REST API & Enterprise SOC SSR Dashboard immediately
            WifinexusWebApiServer.startServer();
            SocDashboardServer.startServer();
            if (!AppConfig.isCloudMode()) {
                WifinexusTcpServer.startServer();
            }
            Thread backendInit = new Thread(() -> {
                DatabaseConnection.waitForDatabaseReady(30, 2000L);
                DatabaseConnection.ensureSchemaReady();
                bootstrapInitialAdminIfConfigured();
                AccessControlService.reloadController();
                if (AppConfig.isCloudMode()) {
                    LiveConnectedDeviceManager.getDiscoveryService().setCustomDataSource(
                            new com.wifinexus.hotspot.HotspotDeviceDiscoveryService.CloudBridgeHotspotDataSource());
                }
                NetworkSecurityMonitor.start();
                LiveConnectedDeviceManager.start();
                if (!AppConfig.isCloudMode() && AppConfig.isAutoScanEnabled()) {
                    NetworkDeviceScanner.startAutoScan(AppConfig.getAutoScanIntervalSeconds(), "auto", null);
                }
            }, "WIFINEXUS-BACKEND-INIT");
            backendInit.setDaemon(true);
            backendInit.start();
            AppLogger.info("MAIN", "Headless backend services started (localDocker=" + AppConfig.isLocalDockerMode()
                    + ", cloudMode=" + AppConfig.isCloudMode()
                    + ", port=" + AppConfig.getWebApiPort() + "). Press Ctrl+C to stop.");
            try {
                Thread.sleep(Long.MAX_VALUE);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            return;
        }

        applyDarkThemeDefaults();

        // Verify MySQL schema non-destructively in background before launching servers
        Thread bootstrapThread = new Thread(() -> {
            DatabaseConnection.ensureSchemaReady();
            AccessControlService.reloadController();
            WifinexusTcpServer.startServer();
            WifinexusWebApiServer.startServer();
            SocDashboardServer.startServer();
            NetworkSecurityMonitor.start();
            LiveConnectedDeviceManager.start();
            if (AppConfig.isAutoScanEnabled()) {
                NetworkDeviceScanner.startAutoScan(AppConfig.getAutoScanIntervalSeconds(), "auto", null);
            }
            // Optionally bridge to cloud backend if configured in local config.properties / env
            if (!AppConfig.getBridgeCloudUrl().isBlank() && !AppConfig.getBridgeToken().isBlank()) {
                WifinexusBridgeAgent.startAgent(AppConfig.getBridgeCloudUrl(), AppConfig.getBridgeToken(), false);
            }
        }, "WIFINEXUS-BOOTSTRAP");
        bootstrapThread.setDaemon(true);
        bootstrapThread.start();

        SwingUtilities.invokeLater(() -> {
            AdminLogin login = new AdminLogin();
            login.setVisible(true);
        });
    }

    private static void bootstrapInitialAdminIfConfigured() {
        String user = AppConfig.getBootstrapAdminUser();
        String pass = AppConfig.getBootstrapAdminPassword();
        if (user.isBlank() || pass.isBlank()) {
            return;
        }
        if (!AdminManager.hasAnyAdmin()) {
            boolean created = AdminManager.registerAdmin(user, pass);
            if (created) {
                AppLogger.security("AUTH", "Bootstrapped initial administrator from environment: " + user);
            }
        }
    }

    public static void applyDarkThemeDefaults() {
        try {
            UIManager.setLookAndFeel(UIManager.getCrossPlatformLookAndFeelClassName());
        } catch (Exception ignored) {
            // Keep default L&F
        }

        Color bg = new Color(19, 27, 43);
        Color panel = new Color(27, 38, 57);
        Color text = new Color(235, 242, 250);
        Color accent = new Color(0, 175, 200);

        UIManager.put("OptionPane.background", bg);
        UIManager.put("Panel.background", bg);
        UIManager.put("OptionPane.messageForeground", text);
        UIManager.put("Label.foreground", text);
        UIManager.put("Button.background", panel);
        UIManager.put("Button.foreground", text);
        UIManager.put("Button.select", accent);
        UIManager.put("TextField.background", new Color(15, 23, 38));
        UIManager.put("TextField.foreground", text);
        UIManager.put("TextField.caretForeground", Color.CYAN);
        UIManager.put("PasswordField.background", new Color(15, 23, 38));
        UIManager.put("PasswordField.foreground", text);
        UIManager.put("PasswordField.caretForeground", Color.CYAN);
        UIManager.put("ComboBox.background", new Color(15, 23, 38));
        UIManager.put("ComboBox.foreground", text);
        UIManager.put("ComboBox.selectionBackground", accent);
        UIManager.put("ComboBox.selectionForeground", Color.WHITE);
        UIManager.put("ScrollPane.background", panel);
        UIManager.put("Viewport.background", panel);
        UIManager.put("OptionPane.messageFont", new Font("SansSerif", Font.PLAIN, 13));
    }

    public static void applyWindowIcon(JFrame frame) {
        if (frame == null) {
            return;
        }
        try {
            URL iconUrl = Main.class.getResource("/icons/wifinexus.png");
            if (iconUrl != null) {
                frame.setIconImage(new ImageIcon(iconUrl).getImage());
            }
        } catch (Exception ignored) {
            // Optional icon resource
        }
    }
}
