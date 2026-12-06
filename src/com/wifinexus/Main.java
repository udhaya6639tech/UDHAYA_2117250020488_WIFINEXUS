package com.wifinexus;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.network.NetworkDeviceScanner;
import com.wifinexus.network.WifinexusTcpServer;
import com.wifinexus.network.WifinexusWebApiServer;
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
        AppConfig.load();
        AppLogger.info("MAIN", "Starting WIFINEXUS Corporate Wi-Fi Security System...");
        AppLogger.info("MAIN", "Configuration source: " + AppConfig.getConfigSourceDescription());

        applyDarkThemeDefaults();

        // Register clean shutdown hook for TCP server, Web API, and scanner threads
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            AppLogger.info("MAIN", "Shutdown signal received. Stopping WIFINEXUS services...");
            NetworkDeviceScanner.stopAutoScan();
            WifinexusWebApiServer.stopServer();
            WifinexusTcpServer.stopServer();
        }, "WIFINEXUS-SHUTDOWN"));

        // Verify MySQL schema non-destructively in background before launching servers
        Thread bootstrapThread = new Thread(() -> {
            DatabaseConnection.ensureSchemaReady();
            AccessControlService.reloadController();
            WifinexusTcpServer.startServer();
            WifinexusWebApiServer.startServer();
        }, "WIFINEXUS-BOOTSTRAP");
        bootstrapThread.setDaemon(true);
        bootstrapThread.start();

        SwingUtilities.invokeLater(() -> {
            AdminLogin login = new AdminLogin();
            login.setVisible(true);
        });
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
