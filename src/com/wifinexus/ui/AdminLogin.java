package com.wifinexus.ui;

import com.wifinexus.Main;
import com.wifinexus.database.AdminManager;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.network.NetworkDeviceScanner;
import com.wifinexus.network.WifinexusTcpServer;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.Arrays;

public class AdminLogin extends JFrame {

    private static final Color BG = new Color(13, 18, 30);
    private static final Color CARD = new Color(22, 31, 48);
    private static final Color FIELD_BG = new Color(15, 23, 38);
    private static final Color CYAN = new Color(0, 210, 230);
    private static final Color TEXT = new Color(235, 242, 250);
    private static final Color MUTED = new Color(150, 165, 185);
    private static final Color GREEN = new Color(46, 204, 113);
    private static final Color RED = new Color(235, 87, 87);

    private final JTextField usernameField;
    private final JPasswordField passwordField;
    private final JButton loginButton;
    private final JButton registerButton;
    private final JLabel statusLabel;
    private boolean authenticatedAndOpeningDashboard = false;

    public AdminLogin() {
        setTitle("WIFINEXUS | Administrator Authentication");
        Main.applyWindowIcon(this);
        setSize(470, 400);
        setResizable(false);
        setLocationRelativeTo(null);
        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);

        JPanel root = new JPanel(new BorderLayout(15, 15));
        root.setBackground(BG);
        root.setBorder(BorderFactory.createEmptyBorder(24, 28, 22, 28));

        // Header
        JPanel header = new JPanel();
        header.setBackground(BG);
        header.setLayout(new BoxLayout(header, BoxLayout.Y_AXIS));

        JLabel brand = new JLabel("WIFINEXUS");
        brand.setFont(new Font("SansSerif", Font.BOLD, 28));
        brand.setForeground(CYAN);
        brand.setAlignmentX(CENTER_ALIGNMENT);

        JLabel subtitle = new JLabel("AI-Powered Corporate Wi-Fi Security Operations");
        subtitle.setFont(new Font("SansSerif", Font.PLAIN, 12));
        subtitle.setForeground(MUTED);
        subtitle.setAlignmentX(CENTER_ALIGNMENT);

        header.add(brand);
        header.add(Box.createVerticalStrut(4));
        header.add(subtitle);
        root.add(header, BorderLayout.NORTH);

        // Card form
        JPanel card = new JPanel(new BorderLayout(12, 12));
        card.setBackground(CARD);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(42, 60, 88), 1),
                BorderFactory.createEmptyBorder(20, 22, 20, 22)
        ));

        JPanel fields = new JPanel(new GridLayout(4, 1, 6, 6));
        fields.setBackground(CARD);

        JLabel userLabel = new JLabel("ADMINISTRATOR USERNAME");
        userLabel.setFont(new Font("SansSerif", Font.BOLD, 11));
        userLabel.setForeground(MUTED);

        usernameField = new JTextField();
        styleField(usernameField);

        JLabel passLabel = new JLabel("PASSWORD");
        passLabel.setFont(new Font("SansSerif", Font.BOLD, 11));
        passLabel.setForeground(MUTED);

        passwordField = new JPasswordField();
        styleField(passwordField);

        fields.add(userLabel);
        fields.add(usernameField);
        fields.add(passLabel);
        fields.add(passwordField);

        statusLabel = new JLabel("Checking MySQL database connection...", SwingConstants.CENTER);
        statusLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));
        statusLabel.setForeground(MUTED);

        JPanel buttonRow = new JPanel(new GridLayout(1, 2, 10, 0));
        buttonRow.setBackground(CARD);

        loginButton = new JButton("SIGN IN");
        loginButton.setBackground(new Color(0, 155, 185));
        loginButton.setForeground(Color.WHITE);
        loginButton.setFont(new Font("SansSerif", Font.BOLD, 13));
        loginButton.setFocusPainted(false);
        loginButton.setPreferredSize(new Dimension(0, 38));
        loginButton.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        registerButton = new JButton("INITIAL SETUP");
        registerButton.setBackground(new Color(38, 52, 76));
        registerButton.setForeground(TEXT);
        registerButton.setFont(new Font("SansSerif", Font.BOLD, 12));
        registerButton.setFocusPainted(false);
        registerButton.setPreferredSize(new Dimension(0, 38));
        registerButton.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        buttonRow.add(loginButton);
        buttonRow.add(registerButton);

        card.add(fields, BorderLayout.CENTER);
        card.add(buttonRow, BorderLayout.SOUTH);

        root.add(card, BorderLayout.CENTER);
        root.add(statusLabel, BorderLayout.SOUTH);

        setContentPane(root);

        loginButton.addActionListener(e -> authenticate());
        registerButton.addActionListener(e -> openInitialSetup());
        getRootPane().setDefaultButton(loginButton);

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosed(WindowEvent e) {
                if (!authenticatedAndOpeningDashboard) {
                    NetworkDeviceScanner.stopAutoScan();
                    WifinexusTcpServer.stopServer();
                    System.exit(0);
                }
            }
        });

        checkInitialStatusAsync();
    }

    private void styleField(JTextField field) {
        field.setBackground(FIELD_BG);
        field.setForeground(TEXT);
        field.setCaretColor(CYAN);
        field.setFont(new Font("SansSerif", Font.PLAIN, 14));
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(55, 76, 108), 1),
                BorderFactory.createEmptyBorder(6, 10, 6, 10)
        ));
    }

    private void checkInitialStatusAsync() {
        new SwingWorker<String[], Void>() {
            @Override
            protected String[] doInBackground() {
                DatabaseConnection.DatabaseHealth health = DatabaseConnection.testConnection();
                if (!health.connected) {
                    return new String[]{"ERROR", "MySQL offline: " + health.errorMessage};
                }
                DatabaseConnection.ensureSchemaReady();
                boolean hasAdmin = AdminManager.hasAnyAdmin();
                if (!hasAdmin) {
                    return new String[]{"NO_ADMIN", "No admin found. Click INITIAL SETUP to create one."};
                }
                return new String[]{"OK", "MySQL connected (" + health.latencyMs + " ms) | TCP Port " + WifinexusTcpServer.getPort()};
            }

            @Override
            protected void done() {
                try {
                    String[] res = get();
                    switch (res[0]) {
                        case "OK" -> {
                            statusLabel.setForeground(GREEN);
                            statusLabel.setText(res[1]);
                        }
                        case "NO_ADMIN" -> {
                            statusLabel.setForeground(CYAN);
                            statusLabel.setText(res[1]);
                        }
                        default -> {
                            statusLabel.setForeground(RED);
                            statusLabel.setText(res[1]);
                        }
                    }
                } catch (Exception e) {
                    statusLabel.setForeground(RED);
                    statusLabel.setText("Startup check failed: " + e.getMessage());
                }
            }
        }.execute();
    }

    private void openInitialSetup() {
        new SwingWorker<Boolean, Void>() {
            @Override
            protected Boolean doInBackground() {
                return AdminManager.hasAnyAdmin();
            }

            @Override
            protected void done() {
                try {
                    boolean hasAdmin = get();
                    if (hasAdmin) {
                        JOptionPane.showMessageDialog(
                                AdminLogin.this,
                                "An administrator account already exists.\n"
                                        + "Sign in first, then use the 'ADMIN & STAFF' section inside the dashboard\n"
                                        + "to register additional administrator accounts.",
                                "Initial Setup Complete",
                                JOptionPane.INFORMATION_MESSAGE
                        );
                    } else {
                        if (AdminSetup.showSetupDialog(AdminLogin.this, false)) {
                            checkInitialStatusAsync();
                        }
                    }
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(
                            AdminLogin.this,
                            "Unable to verify admin status: " + ex.getMessage(),
                            "Database Error",
                            JOptionPane.ERROR_MESSAGE
                    );
                }
            }
        }.execute();
    }

    private void authenticate() {
        String username = usernameField.getText().trim();
        char[] enteredPassword = passwordField.getPassword();

        if (username.isEmpty() || enteredPassword.length == 0) {
            Arrays.fill(enteredPassword, '\0');
            statusLabel.setForeground(RED);
            statusLabel.setText("Enter both username and password.");
            return;
        }

        loginButton.setEnabled(false);
        statusLabel.setForeground(CYAN);
        statusLabel.setText("Verifying credentials...");

        String passwordStr = new String(enteredPassword);
        Arrays.fill(enteredPassword, '\0');

        new SwingWorker<Boolean, Void>() {
            private String dbError;

            @Override
            protected Boolean doInBackground() {
                DatabaseConnection.DatabaseHealth health = DatabaseConnection.testConnection();
                if (!health.connected) {
                    dbError = health.errorMessage;
                    return false;
                }
                return AdminManager.loginAdmin(username, passwordStr);
            }

            @Override
            protected void done() {
                loginButton.setEnabled(true);
                try {
                    if (dbError != null) {
                        statusLabel.setForeground(RED);
                        statusLabel.setText("Database connection failed.");
                        JOptionPane.showMessageDialog(
                                AdminLogin.this,
                                "Cannot connect to MySQL database:\n" + dbError
                                        + "\n\nCheck MySQL service and config.properties.",
                                "Database Connection Error",
                                JOptionPane.ERROR_MESSAGE
                        );
                        return;
                    }

                    boolean valid = get();
                    if (valid) {
                        authenticatedAndOpeningDashboard = true;
                        Dashboard dashboard = new Dashboard(true, username);
                        dashboard.setVisible(true);
                        dispose();
                    } else {
                        statusLabel.setForeground(RED);
                        statusLabel.setText("Invalid username or password.");
                        passwordField.setText("");
                        passwordField.requestFocusInWindow();
                    }
                } catch (Exception ex) {
                    statusLabel.setForeground(RED);
                    statusLabel.setText("Authentication error: " + ex.getMessage());
                }
            }
        }.execute();
    }

    public static void main(String[] args) {
        Main.applyDarkThemeDefaults();
        WifinexusTcpServer.startServer();
        SwingUtilities.invokeLater(() -> new AdminLogin().setVisible(true));
    }
}
