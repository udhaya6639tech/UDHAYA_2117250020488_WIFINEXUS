
package com.wifinexus.ui;

import javax.swing.*;
import java.awt.*;

public class DashboardFrame extends JFrame {

    private final Color background = new Color(15, 23, 42);
    private final Color sidebar = new Color(20, 30, 50);
    private final Color cardColor = new Color(30, 41, 59);
    private final Color accent = new Color(34, 211, 238);

    private final CardLayout cardLayout = new CardLayout();
    private final JPanel content = new JPanel(cardLayout);

    public DashboardFrame() {

        setTitle("WIFINEXUS - Corporate Wi-Fi Security");
        setSize(1200, 750);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null);

        JPanel root = new JPanel(new BorderLayout());
        root.setBackground(background);

        root.add(createSidebar(), BorderLayout.WEST);

        content.setBackground(background);
        content.add(createDashboard(), "Dashboard");
        content.add(new EmployeePanel(), "Employees");
        content.add(new DevicePanel(), "Devices");
        content.add(createPage("Security Monitoring",
                "View network security and suspicious activity."), "Security");
        content.add(createPage("Alert Management",
                "View and manage detected security alerts."), "Alerts");
        content.add(createPage("Reports",
                "View system monitoring reports."), "Reports");

        root.add(content, BorderLayout.CENTER);

        setContentPane(root);
        setVisible(true);
    }

    private JPanel createSidebar() {

        JPanel panel = new JPanel();
        panel.setPreferredSize(new Dimension(230, 0));
        panel.setBackground(sidebar);
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));

        JLabel logo = new JLabel("  WIFINEXUS");
        logo.setFont(new Font("Arial", Font.BOLD, 23));
        logo.setForeground(accent);
        logo.setBorder(BorderFactory.createEmptyBorder(30, 10, 35, 10));

        panel.add(logo);

        addMenu(panel, "Dashboard", "Dashboard");
        addMenu(panel, "Employees", "Employees");
        addMenu(panel, "Device Monitoring", "Devices");
        addMenu(panel, "Security Monitoring", "Security");
        addMenu(panel, "Alerts", "Alerts");
        addMenu(panel, "Reports", "Reports");

        panel.add(Box.createVerticalGlue());

        JLabel footer = new JLabel("  WIFINEXUS v1.0");
        footer.setForeground(Color.GRAY);
        footer.setBorder(BorderFactory.createEmptyBorder(15, 10, 20, 10));
        panel.add(footer);

        return panel;
    }

    private void addMenu(JPanel panel, String label, String page) {

        JButton button = new JButton(label);
        button.setMaximumSize(new Dimension(220, 48));
        button.setAlignmentX(Component.CENTER_ALIGNMENT);
        button.setHorizontalAlignment(SwingConstants.LEFT);
        button.setFont(new Font("Arial", Font.PLAIN, 14));
        button.setForeground(Color.WHITE);
        button.setBackground(sidebar);
        button.setFocusPainted(false);
        button.setBorder(BorderFactory.createEmptyBorder(10, 20, 10, 10));

        button.addActionListener(e -> cardLayout.show(content, page));

        panel.add(button);
    }

    private JPanel createDashboard() {

        JPanel page = new JPanel(new BorderLayout(20, 20));
        page.setBackground(background);
        page.setBorder(BorderFactory.createEmptyBorder(30, 30, 30, 30));

        JLabel heading = new JLabel("Security Dashboard");
        heading.setFont(new Font("Arial", Font.BOLD, 30));
        heading.setForeground(Color.WHITE);

        JLabel subtitle = new JLabel(
                "Corporate Wi-Fi monitoring and security overview");
        subtitle.setForeground(Color.LIGHT_GRAY);

        JPanel header = new JPanel(new GridLayout(2, 1, 5, 5));
        header.setBackground(background);
        header.add(heading);
        header.add(subtitle);

        JPanel statistics = new JPanel(new GridLayout(2, 2, 18, 18));
        statistics.setBackground(background);

        statistics.add(createStatCard("EMPLOYEES", "0", "Registered employees"));
        statistics.add(createStatCard("MONITORED DEVICES", "0", "Verified device records"));
        statistics.add(createStatCard("SECURITY STATUS", "WAITING", "Awaiting live monitoring"));
        statistics.add(createStatCard("ACTIVE ALERTS", "0", "Recorded security alerts"));

        JPanel connection = new JPanel(new BorderLayout());
        connection.setBackground(cardColor);
        connection.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));

        JLabel connectionTitle = new JLabel("ESP32 CONNECTION");
        connectionTitle.setFont(new Font("Arial", Font.BOLD, 18));
        connectionTitle.setForeground(Color.WHITE);

        JLabel connectionStatus = new JLabel(
                "DISCONNECTED - Hardware connection not started");
        connectionStatus.setForeground(Color.ORANGE);

        connection.add(connectionTitle, BorderLayout.NORTH);
        connection.add(connectionStatus, BorderLayout.CENTER);

        page.add(header, BorderLayout.NORTH);
        page.add(statistics, BorderLayout.CENTER);
        page.add(connection, BorderLayout.SOUTH);

        return page;
    }

    private JPanel createStatCard(String title, String value, String description) {

        JPanel card = new JPanel(new GridLayout(3, 1, 5, 5));
        card.setBackground(cardColor);
        card.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));

        JLabel titleLabel = new JLabel(title);
        titleLabel.setForeground(accent);
        titleLabel.setFont(new Font("Arial", Font.BOLD, 14));

        JLabel valueLabel = new JLabel(value);
        valueLabel.setForeground(Color.WHITE);
        valueLabel.setFont(new Font("Arial", Font.BOLD, 28));

        JLabel descriptionLabel = new JLabel(description);
        descriptionLabel.setForeground(Color.LIGHT_GRAY);

        card.add(titleLabel);
        card.add(valueLabel);
        card.add(descriptionLabel);

        return card;
    }

    private JPanel createPage(String title, String description) {

        JPanel page = new JPanel(new BorderLayout(15, 15));
        page.setBackground(background);
        page.setBorder(BorderFactory.createEmptyBorder(35, 35, 35, 35));

        JLabel heading = new JLabel(title);
        heading.setFont(new Font("Arial", Font.BOLD, 30));
        heading.setForeground(Color.WHITE);

        JLabel info = new JLabel(description);
        info.setFont(new Font("Arial", Font.PLAIN, 16));
        info.setForeground(Color.LIGHT_GRAY);

        page.add(heading, BorderLayout.NORTH);
        page.add(info, BorderLayout.CENTER);

        return page;
    }
}
