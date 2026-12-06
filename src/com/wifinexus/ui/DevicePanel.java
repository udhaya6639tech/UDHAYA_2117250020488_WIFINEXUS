
package com.wifinexus.ui;

import com.wifinexus.database.DeviceDAO;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import java.awt.*;
import java.sql.SQLException;
import java.util.List;
import java.util.regex.Pattern;

public class DevicePanel extends JPanel {

    private final DefaultTableModel model;
    private final JTable table;
    private final TableRowSorter<DefaultTableModel> sorter;
    private final DeviceDAO deviceDAO = new DeviceDAO();

    public DevicePanel() {

        setLayout(new BorderLayout(15, 15));
        setBackground(new Color(15, 23, 42));
        setBorder(BorderFactory.createEmptyBorder(25, 25, 25, 25));

        JLabel title = new JLabel("Device Monitoring");
        title.setFont(new Font("Arial", Font.BOLD, 28));
        title.setForeground(Color.WHITE);

        JLabel subtitle = new JLabel(
                "Monitor and manage registered network device records"
        );
        subtitle.setForeground(Color.LIGHT_GRAY);

        JPanel header = new JPanel(new GridLayout(2, 1, 5, 5));
        header.setBackground(getBackground());
        header.add(title);
        header.add(subtitle);

        String[] columns = {
                "Device ID", "Device Name", "IP Address",
                "Device Type", "Status"
        };

        model = new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        table = new JTable(model);
        table.setRowHeight(30);
        table.setBackground(new Color(30, 41, 59));
        table.setForeground(Color.WHITE);
        table.setSelectionBackground(new Color(8, 145, 178));
        table.setSelectionForeground(Color.WHITE);

        sorter = new TableRowSorter<>(model);
        table.setRowSorter(sorter);

        JScrollPane scrollPane = new JScrollPane(table);

        JPanel toolbar = new JPanel(
                new FlowLayout(FlowLayout.LEFT, 10, 10)
        );
        toolbar.setBackground(getBackground());

        JButton addButton = createButton("Add Device");
        JButton deleteButton = createButton("Delete Device");

        JTextField searchField = new JTextField(18);
        searchField.setToolTipText("Search devices");

        toolbar.add(addButton);
        toolbar.add(deleteButton);
        toolbar.add(searchField);

        addButton.addActionListener(e -> addDevice());
        deleteButton.addActionListener(e -> deleteDevice());

        searchField.getDocument().addDocumentListener(
                new DocumentListener() {

                    private void filter() {
                        String text = searchField.getText();

                        if (text.trim().isEmpty()) {
                            sorter.setRowFilter(null);
                        } else {
                            sorter.setRowFilter(
                                    RowFilter.regexFilter(
                                            "(?i)" + Pattern.quote(text)
                                    )
                            );
                        }
                    }

                    public void insertUpdate(DocumentEvent e) {
                        filter();
                    }

                    public void removeUpdate(DocumentEvent e) {
                        filter();
                    }

                    public void changedUpdate(DocumentEvent e) {
                        filter();
                    }
                }
        );

        add(header, BorderLayout.NORTH);
        add(scrollPane, BorderLayout.CENTER);
        add(toolbar, BorderLayout.SOUTH);

        loadDevices();
    }

    private JButton createButton(String text) {

        JButton button = new JButton(text);
        button.setBackground(new Color(8, 145, 178));
        button.setForeground(Color.WHITE);
        button.setFocusPainted(false);

        return button;
    }

    // Load registered devices from MySQL
    private void loadDevices() {

        try {
            model.setRowCount(0);

            List<String[]> devices = deviceDAO.getAllDevices();

            for (String[] device : devices) {
                model.addRow(device);
            }

        } catch (SQLException e) {
            showDatabaseError(e);
        }
    }

    // Add device to MySQL
    private void addDevice() {

        JTextField id = new JTextField();
        JTextField name = new JTextField();
        JTextField ip = new JTextField();

        JComboBox<String> type = new JComboBox<>(
                new String[]{"ESP32", "Laptop", "Mobile", "Other"}
        );

        JComboBox<String> status = new JComboBox<>(
                new String[]{"Authorized", "Unauthorized"}
        );

        Object[] fields = {
                "Device ID:", id,
                "Device Name:", name,
                "IP Address:", ip,
                "Device Type:", type,
                "Status:", status
        };

        int result = JOptionPane.showConfirmDialog(
                this, fields, "Register Device",
                JOptionPane.OK_CANCEL_OPTION
        );

        if (result == JOptionPane.OK_OPTION) {

            String deviceId = id.getText().trim();
            String deviceName = name.getText().trim();
            String ipAddress = ip.getText().trim();
            String deviceType = type.getSelectedItem().toString();
            String deviceStatus = status.getSelectedItem().toString();

            if (deviceId.isEmpty() || deviceName.isEmpty()
                    || ipAddress.isEmpty()) {

                JOptionPane.showMessageDialog(
                        this, "Please fill in all device details."
                );
                return;
            }

            if (!ipAddress.matches(
                    "^(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}"
                    + "(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)$")) {

                JOptionPane.showMessageDialog(
                        this, "Enter a valid IPv4 address."
                );
                return;
            }

            try {

                deviceDAO.addDevice(
                        deviceId,
                        deviceName,
                        ipAddress,
                        deviceType,
                        deviceStatus
                );

                model.addRow(new Object[]{
                        deviceId,
                        deviceName,
                        ipAddress,
                        deviceType,
                        deviceStatus
                });

                JOptionPane.showMessageDialog(
                        this, "Device saved successfully in MySQL!"
                );

            } catch (SQLException e) {
                showDatabaseError(e);
            }
        }
    }

    // Delete device from MySQL
    private void deleteDevice() {

        int selected = table.getSelectedRow();

        if (selected == -1) {
            JOptionPane.showMessageDialog(
                    this, "Select a device to delete."
            );
            return;
        }

        int row = table.convertRowIndexToModel(selected);

        String deviceId = model.getValueAt(row, 0).toString();

        int confirm = JOptionPane.showConfirmDialog(
                this,
                "Delete this device record?",
                "Confirm Delete",
                JOptionPane.YES_NO_OPTION
        );

        if (confirm == JOptionPane.YES_OPTION) {

            try {
                deviceDAO.deleteDevice(deviceId);
                model.removeRow(row);

                JOptionPane.showMessageDialog(
                        this, "Device deleted successfully from MySQL!"
                );

            } catch (SQLException e) {
                showDatabaseError(e);
            }
        }
    }

    private void showDatabaseError(SQLException e) {

        JOptionPane.showMessageDialog(
                this,
                "Database operation failed:\n" + e.getMessage(),
                "Database Error",
                JOptionPane.ERROR_MESSAGE
        );

        e.printStackTrace();
    }
}
