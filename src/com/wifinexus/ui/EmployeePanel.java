
package com.wifinexus.ui;

import com.wifinexus.database.EmployeeDAO;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import java.awt.*;
import java.sql.SQLException;
import java.util.List;
import java.util.regex.Pattern;

public class EmployeePanel extends JPanel {

    private final DefaultTableModel model;
    private final JTable table;
    private final TableRowSorter<DefaultTableModel> sorter;
    private final EmployeeDAO employeeDAO = new EmployeeDAO();

    public EmployeePanel() {

        setLayout(new BorderLayout(15, 15));
        setBackground(new Color(15, 23, 42));
        setBorder(BorderFactory.createEmptyBorder(25, 25, 25, 25));

        JLabel title = new JLabel("Employee Management");
        title.setFont(new Font("Arial", Font.BOLD, 28));
        title.setForeground(Color.WHITE);

        JLabel subtitle = new JLabel(
                "Register and manage corporate employee access"
        );
        subtitle.setForeground(Color.LIGHT_GRAY);

        JPanel header = new JPanel(new GridLayout(2, 1, 5, 5));
        header.setBackground(getBackground());
        header.add(title);
        header.add(subtitle);

        String[] columns = {
                "Employee ID", "Name", "Department",
                "Email", "Access Level"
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
        table.getTableHeader().setBackground(new Color(17, 25, 42));
        table.getTableHeader().setForeground(new Color(0, 212, 232));
        table.getTableHeader().setFont(new Font("SansSerif", Font.BOLD, 11));

        sorter = new TableRowSorter<>(model);
        table.setRowSorter(sorter);

        JScrollPane scrollPane = new JScrollPane(table);

        JPanel toolbar = new JPanel(
                new FlowLayout(FlowLayout.LEFT, 10, 10)
        );
        toolbar.setBackground(getBackground());

        JButton addButton = createButton("Add Employee");
        JButton editButton = createButton("Edit Employee");
        JButton deleteButton = createButton("Delete Employee");

        JTextField searchField = new JTextField(18);
        searchField.setToolTipText("Search employees");

        toolbar.add(addButton);
        toolbar.add(editButton);
        toolbar.add(deleteButton);
        toolbar.add(searchField);

        addButton.addActionListener(e -> addEmployee());
        editButton.addActionListener(e -> editEmployee());
        deleteButton.addActionListener(e -> deleteEmployee());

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

        loadEmployees();
    }

    private JButton createButton(String text) {

        JButton button = new JButton(text);
        button.setBackground(new Color(8, 145, 178));
        button.setForeground(Color.WHITE);
        button.setFocusPainted(false);

        return button;
    }

    // Load employees from MySQL
    private void loadEmployees() {

        try {
            model.setRowCount(0);

            List<String[]> employees = employeeDAO.getAllEmployees();

            for (String[] employee : employees) {
                model.addRow(employee);
            }

        } catch (SQLException e) {
            showDatabaseError(e);
        }
    }

    // Add employee to MySQL
    private void addEmployee() {

        JTextField id = new JTextField();
        JTextField name = new JTextField();
        JTextField department = new JTextField();
        JTextField email = new JTextField();

        JComboBox<String> access = new JComboBox<>(
                new String[]{"Admin", "Manager", "Employee", "Guest"}
        );

        Object[] fields = {
                "Employee ID:", id,
                "Employee Name:", name,
                "Department:", department,
                "Email:", email,
                "Access Level:", access
        };

        int result = JOptionPane.showConfirmDialog(
                this, fields, "Register Employee",
                JOptionPane.OK_CANCEL_OPTION
        );

        if (result == JOptionPane.OK_OPTION) {

            String employeeId = id.getText().trim();
            String employeeName = name.getText().trim();
            String employeeDepartment = department.getText().trim();
            String employeeEmail = email.getText().trim();
            String employeeAccess = access.getSelectedItem().toString();

            if (employeeId.isEmpty() || employeeName.isEmpty()
                    || employeeDepartment.isEmpty()
                    || employeeEmail.isEmpty()) {

                JOptionPane.showMessageDialog(
                        this, "Please fill in all employee details."
                );
                return;
            }

            if (!employeeEmail.matches(
                    "^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$")) {

                JOptionPane.showMessageDialog(
                        this, "Please enter a valid email address."
                );
                return;
            }

            try {
                employeeDAO.addEmployee(
                        employeeId,
                        employeeName,
                        employeeDepartment,
                        employeeEmail,
                        employeeAccess
                );

                model.addRow(new Object[]{
                        employeeId,
                        employeeName,
                        employeeDepartment,
                        employeeEmail,
                        employeeAccess
                });

                JOptionPane.showMessageDialog(
                        this, "Employee saved successfully in MySQL!"
                );

            } catch (SQLException e) {
                showDatabaseError(e);
            }
        }
    }

    // Edit employee in MySQL
    private void editEmployee() {

        int selected = table.getSelectedRow();

        if (selected == -1) {
            JOptionPane.showMessageDialog(
                    this, "Please select an employee to edit."
            );
            return;
        }

        int row = table.convertRowIndexToModel(selected);

        String employeeId = model.getValueAt(row, 0).toString();

        JTextField name = new JTextField(
                model.getValueAt(row, 1).toString()
        );

        JTextField department = new JTextField(
                model.getValueAt(row, 2).toString()
        );

        JTextField email = new JTextField(
                model.getValueAt(row, 3).toString()
        );

        JComboBox<String> access = new JComboBox<>(
                new String[]{"Admin", "Manager", "Employee", "Guest"}
        );

        access.setSelectedItem(model.getValueAt(row, 4));

        Object[] fields = {
                "Employee Name:", name,
                "Department:", department,
                "Email:", email,
                "Access Level:", access
        };

        int result = JOptionPane.showConfirmDialog(
                this, fields, "Edit Employee",
                JOptionPane.OK_CANCEL_OPTION
        );

        if (result == JOptionPane.OK_OPTION) {

            String employeeName = name.getText().trim();
            String employeeDepartment = department.getText().trim();
            String employeeEmail = email.getText().trim();
            String employeeAccess = access.getSelectedItem().toString();

            if (employeeName.isEmpty()
                    || employeeDepartment.isEmpty()
                    || employeeEmail.isEmpty()) {

                JOptionPane.showMessageDialog(
                        this, "Please fill in all fields."
                );
                return;
            }

            if (!employeeEmail.matches(
                    "^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$")) {

                JOptionPane.showMessageDialog(
                        this, "Please enter a valid email address."
                );
                return;
            }

            try {
                employeeDAO.updateEmployee(
                        employeeId,
                        employeeName,
                        employeeDepartment,
                        employeeEmail,
                        employeeAccess
                );

                model.setValueAt(employeeName, row, 1);
                model.setValueAt(employeeDepartment, row, 2);
                model.setValueAt(employeeEmail, row, 3);
                model.setValueAt(employeeAccess, row, 4);

                JOptionPane.showMessageDialog(
                        this, "Employee updated successfully in MySQL!"
                );

            } catch (SQLException e) {
                showDatabaseError(e);
            }
        }
    }

    // Delete employee from MySQL
    private void deleteEmployee() {

        int selected = table.getSelectedRow();

        if (selected == -1) {
            JOptionPane.showMessageDialog(
                    this, "Please select an employee to delete."
            );
            return;
        }

        int row = table.convertRowIndexToModel(selected);

        String employeeId = model.getValueAt(row, 0).toString();

        int confirm = JOptionPane.showConfirmDialog(
                this,
                "Are you sure you want to delete this employee?",
                "Confirm Delete",
                JOptionPane.YES_NO_OPTION
        );

        if (confirm == JOptionPane.YES_OPTION) {

            try {
                employeeDAO.deleteEmployee(employeeId);
                model.removeRow(row);

                JOptionPane.showMessageDialog(
                        this, "Employee deleted successfully from MySQL!"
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
