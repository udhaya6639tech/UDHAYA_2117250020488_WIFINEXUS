package com.wifinexus.ui;

import com.wifinexus.Main;
import com.wifinexus.database.AdminManager;
import com.wifinexus.database.DatabaseConnection;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.Color;
import java.awt.Component;
import java.awt.GridLayout;
import java.util.Arrays;

public class AdminSetup {

    public static boolean showSetupDialog(Component parent, boolean authenticatedAdmin) {
        JTextField usernameField = new JTextField(authenticatedAdmin ? "" : "admin", 18);
        JPasswordField passwordField = new JPasswordField(18);
        JPasswordField confirmField = new JPasswordField(18);

        JPanel form = new JPanel(new GridLayout(4, 2, 10, 10));
        form.setBackground(new Color(19, 27, 43));
        form.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JLabel hint = new JLabel("Minimum 3-char username, 8-char password");
        hint.setForeground(new Color(0, 210, 230));

        form.add(new JLabel("Policy:"));
        form.add(hint);
        form.add(new JLabel("Administrator Username:"));
        form.add(usernameField);
        form.add(new JLabel("Create Password:"));
        form.add(passwordField);
        form.add(new JLabel("Confirm Password:"));
        form.add(confirmField);

        String title = authenticatedAdmin
                ? "WIFINEXUS - Register Additional Administrator"
                : "WIFINEXUS - Initial Administrator Setup";

        int option = JOptionPane.showConfirmDialog(
                parent,
                form,
                title,
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );

        if (option != JOptionPane.OK_OPTION) {
            return false;
        }

        String username = usernameField.getText().trim();
        char[] password = passwordField.getPassword();
        char[] confirm = confirmField.getPassword();

        try {
            if (username.length() < 3) {
                JOptionPane.showMessageDialog(
                        parent,
                        "Username must be at least 3 characters long.",
                        "Validation Error",
                        JOptionPane.WARNING_MESSAGE
                );
                return false;
            }
            if (password.length < 8) {
                JOptionPane.showMessageDialog(
                        parent,
                        "Password must be at least 8 characters long.",
                        "Validation Error",
                        JOptionPane.WARNING_MESSAGE
                );
                return false;
            }
            if (!Arrays.equals(password, confirm)) {
                JOptionPane.showMessageDialog(
                        parent,
                        "Passwords do not match!",
                        "Validation Error",
                        JOptionPane.WARNING_MESSAGE
                );
                return false;
            }

            boolean created = authenticatedAdmin
                    ? AdminManager.registerAdditionalAdmin(username, new String(password))
                    : AdminManager.registerAdmin(username, new String(password));

            if (created) {
                JOptionPane.showMessageDialog(
                        parent,
                        "Administrator '" + username + "' created successfully!",
                        "Success",
                        JOptionPane.INFORMATION_MESSAGE
                );
                return true;
            } else {
                JOptionPane.showMessageDialog(
                        parent,
                        authenticatedAdmin
                                ? "Could not create admin. Username may already exist or database is unavailable."
                                : "Initial admin setup failed. An administrator already exists or database is unavailable.",
                        "Registration Failed",
                        JOptionPane.ERROR_MESSAGE
                );
                return false;
            }
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(confirm, '\0');
            passwordField.setText("");
            confirmField.setText("");
        }
    }

    public static void main(String[] args) {
        Main.applyDarkThemeDefaults();
        DatabaseConnection.ensureSchemaReady();
        SwingUtilities.invokeLater(() -> showSetupDialog(null, false));
    }
}
