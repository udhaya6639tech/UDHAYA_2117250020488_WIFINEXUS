package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class EmployeeDAO {

    public void addEmployee(String id, String name,
                            String department, String email, String accessLevel)
            throws SQLException {

        String sql = """
            INSERT INTO employees
            (employee_id, name, department, email, access_level)
            VALUES (?, ?, ?, ?, ?)
            """;

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {

            ps.setString(1, id.trim());
            ps.setString(2, name.trim());
            ps.setString(3, department.trim());
            ps.setString(4, email.trim());
            ps.setString(5, accessLevel.trim());

            ps.executeUpdate();
            AppLogger.info("EMPLOYEES", "Added employee " + id.trim() + " (" + name.trim() + ")");
        }
    }

    public List<String[]> getAllEmployees() throws SQLException {

        List<String[]> employees = new ArrayList<>();

        String sql = """
            SELECT employee_id, name, department, email, access_level
            FROM employees
            ORDER BY employee_id ASC
            """;

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {
                employees.add(new String[]{
                        rs.getString("employee_id"),
                        rs.getString("name"),
                        rs.getString("department"),
                        rs.getString("email"),
                        rs.getString("access_level")
                });
            }
        }

        return employees;
    }

    public void updateEmployee(String id, String name,
                               String department, String email, String accessLevel)
            throws SQLException {

        String sql = """
            UPDATE employees
            SET name = ?, department = ?, email = ?, access_level = ?
            WHERE employee_id = ?
            """;

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {

            ps.setString(1, name.trim());
            ps.setString(2, department.trim());
            ps.setString(3, email.trim());
            ps.setString(4, accessLevel.trim());
            ps.setString(5, id.trim());

            ps.executeUpdate();
            AppLogger.info("EMPLOYEES", "Updated employee " + id.trim());
        }
    }

    public void deleteEmployee(String id) throws SQLException {

        String sql = "DELETE FROM employees WHERE employee_id = ?";

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {

            ps.setString(1, id.trim());
            ps.executeUpdate();
            AppLogger.info("EMPLOYEES", "Deleted employee " + id.trim());
        }
    }
}
