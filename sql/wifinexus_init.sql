-- ============================================================================
-- WIFINEXUS - AI-Powered Corporate Wi-Fi Security System
-- MySQL Database Initialization Script (Fresh Installation & Safe Upgrade)
-- ============================================================================
-- Safe to run on both a fresh MySQL instance and an existing WIFINEXUS DB.
-- Preserves all existing user data (uses IF NOT EXISTS).
-- ============================================================================

CREATE DATABASE IF NOT EXISTS wifinexus
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_0900_ai_ci;

USE wifinexus;

-- ----------------------------------------------------------------------------
-- 1. Administrator Accounts (existing table name preserved: admins)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS admins (
    admin_id INT NOT NULL AUTO_INCREMENT,
    username VARCHAR(50) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    password_salt VARCHAR(255) NOT NULL,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (admin_id),
    UNIQUE KEY uq_admins_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ----------------------------------------------------------------------------
-- 2. Registered Wi-Fi / Network Devices
--    Separates administrator authorization (Authorized/Blocked),
--    actual AP network enforcement status (ENFORCED_BLOCK, ENFORCED_ALLOW,
--    ENFORCEMENT_PENDING, ENFORCEMENT_FAILED, MONITORING_ONLY),
--    and live connectivity state (Online/Offline).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS devices (
    device_id VARCHAR(20) NOT NULL,
    device_name VARCHAR(100) NOT NULL,
    mac_address VARCHAR(17) DEFAULT NULL,
    ip_address VARCHAR(45) NOT NULL,
    device_type VARCHAR(30) DEFAULT 'Other',
    status VARCHAR(30) DEFAULT 'Authorized',
    authorization_status VARCHAR(20) NOT NULL DEFAULT 'Authorized',
    connection_status VARCHAR(20) NOT NULL DEFAULT 'Offline',
    enforcement_mode VARCHAR(40) NOT NULL DEFAULT 'MONITORING_ONLY',
    enforcement_status VARCHAR(30) NOT NULL DEFAULT 'MONITORING_ONLY',
    enforcement_updated_at TIMESTAMP NULL DEFAULT NULL,
    enforcement_response VARCHAR(255) DEFAULT NULL,
    enforcement_error VARCHAR(255) DEFAULT NULL,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NULL DEFAULT NULL,
    PRIMARY KEY (device_id),
    UNIQUE KEY uq_devices_ip (ip_address)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ----------------------------------------------------------------------------
-- 3. Access Point Configuration Metadata (no credentials stored in DB)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS access_point_config (
    ap_id INT NOT NULL AUTO_INCREMENT,
    ap_name VARCHAR(100) NOT NULL,
    ap_type VARCHAR(40) NOT NULL,
    ssid VARCHAR(64) DEFAULT NULL,
    gateway_ip VARCHAR(45) DEFAULT NULL,
    management_host VARCHAR(100) DEFAULT NULL,
    enforcement_mode VARCHAR(40) NOT NULL,
    supports_enforcement TINYINT(1) NOT NULL DEFAULT 0,
    notes VARCHAR(255) DEFAULT NULL,
    updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (ap_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ----------------------------------------------------------------------------
-- 4. Network Access Enforcement Audit Trail
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS enforcement_audit_logs (
    audit_id INT NOT NULL AUTO_INCREMENT,
    device_id VARCHAR(20) DEFAULT NULL,
    device_ip VARCHAR(45) NOT NULL,
    mac_address VARCHAR(17) DEFAULT NULL,
    requested_action VARCHAR(30) NOT NULL,
    enforcement_mode VARCHAR(40) NOT NULL,
    enforcement_status VARCHAR(30) NOT NULL,
    ap_response VARCHAR(255) DEFAULT NULL,
    error_details VARCHAR(255) DEFAULT NULL,
    actor VARCHAR(50) NOT NULL DEFAULT 'system',
    event_time TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (audit_id),
    INDEX idx_enforcement_device (device_ip, event_time),
    INDEX idx_enforcement_status (enforcement_status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ----------------------------------------------------------------------------
-- 5. Security Alerts
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id INT NOT NULL AUTO_INCREMENT,
    device_ip VARCHAR(45) NOT NULL,
    alert_type VARCHAR(50) NOT NULL,
    description VARCHAR(255) DEFAULT NULL,
    alert_time TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    status VARCHAR(30) DEFAULT 'Unresolved',
    resolved_at TIMESTAMP NULL DEFAULT NULL,
    resolved_by VARCHAR(50) DEFAULT NULL,
    PRIMARY KEY (alert_id),
    INDEX idx_alerts_device_status (device_ip, status),
    INDEX idx_alerts_time (alert_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ----------------------------------------------------------------------------
-- 6. TCP Server Connection Logs (existing table name preserved)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS server_security_logs (
    log_id INT NOT NULL AUTO_INCREMENT,
    ip_address VARCHAR(45) NOT NULL,
    connection_status VARCHAR(50) NOT NULL,
    description VARCHAR(255) DEFAULT NULL,
    event_time TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (log_id),
    INDEX idx_server_logs_ip (ip_address),
    INDEX idx_server_logs_time (event_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ----------------------------------------------------------------------------
-- 7. Corporate Employees (preserved from existing WIFINEXUS schema)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS employees (
    employee_id VARCHAR(20) NOT NULL,
    name VARCHAR(100) NOT NULL,
    department VARCHAR(100) DEFAULT NULL,
    email VARCHAR(150) DEFAULT NULL,
    access_level VARCHAR(30) DEFAULT NULL,
    PRIMARY KEY (employee_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ----------------------------------------------------------------------------
-- 8. Compatibility Views
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW admin_users AS
SELECT admin_id, username, password_hash, password_salt, created_at
FROM admins;

CREATE OR REPLACE VIEW connection_logs AS
SELECT log_id, ip_address, connection_status, description, event_time
FROM server_security_logs;
