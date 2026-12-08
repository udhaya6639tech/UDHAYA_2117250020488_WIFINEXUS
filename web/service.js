/* ============================================================================
 * WIFINEXUS — Browser Application Service Layer (Static GitHub Pages Mode)
 * ----------------------------------------------------------------------------
 * Zero backend HTTP calls. All operations persist locally in IndexedDB.
 * Includes:
 *  - Clearly labelled Local Demonstration Authentication & RBAC
 *  - Deterministic, explainable Risk Intelligence Engine (0-20 / 21-40 / 41-70 / 71-100)
 *  - Event-driven Local Security Alert Engine & optional Browser Notifications
 *  - Local Hotspot Inventory + CSV Import/Export (honest: NOT live scanning)
 *  - Local Wi-Fi Device Registry (8 states, never fabricates Online status)
 *  - Browser Network Monitor (feature-detected navigator.onLine / connection)
 *  - ESP32 Controls: Mode A (DEMONSTRATION) + Mode B (REAL Web Serial Hardware)
 * ============================================================================ */
(() => {
    "use strict";

    const DB = window.WifinexusDB;
    const SESSION_KEY = "wifinexus_local_demo_session";
    const SESSION_TTL_MS = 60 * 60 * 1000; // 60 minutes

    const DEVICE_STATES = [
        "Registered",
        "Unregistered",
        "Trusted",
        "Suspicious",
        "Under Review",
        "Blocked",
        "Offline",
        "Unknown"
    ];

    const DEFAULT_RISK_RULES = {
        unregisteredWeight: 30,
        underReviewWeight: 15,
        invalidMacWeight: 15,
        randomizedMacWeight: 10,
        invalidIpWeight: 10,
        genericNameWeight: 8,
        blockedStatusWeight: 40,
        suspiciousStatusWeight: 30,
        unknownStatusWeight: 15,
        trustedCredit: -15,
        approvedCredit: -10,
        unreviewedWeight: 8,
        alertHistoryPerOpen: 12,
        repeatedSuspiciousWeight: 15
    };

    // Common IEEE OUI prefixes for local offline manufacturer lookup
    const OUI_VENDORS = {
        "20:9B:A9": "Espressif Inc. (ESP32)",
        "24:0A:C4": "Espressif Inc. (ESP32)",
        "30:AE:A4": "Espressif Inc. (ESP32)",
        "A4:CF:12": "Espressif Inc. (ESP32)",
        "7C:9E:BD": "Espressif Inc. (ESP32)",
        "B8:27:EB": "Raspberry Pi Foundation",
        "DC:A6:32": "Raspberry Pi Trading",
        "E4:5F:01": "Raspberry Pi Trading",
        "00:1A:2B": "Ayecom / Network Hardware",
        "FC:F8:AE": "Intel Corporate",
        "3C:A9:F4": "Intel Corporate",
        "9C:C7:D3": "Intel / Laptop NIC",
        "00:1B:63": "Apple, Inc.",
        "3C:15:C2": "Apple, Inc.",
        "F0:18:98": "Apple, Inc.",
        "AC:BC:32": "Apple, Inc.",
        "28:39:5E": "Samsung Electronics",
        "5C:3C:27": "Samsung Electronics",
        "8C:F5:A3": "Samsung Electronics",
        "C0:BD:D1": "Samsung Electronics",
        "50:C7:BF": "TP-Link Technologies",
        "D8:0D:17": "TP-Link Technologies",
        "00:14:22": "Dell Inc.",
        "F8:B1:56": "Dell Inc.",
        "3C:D9:2B": "Hewlett Packard",
        "B4:B5:2F": "Hewlett Packard",
        "54:EE:75": "Lenovo",
        "28:D2:44": "Lenovo",
        "64:CC:2E": "Xiaomi Communications",
        "34:CE:00": "Xiaomi Communications",
        "3C:5A:B4": "Google, Inc.",
        "54:60:09": "Google, Inc.",
        "00:1B:21": "Intel Corporate"
    };

    const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
    const MAC_RE = /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/;

    const runtime = {
        bootTimeIso: new Date().toISOString(),
        loadDurationMs: 0,
        lastActivityAt: new Date().toISOString(),
        appVersion: "3.0.0-ghpages-local",
        failedLoginAttempts: {},
        session: null,
        // Real Web Serial ESP32 state (NEVER faked)
        serial: {
            supported: typeof navigator !== "undefined" && "serial" in navigator,
            connected: false,
            port: null,
            reader: null,
            writer: null,
            portLabel: "Not Connected",
            lastHeartbeat: "Never",
            lastCommand: "None",
            lastAck: "None",
            confirmedState: null, // null | "SAFE" | "ALERT"
            events: []
        },
        // Demonstration mode ESP32 preview state (visibly tagged DEMONSTRATION)
        demoEsp32: {
            ledState: "IDLE", // IDLE | SAFE | ALERT
            buzzerActive: false,
            lastEvent: "None",
            events: []
        },
        // Opt-in Local Hardware Bridge (connects to user's running WIFINEXUS Java ESP32 + 30s Hotspot service ONLY when user explicitly connects)
        hwBridge: {
            connected: false,
            baseUrl: "",
            token: "",
            username: "",
            lastSyncAt: null,
            lastError: "",
            esp32: null,
            network: null,
            alerts: []
        }
    };

    function nowIso() {
        runtime.lastActivityAt = new Date().toISOString();
        return runtime.lastActivityAt;
    }

    function fmtTime(iso) {
        if (!iso) return "-";
        try {
            const d = new Date(iso);
            if (Number.isNaN(d.getTime())) return String(iso);
            return d.toLocaleString();
        } catch (_) {
            return String(iso);
        }
    }

    function normalizeMac(raw) {
        if (!raw) return "";
        const cleaned = String(raw).trim().replace(/-/g, ":").toUpperCase();
        return cleaned;
    }

    function isValidIpv4(ip) {
        return IPV4_RE.test(String(ip || "").trim());
    }

    function isValidMac(mac) {
        return MAC_RE.test(String(mac || "").trim());
    }

    function isLocallyAdministeredMac(mac) {
        if (!isValidMac(mac)) return false;
        const firstOctet = parseInt(normalizeMac(mac).slice(0, 2), 16);
        return (firstOctet & 0x02) !== 0;
    }

    function lookupManufacturer(mac) {
        if (!isValidMac(mac)) return "Unknown";
        const norm = normalizeMac(mac);
        const prefix = norm.slice(0, 8);
        if (OUI_VENDORS[prefix]) return OUI_VENDORS[prefix];
        if (isLocallyAdministeredMac(norm)) return "Randomized / Private MAC";
        return "Unlisted OUI (" + prefix + ")";
    }

    // Local demonstration password digest (clearly NOT enterprise centralized auth)
    async function hashDemoPassword(password, salt) {
        const input = `${salt}::${password}`;
        if (window.crypto && window.crypto.subtle) {
            const enc = new TextEncoder().encode(input);
            const buf = await window.crypto.subtle.digest("SHA-256", enc);
            return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
        }
        // Deterministic fallback if crypto.subtle unavailable
        let h = 2166136261;
        for (let i = 0; i < input.length; i++) {
            h ^= input.charCodeAt(i);
            h = Math.imul(h, 16777619);
        }
        return "fnv-" + (h >>> 0).toString(16);
    }

    function randomSalt() {
        if (window.crypto && window.crypto.getRandomValues) {
            const arr = new Uint8Array(8);
            window.crypto.getRandomValues(arr);
            return Array.from(arr).map((b) => b.toString(16).padStart(2, "0")).join("");
        }
        return String(Date.now());
    }

    // =========================================================================
    // LOGGING & ACTIVITY HELPERS
    // =========================================================================
    async function log(level, category, message, actor) {
        const entry = {
            timestamp: nowIso(),
            level: String(level || "INFO").toUpperCase(),
            category: String(category || "SYSTEM").toUpperCase(),
            message: String(message || ""),
            actor: actor || (runtime.session ? runtime.session.username : "system")
        };
        try {
            await DB.add("appLogs", entry);
        } catch (err) {
            DB.recordError("log", err);
        }
        return entry;
    }

    async function recordActivity(action, details, actor) {
        const entry = {
            timestamp: nowIso(),
            action: String(action || "EVENT"),
            details: String(details || ""),
            actor: actor || (runtime.session ? runtime.session.username : "anonymous")
        };
        try {
            await DB.add("activityHistory", entry);
        } catch (_) {}
        return entry;
    }

    // =========================================================================
    // INITIALIZATION (Non-Destructive Local Defaults — ZERO Fake Devices/Alerts)
    // =========================================================================
    async function initialize() {
        const t0 = performance.now();
        await DB.open();

        // Ensure default risk rules exist
        const rulesRec = await DB.get("securitySettings", "riskRules");
        if (!rulesRec) {
            await DB.put("securitySettings", {
                key: "riskRules",
                value: { ...DEFAULT_RISK_RULES },
                updatedAt: nowIso()
            });
        }

        // Ensure default ESP32 local config exists
        const espRec = await DB.get("esp32Config", "primary");
        if (!espRec) {
            await DB.put("esp32Config", {
                key: "primary",
                deviceName: "ESP32-WROOM-32 Security Indicator",
                deviceIp: "",
                macAddress: "",
                greenLedPin: "GPIO 18",
                redLedPin: "GPIO 19",
                buzzerPin: "GPIO 23 (BC547)",
                oledPins: "GPIO 21 (SDA) / GPIO 22 (SCL) @ 0x3C",
                baudRate: 115200,
                mode: "DEMONSTRATION",
                updatedAt: nowIso(),
                history: []
            });
        }

        // Seed clearly labelled LOCAL DEMONSTRATION profiles if admins store is empty
        // (Zero hardcoded production credentials; clearly labelled as local demonstration accounts)
        const existingProfiles = await DB.getAll("admins");
        if (existingProfiles.length === 0) {
            const adminSalt = randomSalt();
            const empSalt = randomSalt();
            await DB.put("admins", {
                username: "demo-admin",
                displayName: "Demo Administrator (Local)",
                role: "ADMIN",
                status: "Active",
                isDemoProfile: true,
                salt: adminSalt,
                passwordHash: await hashDemoPassword("AdminDemo@123", adminSalt),
                createdAt: nowIso(),
                lastLoginAt: null
            });
            await DB.put("admins", {
                username: "demo-employee",
                displayName: "Demo Employee (Read-Only)",
                role: "EMPLOYEE",
                status: "Active",
                isDemoProfile: true,
                salt: empSalt,
                passwordHash: await hashDemoPassword("EmployeeDemo@123", empSalt),
                createdAt: nowIso(),
                lastLoginAt: null
            });
            await log("INFO", "SYSTEM", "Initialized local IndexedDB schema and local demonstration profiles (0 devices, 0 alerts).", "system");
        }

        // Restore active session if valid & not expired
        restoreSession();
        restoreHwBridgeSession();

        // Record browser startup network state in networkHistory
        await recordNetworkEvent("STARTUP", navigator.onLine ? "Browser online at startup" : "Browser offline at startup");

        runtime.loadDurationMs = Math.max(1, Math.round(performance.now() - t0));
        return true;
    }

    // =========================================================================
    // LOCAL DEMONSTRATION AUTHENTICATION & RBAC
    // =========================================================================
    function restoreSession() {
        try {
            const raw = sessionStorage.getItem(SESSION_KEY);
            if (!raw) {
                runtime.session = null;
                return null;
            }
            const parsed = JSON.parse(raw);
            if (!parsed || !parsed.username || !parsed.expiresAt || Date.now() >= parsed.expiresAt) {
                sessionStorage.removeItem(SESSION_KEY);
                runtime.session = null;
                return null;
            }
            runtime.session = parsed;
            return parsed;
        } catch (_) {
            runtime.session = null;
            return null;
        }
    }

    function getSession() {
        if (runtime.session && Date.now() >= runtime.session.expiresAt) {
            const expiredUser = runtime.session.username;
            logout("Session expired");
            log("WARN", "AUTH", `Local demonstration session expired for '${expiredUser}'.`, expiredUser);
            return null;
        }
        return runtime.session;
    }

    function isAdmin() {
        const s = getSession();
        return Boolean(s && s.role === "ADMIN");
    }

    function requireAdmin(actionLabel) {
        if (!isAdmin()) {
            throw new Error(`Administrator role required to ${actionLabel}. Current local profile is read-only Employee.`);
        }
    }

    async function login(username, password) {
        const user = String(username || "").trim();
        const pass = String(password || "");
        if (user.length < 3) throw new Error("Username must be at least 3 characters.");
        if (pass.length < 6) throw new Error("Password must be at least 6 characters.");

        const profile = await DB.get("admins", user);
        if (!profile || profile.status !== "Active") {
            return await handleFailedLogin(user, "Account not found or inactive");
        }

        const expected = await hashDemoPassword(pass, profile.salt);
        if (expected !== profile.passwordHash) {
            return await handleFailedLogin(user, "Invalid password");
        }

        runtime.failedLoginAttempts[user] = 0;
        profile.lastLoginAt = nowIso();
        await DB.put("admins", profile);

        const session = {
            username: profile.username,
            displayName: profile.displayName || profile.username,
            role: profile.role || "EMPLOYEE",
            isDemoProfile: Boolean(profile.isDemoProfile),
            loginAt: nowIso(),
            expiresAt: Date.now() + SESSION_TTL_MS
        };
        runtime.session = session;
        sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));

        await recordActivity("LOGIN_SUCCESS", `Local demonstration sign-in as ${session.username} (${session.role})`, session.username);
        await log("INFO", "AUTH", `Local demonstration login succeeded for '${session.username}' (Role: ${session.role}).`, session.username);
        return session;
    }

    async function handleFailedLogin(username, reason) {
        const count = (runtime.failedLoginAttempts[username] || 0) + 1;
        runtime.failedLoginAttempts[username] = count;
        await recordActivity("LOGIN_FAILED", `Failed local login for '${username}' (${reason}, attempt #${count})`, username);
        await log("WARN", "AUTH", `Failed local login for '${username}': ${reason} (attempt #${count}).`, username);
        if (count >= 3) {
            await createAlert({
                severity: "HIGH",
                alertType: "REPEATED FAILED LOGIN",
                target: username,
                description: `${count} consecutive failed local login attempts for account '${username}'.`,
                source: "AUTH_ENGINE"
            });
        }
        throw new Error(`Authentication failed (${reason}). Attempt #${count}.`);
    }

    async function logout(reason) {
        const prev = runtime.session ? runtime.session.username : null;
        runtime.session = null;
        sessionStorage.removeItem(SESSION_KEY);
        if (prev) {
            await recordActivity("LOGOUT", reason || `Signed out '${prev}'`, prev);
            await log("INFO", "AUTH", `Signed out local session '${prev}'${reason ? ` (${reason})` : ""}.`, prev);
        }
    }

    async function registerLocalAccount({ username, displayName, password, role }) {
        const cleanUser = String(username || "").trim();
        const cleanPass = String(password || "");
        const cleanRole = role === "ADMIN" ? "ADMIN" : "EMPLOYEE";
        if (!/^[A-Za-z0-9._-]{3,40}$/.test(cleanUser)) {
            throw new Error("Username must be 3-40 characters (letters, digits, ., _, -).");
        }
        if (cleanPass.length < 8) {
            throw new Error("Password must be at least 8 characters.");
        }
        const existing = await DB.get("admins", cleanUser);
        if (existing) {
            throw new Error(`Local account '${cleanUser}' already exists.`);
        }
        const salt = randomSalt();
        const rec = {
            username: cleanUser,
            displayName: String(displayName || cleanUser).trim(),
            role: cleanRole,
            status: "Active",
            isDemoProfile: false,
            salt,
            passwordHash: await hashDemoPassword(cleanPass, salt),
            createdAt: nowIso(),
            lastLoginAt: null
        };
        await DB.put("admins", rec);
        await log("INFO", "ADMIN", `Created local ${cleanRole} profile '${cleanUser}'.`);
        await recordActivity("CREATE_ACCOUNT", `Created local ${cleanRole} account '${cleanUser}'`);
        return rec;
    }

    async function toggleAccountStatus(username) {
        requireAdmin("modify account status");
        const rec = await DB.get("admins", username);
        if (!rec) throw new Error("Account not found.");
        if (runtime.session && runtime.session.username === username) {
            throw new Error("Cannot disable your currently signed-in account.");
        }
        rec.status = rec.status === "Active" ? "Disabled" : "Active";
        await DB.put("admins", rec);
        await log("INFO", "ADMIN", `Changed local account '${username}' status to ${rec.status}.`);
        return rec;
    }

    async function deleteLocalAccount(username) {
        requireAdmin("delete a local account");
        if (runtime.session && runtime.session.username === username) {
            throw new Error("Cannot delete your currently signed-in account.");
        }
        await DB.remove("admins", username);
        await log("WARN", "ADMIN", `Deleted local account '${username}'.`);
        return true;
    }

    // =========================================================================
    // DETERMINISTIC RISK INTELLIGENCE ENGINE
    // 0-20: Low Risk | 21-40: Moderate Risk | 41-70: High Risk | 71-100: Critical Risk
    // =========================================================================
    function classifyRisk(score) {
        const s = Math.max(0, Math.min(100, Math.round(score)));
        if (s <= 20) return "Low Risk";
        if (s <= 40) return "Moderate Risk";
        if (s <= 70) return "High Risk";
        return "Critical Risk";
    }

    async function getRiskRules() {
        const rec = await DB.get("securitySettings", "riskRules");
        return { ...DEFAULT_RISK_RULES, ...(rec && rec.value ? rec.value : {}) };
    }

    async function saveRiskRules(newRules) {
        requireAdmin("update risk assessment rules");
        const sanitized = { ...DEFAULT_RISK_RULES };
        for (const key of Object.keys(DEFAULT_RISK_RULES)) {
            if (newRules[key] !== undefined && !Number.isNaN(Number(newRules[key]))) {
                sanitized[key] = Math.max(-50, Math.min(100, Number(newRules[key])));
            }
        }
        await DB.put("securitySettings", { key: "riskRules", value: sanitized, updatedAt: nowIso() });
        await log("INFO", "RISK", "Updated local Risk Intelligence scoring rules.");
        await evaluateAllDevicesAndSnapshot("Rule weights updated");
        return sanitized;
    }

    function evaluateDeviceDeterministic(device, allAlerts, rules) {
        const reasons = [];
        let score = 0;

        const status = String(device.status || "Unknown");
        const regStatus = String(device.registrationStatus || (status === "Unregistered" ? "Unregistered" : "Registered"));
        const trust = String(device.trustStatus || status);
        const mac = normalizeMac(device.macAddress || "");
        const ip = String(device.ipAddress || "").trim();
        const name = String(device.deviceName || "").trim();
        const vendor = device.manufacturer || lookupManufacturer(mac);

        // 1. Registration status
        if (regStatus === "Unregistered" || status === "Unregistered") {
            score += rules.unregisteredWeight;
            reasons.push(`Unregistered device (+${rules.unregisteredWeight})`);
        } else if (status === "Under Review" || regStatus === "Under Review") {
            score += rules.underReviewWeight;
            reasons.push(`Device pending administrator review (+${rules.underReviewWeight})`);
        } else {
            reasons.push("Device registered in local inventory (+0)");
        }

        // 2. MAC address validation & vendor/randomization check
        if (!mac || !isValidMac(mac)) {
            score += rules.invalidMacWeight;
            reasons.push(`Missing or invalid MAC address (+${rules.invalidMacWeight})`);
        } else if (isLocallyAdministeredMac(mac)) {
            score += rules.randomizedMacWeight;
            reasons.push(`Locally administered / randomized MAC address (+${rules.randomizedMacWeight})`);
        } else {
            reasons.push(`Valid IEEE MAC (${vendor}) (+0)`);
        }

        // 3. IPv4 validation
        if (!ip || !isValidIpv4(ip)) {
            score += rules.invalidIpWeight;
            reasons.push(`Missing or invalid IPv4 address (+${rules.invalidIpWeight})`);
        }

        // 4. Device name quality
        if (!name || /^(unknown|unnamed|device|test|new)$/i.test(name)) {
            score += rules.genericNameWeight;
            reasons.push(`Missing or generic device name (+${rules.genericNameWeight})`);
        }

        // 5. Trust / status classification
        if (status === "Blocked" || trust === "Blocked") {
            score += rules.blockedStatusWeight;
            reasons.push(`Device marked Blocked (+${rules.blockedStatusWeight})`);
        } else if (status === "Suspicious" || trust === "Suspicious") {
            score += rules.suspiciousStatusWeight;
            reasons.push(`Device marked Suspicious (+${rules.suspiciousStatusWeight})`);
        } else if (status === "Unknown" || trust === "Unknown") {
            score += rules.unknownStatusWeight;
            reasons.push(`Device trust state Unknown (+${rules.unknownStatusWeight})`);
        } else if (status === "Trusted" || trust === "Trusted") {
            score += rules.trustedCredit;
            reasons.push(`Administrator-verified Trusted device (${rules.trustedCredit})`);
        }

        // 6. Administrator review status
        if (device.adminReviewStatus === "Approved") {
            score += rules.approvedCredit;
            reasons.push(`Approved by local administrator (${rules.approvedCredit})`);
        } else if (device.adminReviewStatus === "Rejected") {
            score += 25;
            reasons.push("Rejected by local administrator (+25)");
        } else {
            score += rules.unreviewedWeight;
            reasons.push(`Not yet reviewed by administrator (+${rules.unreviewedWeight})`);
        }

        // 7. Security alert history & repeated suspicious activity
        const matchingAlerts = (allAlerts || []).filter((a) => {
            const t = String(a.target || "");
            return (device.deviceId && t === device.deviceId)
                || (ip && t === ip)
                || (mac && t.toUpperCase() === mac);
        });
        const openAlerts = matchingAlerts.filter((a) => a.status !== "RESOLVED");
        if (openAlerts.length > 0) {
            const penalty = Math.min(36, openAlerts.length * rules.alertHistoryPerOpen);
            score += penalty;
            reasons.push(`${openAlerts.length} unresolved alert(s) linked to device (+${penalty})`);
        }
        const suspiciousEvents = matchingAlerts.filter((a) =>
            String(a.alertType || "").toUpperCase().includes("SUSPICIOUS")
            || String(a.alertType || "").toUpperCase().includes("UNREGISTERED")
            || String(a.alertType || "").toUpperCase().includes("HIGH RISK")
        );
        if (suspiciousEvents.length >= 2) {
            score += rules.repeatedSuspiciousWeight;
            reasons.push(`Repeated suspicious/unregistered history (${suspiciousEvents.length} events, +${rules.repeatedSuspiciousWeight})`);
        }

        const riskPct = Math.max(0, Math.min(100, Math.round(score)));
        const safetyPct = 100 - riskPct;
        const category = classifyRisk(riskPct);

        let recommendedAction = "Continue routine local inventory review.";
        if (category === "Critical Risk") {
            recommendedAction = "Immediately mark Blocked in inventory, review owner & MAC, and inspect physical access point client list manually.";
        } else if (category === "High Risk") {
            recommendedAction = "Verify device owner, validate MAC/IP, and resolve linked security alerts before approving.";
        } else if (category === "Moderate Risk") {
            recommendedAction = "Complete administrator review and fill missing MAC/IP/owner metadata.";
        }

        return {
            deviceId: device.deviceId,
            deviceName: name || "Unnamed Device",
            ipAddress: ip || "-",
            macAddress: mac || "-",
            manufacturer: vendor,
            status,
            riskPercentage: riskPct,
            safetyPercentage: safetyPct,
            category,
            reasons,
            recommendedAction,
            openAlertCount: openAlerts.length
        };
    }

    async function evaluateAllDevicesAndSnapshot(triggerReason) {
        const [devices, alerts, rules] = await Promise.all([
            DB.getAll("devices"),
            DB.getAll("alerts"),
            getRiskRules()
        ]);

        const deviceScores = devices.map((d) => evaluateDeviceDeterministic(d, alerts, rules));
        let overallRisk = 0;
        let overallSafety = 100;
        let category = "Low Risk";

        if (deviceScores.length > 0) {
            const sum = deviceScores.reduce((acc, s) => acc + s.riskPercentage, 0);
            const maxRisk = deviceScores.reduce((m, s) => Math.max(m, s.riskPercentage), 0);
            // Deterministic blend: 70% average + 30% worst device so high-risk outliers are visible
            overallRisk = Math.min(100, Math.round((sum / deviceScores.length) * 0.7 + maxRisk * 0.3));
            overallSafety = 100 - overallRisk;
            category = classifyRisk(overallRisk);
        } else {
            // Honest zero when no devices exist in local IndexedDB
            overallRisk = 0;
            overallSafety = 0;
            category = "No Data";
        }

        const snapshot = {
            timestamp: nowIso(),
            trigger: triggerReason || "Manual recalculation",
            deviceCount: deviceScores.length,
            overallRiskPercentage: overallRisk,
            overallSafetyPercentage: overallSafety,
            category,
            highOrCriticalCount: deviceScores.filter((d) => d.riskPercentage >= 41).length,
            deviceScores
        };

        await DB.add("riskAssessments", snapshot);
        await log("INFO", "RISK", `Risk assessment completed (${deviceScores.length} device(s): Risk ${overallRisk}%, Category: ${category}).`);
        return snapshot;
    }

    // =========================================================================
    // SECURITY ALERTS ENGINE (Real Application Events Only)
    // =========================================================================
    async function createAlert({ severity, alertType, target, description, source }) {
        const alert = {
            timestamp: nowIso(),
            severity: String(severity || "MEDIUM").toUpperCase(),
            alertType: String(alertType || "SECURITY EVENT").toUpperCase(),
            target: String(target || "LOCAL"),
            description: String(description || ""),
            source: String(source || "LOCAL_ENGINE"),
            status: "OPEN",
            acknowledgedBy: null,
            acknowledgedAt: null,
            resolvedBy: null,
            resolvedAt: null
        };
        const id = await DB.add("alerts", alert);
        alert.alertId = id;
        await log(alert.severity === "CRITICAL" || alert.severity === "HIGH" ? "WARN" : "INFO",
            "ALERT", `Alert #${id} [${alert.severity} - ${alert.alertType}] for ${alert.target}: ${alert.description}`);

        // Browser notification ONLY if user previously granted explicit permission
        if (typeof Notification !== "undefined" && Notification.permission === "granted") {
            try {
                new Notification(`WIFINEXUS [${alert.severity}] ${alert.alertType}`, {
                    body: `${alert.target}: ${alert.description}`,
                    icon: "./assets/wifinexus.png"
                });
            } catch (_) {}
        }
        return alert;
    }

    async function acknowledgeAlert(alertId) {
        requireAdmin("acknowledge security alerts");
        const alert = await DB.get("alerts", Number(alertId));
        if (!alert) throw new Error("Alert not found.");
        alert.status = "ACKNOWLEDGED";
        alert.acknowledgedBy = runtime.session.username;
        alert.acknowledgedAt = nowIso();
        await DB.put("alerts", alert);
        await log("INFO", "ALERT", `Alert #${alertId} acknowledged by ${runtime.session.username}.`);
        await recordActivity("ALERT_ACK", `Acknowledged Alert #${alertId} (${alert.alertType})`);
        return alert;
    }

    async function resolveAlert(alertId) {
        requireAdmin("resolve security alerts");
        const alert = await DB.get("alerts", Number(alertId));
        if (!alert) throw new Error("Alert not found.");
        alert.status = "RESOLVED";
        alert.resolvedBy = runtime.session.username;
        alert.resolvedAt = nowIso();
        await DB.put("alerts", alert);
        await log("INFO", "ALERT", `Alert #${alertId} resolved by ${runtime.session.username}.`);
        await recordActivity("ALERT_RESOLVE", `Resolved Alert #${alertId} (${alert.alertType})`);
        return alert;
    }

    async function resolveAllOpenAlerts() {
        requireAdmin("resolve all open alerts");
        const alerts = await DB.getAll("alerts");
        let count = 0;
        for (const a of alerts) {
            if (a.status !== "RESOLVED") {
                a.status = "RESOLVED";
                a.resolvedBy = runtime.session.username;
                a.resolvedAt = nowIso();
                await DB.put("alerts", a);
                count++;
            }
        }
        await log("INFO", "ALERT", `Resolved ${count} open alert(s).`);
        await recordActivity("ALERT_RESOLVE_ALL", `Resolved ${count} open alert(s)`);
        return count;
    }

    // =========================================================================
    // WI-FI DEVICES & HOTSPOT INVENTORY (Local IndexedDB — Never Fakes Online)
    // =========================================================================
    async function saveDevice(payload, isEdit) {
        requireAdmin(isEdit ? "edit Wi-Fi devices" : "register Wi-Fi devices");
        const deviceId = String(payload.deviceId || "").trim();
        const deviceName = String(payload.deviceName || "").trim();
        const ipAddress = String(payload.ipAddress || "").trim();
        const macAddress = normalizeMac(payload.macAddress || "");
        const category = String(payload.category || "Laptop").trim();
        const ownerEmployeeId = String(payload.ownerEmployeeId || "").trim();
        const status = DEVICE_STATES.includes(payload.status) ? payload.status : "Registered";

        if (!/^[A-Za-z0-9._-]{1,24}$/.test(deviceId)) {
            throw new Error("Device ID must be 1-24 characters (letters, digits, ., _, -).");
        }
        if (!deviceName || deviceName.length > 100) {
            throw new Error("Device name is required (max 100 characters).");
        }
        if (ipAddress && !isValidIpv4(ipAddress)) {
            throw new Error("IPv4 address format is invalid (expected e.g. 192.168.1.50).");
        }
        if (macAddress && !isValidMac(macAddress)) {
            throw new Error("MAC address must match AA:BB:CC:DD:EE:FF format.");
        }

        const existing = await DB.get("devices", deviceId);
        if (!isEdit && existing) {
            throw new Error(`Device ID '${deviceId}' already exists in local IndexedDB.`);
        }

        const manufacturer = String(payload.manufacturer || "").trim() || lookupManufacturer(macAddress);
        const registrationStatus = status === "Unregistered" ? "Unregistered" : "Registered";
        const adminReviewStatus = payload.adminReviewStatus || (existing ? existing.adminReviewStatus : (status === "Trusted" ? "Approved" : "Pending"));

        const history = existing && Array.isArray(existing.history) ? [...existing.history] : [];
        history.unshift({
            timestamp: nowIso(),
            actor: runtime.session.username,
            event: isEdit ? `Updated record (Status: ${status})` : `Registered in local inventory (Status: ${status})`
        });
        if (history.length > 30) history.length = 30;

        const record = {
            deviceId,
            deviceName,
            ipAddress,
            macAddress,
            manufacturer,
            category,
            ownerEmployeeId,
            status,
            trustStatus: status,
            registrationStatus,
            adminReviewStatus,
            // Honest connectivity: never claim Online without a verified connection test
            connectivityStatus: "Not Verified (Browser Local)",
            notes: String(payload.notes || "").trim(),
            createdAt: existing ? existing.createdAt : nowIso(),
            updatedAt: nowIso(),
            history
        };

        await DB.put("devices", record);
        await log("INFO", "DEVICES", `${isEdit ? "Updated" : "Registered"} device '${deviceId}' (${deviceName}, status=${status}).`);
        await recordActivity(isEdit ? "DEVICE_UPDATE" : "DEVICE_CREATE", `${deviceId} (${deviceName}) -> ${status}`);

        // Generate real application alerts for security-relevant events
        if (!isEdit && status === "Unregistered") {
            await createAlert({
                severity: "HIGH",
                alertType: "UNREGISTERED DEVICE ADDED",
                target: ipAddress || deviceId,
                description: `Unregistered device '${deviceName}' (${deviceId}) added to local inventory.`,
                source: "DEVICE_REGISTRY"
            });
        } else if (status === "Suspicious") {
            await createAlert({
                severity: "HIGH",
                alertType: "SUSPICIOUS DEVICE",
                target: ipAddress || deviceId,
                description: `Device '${deviceName}' (${deviceId}) marked Suspicious by ${runtime.session.username}.`,
                source: "DEVICE_REGISTRY"
            });
        } else if (existing && existing.status !== status) {
            await createAlert({
                severity: status === "Blocked" ? "HIGH" : "LOW",
                alertType: "DEVICE STATUS CHANGED",
                target: ipAddress || deviceId,
                description: `Device '${deviceName}' (${deviceId}) status changed from ${existing.status} to ${status}.`,
                source: "DEVICE_REGISTRY"
            });
        }

        // Run deterministic risk check and raise High/Critical alert if warranted
        const [alerts, rules] = await Promise.all([DB.getAll("alerts"), getRiskRules()]);
        const risk = evaluateDeviceDeterministic(record, alerts, rules);
        if (risk.riskPercentage >= 41) {
            await createAlert({
                severity: risk.riskPercentage >= 71 ? "CRITICAL" : "HIGH",
                alertType: "HIGH RISK ASSESSMENT",
                target: ipAddress || deviceId,
                description: `Device '${deviceName}' (${deviceId}) evaluated at ${risk.riskPercentage}% (${risk.category}).`,
                source: "RISK_ENGINE"
            });
        }

        await evaluateAllDevicesAndSnapshot(`Device ${isEdit ? "updated" : "added"}: ${deviceId}`);
        return record;
    }

    async function updateDeviceState(deviceId, nextStatus, reviewStatus) {
        requireAdmin("change device status");
        const existing = await DB.get("devices", deviceId);
        if (!existing) throw new Error("Device not found.");
        const prevStatus = existing.status;
        existing.status = nextStatus;
        existing.trustStatus = nextStatus;
        existing.registrationStatus = nextStatus === "Unregistered" ? "Unregistered" : "Registered";
        if (reviewStatus) existing.adminReviewStatus = reviewStatus;
        existing.updatedAt = nowIso();
        existing.history = Array.isArray(existing.history) ? existing.history : [];
        existing.history.unshift({
            timestamp: nowIso(),
            actor: runtime.session.username,
            event: `Status changed: ${prevStatus} -> ${nextStatus}${reviewStatus ? ` (${reviewStatus})` : ""}`
        });
        await DB.put("devices", existing);

        const alertType = reviewStatus === "Approved"
            ? "ADMINISTRATOR APPROVAL"
            : (reviewStatus === "Rejected" ? "ADMINISTRATOR REJECTION" : "DEVICE STATUS CHANGED");
        const sev = (nextStatus === "Blocked" || nextStatus === "Suspicious" || reviewStatus === "Rejected") ? "HIGH" : "LOW";
        await createAlert({
            severity: sev,
            alertType,
            target: existing.ipAddress || deviceId,
            description: `Device '${existing.deviceName}' (${deviceId}) -> ${nextStatus}${reviewStatus ? ` [${reviewStatus}]` : ""} by ${runtime.session.username}.`,
            source: "ADMIN_REVIEW"
        });
        await log("INFO", "DEVICES", `Changed device '${deviceId}' status to ${nextStatus}.`);
        await evaluateAllDevicesAndSnapshot(`Device status changed: ${deviceId}`);
        return existing;
    }

    async function deleteDevice(deviceId) {
        requireAdmin("delete Wi-Fi devices");
        await DB.remove("devices", deviceId);
        await log("WARN", "DEVICES", `Deleted device '${deviceId}' from local IndexedDB.`);
        await recordActivity("DEVICE_DELETE", `Deleted device '${deviceId}'`);
        await evaluateAllDevicesAndSnapshot(`Device deleted: ${deviceId}`);
        return true;
    }

    // Local Hotspot Client Inventory (Honest: manual/imported inventory, NOT live hotspot scan)
    async function saveHotspotClient(payload) {
        requireAdmin("add or edit hotspot client inventory");
        const clientId = String(payload.clientId || ("HS-" + Date.now().toString(36).toUpperCase())).trim();
        const deviceName = String(payload.deviceName || "").trim();
        const ipAddress = String(payload.ipAddress || "").trim();
        const macAddress = normalizeMac(payload.macAddress || "");
        const ownerEmployeeId = String(payload.ownerEmployeeId || "").trim();
        const trustStatus = String(payload.trustStatus || "Under Review");
        const approvalStatus = String(payload.approvalStatus || "Pending");

        if (!deviceName) throw new Error("Device name is required.");
        if (ipAddress && !isValidIpv4(ipAddress)) throw new Error("Invalid IPv4 address.");
        if (macAddress && !isValidMac(macAddress)) throw new Error("Invalid MAC address format (AA:BB:CC:DD:EE:FF).");

        const existing = await DB.get("hotspotInventory", clientId);
        const history = existing && Array.isArray(existing.history) ? [...existing.history] : [];
        history.unshift({
            timestamp: nowIso(),
            actor: runtime.session.username,
            event: existing ? `Updated (${approvalStatus} / ${trustStatus})` : `Manually entered into local hotspot inventory`
        });

        const rec = {
            clientId,
            deviceName,
            ipAddress,
            macAddress,
            manufacturer: lookupManufacturer(macAddress),
            ownerEmployeeId,
            trustStatus,
            approvalStatus,
            source: "MANUAL_LOCAL_ENTRY",
            createdAt: existing ? existing.createdAt : nowIso(),
            updatedAt: nowIso(),
            history
        };
        await DB.put("hotspotInventory", rec);
        await log("INFO", "HOTSPOT", `Saved local hotspot inventory entry '${deviceName}' (${clientId}).`);

        if (!existing && (trustStatus === "Suspicious" || approvalStatus === "Rejected")) {
            await createAlert({
                severity: "HIGH",
                alertType: "SUSPICIOUS DEVICE",
                target: ipAddress || macAddress || clientId,
                description: `Local hotspot inventory entry '${deviceName}' flagged ${trustStatus}/${approvalStatus}.`,
                source: "HOTSPOT_INVENTORY"
            });
        }
        return rec;
    }

    async function reviewHotspotClient(clientId, action) {
        requireAdmin("review hotspot clients");
        const rec = await DB.get("hotspotInventory", clientId);
        if (!rec) throw new Error("Hotspot client record not found.");

        if (action === "approve") {
            rec.approvalStatus = "Approved";
            rec.trustStatus = "Trusted";
        } else if (action === "reject") {
            rec.approvalStatus = "Rejected";
            rec.trustStatus = "Blocked";
        } else if (action === "trusted") {
            rec.trustStatus = "Trusted";
        } else if (action === "suspicious") {
            rec.trustStatus = "Suspicious";
        }
        rec.updatedAt = nowIso();
        rec.history = Array.isArray(rec.history) ? rec.history : [];
        rec.history.unshift({
            timestamp: nowIso(),
            actor: runtime.session.username,
            event: `Administrator action: ${action.toUpperCase()} -> ${rec.approvalStatus} / ${rec.trustStatus}`
        });
        await DB.put("hotspotInventory", rec);

        await createAlert({
            severity: (action === "reject" || action === "suspicious") ? "HIGH" : "LOW",
            alertType: action === "approve" ? "ADMINISTRATOR APPROVAL"
                : (action === "reject" ? "ADMINISTRATOR REJECTION" : "DEVICE STATUS CHANGED"),
            target: rec.ipAddress || rec.macAddress || rec.clientId,
            description: `Hotspot inventory '${rec.deviceName}' updated via ${action.toUpperCase()} (${rec.approvalStatus}/${rec.trustStatus}).`,
            source: "HOTSPOT_INVENTORY"
        });
        await log("INFO", "HOTSPOT", `Reviewed hotspot client '${rec.deviceName}' -> ${action.toUpperCase()}.`);
        return rec;
    }

    async function promoteHotspotToDevice(clientId) {
        requireAdmin("register hotspot client as a Wi-Fi device");
        const rec = await DB.get("hotspotInventory", clientId);
        if (!rec) throw new Error("Hotspot client record not found.");
        const devId = "DEV-" + rec.clientId.replace(/^HS-/, "").slice(0, 16);
        const existing = await DB.get("devices", devId);
        return saveDevice({
            deviceId: devId,
            deviceName: rec.deviceName,
            ipAddress: rec.ipAddress,
            macAddress: rec.macAddress,
            category: "Mobile",
            ownerEmployeeId: rec.ownerEmployeeId,
            status: rec.trustStatus === "Trusted" ? "Trusted" : (rec.trustStatus === "Suspicious" ? "Suspicious" : "Registered"),
            adminReviewStatus: rec.approvalStatus
        }, Boolean(existing));
    }

    async function deleteHotspotClient(clientId) {
        requireAdmin("delete hotspot client inventory");
        await DB.remove("hotspotInventory", clientId);
        await log("WARN", "HOTSPOT", `Deleted hotspot inventory entry '${clientId}'.`);
        return true;
    }

    // CSV Export & Import for Hotspot Inventory
    function toCsv(headers, rows) {
        const escapeCell = (v) => {
            const s = String(v ?? "");
            if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
            return s;
        };
        const lines = [headers.map(escapeCell).join(",")];
        for (const r of rows) {
            lines.push(r.map(escapeCell).join(","));
        }
        return lines.join("\r\n");
    }

    function parseCsvLines(text) {
        const rows = [];
        let row = [];
        let field = "";
        let inQuotes = false;
        for (let i = 0; i < text.length; i++) {
            const ch = text[i];
            if (inQuotes) {
                if (ch === '"' && text[i + 1] === '"') {
                    field += '"';
                    i++;
                } else if (ch === '"') {
                    inQuotes = false;
                } else {
                    field += ch;
                }
            } else {
                if (ch === '"') {
                    inQuotes = true;
                } else if (ch === ",") {
                    row.push(field.trim());
                    field = "";
                } else if (ch === "\n") {
                    row.push(field.trim());
                    if (row.some((c) => c.length > 0)) rows.push(row);
                    row = [];
                    field = "";
                } else if (ch !== "\r") {
                    field += ch;
                }
            }
        }
        row.push(field.trim());
        if (row.some((c) => c.length > 0)) rows.push(row);
        return rows;
    }

    async function importHotspotCsv(rawText, byteSize) {
        requireAdmin("import CSV hotspot inventory");
        if (byteSize && byteSize > DB.MAX_IMPORT_BYTES) {
            throw new Error("CSV file exceeds 5 MB limit.");
        }
        const rows = parseCsvLines(rawText);
        if (rows.length < 2) {
            throw new Error("CSV must include a header row and at least one device row.");
        }
        const header = rows[0].map((h) => h.toLowerCase());
        const idxName = header.findIndex((h) => h.includes("name"));
        const idxIp = header.findIndex((h) => h === "ip" || h.includes("ip"));
        const idxMac = header.findIndex((h) => h.includes("mac"));
        const idxOwner = header.findIndex((h) => h.includes("owner") || h.includes("employee"));
        const idxTrust = header.findIndex((h) => h.includes("trust") || h.includes("status"));
        if (idxName < 0) throw new Error("CSV header must contain a 'deviceName' (or 'name') column.");

        let imported = 0;
        let skipped = 0;
        for (let i = 1; i < rows.length; i++) {
            const r = rows[i];
            const name = r[idxName] || "";
            const ip = idxIp >= 0 ? (r[idxIp] || "") : "";
            const mac = idxMac >= 0 ? normalizeMac(r[idxMac] || "") : "";
            if (!name || (ip && !isValidIpv4(ip)) || (mac && !isValidMac(mac))) {
                skipped++;
                continue;
            }
            await saveHotspotClient({
                deviceName: name,
                ipAddress: ip,
                macAddress: mac,
                ownerEmployeeId: idxOwner >= 0 ? (r[idxOwner] || "") : "",
                trustStatus: idxTrust >= 0 && r[idxTrust] ? r[idxTrust] : "Under Review",
                approvalStatus: "Pending"
            });
            imported++;
        }

        await createAlert({
            severity: "LOW",
            alertType: "IMPORTED DEVICE RECORDS",
            target: "CSV_IMPORT",
            description: `Imported ${imported} hotspot inventory record(s) from CSV (${skipped} invalid row(s) skipped).`,
            source: "CSV_IMPORT"
        });
        await log("INFO", "IMPORT", `Imported ${imported} CSV hotspot client(s), skipped ${skipped}.`);
        return { imported, skipped };
    }

    // =========================================================================
    // EMPLOYEES CRUD (Local IndexedDB)
    // =========================================================================
    async function saveEmployee(payload, isEdit) {
        requireAdmin(isEdit ? "edit employees" : "add employees");
        const employeeId = String(payload.employeeId || "").trim();
        const name = String(payload.name || "").trim();
        const department = String(payload.department || "").trim();
        const email = String(payload.email || "").trim();
        const accessLevel = String(payload.accessLevel || "Standard").trim();

        if (!/^[A-Za-z0-9._-]{1,24}$/.test(employeeId)) {
            throw new Error("Employee ID must be 1-24 characters (letters, digits, ., _, -).");
        }
        if (!name || name.length > 100) {
            throw new Error("Employee name is required.");
        }
        if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            throw new Error("Invalid email address format.");
        }
        const existing = await DB.get("employees", employeeId);
        if (!isEdit && existing) {
            throw new Error(`Employee ID '${employeeId}' already exists.`);
        }
        const rec = {
            employeeId,
            name,
            department,
            email,
            accessLevel,
            createdAt: existing ? existing.createdAt : nowIso(),
            updatedAt: nowIso()
        };
        await DB.put("employees", rec);
        await log("INFO", "STAFF", `${isEdit ? "Updated" : "Added"} employee '${employeeId}' (${name}).`);
        await recordActivity(isEdit ? "EMPLOYEE_UPDATE" : "EMPLOYEE_CREATE", `${employeeId} (${name})`);
        return rec;
    }

    async function deleteEmployee(employeeId) {
        requireAdmin("delete employees");
        await DB.remove("employees", employeeId);
        await log("WARN", "STAFF", `Deleted employee '${employeeId}'.`);
        return true;
    }

    // =========================================================================
    // BROWSER NETWORK MONITOR (Honest Feature-Detected Capabilities Only)
    // =========================================================================
    function getBrowserNetworkDiagnostics() {
        const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection || null;
        return {
            online: Boolean(navigator.onLine),
            connectionApiSupported: Boolean(conn),
            effectiveType: conn && conn.effectiveType ? conn.effectiveType : "Not exposed by browser",
            type: conn && conn.type ? conn.type : "Not exposed by browser",
            downlinkMbps: conn && typeof conn.downlink === "number" ? `${conn.downlink} Mbps` : "Not exposed",
            rttMs: conn && typeof conn.rtt === "number" ? `${conn.rtt} ms` : "Not exposed",
            saveData: conn && typeof conn.saveData === "boolean" ? (conn.saveData ? "Enabled" : "Disabled") : "Not exposed",
            origin: window.location.origin,
            protocol: window.location.protocol,
            secureContext: Boolean(window.isSecureContext),
            userAgent: navigator.userAgent
        };
    }

    async function recordNetworkEvent(eventType, details) {
        const diag = getBrowserNetworkDiagnostics();
        const entry = {
            timestamp: nowIso(),
            eventType: String(eventType || "DIAGNOSTIC"),
            browserOnline: diag.online,
            effectiveType: diag.effectiveType,
            details: String(details || "")
        };
        try {
            await DB.add("networkHistory", entry);
        } catch (_) {}
        return entry;
    }

    // =========================================================================
    // ESP32 CONTROLS — MODE A: DEMONSTRATION | MODE B: REAL WEB SERIAL HARDWARE
    // =========================================================================
    async function saveEsp32Config(cfg) {
        requireAdmin("save ESP32 configuration");
        const existing = (await DB.get("esp32Config", "primary")) || { key: "primary", history: [] };
        const ip = String(cfg.deviceIp || "").trim();
        const mac = normalizeMac(cfg.macAddress || "");
        if (ip && !isValidIpv4(ip)) throw new Error("Invalid ESP32 IPv4 address.");
        if (mac && !isValidMac(mac)) throw new Error("Invalid ESP32 MAC address (AA:BB:CC:DD:EE:FF).");

        const history = Array.isArray(existing.history) ? [...existing.history] : [];
        history.unshift({
            timestamp: nowIso(),
            actor: runtime.session.username,
            change: `Saved ESP32 config (${cfg.deviceName || existing.deviceName}, mode=${cfg.mode || existing.mode})`
        });
        if (history.length > 25) history.length = 25;

        const updated = {
            ...existing,
            key: "primary",
            deviceName: String(cfg.deviceName || "ESP32-WROOM-32").trim(),
            deviceIp: ip,
            macAddress: mac,
            greenLedPin: String(cfg.greenLedPin || "GPIO 18").trim(),
            redLedPin: String(cfg.redLedPin || "GPIO 19").trim(),
            buzzerPin: String(cfg.buzzerPin || "GPIO 23 (BC547)").trim(),
            oledPins: String(cfg.oledPins || "GPIO 21 / GPIO 22 @ 0x3C").trim(),
            baudRate: Number(cfg.baudRate) || 115200,
            mode: cfg.mode === "REAL_HARDWARE" ? "REAL_HARDWARE" : "DEMONSTRATION",
            updatedAt: nowIso(),
            history
        };
        await DB.put("esp32Config", updated);
        await log("INFO", "ESP32", `Saved local ESP32 configuration (${updated.deviceName}, mode=${updated.mode}).`);
        return updated;
    }

    function playDemoBuzzerPreviewBeep() {
        try {
            const Ctx = window.AudioContext || window.webkitAudioContext;
            if (!Ctx) return false;
            const ctx = new Ctx();
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = "square";
            osc.frequency.value = 880;
            gain.gain.value = 0.06;
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start();
            setTimeout(() => {
                osc.stop();
                ctx.close().catch(() => {});
            }, 350);
            return true;
        } catch (_) {
            return false;
        }
    }

    async function triggerDemoEsp32Event(command, withAudioPreview) {
        requireAdmin("run ESP32 demonstration preview");
        const cmd = String(command || "STATUS").toUpperCase();
        const ts = nowIso();
        if (cmd === "ALERT") {
            runtime.demoEsp32.ledState = "ALERT";
            runtime.demoEsp32.buzzerActive = true;
            if (withAudioPreview) playDemoBuzzerPreviewBeep();
            await createAlert({
                severity: "MEDIUM",
                alertType: "DEMONSTRATION ESP32 ALERT",
                target: "DEMONSTRATION-ESP32",
                description: "[DEMONSTRATION] Simulated ESP32 alert & buzzer preview triggered in browser (no real hardware activated).",
                source: "ESP32_DEMONSTRATION"
            });
        } else if (cmd === "SAFE") {
            runtime.demoEsp32.ledState = "SAFE";
            runtime.demoEsp32.buzzerActive = false;
        }
        const entry = `[${fmtTime(ts)}] [DEMONSTRATION] Simulated ${cmd} event (LED=${runtime.demoEsp32.ledState}, BuzzerPreview=${runtime.demoEsp32.buzzerActive ? "ON" : "OFF"}) — NO real hardware transmitted.`;
        runtime.demoEsp32.lastEvent = `[DEMONSTRATION] ${cmd} (${fmtTime(ts)})`;
        runtime.demoEsp32.events.unshift(entry);
        if (runtime.demoEsp32.events.length > 40) runtime.demoEsp32.events.length = 40;
        await log("INFO", "ESP32", entry);
        return runtime.demoEsp32;
    }

    // Mode B: REAL HARDWARE MODE via Web Serial API (ONLY if browser + USB hardware support it)
    async function connectRealEsp32Serial(baudRate) {
        requireAdmin("connect real ESP32 hardware via Web Serial");
        if (!runtime.serial.supported) {
            throw new Error("Web Serial API is not supported by this browser. Real hardware connection is NOT AVAILABLE.");
        }
        const port = await navigator.serial.requestPort();
        await port.open({ baudRate: Number(baudRate) || 115200 });
        const info = port.getInfo ? port.getInfo() : {};
        runtime.serial.port = port;
        runtime.serial.connected = true;
        runtime.serial.portLabel = info.usbVendorId
            ? `USB Serial (VID:0x${info.usbVendorId.toString(16)}, PID:0x${(info.usbProductId || 0).toString(16)})`
            : "USB Web Serial Port";
        runtime.serial.confirmedState = null;
        runtime.serial.lastAck = "Connected — awaiting command ACK";
        runtime.serial.events.unshift(`[${fmtTime(nowIso())}] [REAL HARDWARE] Opened Web Serial port: ${runtime.serial.portLabel}`);
        await log("INFO", "ESP32", `Connected real ESP32 over Web Serial (${runtime.serial.portLabel}).`);
        return runtime.serial;
    }

    async function disconnectRealEsp32Serial() {
        try {
            if (runtime.serial.port) {
                await runtime.serial.port.close();
            }
        } catch (_) {}
        runtime.serial.port = null;
        runtime.serial.connected = false;
        runtime.serial.portLabel = "Not Connected";
        runtime.serial.confirmedState = null;
        runtime.serial.events.unshift(`[${fmtTime(nowIso())}] [REAL HARDWARE] Disconnected Web Serial port.`);
        await log("INFO", "ESP32", "Disconnected real ESP32 Web Serial port.");
    }

    async function sendRealEsp32SerialCommand(command) {
        requireAdmin("send real hardware command to ESP32");
        if (!runtime.serial.connected || !runtime.serial.port) {
            throw new Error("REAL ESP32 CONNECTION: NOT AVAILABLE. Connect a physical ESP32 via Web Serial first.");
        }
        const cmd = String(command || "").trim().toUpperCase();
        const port = runtime.serial.port;
        const writer = port.writable.getWriter();
        const t0 = performance.now();
        try {
            await writer.write(new TextEncoder().encode(cmd + "\n"));
        } finally {
            writer.releaseLock();
        }
        runtime.serial.lastCommand = `${cmd} (${fmtTime(nowIso())})`;

        // Read response line with 2500ms timeout (NEVER claim execution without real ACK)
        let ackLine = "";
        const reader = port.readable.getReader();
        const decoder = new TextDecoder();
        try {
            const timeoutPromise = new Promise((_, rej) => setTimeout(() => rej(new Error("Timed out waiting for ESP32 serial ACK (2500ms).")), 2500));
            const readPromise = (async () => {
                let buf = "";
                while (true) {
                    const { value, done } = await reader.read();
                    if (done) break;
                    buf += decoder.decode(value, { stream: true });
                    if (buf.includes("\n")) {
                        return buf.split(/\r?\n/)[0].trim();
                    }
                }
                return buf.trim();
            })();
            ackLine = await Promise.race([readPromise, timeoutPromise]);
        } finally {
            try { await reader.cancel(); } catch (_) {}
            reader.releaseLock();
        }

        const latencyMs = Math.round(performance.now() - t0);
        const upperAck = ackLine.toUpperCase();
        const confirmed = upperAck.includes("ACK:ALERT") || upperAck.includes("ACK:SAFE") || upperAck.startsWith("STATUS:");
        if (upperAck.includes("ACK:ALERT") || upperAck.includes("ALERT=1")) {
            runtime.serial.confirmedState = "ALERT";
        } else if (upperAck.includes("ACK:SAFE") || upperAck.includes("ALERT=0")) {
            runtime.serial.confirmedState = "SAFE";
        }
        runtime.serial.lastAck = `${ackLine || "No ACK"} (${latencyMs}ms)`;
        runtime.serial.lastHeartbeat = fmtTime(nowIso());
        const logLine = `[${fmtTime(nowIso())}] [REAL HARDWARE] TX -> ${cmd} | RX <- ${ackLine || "(empty)"} (${latencyMs}ms, confirmed=${confirmed})`;
        runtime.serial.events.unshift(logLine);
        await log(confirmed ? "INFO" : "WARN", "ESP32", logLine);
        if (!confirmed) {
            throw new Error(`Command '${cmd}' sent over Web Serial, but ESP32 did not return a valid ACK (received: '${ackLine || "nothing"}').`);
        }
        return { cmd, ackLine, latencyMs, confirmed };
    }

    // =========================================================================
    // OPT-IN LOCAL HARDWARE BRIDGE (PHYSICAL ESP32 + 30s HOTSPOT MONITOR)
    // Only invoked after the user explicitly clicks Connect in ESP32 Controls.
    // =========================================================================
    const HW_BRIDGE_SESSION_KEY = "wifinexus_hw_bridge_session";

    function restoreHwBridgeSession() {
        try {
            const raw = sessionStorage.getItem(HW_BRIDGE_SESSION_KEY);
            if (!raw) return;
            const parsed = JSON.parse(raw);
            if (parsed && parsed.baseUrl && parsed.token) {
                runtime.hwBridge.baseUrl = parsed.baseUrl;
                runtime.hwBridge.token = parsed.token;
                runtime.hwBridge.username = parsed.username || "admin";
                runtime.hwBridge.connected = true;
            }
        } catch (_) {}
    }

    async function hwFetch(path, options = {}, timeoutMs = 12000) {
        const base = String(runtime.hwBridge.baseUrl || "").replace(/\/+$/, "");
        if (!base) throw new Error("Local hardware bridge URL is not set.");
        const headers = { ...(options.headers || {}) };
        if (options.body !== undefined && options.body !== null && !headers["Content-Type"]) {
            headers["Content-Type"] = "application/json";
        }
        if (runtime.hwBridge.token) {
            headers["Authorization"] = `Bearer ${runtime.hwBridge.token}`;
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const resp = await window.fetch(base + path, {
                ...options,
                mode: "cors",
                credentials: "omit",
                headers,
                signal: controller.signal
            });
            const data = await resp.json().catch(() => ({}));
            if (resp.status === 401 && path !== "/api/auth/login") {
                disconnectHardwareBridge();
                throw new Error(data.error || "Local hardware bridge session expired. Reconnect in ESP32 Controls.");
            }
            if (!resp.ok) {
                throw new Error(data.error || `HTTP ${resp.status}`);
            }
            return data;
        } catch (err) {
            if (err && err.name === "AbortError") {
                throw new Error("Timed out reaching local WIFINEXUS hardware service.");
            }
            throw err;
        } finally {
            clearTimeout(timer);
        }
    }

    async function connectHardwareBridge(baseUrl, username, password) {
        requireAdmin("connect physical ESP32 & 30s hotspot hardware service");
        const cleanUrl = String(baseUrl || "").trim().replace(/\/+$/, "");
        if (!/^https?:\/\/[a-z0-9.-]+(?::\d+)?$/i.test(cleanUrl)) {
            throw new Error("Enter a valid local hardware service URL (e.g. http://127.0.0.1:8085).");
        }
        runtime.hwBridge.baseUrl = cleanUrl;
        runtime.hwBridge.token = "";
        const auth = await hwFetch("/api/auth/login", {
            method: "POST",
            body: JSON.stringify({ username: String(username || "").trim(), password: String(password || "") })
        });
        if (!auth || !auth.token) {
            throw new Error("Authentication failed on local hardware service.");
        }
        runtime.hwBridge.token = auth.token;
        runtime.hwBridge.username = auth.username || username;
        runtime.hwBridge.connected = true;
        runtime.hwBridge.lastError = "";
        sessionStorage.setItem(HW_BRIDGE_SESSION_KEY, JSON.stringify({
            baseUrl: cleanUrl,
            token: auth.token,
            username: runtime.hwBridge.username
        }));
        await syncHardwareBridge();
        await log("INFO", "ESP32", `Connected live physical ESP32 & 30s Hotspot Monitor service (${cleanUrl}).`);
        return runtime.hwBridge;
    }

    function disconnectHardwareBridge() {
        runtime.hwBridge.connected = false;
        runtime.hwBridge.token = "";
        runtime.hwBridge.esp32 = null;
        runtime.hwBridge.network = null;
        runtime.hwBridge.alerts = [];
        runtime.hwBridge.lastError = "";
        sessionStorage.removeItem(HW_BRIDGE_SESSION_KEY);
    }

    async function syncHardwareBridge() {
        if (!runtime.hwBridge.connected || !runtime.hwBridge.token) return null;
        try {
            const [esp, net, al] = await Promise.all([
                hwFetch("/api/esp32", { method: "GET" }, 10000),
                hwFetch("/api/network", { method: "GET" }, 10000),
                hwFetch("/api/alerts", { method: "GET" }, 10000)
            ]);
            runtime.hwBridge.esp32 = esp;
            runtime.hwBridge.network = net;
            runtime.hwBridge.alerts = (al && Array.isArray(al.alerts)) ? al.alerts : [];
            runtime.hwBridge.lastSyncAt = nowIso();
            runtime.hwBridge.lastError = "";
            return runtime.hwBridge;
        } catch (err) {
            runtime.hwBridge.lastError = err.message || "Hardware sync error";
            throw err;
        }
    }

    async function sendHardwareEsp32Command(command) {
        requireAdmin("send real hardware commands to ESP32");
        if (!runtime.hwBridge.connected) {
            throw new Error("Physical ESP32 hardware bridge is not connected.");
        }
        const cmd = String(command || "").trim().toUpperCase();
        const res = await hwFetch("/api/esp32/command", {
            method: "POST",
            body: JSON.stringify({ command: cmd })
        }, 15000);
        await syncHardwareBridge();
        await log("INFO", "ESP32", `Real ESP32 command ${cmd} -> ${res.deliveryStatus || "OK"} (${res.ackMessage || "ACK"}, ${res.latencyMs ?? 0}ms).`);
        return res;
    }

    async function triggerHardwareScan() {
        requireAdmin("trigger live hotspot scan");
        const res = await hwFetch("/api/network/scan", { method: "POST", body: "{}" }, 60000);
        await syncHardwareBridge();
        await log("INFO", "HOTSPOT", `Live hotspot scan completed: ${res.lastMessage || "OK"}`);
        return res;
    }

    async function toggleHardwareAutoScan(enabled) {
        requireAdmin("toggle 30-second hotspot auto-scan");
        const res = await hwFetch("/api/network/auto-scan", {
            method: "POST",
            body: JSON.stringify({ enabled: Boolean(enabled), intervalSeconds: 30 })
        }, 12000);
        await syncHardwareBridge();
        return res;
    }

    async function authorizeHardwareHost(ipAddress, macAddress, hostname) {
        requireAdmin("authorize live hotspot device");
        const res = await hwFetch("/api/network/authorize-host", {
            method: "POST",
            body: JSON.stringify({ ipAddress, macAddress: macAddress || "", hostname: hostname || "" })
        }, 15000);
        await syncHardwareBridge();
        await log("INFO", "DEVICES", `Authorized live hotspot device ${res.deviceName} (${ipAddress}) -> globalSafe=${res.globalSafe}`);
        return res;
    }

    async function resolveHardwareAlert(alertId) {
        requireAdmin("resolve hardware security alert");
        const res = await hwFetch("/api/alerts/resolve", {
            method: "POST",
            body: JSON.stringify({ alertId: Number(alertId) })
        }, 15000);
        await syncHardwareBridge();
        await log("INFO", "ALERT", `Resolved live hardware alert #${alertId} -> globalSafe=${res.globalSafe}`);
        return res;
    }

    async function resolveAllHardwareAlerts() {
        requireAdmin("resolve all hardware security alerts");
        const res = await hwFetch("/api/alerts/resolve-all", {
            method: "POST",
            body: "{}"
        }, 15000);
        await syncHardwareBridge();
        await log("INFO", "ALERT", `Resolved all (${res.resolvedCount || 0}) live hardware alerts -> globalSafe=${res.globalSafe}`);
        return res;
    }

    // =========================================================================
    // FULL SNAPSHOT AGGREGATOR FOR UI RENDERERS
    // =========================================================================
    async function loadDashboardState() {
        const [
            devices,
            hotspotInventory,
            alerts,
            riskAssessments,
            networkHistory,
            appLogs,
            activityHistory,
            employees,
            admins,
            esp32Config,
            riskRules,
            storeCounts,
            storageEstimate
        ] = await Promise.all([
            DB.getAll("devices"),
            DB.getAll("hotspotInventory"),
            DB.getAll("alerts"),
            DB.getAll("riskAssessments"),
            DB.getAll("networkHistory"),
            DB.getAll("appLogs"),
            DB.getAll("activityHistory"),
            DB.getAll("employees"),
            DB.getAll("admins"),
            DB.get("esp32Config", "primary"),
            getRiskRules(),
            DB.getStoreCounts(),
            DB.getStorageEstimate()
        ]);

        // Sort newest first where appropriate
        alerts.sort((a, b) => (b.alertId || 0) - (a.alertId || 0));
        riskAssessments.sort((a, b) => (b.assessmentId || 0) - (a.assessmentId || 0));
        networkHistory.sort((a, b) => (b.eventId || 0) - (a.eventId || 0));
        appLogs.sort((a, b) => (b.logId || 0) - (a.logId || 0));
        activityHistory.sort((a, b) => (b.activityId || 0) - (a.activityId || 0));

        // Deterministic live risk evaluation on current records
        const deviceRiskScores = devices.map((d) => evaluateDeviceDeterministic(d, alerts, riskRules));
        let overallRiskPct = 0;
        let overallSafetyPct = 0;
        let riskCategory = "No Data";
        if (deviceRiskScores.length > 0) {
            const avg = deviceRiskScores.reduce((s, r) => s + r.riskPercentage, 0) / deviceRiskScores.length;
            const maxR = deviceRiskScores.reduce((m, r) => Math.max(m, r.riskPercentage), 0);
            overallRiskPct = Math.min(100, Math.round(avg * 0.7 + maxR * 0.3));
            overallSafetyPct = 100 - overallRiskPct;
            riskCategory = classifyRisk(overallRiskPct);
        }

        const totalDevices = devices.length;
        const registeredDevices = devices.filter((d) => d.registrationStatus === "Registered" && d.status !== "Unregistered").length;
        const unknownDevices = devices.filter((d) => d.status === "Unknown" || d.status === "Unregistered").length;
        const safeDevices = devices.filter((d) => d.status === "Trusted" || (d.status === "Registered" && d.adminReviewStatus === "Approved")).length;
        const suspiciousDevices = devices.filter((d) => d.status === "Suspicious" || d.status === "Under Review").length;
        const blockedDevices = devices.filter((d) => d.status === "Blocked").length;
        const openAlerts = alerts.filter((a) => a.status !== "RESOLVED").length;

        const lastBackupPref = await DB.get("preferences", "lastBackupAt");
        const dbStatus = DB.getStatus();
        if (lastBackupPref && lastBackupPref.value) {
            dbStatus.lastBackupAt = lastBackupPref.value;
        }

        return {
            session: getSession(),
            runtime,
            dbStatus,
            storeCounts,
            storageEstimate,
            browserNetwork: getBrowserNetworkDiagnostics(),
            riskRules,
            overview: {
                totalDevices,
                knownDevices: registeredDevices,
                unknownDevices,
                safeDevices,
                suspiciousDevices,
                blockedDevices,
                overallRiskPct,
                overallSafetyPct,
                riskCategory,
                openAlerts,
                totalAlerts: alerts.length,
                totalEmployees: employees.length,
                hotspotInventoryCount: hotspotInventory.length
            },
            deviceRiskScores,
            devices,
            hotspotInventory,
            alerts,
            riskAssessments,
            networkHistory,
            appLogs,
            activityHistory,
            employees,
            admins,
            esp32Config
        };
    }

    window.WifinexusService = {
        DEVICE_STATES,
        DEFAULT_RISK_RULES,
        runtime,
        initialize,
        getSession,
        isAdmin,
        login,
        logout,
        registerLocalAccount,
        toggleAccountStatus,
        deleteLocalAccount,
        getRiskRules,
        saveRiskRules,
        classifyRisk,
        evaluateDeviceDeterministic,
        evaluateAllDevicesAndSnapshot,
        createAlert,
        acknowledgeAlert,
        resolveAlert,
        resolveAllOpenAlerts,
        saveDevice,
        updateDeviceState,
        deleteDevice,
        saveHotspotClient,
        reviewHotspotClient,
        promoteHotspotToDevice,
        deleteHotspotClient,
        importHotspotCsv,
        toCsv,
        saveEmployee,
        deleteEmployee,
        getBrowserNetworkDiagnostics,
        recordNetworkEvent,
        saveEsp32Config,
        triggerDemoEsp32Event,
        connectRealEsp32Serial,
        disconnectRealEsp32Serial,
        sendRealEsp32SerialCommand,
        connectHardwareBridge,
        disconnectHardwareBridge,
        syncHardwareBridge,
        sendHardwareEsp32Command,
        triggerHardwareScan,
        toggleHardwareAutoScan,
        authorizeHardwareHost,
        resolveHardwareAlert,
        resolveAllHardwareAlerts,
        loadDashboardState,
        log,
        recordActivity,
        fmtTime,
        normalizeMac,
        isValidIpv4,
        isValidMac,
        lookupManufacturer
    };
})();
