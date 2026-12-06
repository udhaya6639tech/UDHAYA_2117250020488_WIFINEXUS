(() => {
    "use strict";

    // =========================================================================
    // LIVE-ONLY APPLICATION STATE (Zero Simulated / Demo Data, Zero Localhost Defaults)
    // =========================================================================
    const STORAGE_KEY_URL = "wifinexus_custom_backend_url";
    const STORAGE_KEY_PUBLISHED = "wifinexus_last_published_url";
    const SESSION_KEY_TOKEN = "wifinexus_session_token";
    const SESSION_KEY_USER = "wifinexus_session_user";

    const state = {
        connectionState: "DISCONNECTED", // CONNECTED | DISCONNECTED | BACKEND_UNAVAILABLE
        authenticated: false,
        username: sessionStorage.getItem(SESSION_KEY_USER) || "",
        sessionToken: sessionStorage.getItem(SESSION_KEY_TOKEN) || "",
        publishedBackendUrl: "",
        backendUrl: "",
        currentPage: "overview",
        editingDeviceId: null,
        editingEmployeeId: null,
        health: null,
        overview: null,
        devices: [],
        alerts: [],
        network: null,
        server: null,
        esp32: null,
        database: null,
        auditLogs: [],
        appLogs: [],
        employees: [],
        admins: [],
        info: null
    };

    const PAGE_META = {
        overview: ["Overview Dashboard", "Live Cloud Java API, Persistent External MySQL, and Global Security State"],
        devices: ["Wi-Fi Devices", "Manage real MySQL devices with honest AP enforcement states"],
        accesslists: ["Authorized & Unauthorized Lists", "Live policy view backed by persistent cloud MySQL"],
        network: ["Network Monitor", "Live Ubuntu Nmap discovery relayed via optional Laptop Bridge Agent"],
        alerts: ["Security Alerts", "Track and resolve live MySQL security incidents"],
        server: ["Server Monitor", "Live Docker Java API telemetry, JDBC pool stats, and TCP security logs"],
        esp32: ["ESP32 Controls", "Physical ESP32-WROOM-32 TCP port 5000 status & GPIO 18/19 LED controls"],
        database: ["Database Monitor", "Live external MySQL health, table counts, and enforcement audit trail"],
        logs: ["Application Logs", "Real password-redacted backend logs from the cloud Java server"],
        staff: ["Admin & Staff Management", "Manage corporate employees and PBKDF2 administrator accounts in MySQL"],
        about: ["Application Information", "Live Render Docker runtime metadata & independent cloud architecture"]
    };

    const $ = (id) => document.getElementById(id);

    function esc(str) {
        return String(str ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function showToast(message) {
        const toast = $("toast");
        toast.textContent = message;
        toast.classList.remove("hidden");
        clearTimeout(showToast._t);
        showToast._t = setTimeout(() => toast.classList.add("hidden"), 4500);
    }

    function formatEnforcementBadge(enfStatus) {
        const code = String(enfStatus || "MONITORING_ONLY").toUpperCase();
        if (code === "ENFORCED_ALLOW") {
            return '<span class="badge badge-green">NETWORK ENFORCEMENT SUCCESSFUL</span>';
        }
        if (code === "ENFORCED_BLOCK") {
            return '<span class="badge badge-danger">NETWORK ENFORCEMENT SUCCESSFUL (DENIED)</span>';
        }
        if (code === "ENFORCEMENT_FAILED") {
            return '<span class="badge badge-danger">NETWORK ENFORCEMENT FAILED</span>';
        }
        if (code === "ENFORCEMENT_PENDING") {
            return '<span class="badge badge-cyan">ENFORCEMENT PENDING</span>';
        }
        return '<span class="badge badge-amber">MONITORING ONLY</span>';
    }

    // Prevent HTTP 405 from ever posting to static GitHub Pages or malformed URLs
    function normalizeValidBackendUrl(raw) {
        if (!raw || typeof raw !== "string") return "";
        const cleaned = raw.trim().replace(/\/+$/, "");
        if (!/^https:\/\/[a-z0-9.-]+(?::\d+)?$/i.test(cleaned)) {
            return "";
        }
        try {
            const u = new URL(cleaned);
            if (u.hostname.endsWith(".github.io")) {
                return "";
            }
            return u.origin;
        } catch (_) {
            return "";
        }
    }

    // =========================================================================
    // BACKEND URL DISCOVERY (backend-config.json -> ?api= -> localStorage)
    // =========================================================================
    async function resolveBackendUrl() {
        try {
            const resp = await fetch(`./backend-config.json?t=${Date.now()}`, { cache: "no-store" });
            if (resp.ok) {
                const cfg = await resp.json();
                const validPub = normalizeValidBackendUrl(cfg && cfg.apiBaseUrl);
                if (validPub) {
                    state.publishedBackendUrl = validPub;
                }
            }
        } catch (_) {
            // Optional config file
        }

        const params = new URLSearchParams(window.location.search);
        const queryApi = normalizeValidBackendUrl(params.get("api"));
        if (queryApi) {
            localStorage.setItem(STORAGE_KEY_URL, queryApi);
            state.backendUrl = queryApi;
            return state.backendUrl;
        }

        const lastPublished = localStorage.getItem(STORAGE_KEY_PUBLISHED) || "";
        const customUrl = normalizeValidBackendUrl(localStorage.getItem(STORAGE_KEY_URL) || "");

        if (state.publishedBackendUrl && state.publishedBackendUrl !== lastPublished) {
            localStorage.setItem(STORAGE_KEY_PUBLISHED, state.publishedBackendUrl);
            localStorage.removeItem(STORAGE_KEY_URL);
            state.backendUrl = state.publishedBackendUrl;
            return state.backendUrl;
        }

        state.backendUrl = customUrl || state.publishedBackendUrl || "";
        return state.backendUrl;
    }

    // =========================================================================
    // LIVE REST API CLIENT
    // =========================================================================
    async function apiFetch(path, options = {}, timeoutMs = 20000) {
        const base = normalizeValidBackendUrl(state.backendUrl);
        if (!base) {
            const err = new Error("No valid HTTPS cloud backend URL configured (GitHub Pages cannot handle API POST requests).");
            err.isNetworkError = true;
            throw err;
        }
        const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
        if (state.sessionToken) {
            headers["Authorization"] = `Bearer ${state.sessionToken}`;
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const resp = await fetch(base + path, {
                ...options,
                headers,
                signal: controller.signal
            });
            const data = await resp.json().catch(() => ({}));
            if (resp.status === 401 && path !== "/api/auth/login") {
                clearSession();
                const err = new Error(data.error || "Session expired. Please sign in again.");
                err.status = 401;
                throw err;
            }
            if (!resp.ok) {
                const err = new Error(data.error || `HTTP ${resp.status}`);
                err.status = resp.status;
                err.payload = data;
                throw err;
            }
            return data;
        } catch (err) {
            if (err.name === "AbortError") {
                const timeoutErr = new Error("Request timed out waiting for the Render Java backend (free tier may be waking up).");
                timeoutErr.isNetworkError = true;
                throw timeoutErr;
            }
            if (!err.status) {
                err.isNetworkError = true;
            }
            throw err;
        } finally {
            clearTimeout(timer);
        }
    }

    function clearSession() {
        state.authenticated = false;
        state.sessionToken = "";
        state.username = "";
        sessionStorage.removeItem(SESSION_KEY_TOKEN);
        sessionStorage.removeItem(SESSION_KEY_USER);
    }

    function clearOperationalData() {
        state.overview = null;
        state.devices = [];
        state.alerts = [];
        state.network = null;
        state.server = null;
        state.esp32 = null;
        state.database = null;
        state.auditLogs = [];
        state.appLogs = [];
        state.employees = [];
        state.admins = [];
        state.info = null;
    }

    // =========================================================================
    // HEALTH CHECK & LIVE DATA SYNC (ALL 9 DESKTOP MODULES)
    // =========================================================================
    async function probeBackendAndSync() {
        if (!normalizeValidBackendUrl(state.backendUrl)) {
            state.health = null;
            state.connectionState = "BACKEND_UNAVAILABLE";
            clearOperationalData();
            renderAll();
            return false;
        }
        try {
            const health = await apiFetch("/api/health", { method: "GET" }, 30000);
            state.health = health;
            state.connectionState = "CONNECTED";

            if (state.sessionToken) {
                try {
                    const me = await apiFetch("/api/auth/me", { method: "GET" }, 12000);
                    state.authenticated = Boolean(me.authenticated);
                    state.username = me.username || state.username;
                    sessionStorage.setItem(SESSION_KEY_USER, state.username);
                } catch (_) {
                    clearSession();
                }
            }

            if (state.authenticated) {
                await syncAllLiveData();
            } else {
                clearOperationalData();
                renderAll();
            }
            return true;
        } catch (_) {
            state.health = null;
            state.connectionState = "BACKEND_UNAVAILABLE";
            clearOperationalData();
            renderAll();
            return false;
        }
    }

    async function syncAllLiveData() {
        if (!state.authenticated) {
            renderAll();
            return;
        }
        try {
            const [
                overview, devRes, alertRes, netRes, srvRes,
                espRes, dbRes, auditRes, logsRes, empRes, admRes, infoRes
            ] = await Promise.all([
                apiFetch("/api/overview"),
                apiFetch("/api/devices"),
                apiFetch("/api/alerts"),
                apiFetch("/api/network"),
                apiFetch("/api/server"),
                apiFetch("/api/esp32"),
                apiFetch("/api/database"),
                apiFetch("/api/audit"),
                apiFetch("/api/logs"),
                apiFetch("/api/employees"),
                apiFetch("/api/admins"),
                apiFetch("/api/info")
            ]);

            state.connectionState = "CONNECTED";
            state.overview = overview;
            state.devices = devRes.devices || [];
            state.alerts = alertRes.alerts || [];
            state.network = netRes;
            state.server = srvRes;
            state.esp32 = espRes;
            state.database = dbRes;
            state.auditLogs = auditRes.logs || [];
            state.appLogs = logsRes.logs || [];
            state.employees = empRes.employees || [];
            state.admins = admRes.admins || [];
            state.info = infoRes;
            renderAll();
        } catch (err) {
            if (err.isNetworkError) {
                state.connectionState = "BACKEND_UNAVAILABLE";
                clearOperationalData();
            } else if (err.status === 401) {
                state.connectionState = "CONNECTED";
                clearSession();
                clearOperationalData();
            }
            renderAll();
            throw err;
        }
    }

    // =========================================================================
    // AUTHENTICATION & FIRST-RUN CLOUD ADMIN SETUP
    // =========================================================================
    async function handleSetupSubmit(e) {
        e.preventDefault();
        const username = $("setupUsername").value.trim();
        const password = $("setupPassword").value;
        const fb = $("setupFeedback");
        const btn = $("setupSubmitBtn");

        btn.disabled = true;
        fb.textContent = "Creating initial administrator in cloud MySQL...";
        try {
            await apiFetch("/api/auth/setup", {
                method: "POST",
                body: JSON.stringify({ username, password })
            });
            $("setupPassword").value = "";
            $("loginUsername").value = username;
            showToast(`Administrator '${username}' created. Sign in now.`);
            await probeBackendAndSync();
        } catch (err) {
            fb.textContent = err.message || "Could not create initial administrator.";
        } finally {
            btn.disabled = false;
        }
    }

    async function handleLoginSubmit(e) {
        e.preventDefault();
        const username = $("loginUsername").value.trim();
        const password = $("loginPassword").value;
        const fb = $("loginFeedback");
        const btn = $("loginSubmitBtn");

        if (!username || !password) {
            fb.textContent = "Enter both administrator username and password.";
            return;
        }

        btn.disabled = true;
        btn.textContent = "Verifying with Render Java Backend...";
        fb.textContent = "";

        try {
            const res = await apiFetch("/api/auth/login", {
                method: "POST",
                body: JSON.stringify({ username, password })
            });
            state.sessionToken = res.token;
            state.username = res.username;
            state.authenticated = true;
            state.connectionState = "CONNECTED";
            sessionStorage.setItem(SESSION_KEY_TOKEN, res.token);
            sessionStorage.setItem(SESSION_KEY_USER, res.username);
            $("loginPassword").value = "";

            await syncAllLiveData();
            showToast(`Signed in as ${res.username}.`);
        } catch (err) {
            if (err.isNetworkError) {
                state.connectionState = "BACKEND_UNAVAILABLE";
                fb.textContent = `BACKEND UNAVAILABLE: ${err.message}`;
            } else {
                fb.textContent = err.message || "Authentication failed.";
            }
            renderChrome();
        } finally {
            btn.disabled = false;
            btn.textContent = "Sign In to Live System";
        }
    }

    async function handleLogout() {
        try {
            await apiFetch("/api/auth/logout", { method: "POST", body: "{}" });
        } catch (_) {
            // Always clear client session
        }
        clearSession();
        clearOperationalData();
        state.connectionState = state.health ? "CONNECTED" : "DISCONNECTED";
        renderAll();
        showToast("Signed out of WIFINEXUS.");
    }

    // =========================================================================
    // LIVE OPERATIONAL ACTIONS (DEVICES, ALERTS, NETWORK, ESP32, LOGS, STAFF)
    // =========================================================================
    async function handleDeviceAction(action, deviceId) {
        const device = state.devices.find((d) => d.deviceId === deviceId);
        if (!device) return;

        if (action === "edit") {
            openDeviceModal(device);
            return;
        }
        if (action === "delete") {
            if (!window.confirm(`Delete device '${device.deviceName}' (${device.deviceId}, ${device.ipAddress}) from MySQL?`)) {
                return;
            }
            try {
                const res = await apiFetch("/api/devices/delete", {
                    method: "POST",
                    body: JSON.stringify({ deviceId })
                });
                showToast(res.deleted ? `Deleted device ${deviceId} from MySQL.` : `Device ${deviceId} was not deleted.`);
                await syncAllLiveData();
            } catch (err) {
                showToast(`Delete failed: ${err.message}`);
            }
            return;
        }

        const endpointMap = {
            authorize: "/api/devices/authorize",
            unauthorized: "/api/devices/unauthorized",
            verify: "/api/devices/verify"
        };
        const endpoint = endpointMap[action];
        if (!endpoint) return;

        try {
            const res = await apiFetch(endpoint, {
                method: "POST",
                body: JSON.stringify({ deviceId })
            });
            showToast(`${device.deviceName}: ${res.displayStatus || res.state}`);
            await syncAllLiveData();
        } catch (err) {
            showToast(`Action failed: ${err.message}`);
        }
    }

    function openDeviceModal(existing = null) {
        state.editingDeviceId = existing ? existing.deviceId : null;
        $("deviceModalTitle").textContent = existing ? `Edit Device (${existing.deviceId})` : "Register Wi-Fi Device";
        $("devIdInput").value = existing ? existing.deviceId : "";
        $("devIdInput").disabled = Boolean(existing);
        $("devNameInput").value = existing ? existing.deviceName : "";
        $("devIpInput").value = existing ? existing.ipAddress : "";
        $("devMacInput").value = existing ? (existing.macAddress || "") : "";
        $("devTypeInput").value = existing ? (existing.deviceType || "Other") : "Laptop";
        $("devStatusInput").value = existing ? existing.authorizationStatus : "AUTHORIZED";
        $("deviceModalFeedback").textContent = "";
        $("saveDeviceBtn").textContent = existing ? "Update in MySQL" : "Register in MySQL";
        $("deviceModal").classList.remove("hidden");
    }

    async function handleSaveDevice() {
        const deviceId = $("devIdInput").value.trim();
        const deviceName = $("devNameInput").value.trim();
        const ipAddress = $("devIpInput").value.trim();
        const macAddress = $("devMacInput").value.trim();
        const deviceType = $("devTypeInput").value;
        const authorizationStatus = $("devStatusInput").value;
        const fb = $("deviceModalFeedback");
        const btn = $("saveDeviceBtn");

        if (!deviceId || !deviceName || !ipAddress) {
            fb.textContent = "Device ID, Device Name, and IPv4 Address are required.";
            return;
        }

        btn.disabled = true;
        fb.textContent = "Saving to persistent MySQL...";
        try {
            const endpoint = state.editingDeviceId ? "/api/devices/update" : "/api/devices";
            const res = await apiFetch(endpoint, {
                method: "POST",
                body: JSON.stringify({ deviceId, deviceName, ipAddress, macAddress, deviceType, authorizationStatus })
            });
            $("deviceModal").classList.add("hidden");
            const enfMsg = res.enforcement ? ` (${res.enforcement.displayStatus || res.enforcement.state})` : "";
            showToast(`${state.editingDeviceId ? "Updated" : "Registered"} ${deviceName}${enfMsg}`);
            await syncAllLiveData();
        } catch (err) {
            fb.textContent = err.message || "Failed to save device.";
        } finally {
            btn.disabled = false;
        }
    }

    function openEmployeeModal(existing = null) {
        state.editingEmployeeId = existing ? existing.employeeId : null;
        $("employeeModalTitle").textContent = existing ? `Edit Employee (${existing.employeeId})` : "Add Employee";
        $("empIdInput").value = existing ? existing.employeeId : "";
        $("empIdInput").disabled = Boolean(existing);
        $("empNameInput").value = existing ? existing.name : "";
        $("empDeptInput").value = existing ? (existing.department || "") : "";
        $("empEmailInput").value = existing ? (existing.email || "") : "";
        $("empAccessInput").value = existing ? (existing.accessLevel || "Standard") : "Standard";
        $("employeeModalFeedback").textContent = "";
        $("saveEmployeeBtn").textContent = existing ? "Update Employee" : "Save Employee";
        $("employeeModal").classList.remove("hidden");
    }

    async function handleSaveEmployee() {
        const employeeId = $("empIdInput").value.trim();
        const name = $("empNameInput").value.trim();
        const department = $("empDeptInput").value.trim();
        const email = $("empEmailInput").value.trim();
        const accessLevel = $("empAccessInput").value;
        const fb = $("employeeModalFeedback");
        const btn = $("saveEmployeeBtn");

        if (!employeeId || !name) {
            fb.textContent = "Employee ID and Full Name are required.";
            return;
        }
        btn.disabled = true;
        fb.textContent = "Saving employee to MySQL...";
        try {
            const endpoint = state.editingEmployeeId ? "/api/employees/update" : "/api/employees";
            await apiFetch(endpoint, {
                method: "POST",
                body: JSON.stringify({ employeeId, name, department, email, accessLevel })
            });
            $("employeeModal").classList.add("hidden");
            showToast(`${state.editingEmployeeId ? "Updated" : "Added"} employee ${name}.`);
            await syncAllLiveData();
        } catch (err) {
            fb.textContent = err.message || "Failed to save employee.";
        } finally {
            btn.disabled = false;
        }
    }

    async function handleDeleteEmployee(employeeId) {
        if (!window.confirm(`Delete employee '${employeeId}' from MySQL?`)) return;
        try {
            await apiFetch("/api/employees/delete", {
                method: "POST",
                body: JSON.stringify({ employeeId })
            });
            showToast(`Deleted employee ${employeeId}.`);
            await syncAllLiveData();
        } catch (err) {
            showToast(`Delete employee failed: ${err.message}`);
        }
    }

    async function handleAddAdmin(e) {
        e.preventDefault();
        const username = $("newAdminUser").value.trim();
        const password = $("newAdminPass").value;
        const fb = $("addAdminFeedback");
        const btn = $("addAdminBtn");
        btn.disabled = true;
        fb.textContent = "Creating administrator in MySQL...";
        try {
            await apiFetch("/api/admins", {
                method: "POST",
                body: JSON.stringify({ username, password })
            });
            $("newAdminUser").value = "";
            $("newAdminPass").value = "";
            fb.textContent = `Administrator '${username}' created.`;
            showToast(`Created administrator '${username}'.`);
            await syncAllLiveData();
        } catch (err) {
            fb.textContent = err.message || "Failed to create administrator.";
        } finally {
            btn.disabled = false;
        }
    }

    async function handleResolveAlert(alertId) {
        try {
            await apiFetch("/api/alerts/resolve", {
                method: "POST",
                body: JSON.stringify({ alertId: Number(alertId) })
            });
            showToast(`Alert #${alertId} resolved in MySQL.`);
            await syncAllLiveData();
        } catch (err) {
            showToast(`Could not resolve alert: ${err.message}`);
        }
    }

    async function handleResolveAllAlerts() {
        try {
            const res = await apiFetch("/api/alerts/resolve-all", { method: "POST", body: "{}" });
            showToast(`Resolved ${res.resolvedCount || 0} open alert(s) in MySQL.`);
            await syncAllLiveData();
        } catch (err) {
            showToast(`Resolve all failed: ${err.message}`);
        }
    }

    async function handleNetworkScan() {
        const btn = $("runNetworkScanBtn");
        btn.disabled = true;
        btn.textContent = "Running Live Nmap Scan...";
        try {
            const netRes = await apiFetch("/api/network/scan", { method: "POST", body: "{}" }, 60000);
            state.network = netRes;
            await syncAllLiveData();
            showToast("Live Ubuntu Nmap scan completed.");
        } catch (err) {
            showToast(`Live Nmap scan failed: ${err.message}`);
        } finally {
            btn.disabled = false;
            btn.textContent = "Run Live Network Scan";
        }
    }

    async function handleEsp32Command(command) {
        const fb = $("espCmdFeedback");
        fb.textContent = `Sending ${command} to physical ESP32...`;
        try {
            const res = await apiFetch("/api/esp32/command", {
                method: "POST",
                body: JSON.stringify({ command })
            }, 15000);
            fb.textContent = `Confirmed: Sent ${res.command} to ESP32 (${res.esp32Ip || "hardware"}).`;
            showToast(`ESP32 command confirmed: ${res.command}`);
            await syncAllLiveData();
        } catch (err) {
            fb.textContent = `Command rejected: ${err.message}`;
            showToast(`ESP32 command failed: ${err.message}`);
        }
    }

    async function handleClearLogs() {
        try {
            await apiFetch("/api/logs/clear", { method: "POST", body: "{}" });
            showToast("Cleared backend in-memory log buffer.");
            await syncAllLiveData();
        } catch (err) {
            showToast(`Clear logs failed: ${err.message}`);
        }
    }

    // =========================================================================
    // NAVIGATION
    // =========================================================================
    function switchPage(pageId) {
        state.currentPage = pageId;
        document.querySelectorAll(".page").forEach((p) => p.classList.remove("active"));
        const target = $(`page-${pageId}`);
        if (target) target.classList.add("active");

        document.querySelectorAll(".nav-item").forEach((btn) => {
            btn.classList.toggle("active", btn.dataset.page === pageId);
        });

        const meta = PAGE_META[pageId] || ["WIFINEXUS", ""];
        $("pageTitle").textContent = meta[0];
        $("pageSubtitle").textContent = meta[1];
        closeMobileSidebar();
    }

    function openMobileSidebar() {
        $("sidebar").classList.add("open");
        $("mobileOverlay").classList.add("visible");
    }

    function closeMobileSidebar() {
        $("sidebar").classList.remove("open");
        $("mobileOverlay").classList.remove("visible");
    }

    // =========================================================================
    // RENDERING (Strictly Real Backend Data)
    // =========================================================================
    function renderAll() {
        renderChrome();
        if (!state.authenticated || state.connectionState !== "CONNECTED") {
            $("authGate").classList.remove("hidden");
            $("dashboardMain").classList.add("hidden");
            renderAuthGate();
            return;
        }
        $("authGate").classList.add("hidden");
        $("dashboardMain").classList.remove("hidden");
        renderOverview();
        renderDevices();
        renderAccessLists();
        renderNetwork();
        renderAlerts();
        renderServer();
        renderEsp32();
        renderDatabase();
        renderAppLogs();
        renderStaff();
        renderAbout();
    }

    function renderChrome() {
        const connected = state.connectionState === "CONNECTED";
        const unavailable = state.connectionState === "BACKEND_UNAVAILABLE";

        const connLabel = connected
            ? (state.authenticated ? "CONNECTED" : "CONNECTED · SIGN IN")
            : (unavailable ? "BACKEND UNAVAILABLE" : "DISCONNECTED");

        $("modePill").textContent = connLabel;
        $("modePill").className = "status-pill " + (connected ? "pill-live" : "pill-alert");

        $("sidebarModeText").textContent = connLabel;
        $("sidebarModeText").className = "mini-value " + (connected ? "text-green" : "text-red");
        $("sidebarUserText").textContent = state.authenticated ? `Admin: ${state.username}` : "Not signed in";
        $("logoutBtn").classList.toggle("hidden", !state.authenticated);

        const banner = $("modeBanner");
        if (connected && state.authenticated) {
            const bridgeNote = state.overview && state.overview.cloudMode
                ? (state.overview.bridgeConnected
                        ? ` · Optional Bridge CONNECTED (${esc(state.overview.bridgeHost)})`
                        : " · Optional Hardware Bridge OFFLINE (Cloud DB & Web SOC active 24/7)")
                : "";
            banner.className = "mode-banner mode-banner-live";
            banner.querySelector(".mode-banner-text").innerHTML =
                `<strong>CONNECTED (${esc(state.backendUrl)}):</strong> Independent Render Java REST API + External MySQL${bridgeNote}.`;
        } else if (connected && !state.authenticated) {
            banner.className = "mode-banner mode-banner-warn";
            banner.querySelector(".mode-banner-text").innerHTML =
                `<strong>CONNECTED (${esc(state.backendUrl)}):</strong> Sign in with your MySQL administrator account to operate WIFINEXUS.`;
        } else {
            banner.className = "mode-banner mode-banner-error";
            banner.querySelector(".mode-banner-text").innerHTML =
                `<strong>BACKEND UNAVAILABLE (${esc(state.backendUrl || "not configured")}):</strong> Cannot reach the deployed WIFINEXUS Java API. No simulated data is displayed.`;
        }

        if (connected && state.authenticated && state.overview) {
            const safe = Boolean(state.overview.globalSafe);
            $("globalSecurityPill").textContent = safe ? "● NETWORK SAFE" : "● " + state.overview.globalSummary;
            $("globalSecurityPill").className = "status-pill " + (safe ? "pill-safe" : "pill-alert");
            const openAlerts = Number(state.overview.unresolvedAlerts || 0);
            $("navAlertBadge").textContent = String(openAlerts);
            $("navAlertBadge").className = "badge " + (openAlerts > 0 ? "badge-danger" : "badge-green");
        } else {
            $("globalSecurityPill").textContent = unavailable ? "● BACKEND UNAVAILABLE" : "● DISCONNECTED";
            $("globalSecurityPill").className = "status-pill pill-alert";
            $("navAlertBadge").textContent = "-";
            $("navAlertBadge").className = "badge badge-muted";
        }
    }

    function renderAuthGate() {
        const h = state.health;
        const connected = state.connectionState === "CONNECTED" && h;

        $("authBackendBadge").textContent = connected ? "BACKEND: CONNECTED" : "BACKEND: UNAVAILABLE";
        $("authBackendBadge").className = "badge " + (connected ? "badge-green" : "badge-danger");

        $("authDbBadge").textContent = connected
            ? (h.databaseConnected ? `MYSQL: CONNECTED (${h.databaseLatencyMs} ms)` : "MYSQL: DISCONNECTED")
            : "MYSQL: UNKNOWN";
        $("authDbBadge").className = "badge " + (connected ? (h.databaseConnected ? "badge-green" : "badge-danger") : "badge-muted");

        if (connected && h.cloudMode) {
            $("authBridgeBadge").textContent = h.bridgeConnected ? "BRIDGE: CONNECTED" : "BRIDGE: OFFLINE";
            $("authBridgeBadge").className = "badge " + (h.bridgeConnected ? "badge-green" : "badge-amber");
        } else {
            $("authBridgeBadge").textContent = connected ? "BRIDGE: DIRECT" : "BRIDGE: UNKNOWN";
            $("authBridgeBadge").className = "badge " + (connected ? "badge-cyan" : "badge-muted");
        }

        $("authEspBadge").textContent = connected
            ? (h.esp32Connected ? "ESP32: CONNECTED" : "ESP32: DISCONNECTED")
            : "ESP32: UNKNOWN";
        $("authEspBadge").className = "badge " + (connected ? (h.esp32Connected ? "badge-green" : "badge-amber") : "badge-muted");

        $("authUnavailableHelp").classList.toggle("hidden", Boolean(connected));
        $("authFailedUrl").textContent = state.backendUrl || "(not configured)";

        const needsSetup = Boolean(connected && h.databaseConnected && h.hasAnyAdmin === false);
        $("setupForm").classList.toggle("hidden", !needsSetup);
        $("loginForm").classList.toggle("hidden", needsSetup);
        $("authPanelTitle").textContent = needsSetup ? "Initial Cloud Admin Setup" : "WIFINEXUS Administrator Sign-In";
        $("loginSubmitBtn").disabled = !connected;
    }

    function renderOverview() {
        const o = state.overview;
        if (!o) return;

        $("kpiAuthorized").textContent = String(o.authorizedDevices ?? 0);
        $("kpiUnauthorized").textContent = String(o.unauthorizedDevices ?? 0);
        $("kpiAlerts").textContent = String(o.unresolvedAlerts ?? 0);

        const espConnected = Boolean(o.esp32Connected);
        const safe = Boolean(o.globalSafe);
        if (!espConnected) {
            $("kpiEspState").textContent = "DISCONNECTED";
            $("kpiEspState").style.color = "var(--amber)";
            $("kpiEspSub").textContent = o.cloudMode && !o.bridgeConnected
                ? `Optional bridge offline · Policy: ${safe ? "SAFE" : "ALERT"}`
                : `ESP32 offline · Policy: ${safe ? "SAFE" : "ALERT"}`;
        } else {
            $("kpiEspState").textContent = safe ? "SAFE" : "ALERT";
            $("kpiEspState").style.color = safe ? "var(--green)" : "var(--red)";
            $("kpiEspSub").textContent = safe
                ? `Connected (${o.esp32Ip}) · Green LED ON`
                : `Connected (${o.esp32Ip}) · Red LED ON`;
        }

        $("overviewApBadge").textContent = o.apSupportsEnforcement ? o.apMode : "MONITORING ONLY";
        $("overviewApBadge").className = "badge " + (o.apSupportsEnforcement ? "badge-green" : "badge-amber");
        $("overviewApSummary").textContent = o.apSummary || o.apAdapter || "";

        if (!espConnected) {
            $("overviewLedLabel").textContent = o.cloudMode && !o.bridgeConnected ? "BRIDGE OFFLINE" : "ESP32 DISCONNECTED";
            $("overviewLedLabel").className = "badge badge-amber";
            $("overviewGreenLed").classList.remove("on");
            $("overviewRedLed").classList.remove("on");
            $("overviewEspConnNote").textContent = o.cloudMode && !o.bridgeConnected
                ? "Cloud dashboard & MySQL are live independently. Start optional ./start-laptop-bridge.sh to relay physical ESP32 LEDs."
                : `ESP32 is not connected to TCP port ${o.tcpPort}. Physical LED state is unverified until ESP32 connects.`;
        } else {
            $("overviewLedLabel").textContent = safe ? "GREEN LED ON (CONNECTED)" : "RED LED ON (ALERT)";
            $("overviewLedLabel").className = "badge " + (safe ? "badge-green" : "badge-danger");
            $("overviewGreenLed").classList.toggle("on", safe);
            $("overviewRedLed").classList.toggle("on", !safe);
            $("overviewEspConnNote").textContent = `ESP32 connected (${o.esp32Ip}) | Last heartbeat: ${o.lastHeartbeat || "Never"} | Last command: ${o.lastCommand || "None"}`;
        }

        const recent = state.alerts.slice(0, 6);
        $("overviewActivityBody").innerHTML = recent.map((a) => `
            <tr>
                <td>#${esc(a.alertId)}</td>
                <td><code>${esc(a.deviceIp)}</code></td>
                <td><span class="badge ${a.alertType === "SAFE" ? "badge-green" : "badge-danger"}">${esc(a.alertType)}</span></td>
                <td>${esc(a.description)}</td>
                <td><span class="badge ${a.status === "Resolved" ? "badge-green" : "badge-danger"}">${esc(a.status)}</span></td>
                <td>${esc(a.alertTime)}</td>
            </tr>
        `).join("") || '<tr><td colspan="6" class="muted-text">No security alerts recorded in MySQL.</td></tr>';
    }

    function renderDevices() {
        const filter = $("deviceFilterSelect").value;
        const q = $("deviceSearchInput").value.trim().toLowerCase();

        const filtered = state.devices.filter((d) => {
            if (filter !== "ALL" && d.authorizationStatus !== filter) return false;
            if (!q) return true;
            return `${d.deviceId} ${d.deviceName} ${d.ipAddress} ${d.macAddress} ${d.deviceType}`
                .toLowerCase().includes(q);
        });

        $("devicesTableBody").innerHTML = filtered.map((d) => {
            const isUnauth = d.authorizationStatus === "UNAUTHORIZED";
            return `
                <tr>
                    <td>
                        <strong>${esc(d.deviceName)}</strong><br>
                        <span class="muted-text">${esc(d.deviceId)}</span>
                    </td>
                    <td><code>${esc(d.macAddress || "-")}</code></td>
                    <td><code>${esc(d.ipAddress)}</code></td>
                    <td>${esc(d.deviceType)}</td>
                    <td><span class="badge ${isUnauth ? "badge-danger" : "badge-green"}">${esc(d.authorizationStatus)}</span></td>
                    <td>
                        ${formatEnforcementBadge(d.enforcementStatus)}
                        ${d.enforcementError ? `<div class="muted-text" style="font-size:0.74rem;margin-top:4px;">${esc(d.enforcementError)}</div>` : ""}
                    </td>
                    <td><span class="badge ${d.connectionStatus === "Online" ? "badge-cyan" : "badge-muted"}">${esc(d.connectionStatus)}</span></td>
                    <td>${esc(d.lastSeen)}</td>
                    <td>
                        <div class="btn-row">
                            <button class="btn btn-success btn-sm" data-action="authorize" data-id="${esc(d.deviceId)}">Authorize</button>
                            <button class="btn btn-danger btn-sm" data-action="unauthorized" data-id="${esc(d.deviceId)}">Mark Unauthorized</button>
                            <button class="btn btn-secondary btn-sm" data-action="verify" data-id="${esc(d.deviceId)}">Verify AP</button>
                            <button class="btn btn-secondary btn-sm" data-action="edit" data-id="${esc(d.deviceId)}">Edit</button>
                            <button class="btn btn-outline btn-sm" data-action="delete" data-id="${esc(d.deviceId)}">Delete</button>
                        </div>
                    </td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="9" class="muted-text">No registered devices in MySQL yet. Click + Register Device.</td></tr>';
    }

    function renderAccessLists() {
        const auth = state.devices.filter((d) => d.authorizationStatus === "AUTHORIZED");
        const unauth = state.devices.filter((d) => d.authorizationStatus === "UNAUTHORIZED");

        $("authListCount").textContent = String(auth.length);
        $("unauthListCount").textContent = String(unauth.length);

        $("authorizedListContainer").innerHTML = auth.map((d) => `
            <div class="device-mini-card auth">
                <div>
                    <strong>${esc(d.deviceName)}</strong> <span class="badge badge-green">AUTHORIZED</span>
                    <div class="muted-text">ID: <code>${esc(d.deviceId)}</code> &middot; IP: <code>${esc(d.ipAddress)}</code> &middot; MAC: <code>${esc(d.macAddress || "-")}</code></div>
                </div>
                <button class="btn btn-danger btn-sm" data-action="unauthorized" data-id="${esc(d.deviceId)}">Mark Unauthorized</button>
            </div>
        `).join("") || '<p class="muted-text">No authorized devices in MySQL.</p>';

        $("unauthorizedListContainer").innerHTML = unauth.map((d) => `
            <div class="device-mini-card unauth">
                <div>
                    <strong>${esc(d.deviceName)}</strong> <span class="badge badge-danger">UNAUTHORIZED</span>
                    <div class="muted-text">ID: <code>${esc(d.deviceId)}</code> &middot; IP: <code>${esc(d.ipAddress)}</code> &middot; MAC: <code>${esc(d.macAddress || "-")}</code></div>
                    <div style="margin-top:4px;">${formatEnforcementBadge(d.enforcementStatus)}</div>
                </div>
                <button class="btn btn-success btn-sm" data-action="authorize" data-id="${esc(d.deviceId)}">Authorize</button>
            </div>
        `).join("") || '<p class="muted-text">No unauthorized devices in MySQL.</p>';
    }

    function renderNetwork() {
        const n = state.network;
        if (!n) return;
        $("netIface").textContent = n.interfaceName || "-";
        $("netLocalIp").textContent = n.localIp || "-";
        $("netGateway").textContent = n.gatewayIp || "-";
        $("netSubnet").textContent = n.scanSubnet || "-";
        $("netScanMessage").textContent = n.lastMessage || "";

        if (n.cloudMode) {
            $("netBridgeBadge").textContent = n.bridgeConnected ? `BRIDGE: CONNECTED (${n.bridgeHost})` : "BRIDGE: OFFLINE";
            $("netBridgeBadge").className = "badge " + (n.bridgeConnected ? "badge-green" : "badge-amber");
            $("runNetworkScanBtn").disabled = !n.bridgeConnected;
        } else {
            $("netBridgeBadge").textContent = "DIRECT LOCAL NMAP";
            $("netBridgeBadge").className = "badge badge-cyan";
            $("runNetworkScanBtn").disabled = false;
        }

        $("networkTableBody").innerHTML = (n.detected || []).map((d) => {
            const st = String(d.authorizationStatus || "");
            const badgeClass = st.includes("UNAUTHORIZED") || st.includes("Unregistered")
                ? "badge-danger"
                : (st.includes("AUTHORIZED") ? "badge-green" : "badge-cyan");
            return `
                <tr>
                    <td><code>${esc(d.ipAddress)}</code></td>
                    <td>${esc(d.hostname || "-")}</td>
                    <td><code>${esc(d.macAddress || "-")}</code></td>
                    <td><span class="badge ${d.registered ? "badge-green" : "badge-amber"}">${d.registered ? "Registered" : "Detected Only"}</span></td>
                    <td>${esc(d.registeredName || "-")}</td>
                    <td><span class="badge ${badgeClass}">${esc(st)}</span></td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="6" class="muted-text">No live subnet scan hosts reported yet.</td></tr>';
    }

    function renderAlerts() {
        const filter = $("alertFilterSelect").value;
        const rows = state.alerts.filter((a) => filter === "ALL" || a.status === filter);
        $("alertsTableBody").innerHTML = rows.map((a) => `
            <tr>
                <td>#${esc(a.alertId)}</td>
                <td><code>${esc(a.deviceIp)}</code></td>
                <td><span class="badge ${a.alertType === "SAFE" ? "badge-green" : "badge-danger"}">${esc(a.alertType)}</span></td>
                <td>${esc(a.description)}</td>
                <td>${esc(a.alertTime)}</td>
                <td><span class="badge ${a.status === "Resolved" ? "badge-green" : "badge-danger"}">${esc(a.status)}</span></td>
                <td>${esc(a.resolvedBy || "-")}</td>
                <td>
                    ${a.status === "Unresolved"
                        ? `<button class="btn btn-success btn-sm" data-resolve-alert="${esc(a.alertId)}">Resolve</button>`
                        : '<span class="muted-text">Closed</span>'}
                </td>
            </tr>
        `).join("") || '<tr><td colspan="8" class="muted-text">No alerts match the selected filter.</td></tr>';
    }

    function renderServer() {
        const s = state.server;
        if (!s) return;
        $("srvApiState").textContent = s.webApiRunning ? `ONLINE (:${s.webApiPort})` : "OFFLINE";
        $("srvUptimeSub").textContent = `Uptime: ${s.uptimeSeconds}s`;
        $("srvJvmVal").textContent = `${s.jvmUsedMb} / ${s.jvmMaxMb} MB`;
        $("srvPoolSub").textContent = `JDBC Pool idle: ${s.dbPoolIdle} / ${s.dbPoolMax}`;
        $("srvTotalLogs").textContent = String(s.totalConnectionLogs ?? 0);
        $("srvUnauthLogs").textContent = String(s.unauthorizedAttempts ?? 0);

        $("srvTcpBadge").textContent = s.tcpServerRunning
            ? `TCP ${s.tcpPort}: RUNNING (${s.esp32Connected ? "ESP32 CONNECTED" : "WAITING"})`
            : `TCP ${s.tcpPort}: DISCONNECTED (BRIDGE OFFLINE)`;
        $("srvTcpBadge").className = "badge " + (s.tcpServerRunning ? "badge-green" : "badge-amber");

        $("serverLogsBody").innerHTML = (s.logs || []).map((l) => `
            <tr>
                <td>#${esc(l.logId)}</td>
                <td><code>${esc(l.ipAddress)}</code></td>
                <td><span class="badge ${String(l.status).includes("UNAUTH") ? "badge-danger" : "badge-cyan"}">${esc(l.status)}</span></td>
                <td>${esc(l.description)}</td>
                <td>${esc(l.eventTime)}</td>
            </tr>
        `).join("") || '<tr><td colspan="5" class="muted-text">No TCP server connection logs recorded in MySQL.</td></tr>';
    }

    function renderEsp32() {
        const esp = state.esp32;
        if (!esp) return;
        const connected = Boolean(esp.connected);
        const safe = Boolean(esp.globalSafe);

        if (esp.cloudMode) {
            $("espBridgeBadge").textContent = esp.bridgeConnected ? `BRIDGE: CONNECTED (${esp.bridgeHost})` : "BRIDGE: OFFLINE";
            $("espBridgeBadge").className = "badge " + (esp.bridgeConnected ? "badge-green" : "badge-amber");
        } else {
            $("espBridgeBadge").textContent = "DIRECT LOCAL TCP";
            $("espBridgeBadge").className = "badge badge-cyan";
        }

        $("espConnBadge").textContent = connected ? "ESP32: CONNECTED" : "ESP32: DISCONNECTED";
        $("espConnBadge").className = "badge " + (connected ? "badge-green" : "badge-danger");

        $("oledWifiLine").textContent = connected ? "ESP32: CONNECTED" : "ESP32: DISCONNECTED";
        $("oledServerLine").textContent = esp.serverRunning ? `SERVER: PORT ${esp.port}` : "SERVER: OFFLINE";
        $("oledStatusLine").textContent = connected
            ? (safe ? "STATUS: SAFE" : "STATUS: ALERT")
            : "STATUS: OFFLINE";
        $("oledStatusLine").className = "oled-line oled-status" + (!safe || !connected ? " alert" : "");

        $("espGreenLed").classList.toggle("on", connected && safe);
        $("espRedLed").classList.toggle("on", connected && !safe);
        $("espGreenState").textContent = connected
            ? (safe ? "ON – Network Safe" : "OFF – Alert Active")
            : "Disconnected (hardware state unverified)";
        $("espRedState").textContent = connected
            ? (safe ? "OFF – No Active Alert" : "ON – Unauthorized Device / Open Alert")
            : "Disconnected (hardware state unverified)";

        $("espPortVal").textContent = String(esp.port || 5000);
        $("espIpVal").textContent = esp.esp32Ip || "Not Connected";
        $("espHbVal").textContent = esp.lastHeartbeat || "Never";
        $("espCmdVal").textContent = esp.lastCommand || "None";

        ["espCmdSafeBtn", "espCmdAlertBtn", "espCmdPingBtn"].forEach((id) => {
            $(id).disabled = !connected;
        });

        $("espEventsLog").textContent = (esp.events && esp.events.length)
            ? esp.events.join("\n")
            : "No ESP32 TCP events recorded.";
    }

    function renderDatabase() {
        const db = state.database;
        if (!db) return;
        $("dbStatusVal").textContent = db.connected ? "CONNECTED" : "DISCONNECTED";
        $("dbStatusVal").style.color = db.connected ? "var(--green)" : "var(--red)";
        $("dbCatalogVal").textContent = db.catalog || "-";
        $("dbVersionVal").textContent = db.serverVersion || "-";
        $("dbLatencyVal").textContent = db.connected ? `${db.latencyMs} ms` : "Unavailable";

        const descriptions = {
            devices: ["Registered Wi-Fi devices (MAC, AUTHORIZED/UNAUTHORIZED & AP enforcement)", "Unique ID & IPv4 validation"],
            security_alerts: ["Unauthorized detections & alert resolution history", "Deduplicated open alerts"],
            enforcement_audit_logs: ["Bidirectional AP & enforcement audit trail", "Immutable timestamped log"],
            access_point_config: ["Configured Access Point mode & capabilities", "Zero credentials stored in DB"],
            admins: ["Administrator accounts (compatibility view: admin_users)", "PBKDF2-SHA256"],
            server_security_logs: ["TCP connection audit logs (view: connection_logs)", "PreparedStatement only"],
            employees: ["Corporate staff directory", "Parameterized CRUD"]
        };

        const tables = db.tables || {};
        $("dbTablesBody").innerHTML = Object.keys(descriptions).map((name) => `
            <tr>
                <td><code>${esc(name)}</code></td>
                <td>${esc(descriptions[name][0])}</td>
                <td>${tables[name] !== undefined ? esc(tables[name]) : "-"}</td>
                <td><span class="badge badge-cyan">${esc(descriptions[name][1])}</span></td>
            </tr>
        `).join("");

        $("auditLogsBody").innerHTML = (state.auditLogs || []).slice(0, 20).map((l) => `
            <tr>
                <td>#${esc(l.auditId)}</td>
                <td><code>${esc(l.deviceId)}</code> (${esc(l.deviceIp)})</td>
                <td><strong>${esc(l.requestedAction)}</strong></td>
                <td>${esc(l.enforcementMode)}</td>
                <td>${formatEnforcementBadge(l.enforcementStatus)}</td>
                <td>${esc(l.actor)}</td>
                <td>${esc(l.eventTime)}</td>
            </tr>
        `).join("") || '<tr><td colspan="7" class="muted-text">No enforcement audit entries recorded yet.</td></tr>';
    }

    function renderAppLogs() {
        const level = $("logLevelFilter").value;
        const q = $("logSearchInput").value.trim().toLowerCase();
        const filtered = (state.appLogs || []).filter((l) => {
            if (level !== "ALL" && l.level !== level) return false;
            if (!q) return true;
            return `${l.component} ${l.message} ${l.level}`.toLowerCase().includes(q);
        });
        $("appLogsBody").innerHTML = filtered.map((l) => {
            const cls = l.level === "ERROR" ? "badge-danger"
                : l.level === "WARN" ? "badge-amber"
                : l.level === "SECURITY" ? "badge-cyan" : "badge-green";
            return `
                <tr>
                    <td><code>${esc(l.timestamp)}</code></td>
                    <td><span class="badge ${cls}">${esc(l.level)}</span></td>
                    <td><strong>${esc(l.component)}</strong></td>
                    <td>${esc(l.message)}</td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="4" class="muted-text">No matching log entries.</td></tr>';
    }

    function renderStaff() {
        $("employeesTableBody").innerHTML = (state.employees || []).map((e) => `
            <tr>
                <td><code>${esc(e.employeeId)}</code></td>
                <td><strong>${esc(e.name)}</strong></td>
                <td>${esc(e.department || "-")}</td>
                <td>${esc(e.email || "-")}</td>
                <td><span class="badge badge-cyan">${esc(e.accessLevel || "Standard")}</span></td>
                <td>
                    <div class="btn-row">
                        <button class="btn btn-secondary btn-sm" data-emp-action="edit" data-emp-id="${esc(e.employeeId)}">Edit</button>
                        <button class="btn btn-outline btn-sm" data-emp-action="delete" data-emp-id="${esc(e.employeeId)}">Delete</button>
                    </div>
                </td>
            </tr>
        `).join("") || '<tr><td colspan="6" class="muted-text">No employees recorded in MySQL yet. Click + Add Employee.</td></tr>';

        $("adminsTableBody").innerHTML = (state.admins || []).map((a) => `
            <tr>
                <td>#${esc(a.adminId)}</td>
                <td><strong>${esc(a.username)}</strong></td>
                <td>${esc(a.createdAt)}</td>
            </tr>
        `).join("") || '<tr><td colspan="3" class="muted-text">No administrators found.</td></tr>';
    }

    function renderAbout() {
        const info = state.info;
        if (!info) return;
        const items = [
            ["Backend API URL", state.backendUrl],
            ["Deployment Mode", info.cloudMode ? "Independent Cloud Docker Container" : "Direct Local Java Backend"],
            ["Optional Laptop Bridge", info.cloudMode ? (info.bridgeConnected ? `CONNECTED (${info.bridgeHost})` : "OFFLINE") : "Direct Local"],
            ["Application Version", info.version],
            ["Java Runtime", info.javaVersion],
            ["Backend Host OS", info.osName],
            ["Authenticated Admin", info.authenticatedUser],
            ["Backend Uptime", `${info.uptimeSeconds} seconds`],
            ["ESP32 TCP Port", String(info.tcpPort)],
            ["Active Access Point", `${info.apName} (SSID: ${info.apSsid})`],
            ["Access Control Adapter", info.apAdapter],
            ["Real AP Blocking Supported", info.apSupportsEnforcement ? "YES (Verified Adapter)" : "NO (MONITORING ONLY)"]
        ];
        $("runtimeInfoGrid").innerHTML = items.map(([k, v]) => `
            <div class="info-kv-item">
                <div class="mini-label">${esc(k)}</div>
                <div class="mini-value">${esc(v)}</div>
            </div>
        `).join("");
    }

    // =========================================================================
    // EVENT BINDINGS
    // =========================================================================
    function bindEvents() {
        document.querySelectorAll(".nav-item").forEach((btn) => {
            btn.addEventListener("click", () => switchPage(btn.dataset.page));
        });
        document.querySelectorAll("[data-jump]").forEach((btn) => {
            btn.addEventListener("click", () => switchPage(btn.dataset.jump));
        });

        $("menuToggleBtn").addEventListener("click", openMobileSidebar);
        $("closeSidebarBtn").addEventListener("click", closeMobileSidebar);
        $("mobileOverlay").addEventListener("click", closeMobileSidebar);

        $("setupForm").addEventListener("submit", handleSetupSubmit);
        $("loginForm").addEventListener("submit", handleLoginSubmit);
        $("logoutBtn").addEventListener("click", handleLogout);

        $("deviceFilterSelect").addEventListener("change", renderDevices);
        $("deviceSearchInput").addEventListener("input", renderDevices);
        $("alertFilterSelect").addEventListener("change", renderAlerts);
        $("resolveAllAlertsBtn").addEventListener("click", handleResolveAllAlerts);
        $("runNetworkScanBtn").addEventListener("click", handleNetworkScan);
        $("openAddDeviceBtn").addEventListener("click", () => openDeviceModal(null));
        $("saveDeviceBtn").addEventListener("click", handleSaveDevice);

        $("logLevelFilter").addEventListener("change", renderAppLogs);
        $("logSearchInput").addEventListener("input", renderAppLogs);
        $("clearLogsBtn").addEventListener("click", handleClearLogs);

        $("openAddEmployeeBtn").addEventListener("click", () => openEmployeeModal(null));
        $("saveEmployeeBtn").addEventListener("click", handleSaveEmployee);
        $("addAdminForm").addEventListener("submit", handleAddAdmin);

        $("refreshAllBtn").addEventListener("click", async () => {
            const ok = await probeBackendAndSync();
            showToast(ok ? "Synced live data from cloud backend." : "BACKEND UNAVAILABLE.");
        });
        $("bannerRetryBtn").addEventListener("click", async () => {
            const ok = await probeBackendAndSync();
            showToast(ok ? "Connected to live WIFINEXUS cloud backend." : "BACKEND UNAVAILABLE.");
        });

        const openConnect = () => {
            $("backendUrlInput").value = state.backendUrl || "";
            $("connectModalFeedback").textContent = "";
            $("connectModal").classList.remove("hidden");
        };
        $("openConnectModalBtn").addEventListener("click", openConnect);
        $("bannerConnectBtn").addEventListener("click", openConnect);
        $("loginConfigBtn").addEventListener("click", openConnect);

        $("useDefaultBackendBtn").addEventListener("click", async () => {
            localStorage.removeItem(STORAGE_KEY_URL);
            await resolveBackendUrl();
            $("backendUrlInput").value = state.backendUrl;
            const ok = await probeBackendAndSync();
            if (ok) {
                $("connectModal").classList.add("hidden");
                showToast(`Connected to published backend: ${state.backendUrl}`);
            } else {
                $("connectModalFeedback").textContent = `Published backend (${state.backendUrl || "not set"}) is currently unreachable.`;
            }
        });

        $("testConnectBtn").addEventListener("click", async () => {
            const raw = $("backendUrlInput").value.trim();
            const validUrl = normalizeValidBackendUrl(raw);
            const fb = $("connectModalFeedback");
            if (!validUrl) {
                fb.textContent = "Enter a valid https:// Render backend URL (not a github.io URL).";
                return;
            }
            fb.textContent = "Testing live /api/health endpoint...";
            state.backendUrl = validUrl;
            localStorage.setItem(STORAGE_KEY_URL, validUrl);
            const ok = await probeBackendAndSync();
            if (ok) {
                $("connectModal").classList.add("hidden");
                showToast(`Connected to ${validUrl}`);
            } else {
                fb.textContent = `BACKEND UNAVAILABLE: Could not reach ${validUrl}/api/health.`;
            }
        });

        document.body.addEventListener("click", (e) => {
            const actionBtn = e.target.closest("[data-action]");
            if (actionBtn) {
                handleDeviceAction(actionBtn.dataset.action, actionBtn.dataset.id);
                return;
            }
            const empBtn = e.target.closest("[data-emp-action]");
            if (empBtn) {
                const act = empBtn.dataset.empAction;
                const empId = empBtn.dataset.empId;
                if (act === "edit") {
                    const found = state.employees.find((x) => x.employeeId === empId);
                    if (found) openEmployeeModal(found);
                } else if (act === "delete") {
                    handleDeleteEmployee(empId);
                }
                return;
            }
            const resolveBtn = e.target.closest("[data-resolve-alert]");
            if (resolveBtn) {
                handleResolveAlert(resolveBtn.dataset.resolveAlert);
                return;
            }
            const espBtn = e.target.closest("[data-esp-cmd]");
            if (espBtn) {
                handleEsp32Command(espBtn.dataset.espCmd);
                return;
            }
            const closeBtn = e.target.closest("[data-close-modal]");
            if (closeBtn) {
                $(closeBtn.dataset.closeModal).classList.add("hidden");
            }
        });
    }

    // =========================================================================
    // INIT
    // =========================================================================
    async function init() {
        bindEvents();
        await resolveBackendUrl();
        await probeBackendAndSync();
        setInterval(() => {
            if (state.authenticated && state.connectionState === "CONNECTED") {
                syncAllLiveData().catch(() => {});
            }
        }, 15000);
    }

    document.addEventListener("DOMContentLoaded", init);
})();
