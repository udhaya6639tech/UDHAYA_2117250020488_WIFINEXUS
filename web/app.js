(() => {
    "use strict";

    // =========================================================================
    // LIVE-ONLY APPLICATION STATE (Zero Simulated / Demo Data, Java-Only Logic)
    // =========================================================================
    const STORAGE_KEY_URL = "wifinexus_custom_backend_url";
    const STORAGE_KEY_PUBLISHED = "wifinexus_last_published_url";
    const SESSION_KEY_TOKEN = "wifinexus_session_token";
    const SESSION_KEY_USER = "wifinexus_session_user";
    const LOCAL_DOCKER_BACKEND_URL = "http://127.0.0.1:8085";
    const IS_SERVED_BY_LOCAL_BACKEND = /^(localhost|127\.0\.0\.1)$/i.test(window.location.hostname);

    const state = {
        connectionState: "CONNECTING", // CONNECTING | CONNECTED | DISCONNECTED | BACKEND_UNAVAILABLE
        lastErrorMessage: "",
        reconnectAttempt: 0,
        reconnectCountdown: 0,
        authenticated: false,
        username: sessionStorage.getItem(SESSION_KEY_USER) || "",
        sessionToken: sessionStorage.getItem(SESSION_KEY_TOKEN) || "",
        publishedBackendUrl: "",
        backendUrl: "",
        currentPage: "overview",
        intelPeriod: "HOURLY",
        editingDeviceId: null,
        editingEmployeeId: null,
        health: null,
        overview: null,
        intelligence: null,
        hotspot: null,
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

    let reconnectTimer = null;
    let countdownTimer = null;
    let probeInFlight = false;

    const PAGE_META = {
        overview: ["Overview Dashboard", "Corporate Wi-Fi Security Operations Center · Live Java 21 Backend & MySQL Telemetry"],
        intelligence: ["Risk Intelligence", "Weighted 6-Indicator Java Risk Engine, Device Risk/Trust, Behaviour & Threat Impact Analysis"],
        hotspot: ["Hotspot Clients", "Live Connected Hotspot Device Discovery, Automatic MySQL Verification & Connection History"],
        devices: ["Wi-Fi Devices", "Manage real MySQL devices with honest Access Point enforcement states"],
        network: ["Network Monitor", "Live Ubuntu Nmap subnet discovery relayed via authorized Laptop Bridge Agent"],
        alerts: ["Security Alerts", "Track and resolve live MySQL security incidents"],
        server: ["Server Monitor", "Live Java 21 API telemetry, JDBC pool stats, TCP connection audit logs & runtime info"],
        esp32: ["ESP32 Controls", "Physical ESP32-WROOM-32 TCP port 5000 status, GPIO 18/19 LEDs, GPIO 23 Active Buzzer & OLED"],
        database: ["Database Monitor", "Live MySQL health, all 14 schema tables, and enforcement audit trail"],
        logs: ["Application Logs", "Real password-redacted runtime logs streamed from the Java 21 backend"],
        staff: ["Admin & Staff", "Manage corporate employees and PBKDF2-SHA256 administrator accounts in MySQL"]
    };

    const $ = (id) => document.getElementById(id);

    function setText(id, value) {
        const el = $(id);
        if (el) el.textContent = value ?? "";
    }

    function setHtml(id, html) {
        const el = $(id);
        if (el) el.innerHTML = html ?? "";
    }

    function setClass(id, cls) {
        const el = $(id);
        if (el) el.className = cls ?? "";
    }

    function toggleClass(id, cls, force) {
        const el = $(id);
        if (el) el.classList.toggle(cls, force);
    }

    function setDisabled(id, disabled) {
        const el = $(id);
        if (el) el.disabled = Boolean(disabled);
    }

    function setValue(id, value) {
        const el = $(id);
        if (el) el.value = value ?? "";
    }

    function onEvent(id, eventName, handler) {
        const el = $(id);
        if (el) el.addEventListener(eventName, handler);
    }

    function esc(str) {
        return String(str ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function showToast(message) {
        const toast = $("toast");
        if (!toast) return;
        toast.textContent = message;
        toast.classList.remove("hidden");
        clearTimeout(showToast._t);
        showToast._t = setTimeout(() => toast.classList.add("hidden"), 4500);
    }

    function fmtPct(v) {
        if (v === null || v === undefined || Number.isNaN(Number(v)) || Number(v) < 0) {
            return "N/A";
        }
        return `${Number(v).toFixed(1)}%`;
    }

    function colorForClassification(cls) {
        switch (String(cls || "").toUpperCase()) {
            case "SAFE": return "#2ed582";
            case "LOW": return "#00d4e8";
            case "MEDIUM": return "#ffc14a";
            case "HIGH": return "#ff8c42";
            case "CRITICAL": return "#ff5263";
            default: return "#94a6c0";
        }
    }

    function badgeClassForLevel(level) {
        const u = String(level || "").toUpperCase();
        if (u === "SAFE" || u === "LIVE" || u === "AUTHORIZED" || u === "CONNECTED" || u === "RECONNECTED" || u === "INFO") return "badge-green";
        if (u === "LOW") return "badge-cyan";
        if (u === "MEDIUM" || u === "SUSPENDED" || u === "UNKNOWN" || u === "UNVERIFIED" || u === "DISCONNECTED") return "badge-amber";
        if (u === "HIGH") return "badge-orange";
        if (u === "BLOCKED") return "badge-blocked";
        if (u === "CRITICAL" || u.includes("UNAUTHORIZED") || u.includes("UNREGISTERED") || u.includes("REPEAT")) return "badge-danger";
        return "badge-muted";
    }

    function formatEnforcementBadge(enfStatus) {
        const code = String(enfStatus || "MONITORING_ONLY").toUpperCase();
        if (code === "ENFORCED_ALLOW") {
            return '<span class="badge badge-green">NETWORK ENFORCEMENT SUCCESSFUL</span>';
        }
        if (code === "ENFORCED_BLOCK" || code.includes("CONFIRMED BY AP")) {
            return '<span class="badge badge-danger">NETWORK ENFORCEMENT SUCCESSFUL (DENIED)</span>';
        }
        if (code === "ENFORCEMENT_FAILED") {
            return '<span class="badge badge-danger">NETWORK ENFORCEMENT FAILED</span>';
        }
        if (code === "ENFORCEMENT_PENDING") {
            return '<span class="badge badge-cyan">ENFORCEMENT PENDING</span>';
        }
        return `<span class="badge badge-amber">${esc(code.replace(/_/g, " "))}</span>`;
    }

    // Prevent HTTP 405 from ever posting to static GitHub Pages or malformed URLs
    function normalizeValidBackendUrl(raw) {
        if (!raw || typeof raw !== "string") return "";
        const cleaned = raw.trim().replace(/\/+$/, "");
        const isHttps = /^https:\/\/[a-z0-9.-]+(?::\d+)?$/i.test(cleaned);
        const isLocalHttp = /^http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?$/i.test(cleaned);
        if (!isHttps && !isLocalHttp) {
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

    function isLocalHttpUrl(url) {
        return /^http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?$/i.test(String(url || "").trim());
    }

    // =========================================================================
    // BACKEND URL DISCOVERY (Local Docker 127.0.0.1:8085 -> backend-config.json -> ?api=)
    // =========================================================================
    async function resolveBackendUrl() {
        state.publishedBackendUrl = IS_SERVED_BY_LOCAL_BACKEND
            ? window.location.origin
            : LOCAL_DOCKER_BACKEND_URL;
        try {
            const resp = await fetch(`./backend-config.json?t=${Date.now()}`, { cache: "no-store" });
            if (resp.ok) {
                const cfg = await resp.json();
                const validPub = normalizeValidBackendUrl(cfg && cfg.apiBaseUrl);
                if (validPub && !IS_SERVED_BY_LOCAL_BACKEND) {
                    state.publishedBackendUrl = validPub;
                }
            }
        } catch (_) {
            // Fall back to LOCAL_DOCKER_BACKEND_URL
        }

        const params = new URLSearchParams(window.location.search);
        const queryApi = normalizeValidBackendUrl(params.get("api"));
        if (queryApi) {
            localStorage.setItem(STORAGE_KEY_URL, queryApi);
            state.backendUrl = queryApi;
            return state.backendUrl;
        }

        const lastPublished = localStorage.getItem(STORAGE_KEY_PUBLISHED) || "";
        let customUrl = normalizeValidBackendUrl(localStorage.getItem(STORAGE_KEY_URL) || "");

        // Purge any obsolete external Render URL previously cached in localStorage
        if (/onrender\.com/i.test(customUrl)) {
            localStorage.removeItem(STORAGE_KEY_URL);
            customUrl = "";
        }

        if (state.publishedBackendUrl && state.publishedBackendUrl !== lastPublished) {
            localStorage.setItem(STORAGE_KEY_PUBLISHED, state.publishedBackendUrl);
            localStorage.removeItem(STORAGE_KEY_URL);
            state.backendUrl = state.publishedBackendUrl;
            return state.backendUrl;
        }

        state.backendUrl = customUrl || state.publishedBackendUrl || LOCAL_DOCKER_BACKEND_URL;
        return state.backendUrl;
    }

    // =========================================================================
    // LIVE REST API CLIENT & AUTO-RECONNECT SCHEDULER
    // =========================================================================
    async function apiFetch(path, options = {}, timeoutMs = 25000) {
        const base = normalizeValidBackendUrl(state.backendUrl);
        if (!base) {
            const err = new Error("No valid Java backend URL configured (GitHub Pages cannot handle API requests).");
            err.errorCategory = "CONFIG_ERROR";
            err.isNetworkError = true;
            throw err;
        }
        const method = String(options.method || "GET").toUpperCase();
        const headers = { ...(options.headers || {}) };
        // Only attach Content-Type when sending a body so GET /api/health avoids unnecessary CORS preflight
        if (options.body !== undefined && options.body !== null && !headers["Content-Type"]) {
            headers["Content-Type"] = "application/json";
        }
        if (state.sessionToken) {
            headers["Authorization"] = `Bearer ${state.sessionToken}`;
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const resp = await fetch(base + path, {
                ...options,
                method,
                mode: "cors",
                credentials: "omit",
                headers,
                signal: controller.signal
            });

            const rawText = await resp.text();
            let data = null;
            let jsonParseError = null;
            if (rawText && rawText.trim().length > 0) {
                try {
                    data = JSON.parse(rawText);
                } catch (parseErr) {
                    jsonParseError = parseErr;
                }
            } else {
                data = {};
            }

            if (resp.status === 401 && path !== "/api/auth/login") {
                clearSession();
                const err = new Error((data && data.error) || "Session expired. Please sign in again.");
                err.status = 401;
                err.errorCategory = "HTTP_ERROR";
                throw err;
            }
            if (!resp.ok) {
                const errMsg = (data && data.error)
                    ? `HTTP ${resp.status}: ${data.error}`
                    : `HTTP ${resp.status} (${resp.statusText || "Server Error"})`;
                const err = new Error(errMsg);
                err.status = resp.status;
                err.payload = data;
                err.errorCategory = "HTTP_ERROR";
                if (resp.status === 502 || resp.status === 503 || resp.status === 504) {
                    err.isTransient = true;
                }
                throw err;
            }
            if (jsonParseError || data === null || typeof data !== "object") {
                const err = new Error(`Invalid JSON response from ${base}${path} (received non-JSON payload).`);
                err.errorCategory = "INVALID_JSON";
                err.isNetworkError = true;
                throw err;
            }
            return data;
        } catch (err) {
            if (err && err.name === "AbortError") {
                const timeoutErr = new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s waiting for Local Docker Java backend (${base}${path}).`);
                timeoutErr.errorCategory = "TIMEOUT";
                timeoutErr.isNetworkError = true;
                throw timeoutErr;
            }
            if (err && !err.errorCategory && !err.status) {
                const corsOrNetErr = new Error(
                    `Network or CORS error reaching ${base}${path}: ${err.message || "Failed to fetch"}. `
                    + `Verify the backend is awake and sends Access-Control-Allow-Origin for ${window.location.origin}.`
                );
                corsOrNetErr.errorCategory = "CORS_OR_NETWORK";
                corsOrNetErr.isNetworkError = true;
                throw corsOrNetErr;
            }
            throw err;
        } finally {
            clearTimeout(timer);
        }
    }

    function cancelReconnectTimers() {
        if (reconnectTimer) {
            clearTimeout(reconnectTimer);
            reconnectTimer = null;
        }
        if (countdownTimer) {
            clearInterval(countdownTimer);
            countdownTimer = null;
        }
        state.reconnectCountdown = 0;
    }

    function scheduleAutoReconnect() {
        cancelReconnectTimers();
        if (!normalizeValidBackendUrl(state.backendUrl)) {
            return;
        }
        state.reconnectAttempt = Math.min(state.reconnectAttempt + 1, 6);
        const delaySec = Math.min(30, 5 * state.reconnectAttempt);
        state.reconnectCountdown = delaySec;
        renderChrome();

        countdownTimer = setInterval(() => {
            if (state.reconnectCountdown > 1) {
                state.reconnectCountdown -= 1;
                renderChrome();
            }
        }, 1000);

        reconnectTimer = setTimeout(() => {
            cancelReconnectTimers();
            probeBackendAndSync();
        }, delaySec * 1000);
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
        state.intelligence = null;
        state.hotspot = null;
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
    // HEALTH CHECK & LIVE DATA SYNC (ALL 11 DESKTOP SOC MODULES)
    // =========================================================================
    async function probeBackendAndSync() {
        if (probeInFlight) return state.connectionState === "CONNECTED";
        if (!normalizeValidBackendUrl(state.backendUrl)) {
            state.health = null;
            state.connectionState = "BACKEND_UNAVAILABLE";
            state.lastErrorMessage = "Backend URL is not configured.";
            clearOperationalData();
            renderAll();
            return false;
        }

        probeInFlight = true;
        cancelReconnectTimers();
        if (state.connectionState !== "CONNECTED") {
            state.connectionState = "CONNECTING";
            renderChrome();
        }

        let probeOk = false;
        try {
            // 55s timeout to tolerate Render Free-tier cold start cleanly
            const health = await apiFetch("/api/health", { method: "GET" }, 55000);
            if (!health || typeof health !== "object" || typeof health.backendStatus !== "string") {
                const invalidErr = new Error("Invalid JSON health payload from backend (missing backendStatus).");
                invalidErr.errorCategory = "INVALID_JSON";
                invalidErr.isNetworkError = true;
                throw invalidErr;
            }
            state.health = health;
            state.connectionState = "CONNECTED";
            state.lastErrorMessage = "";
            state.reconnectAttempt = 0;

            if (state.sessionToken) {
                try {
                    const me = await apiFetch("/api/auth/me", { method: "GET" }, 15000);
                    state.authenticated = Boolean(me.authenticated);
                    state.username = me.username || state.username;
                    sessionStorage.setItem(SESSION_KEY_USER, state.username);
                } catch (_) {
                    clearSession();
                }
            }
            probeOk = true;
        } catch (err) {
            state.health = null;
            state.connectionState = "BACKEND_UNAVAILABLE";
            const cat = err && err.errorCategory ? `[${err.errorCategory}] ` : "";
            state.lastErrorMessage = `${cat}${err && err.message ? err.message : "Could not reach backend."}`;
            clearOperationalData();
            scheduleAutoReconnect();
        } finally {
            probeInFlight = false;
        }

        // Render outside the network catch block so UI rendering can never masquerade as BACKEND_UNAVAILABLE
        if (probeOk && state.authenticated) {
            try {
                await syncAllLiveData();
            } catch (_) {
                // syncAllLiveData already updated state and rendered cleanly
            }
        } else {
            if (!state.authenticated) {
                clearOperationalData();
            }
            renderAll();
        }
        return probeOk;
    }

    async function syncAllLiveData() {
        if (!state.authenticated) {
            renderAll();
            return;
        }
        try {
            const periodParam = encodeURIComponent(state.intelPeriod || "HOURLY");
            const [
                overview, intelRes, hsRes, devRes, alertRes, netRes, srvRes,
                espRes, dbRes, auditRes, logsRes, empRes, admRes, infoRes
            ] = await Promise.all([
                apiFetch("/api/overview"),
                apiFetch(`/api/intelligence?period=${periodParam}`).catch(() => null),
                apiFetch("/api/hotspot").catch(() => null),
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
            state.lastErrorMessage = "";
            state.reconnectAttempt = 0;
            state.overview = overview;
            state.intelligence = intelRes;
            state.hotspot = hsRes;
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
            if (err.isNetworkError || err.isTransient) {
                state.connectionState = "BACKEND_UNAVAILABLE";
                state.lastErrorMessage = err.message || "Lost connection to Java backend.";
                clearOperationalData();
                scheduleAutoReconnect();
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
        fb.textContent = "Creating initial administrator in MySQL...";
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
        btn.textContent = "Verifying with Java Backend...";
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
            if (err.isNetworkError || err.isTransient) {
                state.connectionState = "BACKEND_UNAVAILABLE";
                state.lastErrorMessage = err.message;
                fb.textContent = `BACKEND UNAVAILABLE: ${err.message}`;
                scheduleAutoReconnect();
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
    // RISK INTELLIGENCE & HOTSPOT ACTIONS (JAVA-ONLY BACKEND)
    // =========================================================================
    async function handleIntelRecalculate() {
        const btn = $("intelRecalcBtn");
        btn.disabled = true;
        btn.textContent = "Calculating...";
        try {
            const res = await apiFetch("/api/intelligence/recalculate", {
                method: "POST",
                body: JSON.stringify({ period: state.intelPeriod })
            }, 30000);
            state.intelligence = res;
            await syncAllLiveData();
            showToast("Risk intelligence recalculated by Java engine and saved to MySQL.");
        } catch (err) {
            showToast(`Recalculation failed: ${err.message}`);
        } finally {
            btn.disabled = false;
            btn.textContent = "Recalculate Now";
        }
    }

    function openWeightsModal() {
        const w = state.intelligence && state.intelligence.assessment && state.intelligence.assessment.weights;
        if (w) {
            $("wUnauthInput").value = Math.round(w.unauthorizedDevices);
            $("wThreatsInput").value = Math.round(w.criticalThreats);
            $("wSuspInput").value = Math.round(w.suspiciousBehaviour);
            $("wAuthInput").value = Math.round(w.authFailures);
            $("wAbnInput").value = Math.round(w.abnormalPatterns);
            $("wHealthInput").value = Math.round(w.systemHealth);
        }
        $("weightsModalFeedback").textContent = "";
        $("weightsModal").classList.remove("hidden");
    }

    async function handleSaveWeights() {
        const fb = $("weightsModalFeedback");
        const btn = $("saveWeightsBtn");
        btn.disabled = true;
        fb.textContent = "Updating weights in Java NetworkRiskEngine...";
        try {
            const payload = {
                unauthorizedDevices: Number($("wUnauthInput").value),
                criticalThreats: Number($("wThreatsInput").value),
                suspiciousBehaviour: Number($("wSuspInput").value),
                authFailures: Number($("wAuthInput").value),
                abnormalPatterns: Number($("wAbnInput").value),
                systemHealth: Number($("wHealthInput").value),
                period: state.intelPeriod
            };
            const res = await apiFetch("/api/intelligence/weights", {
                method: "POST",
                body: JSON.stringify(payload)
            }, 30000);
            state.intelligence = res;
            $("weightsModal").classList.add("hidden");
            await syncAllLiveData();
            showToast("Updated 6 risk indicator weights (auto-normalized to 100%).");
        } catch (err) {
            fb.textContent = err.message || "Could not update weights.";
        } finally {
            btn.disabled = false;
        }
    }

    async function handleIntelPeriodChange() {
        state.intelPeriod = $("intelPeriodSelect").value || "HOURLY";
        try {
            const res = await apiFetch(`/api/intelligence?period=${encodeURIComponent(state.intelPeriod)}`);
            state.intelligence = res;
            renderIntelligence();
        } catch (err) {
            showToast(`Could not load ${state.intelPeriod} trend: ${err.message}`);
        }
    }

    async function handleHotspotPoll() {
        const btn = $("hsRefreshBtn");
        btn.disabled = true;
        btn.textContent = "Polling...";
        try {
            const res = await apiFetch("/api/hotspot/poll", { method: "POST", body: "{}" }, 30000);
            state.hotspot = res;
            await syncAllLiveData();
            showToast("Hotspot discovery poll completed.");
        } catch (err) {
            showToast(`Hotspot poll failed: ${err.message}`);
        } finally {
            btn.disabled = false;
            btn.textContent = "Poll Hotspot Now";
        }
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

    function openDeviceModal(existing = null, prefill = null) {
        state.editingDeviceId = existing ? existing.deviceId : null;
        $("deviceModalTitle").textContent = existing ? `Edit Device (${existing.deviceId})` : "Register Wi-Fi Device";
        $("devIdInput").value = existing ? existing.deviceId : "";
        $("devIdInput").disabled = Boolean(existing);
        $("devNameInput").value = existing ? existing.deviceName : (prefill && prefill.name ? prefill.name : "");
        $("devIpInput").value = existing ? existing.ipAddress : (prefill && prefill.ip ? prefill.ip : "");
        $("devMacInput").value = existing ? (existing.macAddress || "") : (prefill && prefill.mac ? prefill.mac : "");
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

    async function handleToggleAutoScan() {
        const currentlyRunning = Boolean(state.network && state.network.autoScanRunning);
        const btn = $("toggleAutoScanBtn");
        btn.disabled = true;
        try {
            const netRes = await apiFetch("/api/network/auto-scan", {
                method: "POST",
                body: JSON.stringify({ enabled: !currentlyRunning, intervalSeconds: 30 })
            });
            state.network = netRes;
            renderNetwork();
            showToast(netRes.autoScanRunning
                ? `Automatic hotspot scan enabled (every ${netRes.autoScanIntervalSeconds || 30}s).`
                : "Automatic hotspot scan paused.");
        } catch (err) {
            showToast(`Could not toggle auto-scan: ${err.message}`);
        } finally {
            btn.disabled = false;
        }
    }

    async function handleEsp32Command(command) {
        const fb = $("espCmdFeedback");
        if (fb) fb.textContent = `Sending ${command} through authenticated Java backend and awaiting ESP32 hardware ACK...`;
        try {
            const res = await apiFetch("/api/esp32/command", {
                method: "POST",
                body: JSON.stringify({ command })
            }, 15000);
            if (res.acknowledged) {
                if (fb) fb.textContent = `Hardware CONFIRMED (${res.ackMessage || "ACK"} in ${res.latencyMs ?? 0}ms): ${res.command} executed on ESP32 (${res.esp32Ip || "hardware"}).`;
                showToast(`ESP32 confirmed ${res.command} (${res.ackMessage || "ACK"})`);
            } else {
                if (fb) fb.textContent = `Sent ${res.command} (Status: ${res.deliveryStatus || "SENT"}) — ${res.ackMessage || "No ACK expected"}.`;
                showToast(`ESP32 ${res.command}: ${res.deliveryStatus || "SENT"}`);
            }
            await syncAllLiveData();
        } catch (err) {
            if (fb) fb.textContent = `Hardware execution NOT confirmed: ${err.message}`;
            showToast(`ESP32 command failed/unacknowledged: ${err.message}`);
            await syncAllLiveData();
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
    // NAVIGATION & SUB-TABS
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

    function switchIntelTab(tabId) {
        document.querySelectorAll("[data-intel-tab]").forEach((b) => {
            b.classList.toggle("active", b.dataset.intelTab === tabId);
        });
        document.querySelectorAll("#page-intelligence .tab-panel").forEach((p) => {
            p.classList.toggle("active", p.id === `intel-tab-${tabId}`);
        });
    }

    function switchHotspotTab(tabId) {
        document.querySelectorAll("[data-hs-tab]").forEach((b) => {
            b.classList.toggle("active", b.dataset.hsTab === tabId);
        });
        document.querySelectorAll("#page-hotspot .tab-panel").forEach((p) => {
            p.classList.toggle("active", p.id === `hs-tab-${tabId}`);
        });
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
    // SVG CHART RENDERERS (Pure Presentation of Java-Computed Telemetry)
    // =========================================================================
    function renderRadialGaugeSvg(value, statusText, available, isSafety) {
        const cx = 78;
        const cy = 72;
        const r = 52;
        const startAngle = 150; // degrees (bottom-left)
        const totalSweep = 240; // degrees clockwise to bottom-right

        function polar(angleDeg) {
            const rad = (angleDeg * Math.PI) / 180;
            return [cx + r * Math.cos(rad), cy + r * Math.sin(rad)];
        }
        function arcPath(startDeg, sweepDeg) {
            const endDeg = startDeg + sweepDeg;
            const [x1, y1] = polar(startDeg);
            const [x2, y2] = polar(endDeg);
            const largeArc = sweepDeg > 180 ? 1 : 0;
            return `M ${x1.toFixed(1)} ${y1.toFixed(1)} A ${r} ${r} 0 ${largeArc} 1 ${x2.toFixed(1)} ${y2.toFixed(1)}`;
        }

        let arcColor = "#94a6c0";
        if (available) {
            if (isSafety) {
                arcColor = value >= 80 ? "#2ed582" : (value >= 60 ? "#00d4e8" : (value >= 40 ? "#ffc14a" : "#ff5263"));
            } else {
                arcColor = colorForClassification(statusText);
            }
        }

        const clamped = available ? Math.max(0, Math.min(100, Number(value))) : 0;
        const sweep = (clamped / 100) * totalSweep;
        const valText = available ? `${clamped.toFixed(1)}%` : "N/A";
        const subText = available ? String(statusText || "UNKNOWN") : "INSUFFICIENT DATA";

        return `
            <svg class="gauge-svg" viewBox="0 0 156 132" role="img" aria-label="${esc(valText)} ${esc(subText)}">
                <path d="${arcPath(startAngle, totalSweep)}" fill="none" stroke="#283652" stroke-width="12" stroke-linecap="round"></path>
                ${available && sweep > 0.4
                    ? `<path d="${arcPath(startAngle, sweep)}" fill="none" stroke="${arcColor}" stroke-width="12" stroke-linecap="round"></path>`
                    : ""}
                <text x="${cx}" y="${cy + 5}" text-anchor="middle" fill="${available ? "#ecf3fc" : "#ffc14a"}" font-size="${available ? "22" : "17"}" font-weight="800" font-family="sans-serif">${esc(valText)}</text>
                <text x="${cx}" y="122" text-anchor="middle" fill="${arcColor}" font-size="10" font-weight="700" font-family="sans-serif">${esc(subText)}</text>
            </svg>
        `;
    }

    function renderTrendChartSvg(points) {
        if (!points || points.length === 0) {
            return '<span class="muted-text">No historical risk snapshots recorded for this time period yet. Click <strong>Recalculate Now</strong> to record a live baseline.</span>';
        }
        const W = 520;
        const H = 180;
        const padL = 36;
        const padR = 14;
        const padT = 16;
        const padB = 30;
        const plotW = W - padL - padR;
        const plotH = H - padT - padB;

        const n = points.length;
        const xFor = (i) => n === 1 ? padL + plotW / 2 : padL + (i / (n - 1)) * plotW;
        const yFor = (val) => padT + plotH - (Math.max(0, Math.min(100, Number(val || 0))) / 100) * plotH;

        const safetyPts = points.map((p, i) => `${xFor(i).toFixed(1)},${yFor(p.safetyPercentage).toFixed(1)}`).join(" ");
        const riskPts = points.map((p, i) => `${xFor(i).toFixed(1)},${yFor(p.riskPercentage).toFixed(1)}`).join(" ");

        const gridLines = [0, 25, 50, 75, 100].map((v) => {
            const y = yFor(v).toFixed(1);
            return `
                <line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#233758" stroke-dasharray="3 3" stroke-width="1"></line>
                <text x="${padL - 6}" y="${Number(y) + 3}" text-anchor="end" fill="#94a6c0" font-size="9">${v}%</text>
            `;
        }).join("");

        const dots = points.map((p, i) => {
            const x = xFor(i).toFixed(1);
            const ys = yFor(p.safetyPercentage).toFixed(1);
            const yr = yFor(p.riskPercentage).toFixed(1);
            return `
                <circle cx="${x}" cy="${ys}" r="3.2" fill="#2ed582"><title>${esc(p.periodLabel)} Safety: ${fmtPct(p.safetyPercentage)}</title></circle>
                <circle cx="${x}" cy="${yr}" r="3.2" fill="#ff5263"><title>${esc(p.periodLabel)} Risk: ${fmtPct(p.riskPercentage)}</title></circle>
            `;
        }).join("");

        const labelStep = Math.max(1, Math.ceil(n / 5));
        const xLabels = points.map((p, i) => {
            if (i % labelStep !== 0 && i !== n - 1) return "";
            const lbl = String(p.periodLabel || "").slice(-11);
            return `<text x="${xFor(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="#94a6c0" font-size="9">${esc(lbl)}</text>`;
        }).join("");

        return `
            <svg class="trend-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Historical Safety and Risk Trend Chart">
                ${gridLines}
                ${n > 1 ? `<polyline fill="none" stroke="#2ed582" stroke-width="2.4" points="${safetyPts}"></polyline>` : ""}
                ${n > 1 ? `<polyline fill="none" stroke="#ff5263" stroke-width="2.4" points="${riskPts}"></polyline>` : ""}
                ${dots}
                ${xLabels}
                <circle cx="${padL + 8}" cy="8" r="3.5" fill="#2ed582"></circle>
                <text x="${padL + 16}" y="11" fill="#2ed582" font-size="9.5" font-weight="700">Safety %</text>
                <circle cx="${padL + 78}" cy="8" r="3.5" fill="#ff5263"></circle>
                <text x="${padL + 86}" y="11" fill="#ff5263" font-size="9.5" font-weight="700">Risk %</text>
            </svg>
        `;
    }

    // =========================================================================
    // RENDERING (Strictly Real Java Backend Data)
    // =========================================================================
    function safeRender(name, fn) {
        try {
            fn();
        } catch (err) {
            console.error(`[WIFINEXUS] Render error in ${name}:`, err);
        }
    }

    function renderAll() {
        safeRender("renderChrome", renderChrome);
        if (!state.authenticated || state.connectionState !== "CONNECTED") {
            toggleClass("authGate", "hidden", false);
            toggleClass("dashboardMain", "hidden", true);
            toggleClass("bottomControlBar", "hidden", true);
            safeRender("renderAuthGate", renderAuthGate);
            return;
        }
        toggleClass("authGate", "hidden", true);
        toggleClass("dashboardMain", "hidden", false);
        toggleClass("bottomControlBar", "hidden", false);

        safeRender("renderOverview", renderOverview);
        safeRender("renderIntelligence", renderIntelligence);
        safeRender("renderHotspot", renderHotspot);
        safeRender("renderDevices", renderDevices);
        safeRender("renderNetwork", renderNetwork);
        safeRender("renderAlerts", renderAlerts);
        safeRender("renderServer", renderServer);
        safeRender("renderEsp32", renderEsp32);
        safeRender("renderDatabase", renderDatabase);
        safeRender("renderAppLogs", renderAppLogs);
        safeRender("renderStaff", renderStaff);
        safeRender("renderBottomBar", renderBottomBar);
    }

    function renderChrome() {
        const connected = state.connectionState === "CONNECTED";
        const connecting = state.connectionState === "CONNECTING";
        const unavailable = state.connectionState === "BACKEND_UNAVAILABLE";

        const connLabel = connected
            ? (state.authenticated ? "CONNECTED" : "CONNECTED · SIGN IN")
            : (connecting ? "CONNECTING..." : (unavailable ? "BACKEND UNAVAILABLE" : "DISCONNECTED"));

        $("modePill").textContent = connLabel;
        $("modePill").className = "status-pill " + (connected ? "pill-live" : (connecting ? "pill-demo" : "pill-alert"));

        $("sidebarModeText").textContent = connLabel;
        $("sidebarModeText").className = "mini-value " + (connected ? "text-green" : (connecting ? "text-amber" : "text-red"));
        $("sidebarUserText").textContent = state.authenticated ? `Admin: ${state.username}` : "Not signed in";
        $("logoutBtn").classList.toggle("hidden", !state.authenticated);

        const banner = $("modeBanner");
        if (banner) {
            const bannerText = banner.querySelector(".mode-banner-text");
            if (connected && state.authenticated) {
                const scanNote = state.network && state.network.autoScanRunning
                    ? ` · Auto-Scan ON (${state.network.autoScanIntervalSeconds || 30}s)`
                    : "";
                const bridgeNote = state.overview && state.overview.cloudMode
                    ? (state.overview.bridgeConnected
                            ? ` · Laptop Bridge ONLINE (${esc(state.overview.bridgeHost)})`
                            : " · Laptop Bridge OFFLINE")
                    : " · LOCAL DOCKER SERVER · Local MySQL 8";
                banner.className = "mode-banner mode-banner-live";
                if (bannerText) {
                    bannerText.innerHTML =
                        `<strong>LOCAL DOCKER SERVER (${esc(state.backendUrl)}):</strong> JAVA BACKEND CONNECTED + LOCAL MYSQL CONNECTED${bridgeNote}${scanNote}.`;
                }
            } else if (connected && !state.authenticated) {
                banner.className = "mode-banner mode-banner-warn";
                if (bannerText) {
                    bannerText.innerHTML =
                        `<strong>LOCAL DOCKER SERVER (${esc(state.backendUrl)}):</strong> JAVA BACKEND CONNECTED · Sign in with your Local MySQL administrator account.`;
                }
            } else if (connecting) {
                banner.className = "mode-banner mode-banner-warn";
                if (bannerText) {
                    bannerText.innerHTML =
                        `<strong>CONNECTING TO LOCAL DOCKER SERVER (${esc(state.backendUrl || "http://127.0.0.1:8085")})...</strong> Checking Java 21 backend &amp; Local MySQL health.`;
                }
            } else {
                const retryText = state.reconnectCountdown > 0 ? ` Auto-retrying in ${state.reconnectCountdown}s...` : "";
                banner.className = "mode-banner mode-banner-error";
                if (bannerText) {
                    bannerText.innerHTML =
                        `<strong>BACKEND UNAVAILABLE (${esc(state.backendUrl || "not configured")}):</strong> ${esc(state.lastErrorMessage || "Start local Docker stack with ./start-wifinexus-docker.sh.")}${retryText}`;
                }
            }
        }

        if (connected && state.authenticated && state.overview) {
            const safe = Boolean(state.overview.globalSafe);
            $("globalSecurityPill").textContent = safe ? "● NETWORK SAFE" : "● " + state.overview.globalSummary;
            $("globalSecurityPill").className = "status-pill " + (safe ? "pill-safe" : "pill-alert");

            $("headerApPill").classList.remove("hidden");
            $("headerApPill").textContent = state.overview.apSupportsEnforcement
                ? `AP: ${state.overview.apMode}`
                : "AP: MONITORING ONLY";
            $("headerApPill").className = "status-pill " + (state.overview.apSupportsEnforcement ? "pill-live" : "pill-demo");

            const openAlerts = Number(state.overview.unresolvedAlerts || 0);
            $("navAlertBadge").textContent = String(openAlerts);
            $("navAlertBadge").className = "badge " + (openAlerts > 0 ? "badge-danger" : "badge-green");

            if (state.overview.riskDataAvailable) {
                $("navRiskBadge").textContent = fmtPct(state.overview.riskPercentage);
                $("navRiskBadge").className = "badge " + badgeClassForLevel(state.overview.riskClassification);
            } else {
                $("navRiskBadge").textContent = "N/A";
                $("navRiskBadge").className = "badge badge-muted";
            }

            const hsUnauth = Number(state.overview.liveHotspotUnauthorized || 0);
            const hsLive = Number(state.overview.liveHotspotClients || 0);
            $("navHotspotBadge").textContent = hsUnauth > 0 ? `${hsUnauth}!` : String(hsLive);
            $("navHotspotBadge").className = "badge " + (hsUnauth > 0 ? "badge-danger" : (hsLive > 0 ? "badge-cyan" : "badge-muted"));
        } else {
            $("headerApPill").classList.add("hidden");
            $("globalSecurityPill").textContent = connected
                ? "● SIGN IN REQUIRED"
                : (connecting ? "● CONNECTING" : (unavailable ? "● BACKEND UNAVAILABLE" : "● DISCONNECTED"));
            $("globalSecurityPill").className = "status-pill " + ((connected || connecting) ? "pill-demo" : "pill-alert");
            $("navAlertBadge").textContent = "-";
            $("navAlertBadge").className = "badge badge-muted";
            $("navRiskBadge").textContent = "-";
            $("navRiskBadge").className = "badge badge-muted";
            $("navHotspotBadge").textContent = "-";
            $("navHotspotBadge").className = "badge badge-muted";
        }
    }

    function renderAuthGate() {
        const h = state.health;
        const connected = state.connectionState === "CONNECTED" && h;
        const connecting = state.connectionState === "CONNECTING";

        setText("authBackendBadge", connected ? "JAVA BACKEND: CONNECTED" : (connecting ? "JAVA BACKEND: CONNECTING..." : "JAVA BACKEND: UNAVAILABLE"));
        setClass("authBackendBadge", "badge " + (connected ? "badge-green" : (connecting ? "badge-amber" : "badge-danger")));

        setText("authDbBadge", connected
            ? (h.databaseConnected ? `LOCAL MYSQL: CONNECTED (${h.databaseLatencyMs} ms)` : "LOCAL MYSQL: DISCONNECTED")
            : "LOCAL MYSQL: UNKNOWN");
        setClass("authDbBadge", "badge " + (connected ? (h.databaseConnected ? "badge-green" : "badge-danger") : "badge-muted"));

        if (connected && h.cloudMode) {
            setText("authBridgeBadge", h.bridgeConnected ? "LAPTOP BRIDGE: ONLINE" : "LAPTOP BRIDGE: OFFLINE");
            setClass("authBridgeBadge", "badge " + (h.bridgeConnected ? "badge-green" : "badge-amber"));
        } else {
            setText("authBridgeBadge", connected ? "LOCAL DOCKER SERVER" : "LAPTOP BRIDGE: UNKNOWN");
            setClass("authBridgeBadge", "badge " + (connected ? "badge-cyan" : "badge-muted"));
        }

        setText("authEspBadge", connected
            ? (h.esp32Connected ? "ESP32: ONLINE" : "ESP32: OFFLINE")
            : "ESP32: UNKNOWN");
        setClass("authEspBadge", "badge " + (connected ? (h.esp32Connected ? "badge-green" : "badge-amber") : "badge-muted"));

        toggleClass("authUnavailableHelp", "hidden", Boolean(connected || connecting));
        if (state.lastErrorMessage) {
            setHtml("authErrorDetail", `${esc(state.lastErrorMessage)} (Target: <code id="authFailedUrl">${esc(state.backendUrl || "http://127.0.0.1:8085")}</code>). `);
        } else {
            setHtml("authErrorDetail", `Could not reach the Local Docker Java 21 backend at <code id="authFailedUrl">${esc(state.backendUrl || "http://127.0.0.1:8085")}</code>.`);
        }

        const needsSetup = Boolean(connected && h.databaseConnected && h.hasAnyAdmin === false);
        toggleClass("setupForm", "hidden", !needsSetup);
        toggleClass("loginForm", "hidden", needsSetup);
        setText("authPanelTitle", needsSetup ? "Initial Local MySQL Admin Setup" : "WIFINEXUS Local Docker Sign-In");
        setDisabled("loginSubmitBtn", !connected);
    }

    function renderOverview() {
        const o = state.overview;
        if (!o) return;

        // Top 4 Risk Intelligence KPIs (Desktop Parity)
        const avail = Boolean(o.riskDataAvailable);
        $("kpiSafetyPct").textContent = avail ? fmtPct(o.safetyPercentage) : "INSUFFICIENT";
        $("kpiSafetyPct").style.color = avail ? (o.safetyPercentage >= 80 ? "var(--green)" : (o.safetyPercentage >= 50 ? "var(--amber)" : "var(--red)")) : "var(--amber)";
        $("kpiSafetyConfSub").textContent = `Data Confidence: ${o.dataConfidence || "UNKNOWN"}`;

        $("kpiRiskPct").textContent = avail ? fmtPct(o.riskPercentage) : "INSUFFICIENT";
        $("kpiRiskPct").style.color = avail ? colorForClassification(o.riskClassification) : "var(--amber)";
        $("kpiRiskSub").textContent = "6 weighted Java indicators";

        $("kpiRiskClass").textContent = o.riskClassification || "INSUFFICIENT DATA";
        $("kpiRiskClass").style.color = colorForClassification(o.riskClassification);
        $("kpiRiskClassSub").textContent = o.globalSafe ? "Global policy: SAFE" : "Active threats detected";

        const trendArrow = o.safetyTrend === "IMPROVING" ? "▲ " : (o.safetyTrend === "DEGRADING" ? "▼ " : "▬ ");
        $("kpiSafetyTrend").textContent = `${trendArrow}${o.safetyTrend || "UNKNOWN"}`;
        $("kpiSafetyTrend").style.color = o.safetyTrend === "IMPROVING" ? "var(--green)" : (o.safetyTrend === "DEGRADING" ? "var(--red)" : "var(--cyan)");
        $("kpiTrendSub").textContent = "Compared to prior MySQL evaluation";

        // Second Row 4 Operational KPIs
        $("kpiAuthorized").textContent = `${o.authorizedDevices ?? 0} / ${o.onlineDevices ?? 0}`;
        $("kpiDevicesSub").textContent = `${o.totalDevices ?? 0} total registered · ${o.totalEmployees ?? 0} employees`;
        $("kpiUnauthorized").textContent = String(o.unauthorizedDevices ?? 0);
        $("kpiHotspotSub").textContent = `Live Hotspot: ${o.liveHotspotClients ?? 0} (${o.liveHotspotUnauthorized ?? 0} unauth)`;
        $("kpiAlerts").textContent = String(o.unresolvedAlerts ?? 0);
        $("kpiConnSub").textContent = `${o.serverConnections ?? 0} TCP server connection logs`;

        const espConnected = Boolean(o.esp32Connected);
        // Never show ALERT/buzzer active before ESP32 acknowledges it
        const confirmedAlert = o.confirmedAlertActive === true;
        const confirmedSafe = o.confirmedAlertActive === false;
        const execStatus = String(o.lastCommandStatus || "IDLE").toUpperCase();
        if (!espConnected) {
            $("kpiEspState").textContent = o.databaseConnected ? "DB OK · ESP OFF" : "DB OFFLINE";
            $("kpiEspState").style.color = o.databaseConnected ? "var(--amber)" : "var(--red)";
            $("kpiEspSub").textContent = o.cloudMode && !o.bridgeConnected
                ? `MySQL ${o.databaseLatencyMs}ms · Bridge offline`
                : `MySQL ${o.databaseLatencyMs}ms · ESP32 offline`;
        } else if (confirmedAlert) {
            $("kpiEspState").textContent = "ESP32 ALERT (ACK)";
            $("kpiEspState").style.color = "var(--red)";
            $("kpiEspSub").textContent = `${o.esp32Ip} · Red LED + Buzzer ON`;
        } else if (confirmedSafe) {
            $("kpiEspState").textContent = "ESP32 SAFE (ACK)";
            $("kpiEspState").style.color = "var(--green)";
            $("kpiEspSub").textContent = `${o.esp32Ip} · Green LED ON · Buzzer OFF`;
        } else {
            $("kpiEspState").textContent = `ESP32 ${execStatus}`;
            $("kpiEspState").style.color = "var(--amber)";
            $("kpiEspSub").textContent = `${o.esp32Ip} · Awaiting hardware ACK`;
        }

        $("overviewApBadge").textContent = o.apSupportsEnforcement ? o.apMode : "MONITORING ONLY";
        $("overviewApBadge").className = "badge " + (o.apSupportsEnforcement ? "badge-green" : "badge-amber");
        $("overviewApSummary").textContent = o.apSummary || o.apAdapter || "";

        if (!espConnected) {
            $("overviewLedLabel").textContent = o.cloudMode && !o.bridgeConnected ? "BRIDGE OFFLINE" : "ESP32 DISCONNECTED";
            $("overviewLedLabel").className = "badge badge-amber";
            $("overviewGreenLed").classList.remove("on");
            $("overviewRedLed").classList.remove("on");
            if ($("overviewBuzzerLed")) $("overviewBuzzerLed").classList.remove("on");
            if ($("overviewBuzzerText")) $("overviewBuzzerText").textContent = "GPIO 23 · Active Buzzer (Disconnected)";
            $("overviewEspConnNote").textContent = o.cloudMode && !o.bridgeConnected
                ? "Cloud dashboard & MySQL run independently 24/7. Start ./start-laptop-bridge.sh to relay physical ESP32 LEDs & Buzzer."
                : `ESP32 is not connected to TCP port ${o.tcpPort}. Physical LED/Buzzer state is unverified until ESP32 connects.`;
        } else if (confirmedAlert) {
            $("overviewLedLabel").textContent = "CONFIRMED ALERT · RED LED & BUZZER ON";
            $("overviewLedLabel").className = "badge badge-danger";
            $("overviewGreenLed").classList.remove("on");
            $("overviewRedLed").classList.add("on");
            if ($("overviewBuzzerLed")) $("overviewBuzzerLed").classList.add("on");
            if ($("overviewBuzzerText")) $("overviewBuzzerText").textContent = "GPIO 23 · Active Buzzer ON (ACK Confirmed)";
            $("overviewEspConnNote").textContent = `ESP32 connected (${o.esp32Ip}) | Last ACK: ${o.lastAckMessage || "ACK:ALERT"} | Last command: ${o.lastCommand || "None"}`;
        } else if (confirmedSafe) {
            $("overviewLedLabel").textContent = "CONFIRMED SAFE · GREEN LED ON · BUZZER OFF";
            $("overviewLedLabel").className = "badge badge-green";
            $("overviewGreenLed").classList.add("on");
            $("overviewRedLed").classList.remove("on");
            if ($("overviewBuzzerLed")) $("overviewBuzzerLed").classList.remove("on");
            if ($("overviewBuzzerText")) $("overviewBuzzerText").textContent = "GPIO 23 · Active Buzzer OFF (ACK Confirmed)";
            $("overviewEspConnNote").textContent = `ESP32 connected (${o.esp32Ip}) | Last ACK: ${o.lastAckMessage || "ACK:SAFE"} | Last command: ${o.lastCommand || "None"}`;
        } else {
            $("overviewLedLabel").textContent = `UNVERIFIED (${execStatus})`;
            $("overviewLedLabel").className = "badge badge-amber";
            $("overviewGreenLed").classList.remove("on");
            $("overviewRedLed").classList.remove("on");
            if ($("overviewBuzzerLed")) $("overviewBuzzerLed").classList.remove("on");
            if ($("overviewBuzzerText")) $("overviewBuzzerText").textContent = `GPIO 23 · Awaiting ESP32 ACK (${execStatus})`;
            $("overviewEspConnNote").textContent = `ESP32 connected (${o.esp32Ip}) | Status: ${execStatus} | Last command: ${o.lastCommand || "None"}`;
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

    function renderIntelligence() {
        const intel = state.intelligence;
        if (!intel) {
            $("intelSafetyGauge").innerHTML = renderRadialGaugeSvg(-1, "LOADING", false, true);
            $("intelRiskGauge").innerHTML = renderRadialGaugeSvg(-1, "LOADING", false, false);
            return;
        }
        const sr = intel.safetyReport || {};
        const ra = intel.assessment || {};
        const avail = Boolean(sr.dataAvailable);

        // 1. Dual SVG Radial Gauges
        $("intelSafetyGauge").innerHTML = renderRadialGaugeSvg(sr.safetyPercentage, sr.classification, avail, true);
        $("intelRiskGauge").innerHTML = renderRadialGaugeSvg(sr.riskPercentage, sr.classification, avail, false);

        // 2. Classification, Confidence, Metadata, Auto-Defense
        $("intelClassBadge").textContent = `CLASSIFICATION: ${sr.classification || "INSUFFICIENT DATA"}`;
        $("intelClassBadge").className = "badge " + badgeClassForLevel(sr.classification);

        $("intelConfidenceBadge").textContent = `DATA CONFIDENCE: ${sr.dataConfidence || "UNKNOWN"}`;
        $("intelConfidenceBadge").className = "badge " + (sr.dataConfidence === "HIGH" ? "badge-green" : (sr.dataConfidence === "MEDIUM" ? "badge-cyan" : "badge-amber"));

        $("intelPrevSafety").textContent = sr.previousFormatted || "First Recorded Baseline";
        const arrow = sr.trend === "IMPROVING" ? "▲ " : (sr.trend === "DEGRADING" ? "▼ " : "▬ ");
        $("intelTrendVal").textContent = `${arrow}${sr.trend || "UNKNOWN"}`;
        $("intelTrendVal").style.color = sr.trend === "IMPROVING" ? "var(--green)" : (sr.trend === "DEGRADING" ? "var(--red)" : "var(--text)");

        $("intelLastCalc").textContent = sr.lastCalculatedAt || "Never";
        $("intelDefenseCap").textContent = intel.defenseCapability || "Unknown";
        $("intelDefenseCap").style.color = ra.apSupportsBlocking ? "var(--green)" : "var(--amber)";

        const headline = (intel.threatImpact && intel.threatImpact.headline) || ra.summaryReason || "Nominal";
        const driverEl = $("intelTopDriverBanner");
        driverEl.textContent = headline;
        driverEl.className = "driver-banner " + (ra.riskPercentage > 40 ? "danger" : (ra.riskPercentage > 20 ? "warn" : "safe"));

        // 3. Six Weighted Risk Indicators Breakdown
        const contribs = ra.contributors || [];
        $("intelBreakdownList").innerHTML = contribs.map((c) => {
            const raw = Math.max(0, Math.min(100, Number(c.rawScore || 0)));
            const barColor = raw >= 70 ? "#ff5263" : (raw >= 40 ? "#ff8c42" : (raw >= 20 ? "#ffc14a" : "#2ed582"));
            return `
                <div class="breakdown-row">
                    <div class="breakdown-top">
                        <span class="breakdown-name">${esc(c.indicatorName)} <span class="muted-text">(Weight ${Number(c.weightPercent).toFixed(0)}%)</span></span>
                        <span class="breakdown-vals">Raw ${raw.toFixed(1)}% &middot; Weighted <strong>+${Number(c.weightedContribution).toFixed(2)}%</strong> (${esc(c.eventCount)} events)</span>
                    </div>
                    <div class="breakdown-track">
                        <div class="breakdown-fill" style="width:${raw}%;background:${barColor};"></div>
                    </div>
                    <div class="breakdown-reason">${esc(c.reason)}</div>
                </div>
            `;
        }).join("") || '<p class="muted-text">No risk contributors available.</p>';

        // 4. Historical Trend Chart & Period Comparison
        const hist = intel.history || {};
        if (hist.period && $("intelPeriodSelect").value !== hist.period) {
            $("intelPeriodSelect").value = hist.period;
        }
        $("intelTrendChart").innerHTML = renderTrendChartSvg(hist.points || []);
        const comp = hist.comparison || {};
        $("intelPeriodComparison").textContent = comp.summary || "Awaiting historical baseline samples.";
        $("intelPeriodComparison").style.color = comp.available
            ? (comp.deltaSafety > 0.5 ? "var(--green)" : (comp.deltaSafety < -0.5 ? "var(--red)" : "var(--cyan)"))
            : "var(--muted)";

        // 5. Tab 1: Device Risk Overview
        $("intelIdentityNote").textContent = intel.identityHonestyNote || "";
        $("intelDeviceRiskBody").innerHTML = (intel.deviceProfiles || []).map((d) => `
            <tr>
                <td><code>${esc(d.deviceId)}</code></td>
                <td><strong>${esc(d.deviceName)}</strong></td>
                <td><code>${esc(d.ipAddress)}</code></td>
                <td><code>${esc(d.macAddress)}</code></td>
                <td>${esc(d.employeeName)}</td>
                <td><span class="badge ${badgeClassForLevel(d.authorizationStatus)}">${esc(d.authorizationStatus)}</span></td>
                <td><strong>${fmtPct(d.riskPercentage)}</strong></td>
                <td>${fmtPct(d.trustPercentage)}</td>
                <td><span class="badge ${badgeClassForLevel(d.classification)}">${esc(d.classification)}</span></td>
                <td>${esc(d.unresolvedIncidents)} (${esc(d.totalHistoricalAlerts)} total)</td>
                <td>${esc(d.enforcementDisplay)}</td>
                <td>${esc(d.lastSeen)}</td>
                <td>${esc(d.recommendedAction)}</td>
            </tr>
        `).join("") || '<tr><td colspan="13" class="muted-text">No device risk profiles available.</td></tr>';

        // 6. Tab 2: Threat Impact Analysis
        const tiItems = (intel.threatImpact && intel.threatImpact.items) || [];
        $("intelThreatImpactBody").innerHTML = tiItems.map((i) => `
            <tr>
                <td><strong>${esc(i.sourceType)}</strong></td>
                <td><code>${esc(i.targetEntity)}</code></td>
                <td><span class="badge ${badgeClassForLevel(i.severity)}">${esc(i.severity)}</span></td>
                <td><strong>+${Number(i.estimatedRiskImpact || 0).toFixed(2)}%</strong></td>
                <td>${esc(i.status)}</td>
                <td>${esc(i.summary)}</td>
                <td>${esc(i.timestamp)}</td>
            </tr>
        `).join("") || '<tr><td colspan="7" class="muted-text">No active threat impact contributors detected.</td></tr>';

        // 7. Tab 3: Behaviour Analysis
        const beh = intel.behaviour || {};
        $("intelMethodNote").textContent = intel.methodologyNote || "";
        $("behavSamplesVal").textContent = String(beh.totalTelemetrySamples ?? 0);
        $("behavUnauthVal").textContent = String(beh.totalUnauthorizedAttempts24h ?? 0);
        $("behavAuthFailVal").textContent = String(beh.totalAuthFailures24h ?? 0);
        $("behavAbnormalVal").textContent = String(beh.totalAbnormalPatterns24h ?? 0);

        $("intelBehaviourBody").innerHTML = (beh.findings || []).map((f) => `
            <tr>
                <td><strong>${esc(f.category)}</strong></td>
                <td><code>${esc(f.ipAddress)}</code></td>
                <td><span class="badge ${badgeClassForLevel(f.severity)}">${esc(f.severity)}</span></td>
                <td><span class="badge badge-cyan">${esc(f.methodLabel)}</span></td>
                <td>${esc(f.eventCount)}</td>
                <td>+${Number(f.scoreImpact || 0).toFixed(1)}</td>
                <td>${esc(f.explanation)}</td>
                <td>${esc(f.observedAt)}</td>
            </tr>
        `).join("") || '<tr><td colspan="8" class="muted-text">No suspicious or abnormal behavioural anomalies detected in the last 24 hours.</td></tr>';

        // 8. Tab 4: Security Recommendations
        $("intelRecsBody").innerHTML = (intel.recommendations || []).map((r) => `
            <tr>
                <td><span class="badge ${badgeClassForLevel(r.priority)}">${esc(r.priority)}</span></td>
                <td><strong>${esc(r.category)}</strong></td>
                <td>${esc(r.title)}</td>
                <td>${esc(r.explanation)}</td>
                <td><code>${esc(r.targetDevice)}</code></td>
            </tr>
        `).join("") || '<tr><td colspan="5" class="muted-text">No security recommendations generated.</td></tr>';

        // 9. Tab 5: Risk Alerts & History
        $("intelRiskAlertsBody").innerHTML = (hist.riskAlerts || []).map((a) => `
            <tr>
                <td>#${esc(a.alertId)}</td>
                <td><span class="badge ${badgeClassForLevel(a.severity)}">${esc(a.severity)}</span></td>
                <td>&gt;${esc(a.thresholdCrossed)}%</td>
                <td>${fmtPct(a.currentRisk)}</td>
                <td>${a.previousRisk >= 0 ? fmtPct(a.previousRisk) : "-"}</td>
                <td>${a.incidentCreated ? "Created" : "Logged"}</td>
                <td>${esc(a.triggeredAt)}</td>
            </tr>
        `).join("") || '<tr><td colspan="7" class="muted-text">No threshold escalation alerts recorded in risk_alert_history.</td></tr>';

        $("intelEvalHistoryBody").innerHTML = (hist.recentEvaluations || []).map((h) => `
            <tr>
                <td>#${esc(h.historyId)}</td>
                <td>${fmtPct(h.safetyPercentage)}</td>
                <td>${fmtPct(h.riskPercentage)}</td>
                <td><span class="badge ${badgeClassForLevel(h.classification)}">${esc(h.classification)}</span></td>
                <td>${esc(h.trend)}</td>
                <td>${esc(h.unauthorizedCount)}</td>
                <td>${esc(h.criticalThreats)}</td>
                <td>${esc(h.calculatedAt)}</td>
            </tr>
        `).join("") || '<tr><td colspan="8" class="muted-text">No risk evaluations stored yet in network_risk_history.</td></tr>';
    }

    function renderHotspot() {
        const hs = state.hotspot;
        if (!hs) return;

        const disc = hs.discovery || {};
        const c = hs.counts || {};

        if (disc.authoritativeDataAvailable) {
            $("hsSourceTitle").textContent = `AUTHORITATIVE HOTSPOT SOURCE ACTIVE: ${disc.activeSourceName} (Last Poll: ${disc.discoveredAt})`;
            $("hsSourceTitle").style.color = "var(--green)";
        } else {
            $("hsSourceTitle").textContent = `NO AUTHORITATIVE HOTSPOT SOURCE CONNECTED (Last Checked: ${disc.discoveredAt || "Never"})`;
            $("hsSourceTitle").style.color = "var(--amber)";
        }
        $("hsSourceDetail").textContent = disc.statusMessage || "";
        $("hsLimitationCallout").textContent = disc.limitationNotice || hs.samsungLimitationMessage || "";
        $("hsLimitationCallout").classList.toggle("hidden", !($("hsLimitationCallout").textContent));
        $("hsHistoricalBadge").textContent = `HISTORICAL: ${c.historicalRecords ?? 0}`;

        // 7 Live Device Count KPIs
        $("hsKpiLive").textContent = String(c.totalLiveConnected ?? 0);
        $("hsKpiSafe").textContent = String(c.registeredApprovedSafe ?? 0);
        $("hsKpiUnauth").textContent = String(c.unauthorizedDevices ?? 0);
        $("hsKpiSuspended").textContent = String(c.suspendedDevices ?? 0);
        $("hsKpiBlocked").textContent = String(c.previouslyBlockedDevices ?? 0);
        $("hsKpiUnknown").textContent = String(c.unknownIdentityDevices ?? 0);
        $("hsKpiOffline").textContent = String(c.offlineDevices ?? 0);

        // Prominent Unauthorized Live Hotspot Devices
        const liveUnauth = hs.liveUnauthorized || [];
        const alertBanner = $("hsAdminAlertBanner");
        if (liveUnauth.length > 0) {
            const first = liveUnauth[0];
            alertBanner.textContent = `ADMIN ALERT: ${liveUnauth.length} UNAUTHORIZED live hotspot device(s) detected! Latest: ${first.deviceName} (${first.ipAddress !== "-" ? first.ipAddress : first.macAddress}, Risk ${fmtPct(first.riskPercentage)}) | ${first.enforcementStatus}`;
            alertBanner.classList.remove("hidden");
        } else {
            alertBanner.classList.add("hidden");
        }

        $("hsUnauthorizedBody").innerHTML = liveUnauth.map((u) => `
            <tr>
                <td><strong>${esc(u.deviceName)}</strong></td>
                <td><code>${esc(u.macAddress)}</code></td>
                <td><code>${esc(u.ipAddress)}</code></td>
                <td>${esc(u.firstDetected)}</td>
                <td>${esc(u.lastDetected)}</td>
                <td>${esc(u.unauthorizedAttempts)}</td>
                <td><strong>${fmtPct(u.riskPercentage)}</strong></td>
                <td>${formatEnforcementBadge(u.enforcementStatus)}</td>
                <td>
                    <button class="btn btn-success btn-sm"
                        data-hs-register="1"
                        data-ip="${esc(u.ipAddress)}"
                        data-mac="${esc(u.macAddress)}"
                        data-name="${esc(u.deviceName)}">Register / Authorize</button>
                </td>
            </tr>
        `).join("") || '<tr><td colspan="9" class="muted-text">No unauthorized live hotspot devices currently active.</td></tr>';

        // All Hotspot Devices Table with Connection State Filter
        const stateFilter = $("hsStateFilter").value || "ALL";
        const allRecs = (hs.allRecords || []).filter((r) => stateFilter === "ALL" || r.connectionState === stateFilter);
        $("hsAllDevicesBody").innerHTML = allRecs.map((r) => `
            <tr>
                <td><strong>${esc(r.deviceName)}</strong></td>
                <td><code>${esc(r.macAddress)}</code></td>
                <td><code>${esc(r.ipAddress)}</code></td>
                <td><span class="badge ${badgeClassForLevel(r.connectionState)}">${esc(r.connectionState)}</span></td>
                <td>${esc(r.firstDetected)}</td>
                <td>${esc(r.lastDetected)}</td>
                <td>${esc(r.employeeName)}</td>
                <td><span class="badge ${r.registrationStatus === "REGISTERED" ? "badge-cyan" : "badge-amber"}">${esc(r.registrationStatus)}</span></td>
                <td><span class="badge ${badgeClassForLevel(r.authorizationStatus)}">${esc(r.authorizationStatus)}</span></td>
                <td>${fmtPct(r.trustScore)}</td>
                <td><strong>${fmtPct(r.riskPercentage)}</strong></td>
            </tr>
        `).join("") || '<tr><td colspan="11" class="muted-text">No hotspot device records match this connection state filter.</td></tr>';

        $("hsMacWarning").textContent = hs.macSecurityWarning || "";

        // Connection & Disconnection History
        $("hsEventsBody").innerHTML = (hs.connectionEvents || []).map((ev) => `
            <tr>
                <td>#${esc(ev.eventId)}</td>
                <td><span class="badge ${badgeClassForLevel(ev.eventType)}">${esc(ev.eventType)}</span></td>
                <td><strong>${esc(ev.deviceName)}</strong></td>
                <td><code>${esc(ev.macAddress)}</code></td>
                <td><code>${esc(ev.ipAddress)}</code></td>
                <td><span class="badge ${badgeClassForLevel(ev.authorizationStatus)}">${esc(ev.authorizationStatus)}</span></td>
                <td>${fmtPct(ev.riskPercentage)}</td>
                <td>${esc(ev.dataSource)}</td>
                <td>${esc(ev.details)}</td>
                <td>${esc(ev.eventTime)}</td>
            </tr>
        `).join("") || '<tr><td colspan="10" class="muted-text">No hotspot connection/disconnection events recorded yet in MySQL.</td></tr>';

        // Administrator Notifications
        $("hsNotifsBody").innerHTML = (hs.notifications || []).map((n) => `
            <tr>
                <td>${esc(n.timestamp)}</td>
                <td><strong>${esc(n.deviceLabel)}</strong></td>
                <td>#${esc(n.attemptNumber)}</td>
                <td>${fmtPct(n.riskPercentage)}</td>
                <td>${formatEnforcementBadge(n.enforcementOutcome)}</td>
                <td>${esc(n.message)}</td>
            </tr>
        `).join("") || '<tr><td colspan="6" class="muted-text">No unauthorized hotspot notifications triggered in this session.</td></tr>';
    }

    function renderDevices() {
        const filter = $("deviceFilterSelect").value;
        const q = $("deviceSearchInput").value.trim().toLowerCase();

        const authCount = state.devices.filter((d) => d.authorizationStatus === "AUTHORIZED").length;
        const unauthCount = state.devices.filter((d) => ["UNAUTHORIZED", "BLOCKED", "SUSPENDED"].includes(d.authorizationStatus)).length;
        $("devAuthSummaryBadge").textContent = `AUTHORIZED: ${authCount}`;
        $("devUnauthSummaryBadge").textContent = `UNAUTHORIZED: ${unauthCount}`;

        const filtered = state.devices.filter((d) => {
            if (filter !== "ALL" && d.authorizationStatus !== filter) return false;
            if (!q) return true;
            return `${d.deviceId} ${d.deviceName} ${d.ipAddress} ${d.macAddress} ${d.deviceType} ${d.authorizationStatus}`
                .toLowerCase().includes(q);
        });

        $("devicesTableBody").innerHTML = filtered.map((d) => `
            <tr>
                <td>
                    <strong>${esc(d.deviceName)}</strong><br>
                    <span class="muted-text">${esc(d.deviceId)}</span>
                </td>
                <td><code>${esc(d.macAddress || "-")}</code></td>
                <td><code>${esc(d.ipAddress)}</code></td>
                <td>${esc(d.deviceType)}</td>
                <td><span class="badge ${badgeClassForLevel(d.authorizationStatus)}">${esc(d.authorizationStatus)}</span></td>
                <td>
                    ${formatEnforcementBadge(d.enforcementStatus)}
                    ${d.enforcementError ? `<div class="muted-text" style="font-size:0.74rem;margin-top:4px;">${esc(d.enforcementError)}</div>` : ""}
                </td>
                <td><span class="badge ${d.connectionStatus === "Online" ? "badge-cyan" : "badge-muted"}">${esc(d.connectionStatus)}</span></td>
                <td>${esc(d.lastSeen)}</td>
                <td>
                    <div class="btn-row">
                        <button class="btn btn-success btn-sm" data-action="authorize" data-id="${esc(d.deviceId)}">Authorize</button>
                        <button class="btn btn-danger btn-sm" data-action="unauthorized" data-id="${esc(d.deviceId)}">Unauthorized</button>
                        <button class="btn btn-secondary btn-sm" data-action="verify" data-id="${esc(d.deviceId)}">Verify AP</button>
                        <button class="btn btn-secondary btn-sm" data-action="edit" data-id="${esc(d.deviceId)}">Edit</button>
                        <button class="btn btn-outline btn-sm" data-action="delete" data-id="${esc(d.deviceId)}">Delete</button>
                    </div>
                </td>
            </tr>
        `).join("") || '<tr><td colspan="9" class="muted-text">No registered devices match the filter. Click + Register Device.</td></tr>';
    }

    function renderNetwork() {
        const n = state.network;
        if (!n) return;
        $("netIface").textContent = n.interfaceName || "-";
        $("netLocalIp").textContent = n.localIp || "-";
        $("netGateway").textContent = n.gatewayIp || "-";
        $("netSubnet").textContent = n.scanSubnet || "-";
        $("netScanMessage").textContent = n.lastMessage || "";

        const autoOn = Boolean(n.autoScanRunning);
        const interval = n.autoScanIntervalSeconds || 30;
        if ($("netAutoScanBadge")) {
            $("netAutoScanBadge").textContent = autoOn
                ? `AUTO-SCAN: ON (Every ${interval}s)`
                : "AUTO-SCAN: OFF";
            $("netAutoScanBadge").className = "badge " + (autoOn ? "badge-green" : "badge-amber");
        }
        if ($("toggleAutoScanBtn")) {
            $("toggleAutoScanBtn").textContent = autoOn ? `Stop Auto-Scan (${interval}s)` : `Start Auto-Scan (${interval}s)`;
            $("toggleAutoScanBtn").disabled = Boolean(n.cloudMode);
        }

        if (n.cloudMode) {
            $("netBridgeBadge").textContent = n.bridgeConnected ? `BRIDGE: CONNECTED (${n.bridgeHost})` : "BRIDGE: OFFLINE";
            $("netBridgeBadge").className = "badge " + (n.bridgeConnected ? "badge-green" : "badge-amber");
            $("runNetworkScanBtn").disabled = !n.bridgeConnected;
        } else {
            $("netBridgeBadge").textContent = n.scanInProgress ? "SCANNING SUBNET..." : "DIRECT LOCAL NMAP + ARP";
            $("netBridgeBadge").className = "badge " + (n.scanInProgress ? "badge-amber" : "badge-cyan");
            $("runNetworkScanBtn").disabled = false;
        }

        $("networkTableBody").innerHTML = (n.detected || []).map((d) => {
            const st = String(d.authorizationStatus || "");
            const isUnreg = !d.registered && !st.includes("Gateway") && !st.includes("Local Host");
            const isSafeAuth = d.registered && st.toUpperCase().includes("AUTHORIZED") && !st.toUpperCase().includes("UNAUTHORIZED");
            const badgeClass = (st.toUpperCase().includes("UNAUTHORIZED") || isUnreg)
                ? "badge-danger"
                : (isSafeAuth ? "badge-green" : "badge-cyan");
            const displayStatus = isSafeAuth
                ? "SAFE (Registered)"
                : (isUnreg ? "UNAUTHORIZED (Unregistered)" : st);
            const cleanMac = String(d.macAddress || "").replace(/\s*\(.*\)$/, "").trim();
            return `
                <tr>
                    <td><code>${esc(d.ipAddress)}</code></td>
                    <td>${esc(d.hostname || "-")}</td>
                    <td><code>${esc(d.macAddress || "-")}</code></td>
                    <td><span class="badge ${d.registered ? "badge-green" : "badge-amber"}">${d.registered ? "Registered" : "Unregistered"}</span></td>
                    <td>${esc(d.registeredName || "-")}</td>
                    <td><span class="badge ${badgeClass}">${esc(displayStatus)}</span></td>
                    <td>
                        ${(isUnreg || st.toUpperCase().includes("UNAUTHORIZED"))
                            ? `<div class="btn-row">
                                   <button class="btn btn-success btn-sm" data-quick-authorize="1" data-ip="${esc(d.ipAddress)}" data-mac="${esc(cleanMac)}" data-name="${esc(d.hostname || "")}">Authorize</button>
                                   ${isUnreg ? `<button class="btn btn-secondary btn-sm" data-hs-register="1" data-ip="${esc(d.ipAddress)}" data-mac="${esc(cleanMac)}" data-name="${esc(d.hostname || "")}">Register</button>` : ""}
                               </div>`
                            : '<span class="muted-text">-</span>'}
                    </td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="7" class="muted-text">No live subnet scan hosts reported yet.</td></tr>';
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

        const info = state.info;
        if (info) {
            const items = [
                ["Backend API URL", state.backendUrl],
                ["Deployment Mode", info.cloudMode ? "Render Docker Java 21 Cloud Backend" : "Direct Local Java 21 Backend"],
                ["Laptop Bridge Agent", info.cloudMode ? (info.bridgeConnected ? `CONNECTED (${info.bridgeHost})` : "OFFLINE") : "Direct Local"],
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
    }

    function renderEsp32() {
        const esp = state.esp32;
        if (!esp) return;
        const connected = Boolean(esp.connected);
        // Hardware LED/Buzzer state is shown as active ONLY after real ESP32 ACK confirmation
        const confirmedAlert = esp.confirmedAlertActive === true;
        const confirmedSafe = esp.confirmedAlertActive === false;
        const execStatus = String(esp.lastCommandStatus || "IDLE").toUpperCase();

        if (esp.cloudMode) {
            $("espBridgeBadge").textContent = esp.bridgeConnected ? `BRIDGE: CONNECTED (${esp.bridgeHost})` : "BRIDGE: OFFLINE";
            $("espBridgeBadge").className = "badge " + (esp.bridgeConnected ? "badge-green" : "badge-amber");
        } else {
            $("espBridgeBadge").textContent = "DIRECT LOCAL TCP";
            $("espBridgeBadge").className = "badge badge-cyan";
        }

        $("espConnBadge").textContent = connected ? "ESP32: CONNECTED" : "ESP32: DISCONNECTED";
        $("espConnBadge").className = "badge " + (connected ? "badge-green" : "badge-danger");

        $("oledWifiLine").textContent = connected ? "WIFI: CONNECTED" : "ESP32: DISCONNECTED";
        $("oledServerLine").textContent = esp.serverRunning ? `SERVER: ONLINE :${esp.port}` : "SERVER: OFFLINE";
        $("oledStatusLine").textContent = !connected
            ? "STATUS: OFFLINE"
            : (confirmedAlert ? "STATUS: ALERT (ACK)" : (confirmedSafe ? "STATUS: SAFE (ACK)" : `STATUS: ${execStatus}`));
        $("oledStatusLine").className = "oled-line oled-status" + (!connected || confirmedAlert ? " alert" : "");

        $("espGreenLed").classList.toggle("on", connected && confirmedSafe);
        $("espRedLed").classList.toggle("on", connected && confirmedAlert);
        if ($("espBuzzerLed")) $("espBuzzerLed").classList.toggle("on", connected && confirmedAlert);
        $("espGreenState").textContent = !connected
            ? "Disconnected (hardware state unverified)"
            : (confirmedSafe ? "ON – Confirmed by ESP32 ACK:SAFE" : (confirmedAlert ? "OFF – Alert Confirmed Active" : `Unverified (${execStatus})`));
        $("espRedState").textContent = !connected
            ? "Disconnected (hardware state unverified)"
            : (confirmedAlert ? "ON – Confirmed by ESP32 ACK:ALERT" : (confirmedSafe ? "OFF – Confirmed SAFE" : `Unverified (${execStatus})`));
        if ($("espBuzzerState")) {
            $("espBuzzerState").textContent = !connected
                ? "Disconnected (hardware state unverified)"
                : (confirmedAlert
                    ? "ON – Confirmed Active via BC547 (Resolve alerts to silence)"
                    : (confirmedSafe ? "OFF – Confirmed Silenced (ACK:SAFE)" : `Unverified (${execStatus})`));
        }

        $("espPortVal").textContent = String(esp.port || 5000);
        $("espIpVal").textContent = esp.esp32Ip || "Not Connected";
        $("espHbVal").textContent = esp.lastHeartbeat || "Never";
        $("espCmdVal").textContent = esp.lastCommand || "None";
        if ($("espExecStatusVal")) {
            $("espExecStatusVal").textContent = execStatus;
            $("espExecStatusVal").style.color = execStatus === "ACKNOWLEDGED" ? "var(--green)"
                : (execStatus === "TIMEOUT" || execStatus === "FAILED" || execStatus === "DISCONNECTED" ? "var(--red)" : "var(--amber)");
        }
        if ($("espAckVal")) {
            $("espAckVal").textContent = esp.lastAckMessage && esp.lastAckMessage !== "None"
                ? `${esp.lastAckMessage} (${esp.lastAckTime || "-"})`
                : "No ACK yet";
        }

        ["espCmdSafeBtn", "espCmdAlertBtn", "espCmdPingBtn", "espCmdStatusBtn"].forEach((id) => {
            const el = $(id);
            if (el) el.disabled = !connected;
        });

        $("espEventsLog").textContent = (esp.events && esp.events.length)
            ? esp.events.join("\n")
            : "No ESP32 TCP events recorded.";

        const histEl = $("espCommandHistoryBody");
        if (histEl) {
            histEl.innerHTML = (esp.commandHistory || []).map((c) => {
                const st = String(c.deliveryStatus || "");
                const cls = st === "ACKNOWLEDGED" ? "badge-green"
                    : (st === "PENDING_ACK" || st === "SENT" ? "badge-amber" : "badge-danger");
                const gpioSummary = `R:${c.redLedState || "?"} / G:${c.greenLedState || "?"} / B:${c.buzzerState || "?"}`;
                return `
                    <tr>
                        <td>#${esc(c.commandId)}</td>
                        <td><strong>${esc(c.command)}</strong></td>
                        <td>${esc(c.triggerSource)}</td>
                        <td><span class="badge ${cls}">${esc(st)}</span>${c.errorDetails ? `<div class="muted-text" style="font-size:0.72rem;">${esc(c.errorDetails)}</div>` : ""}</td>
                        <td><code>${esc(c.ackMessage || "-")}</code></td>
                        <td><code>${esc(gpioSummary)}</code></td>
                        <td>${c.latencyMs !== null && c.latencyMs !== undefined ? `${esc(c.latencyMs)} ms` : "-"}</td>
                        <td>${esc(c.sentAt)}</td>
                    </tr>
                `;
            }).join("") || '<tr><td colspan="8" class="muted-text">No ESP32 command deliveries recorded in MySQL yet.</td></tr>';
        }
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
            devices: ["Registered Wi-Fi devices (MAC, authorization & AP enforcement)", "Unique ID & IPv4 validation"],
            security_alerts: ["Unauthorized detections & alert resolution history", "Deduplicated open alerts"],
            enforcement_audit_logs: ["Bidirectional AP & enforcement audit trail", "Immutable timestamped log"],
            access_point_config: ["Configured Access Point mode & capabilities", "Zero credentials stored in DB"],
            admins: ["Administrator accounts (view: admin_users)", "PBKDF2-SHA256"],
            server_security_logs: ["TCP connection audit logs (view: connection_logs)", "PreparedStatement only"],
            employees: ["Corporate staff directory", "Parameterized CRUD"],
            network_risk_history: ["Historical Network Safety % & Risk % evaluations", "Time-series analytics"],
            device_risk_history: ["Per-device Risk % & Trust % historical snapshots", "FK -> network_risk_history"],
            risk_contributors: ["Six weighted risk indicator contributions per snapshot", "FK -> network_risk_history"],
            security_recommendations: ["Evidence-backed Java security recommendations", "FK -> network_risk_history"],
            risk_alert_history: ["Configurable risk threshold escalation alerts (>20/40/60/80%)", "Deduplicated escalations"],
            hotspot_client_sessions: ["Verified hotspot client session states (LIVE/OFFLINE/HISTORICAL)", "Session lifecycle tracking"],
            hotspot_connection_events: ["Hotspot connect/disconnect/reconnect & unauthorized audit events", "Immutable event stream"],
            esp32_command_logs: ["ESP32 hardware command delivery, ACK, GPIO LED/buzzer state & failures", "Real-time ACK audit"]
        };

        const tables = db.tables || {};
        $("dbTablesBody").innerHTML = Object.keys(descriptions).map((name) => `
            <tr>
                <td><code>${esc(name)}</code></td>
                <td>${esc(descriptions[name][0])}</td>
                <td><strong>${tables[name] !== undefined && tables[name] >= 0 ? esc(tables[name]) : "-"}</strong></td>
                <td><span class="badge badge-cyan">${esc(descriptions[name][1])}</span></td>
            </tr>
        `).join("");

        $("auditLogsBody").innerHTML = (state.auditLogs || []).slice(0, 25).map((l) => `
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

    function renderBottomBar() {
        const esp = state.esp32;
        const o = state.overview;
        const connected = Boolean(esp && esp.connected);
        $("footerEspBadge").textContent = connected
            ? `ESP32 CONNECTED (${esp.esp32Ip})`
            : (esp && esp.cloudMode && !esp.bridgeConnected ? "ESP32: BRIDGE OFFLINE" : "ESP32: DISCONNECTED");
        $("footerEspBadge").className = "badge " + (connected ? "badge-green" : "badge-amber");

        if (o && o.riskDataAvailable) {
            $("footerSafetyBadge").textContent = `SAFETY ${fmtPct(o.safetyPercentage)} · RISK ${fmtPct(o.riskPercentage)} (${o.riskClassification})`;
            $("footerSafetyBadge").className = "badge " + badgeClassForLevel(o.riskClassification);
        } else {
            $("footerSafetyBadge").textContent = "RISK: INSUFFICIENT DATA";
            $("footerSafetyBadge").className = "badge badge-muted";
        }
        $("footerSyncNote").textContent = o ? `MySQL ${o.databaseLatencyMs}ms · Last ESP32 Cmd: ${o.lastCommand || "None"}` : "";

        ["footerSafeBtn", "footerAlertBtn", "footerPingBtn"].forEach((id) => {
            $(id).disabled = !connected;
        });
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
        document.querySelectorAll("[data-intel-tab]").forEach((btn) => {
            btn.addEventListener("click", () => switchIntelTab(btn.dataset.intelTab));
        });
        document.querySelectorAll("[data-hs-tab]").forEach((btn) => {
            btn.addEventListener("click", () => switchHotspotTab(btn.dataset.hsTab));
        });

        $("menuToggleBtn").addEventListener("click", openMobileSidebar);
        $("closeSidebarBtn").addEventListener("click", closeMobileSidebar);
        $("mobileOverlay").addEventListener("click", closeMobileSidebar);

        $("setupForm").addEventListener("submit", handleSetupSubmit);
        $("loginForm").addEventListener("submit", handleLoginSubmit);
        $("logoutBtn").addEventListener("click", handleLogout);

        $("intelRecalcBtn").addEventListener("click", handleIntelRecalculate);
        $("intelWeightsBtn").addEventListener("click", openWeightsModal);
        $("saveWeightsBtn").addEventListener("click", handleSaveWeights);
        $("intelPeriodSelect").addEventListener("change", handleIntelPeriodChange);

        $("hsRefreshBtn").addEventListener("click", handleHotspotPoll);
        $("hsStateFilter").addEventListener("change", renderHotspot);

        $("deviceFilterSelect").addEventListener("change", renderDevices);
        $("deviceSearchInput").addEventListener("input", renderDevices);
        $("alertFilterSelect").addEventListener("change", renderAlerts);
        $("resolveAllAlertsBtn").addEventListener("click", handleResolveAllAlerts);
        $("runNetworkScanBtn").addEventListener("click", handleNetworkScan);
        if ($("toggleAutoScanBtn")) $("toggleAutoScanBtn").addEventListener("click", handleToggleAutoScan);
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
            showToast(ok ? "Synced live data from Java 21 backend." : "BACKEND UNAVAILABLE.");
        });
        $("bannerRetryBtn").addEventListener("click", async () => {
            state.reconnectAttempt = 0;
            const ok = await probeBackendAndSync();
            showToast(ok ? "Connected to live WIFINEXUS Java backend." : "BACKEND UNAVAILABLE.");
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
                if (fb) fb.textContent = "Enter http://127.0.0.1:8085 (Local Docker) or a private https:// tunnel URL (not a github.io URL).";
                return;
            }
            if (fb) fb.textContent = "Testing live /api/health endpoint...";
            state.backendUrl = validUrl;
            localStorage.setItem(STORAGE_KEY_URL, validUrl);
            const ok = await probeBackendAndSync();
            if (ok) {
                toggleClass("connectModal", "hidden", true);
                showToast(`Connected to ${validUrl}`);
            } else {
                if (fb) fb.textContent = `BACKEND UNAVAILABLE: ${state.lastErrorMessage || `Could not reach ${validUrl}/api/health.`}`;
            }
        });

        document.body.addEventListener("click", (e) => {
            const actionBtn = e.target.closest("[data-action]");
            if (actionBtn) {
                handleDeviceAction(actionBtn.dataset.action, actionBtn.dataset.id);
                return;
            }
            const quickAuthBtn = e.target.closest("[data-quick-authorize]");
            if (quickAuthBtn) {
                (async () => {
                    quickAuthBtn.disabled = true;
                    try {
                        const res = await apiFetch("/api/network/authorize-host", {
                            method: "POST",
                            body: JSON.stringify({
                                ipAddress: quickAuthBtn.dataset.ip || "",
                                macAddress: quickAuthBtn.dataset.mac || "",
                                hostname: quickAuthBtn.dataset.name || ""
                            })
                        });
                        showToast(`Authorized ${res.deviceName} (${res.ipAddress}). ESP32 -> ${res.globalSafe ? "GREEN LED (SAFE, Buzzer OFF)" : "ALERT (other open alerts remain)"}`);
                        await syncAllLiveData();
                    } catch (err) {
                        showToast(`Authorize failed: ${err.message}`);
                        quickAuthBtn.disabled = false;
                    }
                })();
                return;
            }
            const hsRegBtn = e.target.closest("[data-hs-register]");
            if (hsRegBtn) {
                openDeviceModal(null, {
                    ip: hsRegBtn.dataset.ip !== "-" ? hsRegBtn.dataset.ip : "",
                    mac: hsRegBtn.dataset.mac !== "-" ? hsRegBtn.dataset.mac : "",
                    name: hsRegBtn.dataset.name !== "Unknown" ? hsRegBtn.dataset.name : ""
                });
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
            } else if (state.connectionState === "BACKEND_UNAVAILABLE" && !reconnectTimer) {
                probeBackendAndSync();
            }
        }, 10000);
    }

    document.addEventListener("DOMContentLoaded", init);
})();
