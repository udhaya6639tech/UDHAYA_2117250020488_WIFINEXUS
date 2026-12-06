(() => {
    "use strict";

    // =========================================================================
    // STATE & HONEST DEMO DATASET (Clearly labelled as DEMO DATA)
    // =========================================================================
    const state = {
        liveMode: false,
        backendUrl: sessionStorage.getItem("wifinexus_backend_url") || "",
        apiToken: sessionStorage.getItem("wifinexus_api_token") || "",
        currentPage: "overview",
        apMode: "MONITORING_ONLY",
        apSummary: "Samsung Galaxy A16 5G Mobile Hotspot (SSID: UV, Gateway: 10.44.22.34) — Monitoring Only",
        apSupportsEnforcement: false,
        devices: [
            {
                deviceId: "ESP001",
                deviceName: "WIFINEXUS ESP32 Controller (Demo)",
                macAddress: "A4:CF:12:9B:40:11",
                ipAddress: "10.44.22.225",
                deviceType: "ESP32",
                authorizationStatus: "AUTHORIZED",
                enforcementStatus: "MONITORING_ONLY",
                connectionStatus: "Online",
                lastSeen: "Demo Live",
                enforcementResponse: "Infrastructure controller (protected)",
                enforcementError: ""
            },
            {
                deviceId: "UDHAYA",
                deviceName: "Admin Ubuntu Laptop (Demo)",
                macAddress: "3C:0A:F3:F7:2A:29",
                ipAddress: "10.44.22.131",
                deviceType: "Laptop",
                authorizationStatus: "AUTHORIZED",
                enforcementStatus: "MONITORING_ONLY",
                connectionStatus: "Online",
                lastSeen: "Demo Live",
                enforcementResponse: "Administrator host (protected)",
                enforcementError: ""
            },
            {
                deviceId: "DEV104",
                deviceName: "Unrecognized Mobile Client (Demo)",
                macAddress: "D2:48:9A:11:C3:08",
                ipAddress: "10.44.22.160",
                deviceType: "Mobile",
                authorizationStatus: "UNAUTHORIZED",
                enforcementStatus: "MONITORING_ONLY",
                connectionStatus: "Online",
                lastSeen: "Demo Sample",
                enforcementResponse: "MONITORING ONLY – NETWORK ENFORCEMENT NOT SUPPORTED",
                enforcementError: "Samsung hotspot restricts external disconnection; Android companion notification sent."
            },
            {
                deviceId: "DEV108",
                deviceName: "Authorized Lab Workstation (Demo)",
                macAddress: "88:A4:C2:55:19:4E",
                ipAddress: "10.44.22.145",
                deviceType: "Laptop",
                authorizationStatus: "AUTHORIZED",
                enforcementStatus: "MONITORING_ONLY",
                connectionStatus: "Offline",
                lastSeen: "Demo Sample",
                enforcementResponse: "MONITORING ONLY – NETWORK ENFORCEMENT NOT SUPPORTED",
                enforcementError: ""
            }
        ],
        alerts: [
            {
                alertId: 501,
                deviceIp: "10.44.22.160",
                alertType: "UNAUTHORIZED DEVICE",
                description: "[DEMO] Unrecognized Mobile Client marked UNAUTHORIZED [MONITORING_ONLY]",
                alertTime: "Demo Sample",
                status: "Unresolved",
                resolvedBy: "-"
            },
            {
                alertId: 500,
                deviceIp: "10.44.22.225",
                alertType: "SAFE",
                description: "[DEMO] ESP32 controller connected on TCP port 5000",
                alertTime: "Demo Sample",
                status: "Resolved",
                resolvedBy: "admin"
            }
        ],
        network: {
            interfaceName: "wlp1s0 (Demo)",
            localIp: "10.44.22.131",
            gatewayIp: "10.44.22.34",
            scanSubnet: "10.44.22.0/24",
            lastMessage: "DEMO MODE: Simulated Nmap subnet discovery sample. Connect local Java backend for real Ubuntu Nmap scans.",
            detected: [
                { ipAddress: "10.44.22.34", hostname: "galaxy-a16-hotspot", macAddress: "Sample Gateway", registered: false, registeredName: "-", authorizationStatus: "Gateway (Hotspot)" },
                { ipAddress: "10.44.22.131", hostname: "ubuntu-inspiron", macAddress: "3C:0A:F3:F7:2A:29", registered: true, registeredName: "Admin Ubuntu Laptop (Demo)", authorizationStatus: "AUTHORIZED" },
                { ipAddress: "10.44.22.225", hostname: "wifinexus-esp32", macAddress: "A4:CF:12:9B:40:11", registered: true, registeredName: "WIFINEXUS ESP32 Controller (Demo)", authorizationStatus: "AUTHORIZED" },
                { ipAddress: "10.44.22.160", hostname: "unknown-android", macAddress: "D2:48:9A:11:C3:08", registered: true, registeredName: "Unrecognized Mobile Client (Demo)", authorizationStatus: "UNAUTHORIZED (MONITORING_ONLY)" }
            ]
        },
        esp32: {
            serverRunning: true,
            port: 5000,
            connected: true,
            esp32Ip: "10.44.22.225",
            lastHeartbeat: "Simulated PING/PONG (Demo)",
            lastCommand: "ALERT",
            events: [
                "[DEMO] TCP Server listening on 0.0.0.0:5000",
                "[DEMO] ESP32 connected from 10.44.22.225",
                "[DEMO] RX <- PING | TX -> PONG",
                "[DEMO] Global state -> ALERT (1 open alert, 1 unauthorized device)",
                "[DEMO] TX -> ALERT (Red LED GPIO19 ON, Green LED GPIO18 OFF)"
            ]
        },
        database: {
            connected: false,
            catalog: "wifinexus",
            serverVersion: "MySQL 8.4 (Requires Local Backend)",
            latencyMs: 0,
            tables: {
                devices: 4,
                security_alerts: 2,
                enforcement_audit_logs: 4,
                access_point_config: 1,
                admins: 1,
                server_security_logs: 12,
                employees: 1
            }
        }
    };

    const PAGE_META = {
        overview: ["Overview Dashboard", "Real-time corporate Wi-Fi security metrics and global ESP32 status"],
        devices: ["Wi-Fi Devices", "Manage AUTHORIZED and UNAUTHORIZED devices with honest AP enforcement states"],
        accesslists: ["Authorized & Unauthorized Lists", "Side-by-side policy view of trusted vs. unauthorized Wi-Fi clients"],
        alerts: ["Security Alerts", "Track and resolve unauthorized device alerts and access attempts"],
        network: ["Network Monitoring", "Nmap subnet discovery compared against the MySQL device registry"],
        esp32: ["ESP32 Hardware Status", "ESP32-WROOM-32 DevKit V1 (GPIO 18/19 LEDs + GPIO 21/22 OLED, TCP Port 5000)"],
        database: ["Database Status", "MySQL 8.4 schema diagnostics and row counts (credentials never exposed)"],
        about: ["Application Information", "Architecture, modules, and Browser Demo vs. Local Backend capabilities"]
    };

    // =========================================================================
    // HELPERS
    // =========================================================================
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
        showToast._t = setTimeout(() => toast.classList.add("hidden"), 4200);
    }

    function getGlobalState() {
        const unauthCount = state.devices.filter((d) => d.authorizationStatus === "UNAUTHORIZED").length;
        const openAlerts = state.alerts.filter((a) => String(a.status).toLowerCase() === "unresolved").length;
        const safe = unauthCount === 0 && openAlerts === 0;
        return {
            safe,
            unauthCount,
            openAlerts,
            summary: safe
                ? "NETWORK SAFE"
                : `SECURITY ALERT (${openAlerts} open alert(s), ${unauthCount} unauthorized)`
        };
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

    // =========================================================================
    // LIVE BACKEND API CLIENT (Secure, Never Hardcodes Secrets)
    // =========================================================================
    async function apiFetch(path, options = {}) {
        const base = state.backendUrl.replace(/\/+$/, "");
        const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
        if (state.apiToken) {
            headers["X-WIFINEXUS-API-TOKEN"] = state.apiToken;
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5000);
        try {
            const resp = await fetch(base + path, { ...options, headers, signal: controller.signal });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
                throw new Error(data.error || `HTTP ${resp.status}`);
            }
            return data;
        } finally {
            clearTimeout(timer);
        }
    }

    async function syncFromLiveBackend() {
        if (!state.backendUrl) {
            state.liveMode = false;
            renderAll();
            return false;
        }
        try {
            const health = await apiFetch("/api/health");
            const [devRes, alertRes, netRes, espRes, dbRes] = await Promise.all([
                apiFetch("/api/devices"),
                apiFetch("/api/alerts"),
                apiFetch("/api/network"),
                apiFetch("/api/esp32"),
                apiFetch("/api/database")
            ]);

            state.liveMode = true;
            state.apMode = health.apMode || "MONITORING_ONLY";
            state.apSummary = health.apSummary || health.apAdapter || "";
            state.apSupportsEnforcement = Boolean(health.apSupportsEnforcement);
            state.devices = devRes.devices || [];
            state.alerts = alertRes.alerts || [];
            state.network = netRes;
            state.esp32 = espRes;
            state.database = dbRes;
            renderAll();
            return true;
        } catch (err) {
            state.liveMode = false;
            renderAll();
            throw err;
        }
    }

    // =========================================================================
    // NAVIGATION & RESPONSIVE SIDEBAR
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
    // ACTIONS (Live Backend or Honest Demo Mode)
    // =========================================================================
    async function handleDeviceAuthorizationChange(deviceId, makeUnauthorized) {
        const device = state.devices.find((d) => d.deviceId === deviceId);
        if (!device) return;

        // Safety self-protection in demo mode too
        if (makeUnauthorized && (device.deviceType === "ESP32" || device.ipAddress === state.network.localIp)) {
            showToast("Safety guard: Refused to mark infrastructure device (ESP32 / Admin Laptop) as UNAUTHORIZED.");
            return;
        }

        if (state.liveMode) {
            try {
                const endpoint = makeUnauthorized ? "/api/devices/unauthorized" : "/api/devices/authorize";
                const res = await apiFetch(endpoint, {
                    method: "POST",
                    body: JSON.stringify({ deviceId })
                });
                showToast(`${device.deviceName}: ${res.displayStatus || res.state}`);
                await syncFromLiveBackend();
            } catch (err) {
                showToast(`Backend error: ${err.message}`);
            }
            return;
        }

        // Honest Demo Mode simulation
        device.authorizationStatus = makeUnauthorized ? "UNAUTHORIZED" : "AUTHORIZED";
        device.enforcementStatus = "MONITORING_ONLY";
        device.enforcementResponse = "DEMO MODE – No real network disconnection occurred";
        device.enforcementError = makeUnauthorized
            ? "Demo preview only. Real enforcement requires local Java backend + compatible OpenWrt/RADIUS AP."
            : "";

        if (makeUnauthorized) {
            const nextId = state.alerts.reduce((m, a) => Math.max(m, Number(a.alertId) || 0), 500) + 1;
            state.alerts.unshift({
                alertId: nextId,
                deviceIp: device.ipAddress,
                alertType: "UNAUTHORIZED DEVICE",
                description: `[DEMO] Device '${device.deviceName}' marked UNAUTHORIZED [MONITORING_ONLY]`,
                alertTime: new Date().toLocaleTimeString(),
                status: "Unresolved",
                resolvedBy: "-"
            });
            state.esp32.events.push(`[DEMO] TX -> ALERT (Red LED GPIO19 ON for ${device.ipAddress})`);
        } else {
            state.alerts.forEach((a) => {
                if (a.deviceIp === device.ipAddress && a.status === "Unresolved") {
                    a.status = "Resolved";
                    a.resolvedBy = "demo-admin";
                }
            });
            const gs = getGlobalState();
            state.esp32.events.push(gs.safe
                ? `[DEMO] TX -> SAFE (Green LED GPIO18 ON — 0 open alerts, 0 unauthorized devices)`
                : `[DEMO] Kept ALERT active (${gs.summary})`);
        }
        renderAll();
        showToast(makeUnauthorized
            ? `[DEMO] ${device.deviceName} marked UNAUTHORIZED (MONITORING ONLY – no real network block).`
            : `[DEMO] ${device.deviceName} marked AUTHORIZED.`);
    }

    async function handleResolveAlert(alertId) {
        if (state.liveMode) {
            try {
                await apiFetch("/api/alerts/resolve", {
                    method: "POST",
                    body: JSON.stringify({ alertId })
                });
                showToast(`Alert #${alertId} resolved.`);
                await syncFromLiveBackend();
            } catch (err) {
                showToast(`Could not resolve alert: ${err.message}`);
            }
            return;
        }
        const found = state.alerts.find((a) => Number(a.alertId) === Number(alertId));
        if (found) {
            found.status = "Resolved";
            found.resolvedBy = "demo-admin";
            renderAll();
            const gs = getGlobalState();
            showToast(gs.safe
                ? `[DEMO] Alert #${alertId} resolved. Global state is now SAFE.`
                : `[DEMO] Alert #${alertId} resolved. ESP32 stays ALERT while unauthorized devices remain.`);
        }
    }

    async function handleResolveAllAlerts() {
        const open = state.alerts.filter((a) => a.status === "Unresolved");
        if (open.length === 0) {
            showToast("No unresolved security alerts.");
            return;
        }
        if (state.liveMode) {
            for (const a of open) {
                await apiFetch("/api/alerts/resolve", {
                    method: "POST",
                    body: JSON.stringify({ alertId: a.alertId })
                });
            }
            await syncFromLiveBackend();
            showToast(`Resolved ${open.length} open alert(s).`);
            return;
        }
        open.forEach((a) => {
            a.status = "Resolved";
            a.resolvedBy = "demo-admin";
        });
        renderAll();
        showToast(`[DEMO] Resolved ${open.length} open alert(s).`);
    }

    async function handleNetworkScan() {
        const btn = $("runNetworkScanBtn");
        btn.disabled = true;
        btn.textContent = "Scanning...";
        try {
            if (state.liveMode) {
                const netRes = await apiFetch("/api/network/scan", { method: "POST", body: "{}" });
                state.network = netRes;
                await syncFromLiveBackend();
                showToast("Live Ubuntu Nmap scan completed.");
            } else {
                await new Promise((r) => setTimeout(r, 600));
                state.network.lastMessage = `DEMO SCAN (${new Date().toLocaleTimeString()}): Simulated 4 reachable hosts on 10.44.22.0/24. Real Nmap scans require local Java backend.`;
                renderNetwork();
                showToast("Demo network scan refreshed (sample data).");
            }
        } catch (err) {
            showToast(`Scan failed: ${err.message}`);
        } finally {
            btn.disabled = false;
            btn.textContent = "Run Network Scan";
        }
    }

    // =========================================================================
    // RENDERING
    // =========================================================================
    function renderAll() {
        renderChrome();
        renderOverview();
        renderDevices();
        renderAccessLists();
        renderAlerts();
        renderNetwork();
        renderEsp32();
        renderDatabase();
    }

    function renderChrome() {
        const gs = getGlobalState();

        $("modePill").textContent = state.liveMode ? "LIVE BACKEND" : "DEMO MODE";
        $("modePill").className = "status-pill " + (state.liveMode ? "pill-live" : "pill-demo");

        $("sidebarModeText").textContent = state.liveMode ? "LIVE BACKEND" : "DEMO MODE";
        $("sidebarModeText").className = "mini-value " + (state.liveMode ? "text-green" : "text-amber");

        const banner = $("modeBanner");
        banner.className = "mode-banner " + (state.liveMode ? "mode-banner-live" : "mode-banner-demo");
        banner.querySelector(".mode-banner-text").innerHTML = state.liveMode
            ? `<strong>LIVE BACKEND CONNECTED (${esc(state.backendUrl)}):</strong> Displaying real MySQL, Nmap, Access Point, and ESP32 telemetry from your local WIFINEXUS Java server.`
            : `<strong>DEMO MODE (Static GitHub Pages Preview):</strong> GitHub Pages hosts static HTML/CSS/JavaScript and cannot directly run Java, MySQL, Nmap, Java RMI, or ESP32 TCP servers. Displayed records are clearly labelled <strong>demonstration data</strong>. Run <code>WIFINEXUS.jar</code> locally and click <strong>Connect Backend</strong> for live control.`;

        $("globalSecurityPill").textContent = gs.safe ? "● NETWORK SAFE" : "● " + gs.summary;
        $("globalSecurityPill").className = "status-pill " + (gs.safe ? "pill-safe" : "pill-alert");

        const navBadge = $("navAlertBadge");
        navBadge.textContent = String(gs.openAlerts);
        navBadge.className = "badge " + (gs.openAlerts > 0 ? "badge-danger" : "badge-green");
    }

    function renderOverview() {
        const gs = getGlobalState();
        const authCount = state.devices.filter((d) => d.authorizationStatus === "AUTHORIZED").length;

        $("kpiAuthorized").textContent = String(authCount);
        $("kpiUnauthorized").textContent = String(gs.unauthCount);
        $("kpiAlerts").textContent = String(gs.openAlerts);
        $("kpiEspState").textContent = gs.safe ? "SAFE" : "ALERT";
        $("kpiEspState").style.color = gs.safe ? "var(--green)" : "var(--red)";
        $("kpiEspSub").textContent = gs.safe
            ? "Green LED (GPIO 18) ON · Red LED OFF"
            : "Red LED (GPIO 19) ON · Green LED OFF";

        $("overviewApBadge").textContent = state.apSupportsEnforcement ? state.apMode : "MONITORING ONLY";
        $("overviewApBadge").className = "badge " + (state.apSupportsEnforcement ? "badge-green" : "badge-amber");
        $("overviewApSummary").textContent = state.apSummary;

        $("overviewLedLabel").textContent = gs.safe ? "GREEN LED ON" : "RED LED ON (ALERT)";
        $("overviewLedLabel").className = "badge " + (gs.safe ? "badge-green" : "badge-danger");
        $("overviewGreenLed").classList.toggle("on", gs.safe);
        $("overviewRedLed").classList.toggle("on", !gs.safe);

        const body = $("overviewActivityBody");
        const recent = state.alerts.slice(0, 6);
        body.innerHTML = recent.map((a) => `
            <tr>
                <td>#${esc(a.alertId)}</td>
                <td><code>${esc(a.deviceIp)}</code></td>
                <td><span class="badge ${a.alertType === "SAFE" ? "badge-green" : "badge-danger"}">${esc(a.alertType)}</span></td>
                <td>${esc(a.description)}</td>
                <td><span class="badge ${a.status === "Resolved" ? "badge-green" : "badge-danger"}">${esc(a.status)}</span></td>
                <td>${esc(a.alertTime)}</td>
            </tr>
        `).join("") || '<tr><td colspan="6" class="muted-text">No security events recorded.</td></tr>';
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
                        </div>
                    </td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="9" class="muted-text">No matching devices found.</td></tr>';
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
                    <div class="muted-text">IP: <code>${esc(d.ipAddress)}</code> &middot; MAC: <code>${esc(d.macAddress)}</code> &middot; ${esc(d.deviceType)}</div>
                </div>
                <button class="btn btn-danger btn-sm" data-action="unauthorized" data-id="${esc(d.deviceId)}">Mark Unauthorized</button>
            </div>
        `).join("") || '<p class="muted-text">No authorized devices.</p>';

        $("unauthorizedListContainer").innerHTML = unauth.map((d) => `
            <div class="device-mini-card unauth">
                <div>
                    <strong>${esc(d.deviceName)}</strong> <span class="badge badge-danger">UNAUTHORIZED</span>
                    <div class="muted-text">IP: <code>${esc(d.ipAddress)}</code> &middot; MAC: <code>${esc(d.macAddress)}</code></div>
                    <div style="margin-top:4px;">${formatEnforcementBadge(d.enforcementStatus)}</div>
                </div>
                <button class="btn btn-success btn-sm" data-action="authorize" data-id="${esc(d.deviceId)}">Authorize</button>
            </div>
        `).join("") || '<p class="muted-text">No unauthorized devices detected.</p>';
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

    function renderNetwork() {
        const n = state.network;
        $("netIface").textContent = n.interfaceName || "-";
        $("netLocalIp").textContent = n.localIp || "-";
        $("netGateway").textContent = n.gatewayIp || "-";
        $("netSubnet").textContent = n.scanSubnet || "-";
        $("netScanMessage").textContent = n.lastMessage || "";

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
        }).join("") || '<tr><td colspan="6" class="muted-text">No detected hosts yet. Click Run Network Scan.</td></tr>';
    }

    function renderEsp32() {
        const gs = getGlobalState();
        const esp = state.esp32;
        const connected = Boolean(esp.connected);

        $("espConnBadge").textContent = state.liveMode
            ? (connected ? "CONNECTED (LIVE)" : "DISCONNECTED")
            : "DEMO PREVIEW";
        $("espConnBadge").className = "badge " + (state.liveMode ? (connected ? "badge-green" : "badge-amber") : "badge-amber");

        $("oledWifiLine").textContent = connected ? "WIFI: CONNECTED" : "WIFI: DISCONNECTED";
        $("oledServerLine").textContent = esp.serverRunning ? "SERVER: ONLINE" : "SERVER: OFFLINE";
        $("oledStatusLine").textContent = gs.safe ? "STATUS: SAFE" : "STATUS: ALERT";
        $("oledStatusLine").className = "oled-line oled-status" + (gs.safe ? "" : " alert");

        $("espGreenLed").classList.toggle("on", gs.safe);
        $("espRedLed").classList.toggle("on", !gs.safe);
        $("espGreenState").textContent = gs.safe ? "ON – Network Safe" : "OFF – Alert Active";
        $("espRedState").textContent = gs.safe ? "OFF – No Active Alert" : "ON – Unauthorized Device / Open Alert";

        $("espPortVal").textContent = String(esp.port || 5000);
        $("espIpVal").textContent = esp.esp32Ip || "Not Connected";
        $("espHbVal").textContent = esp.lastHeartbeat || "Never";
        $("espCmdVal").textContent = gs.safe ? "SAFE" : "ALERT";

        $("espEventsLog").textContent = (esp.events && esp.events.length)
            ? esp.events.join("\n")
            : "No ESP32 TCP events yet.";
    }

    function renderDatabase() {
        const db = state.database;
        $("dbStatusVal").textContent = state.liveMode
            ? (db.connected ? "CONNECTED" : "DISCONNECTED")
            : "DEMO SCHEMA";
        $("dbCatalogVal").textContent = db.catalog || "wifinexus";
        $("dbVersionVal").textContent = db.serverVersion || "MySQL 8.4";
        $("dbLatencyVal").textContent = state.liveMode ? `${db.latencyMs} ms` : "Demo Only";

        const descriptions = {
            devices: ["Registered Wi-Fi devices (MAC, AUTHORIZED/UNAUTHORIZED & AP enforcement)", "Unique ID & IPv4 validation"],
            security_alerts: ["Unauthorized detections & alert resolution history", "Deduplicated open alerts"],
            enforcement_audit_logs: ["Bidirectional AP & Android enforcement audit trail", "Immutable timestamped log"],
            access_point_config: ["Configured Access Point mode & capabilities", "Zero credentials stored in DB"],
            admins: ["Administrator accounts (compatibility view: admin_users)", "PBKDF2-SHA256 (210k iterations)"],
            server_security_logs: ["TCP port 5000 connection audit logs (view: connection_logs)", "PreparedStatement only"],
            employees: ["Corporate employee directory", "Parameterized CRUD"]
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

        $("deviceFilterSelect").addEventListener("change", renderDevices);
        $("deviceSearchInput").addEventListener("input", renderDevices);
        $("alertFilterSelect").addEventListener("change", renderAlerts);
        $("resolveAllAlertsBtn").addEventListener("click", handleResolveAllAlerts);
        $("runNetworkScanBtn").addEventListener("click", handleNetworkScan);

        $("refreshAllBtn").addEventListener("click", async () => {
            if (state.liveMode) {
                try {
                    await syncFromLiveBackend();
                    showToast("Live dashboard data refreshed.");
                } catch (err) {
                    showToast("Backend disconnected; switched to DEMO MODE.");
                }
            } else {
                renderAll();
                showToast("Demo dashboard view refreshed.");
            }
        });

        // Delegated action clicks (Devices & Alerts tables)
        document.body.addEventListener("click", (e) => {
            const actionBtn = e.target.closest("[data-action]");
            if (actionBtn) {
                const action = actionBtn.dataset.action;
                const id = actionBtn.dataset.id;
                handleDeviceAuthorizationChange(id, action === "unauthorized");
                return;
            }
            const resolveBtn = e.target.closest("[data-resolve-alert]");
            if (resolveBtn) {
                handleResolveAlert(resolveBtn.dataset.resolveAlert);
                return;
            }
            const closeBtn = e.target.closest("[data-close-modal]");
            if (closeBtn) {
                $(closeBtn.dataset.closeModal).classList.add("hidden");
            }
        });

        // Connect Local Backend Modal
        const openConnect = () => {
            $("backendUrlInput").value = state.backendUrl || "http://127.0.0.1:8085";
            $("backendTokenInput").value = state.apiToken || "";
            $("connectModalFeedback").textContent = "";
            $("connectModal").classList.remove("hidden");
        };
        $("openConnectModalBtn").addEventListener("click", openConnect);
        $("bannerConnectBtn").addEventListener("click", openConnect);

        $("switchDemoBtn").addEventListener("click", () => {
            state.liveMode = false;
            state.backendUrl = "";
            state.apiToken = "";
            sessionStorage.removeItem("wifinexus_backend_url");
            sessionStorage.removeItem("wifinexus_api_token");
            $("connectModal").classList.add("hidden");
            renderAll();
            showToast("Switched to DEMO MODE.");
        });

        $("testConnectBtn").addEventListener("click", async () => {
            const url = $("backendUrlInput").value.trim();
            const token = $("backendTokenInput").value.trim();
            const fb = $("connectModalFeedback");
            if (!url) {
                fb.textContent = "Enter the local Java backend URL (e.g. http://127.0.0.1:8085).";
                return;
            }
            fb.textContent = "Connecting to local WIFINEXUS Java backend...";
            state.backendUrl = url;
            state.apiToken = token;
            try {
                await syncFromLiveBackend();
                sessionStorage.setItem("wifinexus_backend_url", url);
                if (token) sessionStorage.setItem("wifinexus_api_token", token);
                $("connectModal").classList.add("hidden");
                showToast("Connected to live WIFINEXUS Java backend!");
            } catch (err) {
                fb.textContent = `Could not reach backend at ${url} (${err.message}). Make sure WIFINEXUS.jar is running locally. Staying in DEMO MODE.`;
                state.liveMode = false;
                renderAll();
            }
        });

        // Add Demo Device Modal
        $("openAddDeviceBtn").addEventListener("click", () => {
            if (state.liveMode) {
                showToast("In LIVE mode, register new devices from the Java Swing Desktop Dashboard.");
                return;
            }
            $("addDeviceFeedback").textContent = "";
            $("addDeviceModal").classList.remove("hidden");
        });

        $("saveDemoDeviceBtn").addEventListener("click", () => {
            const id = $("newDevId").value.trim();
            const name = $("newDevName").value.trim();
            const ip = $("newDevIp").value.trim();
            const mac = $("newDevMac").value.trim() || "-";
            const type = $("newDevType").value;
            const auth = $("newDevStatus").value;
            const fb = $("addDeviceFeedback");

            if (!id || !name || !ip) {
                fb.textContent = "Device ID, Name, and IPv4 address are required.";
                return;
            }
            if (!/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ip)) {
                fb.textContent = "Enter a valid IPv4 address (e.g. 10.44.22.180).";
                return;
            }
            if (state.devices.some((d) => d.deviceId.toLowerCase() === id.toLowerCase() || d.ipAddress === ip)) {
                fb.textContent = "A demo device with that ID or IP already exists.";
                return;
            }

            state.devices.push({
                deviceId: id,
                deviceName: `${name} (Demo)`,
                macAddress: mac,
                ipAddress: ip,
                deviceType: type,
                authorizationStatus: auth,
                enforcementStatus: "MONITORING_ONLY",
                connectionStatus: "Online",
                lastSeen: "Just now (Demo)",
                enforcementResponse: "DEMO MODE – Simulated registration",
                enforcementError: auth === "UNAUTHORIZED" ? "Demo mode only – no real network block" : ""
            });

            if (auth === "UNAUTHORIZED") {
                const nextId = state.alerts.reduce((m, a) => Math.max(m, Number(a.alertId) || 0), 500) + 1;
                state.alerts.unshift({
                    alertId: nextId,
                    deviceIp: ip,
                    alertType: "UNAUTHORIZED DEVICE",
                    description: `[DEMO] Device '${name}' registered as UNAUTHORIZED`,
                    alertTime: new Date().toLocaleTimeString(),
                    status: "Unresolved",
                    resolvedBy: "-"
                });
            }

            $("addDeviceModal").classList.add("hidden");
            $("newDevId").value = "";
            $("newDevName").value = "";
            $("newDevIp").value = "";
            $("newDevMac").value = "";
            renderAll();
            showToast(`[DEMO] Registered '${name}' as ${auth}.`);
        });
    }

    // Boot
    bindEvents();
    if (state.backendUrl) {
        syncFromLiveBackend().catch(() => renderAll());
    } else {
        renderAll();
    }
})();
