(() => {
    "use strict";

    // =========================================================================
    // WIFINEXUS DIRECT PHYSICAL ESP32 WEB APPLICATION (ZERO EXTERNAL BACKEND)
    // Connects directly from GitHub Pages to the physical ESP32 over USB Serial.
    // =========================================================================

    const STORAGE_ADMINS = "wifinexus_admins_v2";
    const STORAGE_EMPLOYEES = "wifinexus_employees_v2";
    const SESSION_USER = "wifinexus_auth_user_v2";

    const esp = window.WifinexusEspSerial;

    const state = {
        authenticated: Boolean(sessionStorage.getItem(SESSION_USER)),
        username: sessionStorage.getItem(SESSION_USER) || "",
        currentPage: "overview",
        espConnected: false,
        snapshot: null,
        appLogs: []
    };

    const PAGE_META = {
        overview: ["Overview Dashboard", "Corporate Wi-Fi Security Operations Center · Direct Physical ESP32 & 10-Second Hotspot Protection"],
        intelligence: ["Risk Intelligence", "Real-Time Hotspot Safety & Risk Score Computed From Physical ESP32 Telemetry"],
        hotspot: ["Hotspot Clients", "Live Devices Discovered Every 10 Seconds by Physical ESP32 ARP Scanner"],
        devices: ["Wi-Fi Devices", "Registered & Authorized Devices Stored Persistently in Physical ESP32 NVS Flash"],
        network: ["Network Monitor", "Live 10-Second Mobile Hotspot ARP Discovery vs. ESP32 Authorized Registry"],
        alerts: ["Security Alerts", "Real Unregistered Device & Manual Alerts — Resolve Here to Silence Physical Buzzer"],
        esp32: ["ESP32 Controls", "Physical ESP32 USB Connection, Manual SAFE/ALERT Controls & Hardware ACK Audit"],
        logs: ["Application Logs", "Real USB Serial & Physical ESP32 Hardware Events"],
        staff: ["Admin & Staff", "PBKDF2-SHA256 Administrator Accounts & Staff Directory"]
    };

    const $ = (id) => document.getElementById(id);

    function setText(id, val) {
        const el = $(id);
        if (el) el.textContent = val ?? "";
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

    function esc(str) {
        return String(str ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function showToast(msg) {
        const t = $("toast");
        if (!t) return;
        t.textContent = msg;
        t.classList.remove("hidden");
        clearTimeout(showToast._timer);
        showToast._timer = setTimeout(() => t.classList.add("hidden"), 4500);
    }

    function pushLog(level, component, message) {
        const ts = new Date().toISOString().replace("T", " ").slice(0, 19);
        state.appLogs.unshift({ timestamp: ts, level, component, message });
        if (state.appLogs.length > 200) state.appLogs.length = 200;
        if (state.authenticated) renderAppLogs();
    }

    // =========================================================================
    // PBKDF2-SHA256 ADMIN AUTHENTICATION (REAL WEB CRYPTO, ZERO DEMO ACCOUNTS)
    // =========================================================================

    function loadAdmins() {
        try {
            const raw = localStorage.getItem(STORAGE_ADMINS);
            const parsed = raw ? JSON.parse(raw) : [];
            return Array.isArray(parsed) ? parsed : [];
        } catch (_) {
            return [];
        }
    }

    function saveAdmins(list) {
        localStorage.setItem(STORAGE_ADMINS, JSON.stringify(list));
    }

    function loadEmployees() {
        try {
            const raw = localStorage.getItem(STORAGE_EMPLOYEES);
            const parsed = raw ? JSON.parse(raw) : [];
            return Array.isArray(parsed) ? parsed : [];
        } catch (_) {
            return [];
        }
    }

    function saveEmployees(list) {
        localStorage.setItem(STORAGE_EMPLOYEES, JSON.stringify(list));
    }

    function bytesToHex(bytes) {
        return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    }

    function hexToBytes(hex) {
        const out = new Uint8Array(hex.length / 2);
        for (let i = 0; i < out.length; i++) {
            out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    async function pbkdf2Hash(password, saltHex) {
        const enc = new TextEncoder();
        const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
        const keyMaterial = await crypto.subtle.importKey(
            "raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]
        );
        const bits = await crypto.subtle.deriveBits(
            { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
            keyMaterial, 256
        );
        return {
            saltHex: bytesToHex(salt),
            hashHex: bytesToHex(new Uint8Array(bits))
        };
    }

    async function createAdminRecord(username, password) {
        const cleanUser = username.trim();
        if (cleanUser.length < 3) throw new Error("Username must be at least 3 characters.");
        if (password.length < 8) throw new Error("Password must be at least 8 characters.");
        const admins = loadAdmins();
        if (admins.some((a) => a.username.toLowerCase() === cleanUser.toLowerCase())) {
            throw new Error(`Administrator '${cleanUser}' already exists.`);
        }
        const { saltHex, hashHex } = await pbkdf2Hash(password);
        admins.push({
            username: cleanUser,
            saltHex,
            hashHex,
            createdAt: new Date().toISOString().replace("T", " ").slice(0, 19)
        });
        saveAdmins(admins);
        return cleanUser;
    }

    async function verifyAdminCredentials(username, password) {
        const admins = loadAdmins();
        const found = admins.find((a) => a.username.toLowerCase() === username.trim().toLowerCase());
        if (!found) return null;
        const { hashHex } = await pbkdf2Hash(password, found.saltHex);
        return hashHex === found.hashHex ? found.username : null;
    }

    // =========================================================================
    // PHYSICAL ESP32 SERIAL ACTIONS
    // =========================================================================

    async function handleConnectEsp32() {
        try {
            await esp.connect();
            showToast("Physical ESP32 connected via USB Serial.");
            renderAll();
        } catch (err) {
            if (err && err.name === "NotFoundError") return;
            showToast(`ESP32 USB connection failed: ${err.message || err}`);
            pushLog("ERROR", "ESP32-USB", err.message || String(err));
        }
    }

    async function handleDisconnectEsp32() {
        await esp.disconnect();
        showToast("Disconnected physical ESP32 USB.");
        renderAll();
    }

    async function handleEsp32Command(cmd) {
        setText("espCmdFeedback", `Sending ${cmd} to physical ESP32 and awaiting hardware ACK...`);
        try {
            const res = await esp.sendCommand(cmd, cmd, `ADMIN:${state.username || "admin"}`);
            const msg = `Hardware CONFIRMED (${res.ack || "OK"} in ${res.latencyMs}ms): ${cmd}`;
            setText("espCmdFeedback", msg);
            pushLog("SECURITY", "ESP32-CMD", msg);
            showToast(`ESP32 confirmed ${cmd} (${res.ack || "OK"})`);
            renderAll();
        } catch (err) {
            const msg = `ESP32 ${cmd} blocked/failed: ${err.message || err}`;
            setText("espCmdFeedback", msg);
            pushLog("WARN", "ESP32-CMD", msg);
            showToast(err.message || msg);
            renderAll();
        }
    }

    async function handleResolveAlert(alertId) {
        try {
            const res = await esp.sendCommand(`RESOLVE:${alertId}`, "RESOLVE", `ADMIN:${state.username}`);
            pushLog("SECURITY", "ALERTS", `Resolved alert #${alertId} (${res.ack})`);
            showToast(`Alert #${alertId} resolved. Physical ESP32 -> ${res.alertActive ? "ALERT (more open)" : "SAFE (Green LED ON, Buzzer OFF)"}`);
            renderAll();
        } catch (err) {
            showToast(`Resolve failed: ${err.message}`);
        }
    }

    async function handleResolveAllAlerts() {
        try {
            await esp.sendCommand("RESOLVE_ALL", "RESOLVE_ALL", `ADMIN:${state.username}`);
            pushLog("SECURITY", "ALERTS", "Resolved all open alerts -> Physical ESP32 SAFE");
            showToast("All open alerts resolved. Physical ESP32 -> SAFE (Green LED ON, Buzzer OFF).");
            renderAll();
        } catch (err) {
            showToast(`Resolve all failed: ${err.message}`);
        }
    }

    async function handleAuthorizeHost(mac, ip, name, type = "Device") {
        const cleanMac = (mac || "-").trim().toUpperCase();
        const cleanIp = (ip || "-").trim();
        const cleanName = (name || `Device ${cleanIp}`).replace(/[|]/g, " ").trim();
        const cleanType = (type || "Device").replace(/[|]/g, " ").trim();
        try {
            const res = await esp.sendCommand(`AUTH:${cleanMac}|${cleanIp}|${cleanName}|${cleanType}`, "AUTH", `ADMIN:${state.username}`);
            pushLog("SECURITY", "DEVICES", `Authorized ${cleanName} (${cleanIp}, ${cleanMac}) in ESP32 NVS`);
            showToast(`Authorized ${cleanName}. ESP32 -> ${res.alertActive ? "ALERT (other alerts open)" : "SAFE (Green LED ON, Buzzer OFF)"}`);
            renderAll();
        } catch (err) {
            showToast(`Authorize failed: ${err.message}`);
        }
    }

    async function handleMarkUnauthorized(mac, ip) {
        try {
            await esp.sendCommand(`UNAUTH:${mac || "-"}|${ip || "-"}`, "UNAUTH", `ADMIN:${state.username}`);
            pushLog("SECURITY", "DEVICES", `Marked unauthorized (${ip || mac}) -> ESP32 ALERT`);
            showToast("Device marked UNAUTHORIZED. Physical ESP32 -> Red LED + Buzzer ON.");
            renderAll();
        } catch (err) {
            showToast(`Action failed: ${err.message}`);
        }
    }

    async function handleDeleteDevice(mac, ip, name) {
        if (!window.confirm(`Remove '${name}' (${ip}) from ESP32 NVS registry?`)) return;
        try {
            await esp.sendCommand(`DELDEV:${mac || "-"}|${ip || "-"}`, "DELDEV", `ADMIN:${state.username}`);
            pushLog("INFO", "DEVICES", `Removed ${name} (${ip}) from ESP32 NVS`);
            showToast(`Removed ${name} from ESP32 registry.`);
            renderAll();
        } catch (err) {
            showToast(`Delete failed: ${err.message}`);
        }
    }

    // =========================================================================
    // COMPUTED REAL RISK METRICS (FROM LIVE ESP32 HARDWARE SNAPSHOT ONLY)
    // =========================================================================

    function computeLiveMetrics() {
        const s = state.snapshot;
        if (!state.espConnected || !s) {
            return { available: false };
        }
        const detected = s.detected || [];
        const alerts = s.alerts || [];
        const liveClients = detected.filter((d) => !d.isGateway && !d.isEsp32);
        const liveUnauth = liveClients.filter((d) => !d.registered || !d.authorized);
        const liveAuth = liveClients.filter((d) => d.registered && d.authorized);
        const openAlerts = alerts.filter((a) => !a.resolved);
        const openDeviceAlerts = openAlerts.filter((a) => !a.manual);
        const openManualAlerts = openAlerts.filter((a) => a.manual);

        const unauthScore = Math.min(100, liveUnauth.length * 45);
        const devAlertScore = Math.min(100, openDeviceAlerts.length * 40);
        const manualScore = openManualAlerts.length > 0 ? 30 : 0;
        const wifiScore = s.wifiConnected ? 0 : 100;

        const riskPct = Math.min(100, Math.round(
            (unauthScore * 0.45 + devAlertScore * 0.35 + manualScore * 0.10 + wifiScore * 0.10) * 10
        ) / 10);
        const safetyPct = Math.max(0, Math.round((100 - riskPct) * 10) / 10);

        let classification = "SAFE";
        if (riskPct >= 70) classification = "CRITICAL";
        else if (riskPct >= 45) classification = "HIGH";
        else if (riskPct >= 20) classification = "MEDIUM";
        else if (riskPct > 0) classification = "LOW";

        return {
            available: true,
            safetyPct,
            riskPct,
            classification,
            liveClients,
            liveUnauth,
            liveAuth,
            openAlerts,
            openDeviceAlerts,
            contributors: [
                {
                    name: "Unregistered / Unauthorized Hotspot Devices",
                    weight: 45,
                    raw: unauthScore,
                    count: liveUnauth.length,
                    reason: liveUnauth.length > 0
                        ? `${liveUnauth.length} unauthorized device(s) live on hotspot`
                        : "All detected hotspot devices are authorized"
                },
                {
                    name: "Open Detected-Device Security Alerts",
                    weight: 35,
                    raw: devAlertScore,
                    count: openDeviceAlerts.length,
                    reason: openDeviceAlerts.length > 0
                        ? `${openDeviceAlerts.length} open alert(s) keeping Red LED + Buzzer active`
                        : "Zero unresolved detected-device alerts"
                },
                {
                    name: "Manual Test Alerts",
                    weight: 10,
                    raw: manualScore,
                    count: openManualAlerts.length,
                    reason: openManualAlerts.length > 0 ? "Manual ALERT test active" : "No manual test alert open"
                },
                {
                    name: "ESP32 Hotspot Wi-Fi Health",
                    weight: 10,
                    raw: wifiScore,
                    count: s.wifiConnected ? 0 : 1,
                    reason: s.wifiConnected ? `Connected to '${s.ssid}' (${s.espIp})` : "ESP32 Wi-Fi offline"
                }
            ]
        };
    }

    function colorForClass(cls) {
        switch (cls) {
            case "SAFE": return "#2ed582";
            case "LOW": return "#00d4e8";
            case "MEDIUM": return "#ffc14a";
            case "HIGH": return "#ff8c42";
            case "CRITICAL": return "#ff5263";
            default: return "#94a6c0";
        }
    }

    function badgeForClass(cls) {
        switch (cls) {
            case "SAFE": return "badge-green";
            case "LOW": return "badge-cyan";
            case "MEDIUM": return "badge-amber";
            case "HIGH": return "badge-orange";
            case "CRITICAL": return "badge-danger";
            default: return "badge-muted";
        }
    }

    function renderRadialGaugeSvg(value, statusText, available, isSafety) {
        const cx = 78, cy = 72, r = 52, startAngle = 150, totalSweep = 240;
        const polar = (deg) => {
            const rad = (deg * Math.PI) / 180;
            return [cx + r * Math.cos(rad), cy + r * Math.sin(rad)];
        };
        const arc = (s, sweep) => {
            const [x1, y1] = polar(s);
            const [x2, y2] = polar(s + sweep);
            return `M ${x1.toFixed(1)} ${y1.toFixed(1)} A ${r} ${r} 0 ${sweep > 180 ? 1 : 0} 1 ${x2.toFixed(1)} ${y2.toFixed(1)}`;
        };
        let col = "#94a6c0";
        if (available) {
            col = isSafety
                ? (value >= 80 ? "#2ed582" : (value >= 50 ? "#ffc14a" : "#ff5263"))
                : colorForClass(statusText);
        }
        const clamped = available ? Math.max(0, Math.min(100, Number(value))) : 0;
        const sweep = (clamped / 100) * totalSweep;
        return `
            <svg class="gauge-svg" viewBox="0 0 156 132" role="img">
                <path d="${arc(startAngle, totalSweep)}" fill="none" stroke="#283652" stroke-width="12" stroke-linecap="round"></path>
                ${available && sweep > 0.4 ? `<path d="${arc(startAngle, sweep)}" fill="none" stroke="${col}" stroke-width="12" stroke-linecap="round"></path>` : ""}
                <text x="${cx}" y="${cy + 5}" text-anchor="middle" fill="${available ? "#ecf3fc" : "#ffc14a"}" font-size="${available ? "22" : "16"}" font-weight="800">${available ? clamped.toFixed(1) + "%" : "N/A"}</text>
                <text x="${cx}" y="122" text-anchor="middle" fill="${col}" font-size="10" font-weight="700">${esc(available ? statusText : "CONNECT ESP32")}</text>
            </svg>
        `;
    }

    // =========================================================================
    // RENDERING
    // =========================================================================

    function renderAll() {
        renderChrome();
        if (!state.authenticated) {
            toggleClass("authGate", "hidden", false);
            toggleClass("dashboardMain", "hidden", true);
            toggleClass("bottomControlBar", "hidden", true);
            renderAuthGate();
            return;
        }
        toggleClass("authGate", "hidden", true);
        toggleClass("dashboardMain", "hidden", false);
        toggleClass("bottomControlBar", "hidden", false);

        renderOverview();
        renderIntelligence();
        renderHotspot();
        renderDevices();
        renderNetwork();
        renderAlerts();
        renderEsp32();
        renderAppLogs();
        renderStaff();
        renderBottomBar();
    }

    function renderAuthGate() {
        const supported = esp.isSupported();
        setText("authBrowserBadge", supported ? "WEB SERIAL: READY" : "USE CHROME OR EDGE FOR USB ESP32");
        setClass("authBrowserBadge", "badge " + (supported ? "badge-green" : "badge-danger"));

        setText("authEspBadge", state.espConnected ? "ESP32 USB: CONNECTED" : "ESP32 USB: DISCONNECTED");
        setClass("authEspBadge", "badge " + (state.espConnected ? "badge-green" : "badge-amber"));

        const needsSetup = loadAdmins().length === 0;
        toggleClass("setupForm", "hidden", !needsSetup);
        toggleClass("loginForm", "hidden", needsSetup);
        setText("authPanelTitle", needsSetup ? "Initial Admin Setup" : "Admin Sign-In");
    }

    function renderChrome() {
        const s = state.snapshot;
        const connected = state.espConnected;

        setText("modePill", connected ? "ESP32: CONNECTED" : "ESP32: DISCONNECTED");
        setClass("modePill", "status-pill " + (connected ? "pill-live" : "pill-demo"));

        setText("sidebarModeText", connected ? "CONNECTED (USB)" : "DISCONNECTED");
        setClass("sidebarModeText", "mini-value " + (connected ? "text-green" : "text-amber"));
        setText("sidebarUserText", state.authenticated ? `Admin: ${state.username}` : "Not signed in");
        toggleClass("logoutBtn", "hidden", !state.authenticated);

        setText("sidebarConnectEspBtn", connected ? "Disconnect ESP32" : "Connect ESP32 (USB)");
        setText("topConnectEspBtn", connected ? "Disconnect ESP32" : "Connect ESP32 (USB)");
        toggleClass("bannerConnectBtn", "hidden", connected);
        toggleClass("bannerSyncBtn", "hidden", !connected);

        const banner = $("modeBanner");
        if (banner) {
            const bt = banner.querySelector(".mode-banner-text");
            if (connected && s) {
                banner.className = "mode-banner " + (s.alertActive ? "mode-banner-error" : "mode-banner-live");
                if (bt) {
                    bt.innerHTML = s.alertActive
                        ? `<strong>PHYSICAL ESP32 ALERT (${esc(s.espIp)} &middot; Hotspot: ${esc(s.ssid)}):</strong> Red LED + Buzzer ON (${s.openAlerts} open alert(s)). 10s Auto-Scan Active.`
                        : `<strong>PHYSICAL ESP32 CONNECTED (${esc(s.espIp)} &middot; Hotspot: ${esc(s.ssid)}):</strong> SAFE (Green LED ON, Buzzer OFF) &middot; 10-Second Auto-Scan Active.`;
                }
            } else if (connected) {
                banner.className = "mode-banner mode-banner-live";
                if (bt) bt.innerHTML = "<strong>PHYSICAL ESP32 USB CONNECTED:</strong> Syncing live telemetry...";
            } else {
                banner.className = "mode-banner mode-banner-warn";
                if (bt) {
                    bt.innerHTML = "Plug the physical ESP32 into any USB port and click <strong>Connect ESP32 (USB)</strong> (Chrome / Edge).";
                }
            }
        }

        const metrics = computeLiveMetrics();
        if (!state.authenticated) {
            setText("globalSecurityPill", "● SIGN IN");
            setClass("globalSecurityPill", "status-pill pill-demo");
        } else if (!connected || !s) {
            setText("globalSecurityPill", "● ESP32 DISCONNECTED");
            setClass("globalSecurityPill", "status-pill pill-alert");
            setText("navAlertBadge", "-");
            setClass("navAlertBadge", "badge badge-muted");
            setText("navRiskBadge", "-");
            setClass("navRiskBadge", "badge badge-muted");
            setText("navHotspotBadge", "-");
            setClass("navHotspotBadge", "badge badge-muted");
        } else {
            setText("globalSecurityPill", s.alertActive ? `● SECURITY ALERT (${s.openAlerts} OPEN)` : "● NETWORK SAFE");
            setClass("globalSecurityPill", "status-pill " + (s.alertActive ? "pill-alert" : "pill-safe"));

            setText("navAlertBadge", String(s.openAlerts || 0));
            setClass("navAlertBadge", "badge " + (s.openAlerts > 0 ? "badge-danger" : "badge-green"));

            setText("navRiskBadge", `${metrics.riskPct.toFixed(1)}%`);
            setClass("navRiskBadge", "badge " + badgeForClass(metrics.classification));

            const unauthN = metrics.liveUnauth.length;
            const liveN = metrics.liveClients.length;
            setText("navHotspotBadge", unauthN > 0 ? `${unauthN}!` : String(liveN));
            setClass("navHotspotBadge", "badge " + (unauthN > 0 ? "badge-danger" : (liveN > 0 ? "badge-cyan" : "badge-muted")));
        }
    }

    function renderOverview() {
        const s = state.snapshot;
        const m = computeLiveMetrics();

        if (!m.available || !s) {
            setText("kpiSafetyPct", "-");
            setText("kpiSafetySub", "Connect physical ESP32");
            setText("kpiRiskPct", "-");
            setText("kpiRiskClass", "DISCONNECTED");
            setText("kpiAuthorized", "0 / 0");
            setText("kpiUnauthorized", "0");
            setText("kpiAlerts", "0");
            setText("kpiEspState", "DISCONNECTED");
            setText("kpiEspSub", "Plug USB & click Connect");
            setText("overviewEspBadge", "DISCONNECTED");
            setClass("overviewEspBadge", "badge badge-danger");
            setText("overviewEspConnState", "DISCONNECTED");
            setText("overviewEspSsid", "-");
            setText("overviewEspIp", "Not Connected");
            setText("overviewEspAck", "None");
            setText("overviewEspNote", "Plug the physical ESP32 into any USB port and click Connect ESP32 (USB).");
            setHtml("overviewActivityBody", '<tr><td colspan="6" class="muted-text">Connect physical ESP32 via USB to view live alerts.</td></tr>');
            return;
        }

        setText("kpiSafetyPct", `${m.safetyPct.toFixed(1)}%`);
        if ($("kpiSafetyPct")) $("kpiSafetyPct").style.color = m.safetyPct >= 80 ? "var(--green)" : (m.safetyPct >= 50 ? "var(--amber)" : "var(--red)");
        setText("kpiSafetySub", `Scan #${s.totalScans} (${s.lastScanDurationMs}ms)`);

        setText("kpiRiskPct", `${m.riskPct.toFixed(1)}%`);
        if ($("kpiRiskPct")) $("kpiRiskPct").style.color = colorForClass(m.classification);

        setText("kpiRiskClass", m.classification);
        if ($("kpiRiskClass")) $("kpiRiskClass").style.color = colorForClass(m.classification);
        setText("kpiRiskClassSub", s.alertActive ? "Physical Red LED + Buzzer ON" : "Physical Green LED ON");

        setText("kpiScanInterval", `${s.scanIntervalSec || 10}s`);
        setText("kpiScanSub", `${s.totalScans || 0} completed on ${s.subnet}`);

        setText("kpiAuthorized", `${m.liveAuth.length} / ${m.liveClients.length}`);
        setText("kpiDevicesSub", `${(s.devices || []).length} registered in ESP32 NVS`);
        setText("kpiUnauthorized", String(m.liveUnauth.length));
        setText("kpiAlerts", String(s.openAlerts || 0));

        setText("kpiEspState", s.alertActive ? "ESP32 ALERT" : "ESP32 SAFE");
        if ($("kpiEspState")) $("kpiEspState").style.color = s.alertActive ? "var(--red)" : "var(--green)";
        setText("kpiEspSub", `${s.espIp} · Hotspot '${s.ssid}'`);

        setText("overviewEspBadge", s.alertActive ? "CONNECTED · ALERT" : "CONNECTED · SAFE");
        setClass("overviewEspBadge", "badge " + (s.alertActive ? "badge-danger" : "badge-green"));
        setText("overviewEspConnState", s.alertActive ? "CONNECTED (ALERT)" : "CONNECTED (SAFE)");
        if ($("overviewEspConnState")) $("overviewEspConnState").style.color = s.alertActive ? "var(--red)" : "var(--green)";
        setText("overviewEspSsid", s.ssid || "-");
        setText("overviewEspIp", s.espIp || "-");
        setText("overviewEspAck", s.lastAck || "READY");
        setText("overviewEspNote", `Physical ESP32 connected on '${s.ssid}' (${s.espIp}) · Gateway ${s.gatewayIp} · Scanning ${s.subnet} every ${s.scanIntervalSec || 10}s.`);

        const recent = (s.alerts || []).slice(0, 6);
        setHtml("overviewActivityBody", recent.map((a) => `
            <tr>
                <td>#${esc(a.id)}</td>
                <td><code>${esc(a.ip)}</code></td>
                <td><code>${esc(a.mac)}</code></td>
                <td><span class="badge ${a.resolved ? "badge-green" : "badge-danger"}">${esc(a.type)}</span></td>
                <td>${esc(a.description)}</td>
                <td><span class="badge ${a.resolved ? "badge-green" : "badge-danger"}">${a.resolved ? "Resolved" : "Unresolved"}</span></td>
            </tr>
        `).join("") || '<tr><td colspan="6" class="muted-text">No security alerts recorded on ESP32.</td></tr>');
    }

    function renderIntelligence() {
        const s = state.snapshot;
        const m = computeLiveMetrics();
        if (!m.available || !s) {
            setHtml("intelSafetyGauge", renderRadialGaugeSvg(0, "OFFLINE", false, true));
            setHtml("intelRiskGauge", renderRadialGaugeSvg(0, "OFFLINE", false, false));
            setText("intelClassBadge", "CLASSIFICATION: DISCONNECTED");
            setClass("intelClassBadge", "badge badge-muted");
            setDisabled("intelScanBtn", true);
            return;
        }
        setDisabled("intelScanBtn", false);
        setHtml("intelSafetyGauge", renderRadialGaugeSvg(m.safetyPct, m.classification, true, true));
        setHtml("intelRiskGauge", renderRadialGaugeSvg(m.riskPct, m.classification, true, false));
        setText("intelClassBadge", `CLASSIFICATION: ${m.classification}`);
        setClass("intelClassBadge", "badge " + badgeForClass(m.classification));
        setText("intelScansVal", String(s.totalScans || 0));
        setText("intelDurationVal", `${s.lastScanDurationMs || 0} ms`);
        setText("intelHostsVal", String((s.detected || []).length));
        setText("intelOpenDevAlerts", String(s.openDeviceAlerts || 0));

        const driver = m.liveUnauth.length > 0
            ? `ALERT: ${m.liveUnauth.length} unregistered/unauthorized device(s) live on '${s.ssid}'. Resolve in Security Alerts or Authorize device.`
            : (s.openAlerts > 0
                ? `${s.openAlerts} open security alert(s) keeping ESP32 in ALERT state.`
                : `All detected devices on '${s.ssid}' are authorized. Physical ESP32 in SAFE state.`);
        setText("intelTopDriverBanner", driver);
        setClass("intelTopDriverBanner", "driver-banner " + (m.riskPct >= 45 ? "danger" : (m.riskPct > 0 ? "warn" : "safe")));

        setHtml("intelBreakdownList", m.contributors.map((c) => {
            const barCol = c.raw >= 70 ? "#ff5263" : (c.raw >= 30 ? "#ffc14a" : "#2ed582");
            return `
                <div class="breakdown-row">
                    <div class="breakdown-top">
                        <span class="breakdown-name">${esc(c.name)} <span class="muted-text">(Weight ${c.weight}%)</span></span>
                        <span class="breakdown-vals">Raw ${c.raw}% (${c.count} events)</span>
                    </div>
                    <div class="breakdown-track"><div class="breakdown-fill" style="width:${c.raw}%;background:${barCol};"></div></div>
                    <div class="breakdown-reason">${esc(c.reason)}</div>
                </div>
            `;
        }).join(""));
    }

    function renderHotspot() {
        const s = state.snapshot;
        const m = computeLiveMetrics();
        setDisabled("hsRefreshBtn", !state.espConnected);
        if (!m.available || !s) {
            setText("hsSourceTitle", "Hotspot Clients (Connect Physical ESP32)");
            setText("hsSourceDetail", "Plug the physical ESP32 into USB and click Connect ESP32 (USB).");
            setText("hsKpiLive", "0");
            setText("hsKpiSafe", "0");
            setText("hsKpiUnauth", "0");
            setText("hsKpiRegistered", "0");
            setHtml("hsUnauthorizedBody", '<tr><td colspan="5" class="muted-text">ESP32 not connected.</td></tr>');
            setHtml("hsAllDevicesBody", '<tr><td colspan="5" class="muted-text">ESP32 not connected.</td></tr>');
            return;
        }
        setText("hsSourceTitle", `ESP32 Live Hotspot Scanner (${s.ssid} · ${s.subnet})`);
        setText("hsSourceDetail", `Auto-scanning every ${s.scanIntervalSec || 10}s · Scan #${s.totalScans} completed in ${s.lastScanDurationMs}ms`);
        setText("hsKpiLive", String(m.liveClients.length));
        setText("hsKpiSafe", String(m.liveAuth.length));
        setText("hsKpiUnauth", String(m.liveUnauth.length));
        setText("hsKpiRegistered", String((s.devices || []).length));

        setHtml("hsUnauthorizedBody", m.liveUnauth.map((u) => `
            <tr>
                <td><code>${esc(u.ip)}</code></td>
                <td><code>${esc(u.mac)}</code></td>
                <td><span class="badge badge-amber">${u.registered ? "Registered (Unauthorized)" : "Unregistered"}</span></td>
                <td><span class="badge badge-danger">UNAUTHORIZED</span></td>
                <td>
                    <button class="btn btn-success btn-sm"
                        data-quick-authorize="1"
                        data-ip="${esc(u.ip)}"
                        data-mac="${esc(u.mac)}"
                        data-name="${esc(u.regName && u.regName !== "Unregistered Device" ? u.regName : "Hotspot " + u.ip)}">Authorize</button>
                </td>
            </tr>
        `).join("") || '<tr><td colspan="5" class="muted-text">No unauthorized live hotspot devices detected.</td></tr>');

        setHtml("hsAllDevicesBody", (s.detected || []).map((d) => {
            const label = d.isGateway ? "Hotspot Gateway" : (d.isEsp32 ? "ESP32 Node" : (d.authorized ? "AUTHORIZED" : "UNAUTHORIZED"));
            const cls = (d.isGateway || d.isEsp32) ? "badge-cyan" : (d.authorized ? "badge-green" : "badge-danger");
            return `
                <tr>
                    <td><strong>${esc(d.regName || "-")}</strong></td>
                    <td><code>${esc(d.ip)}</code></td>
                    <td><code>${esc(d.mac)}</code></td>
                    <td><span class="badge ${d.registered ? "badge-cyan" : "badge-amber"}">${d.registered ? "Registered" : "Unregistered"}</span></td>
                    <td><span class="badge ${cls}">${label}</span></td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="5" class="muted-text">No devices detected yet.</td></tr>');
    }

    function renderDevices() {
        const s = state.snapshot;
        const devs = (s && s.devices) || [];
        const q = ($("deviceSearchInput") && $("deviceSearchInput").value || "").trim().toLowerCase();

        const authCount = devs.filter((d) => d.authorized).length;
        const unauthCount = devs.filter((d) => !d.authorized).length;
        setText("devAuthSummaryBadge", `AUTHORIZED: ${authCount}`);
        setText("devUnauthSummaryBadge", `UNAUTHORIZED: ${unauthCount}`);
        setDisabled("openAddDeviceBtn", !state.espConnected);

        const filtered = devs.filter((d) => !q || `${d.id} ${d.name} ${d.ip} ${d.mac} ${d.type}`.toLowerCase().includes(q));
        setHtml("devicesTableBody", filtered.map((d) => `
            <tr>
                <td><strong>${esc(d.name)}</strong><br><span class="muted-text">${esc(d.id)}</span></td>
                <td><code>${esc(d.mac || "-")}</code></td>
                <td><code>${esc(d.ip || "-")}</code></td>
                <td>${esc(d.type || "Device")}</td>
                <td><span class="badge ${d.authorized ? "badge-green" : "badge-danger"}">${d.authorized ? "AUTHORIZED" : "UNAUTHORIZED"}</span></td>
                <td>
                    <div class="btn-row">
                        <button class="btn btn-success btn-sm" data-dev-auth="1" data-mac="${esc(d.mac)}" data-ip="${esc(d.ip)}" data-name="${esc(d.name)}" data-type="${esc(d.type)}">Authorize</button>
                        <button class="btn btn-danger btn-sm" data-dev-unauth="1" data-mac="${esc(d.mac)}" data-ip="${esc(d.ip)}">Unauthorized</button>
                        <button class="btn btn-outline btn-sm" data-dev-del="1" data-mac="${esc(d.mac)}" data-ip="${esc(d.ip)}" data-name="${esc(d.name)}">Delete</button>
                    </div>
                </td>
            </tr>
        `).join("") || `<tr><td colspan="6" class="muted-text">${state.espConnected ? "No devices saved in ESP32 NVS yet. Click + Register Device or Authorize from Network Monitor." : "Connect physical ESP32 via USB to manage registered devices."}</td></tr>`);
    }

    function renderNetwork() {
        const s = state.snapshot;
        setDisabled("runNetworkScanBtn", !state.espConnected);
        if (!state.espConnected || !s) {
            setText("netSsid", "-");
            setText("netEspIp", "-");
            setText("netGateway", "-");
            setText("netSubnet", "-");
            setText("netScanMessage", "Connect physical ESP32 via USB to view 10-second ARP scans.");
            setHtml("networkTableBody", '<tr><td colspan="6" class="muted-text">ESP32 not connected.</td></tr>');
            return;
        }

        setText("netSsid", s.ssid || "-");
        setText("netEspIp", s.espIp || "-");
        setText("netGateway", s.gatewayIp || "-");
        setText("netSubnet", s.subnet || "-");
        setText("netScanMessage", `Scan #${s.totalScans}: ${(s.detected || []).length} live host(s) on ${s.subnet} (${s.lastScanDurationMs}ms) · Next scan in ${s.scanIntervalSec || 10}s`);
        setText("netAutoScanBadge", s.scanInProgress ? "SCANNING NOW..." : `AUTO-SCAN: ON (${s.scanIntervalSec || 10}s)`);
        setClass("netAutoScanBadge", "badge " + (s.scanInProgress ? "badge-amber" : "badge-green"));

        setHtml("networkTableBody", (s.detected || []).map((d) => {
            const isInfra = d.isGateway || d.isEsp32;
            const isThreat = !isInfra && (!d.registered || !d.authorized);
            const statusText = d.isGateway
                ? "Hotspot Gateway"
                : (d.isEsp32 ? "ESP32 Node" : (d.authorized ? "SAFE (Authorized)" : (d.registered ? "UNAUTHORIZED" : "UNAUTHORIZED (Unregistered)")));
            const statusCls = isInfra ? "badge-cyan" : (isThreat ? "badge-danger" : "badge-green");
            return `
                <tr>
                    <td><code>${esc(d.ip)}</code></td>
                    <td><code>${esc(d.mac)}</code></td>
                    <td><span class="badge ${d.registered ? "badge-green" : "badge-amber"}">${d.registered ? "Registered" : "Unregistered"}</span></td>
                    <td>${esc(d.regName || "-")}</td>
                    <td><span class="badge ${statusCls}">${statusText}</span></td>
                    <td>
                        ${isThreat
                            ? `<div class="btn-row">
                                   <button class="btn btn-success btn-sm" data-quick-authorize="1" data-ip="${esc(d.ip)}" data-mac="${esc(d.mac)}" data-name="Hotspot ${esc(d.ip)}">Authorize</button>
                                   <button class="btn btn-secondary btn-sm" data-open-register="1" data-ip="${esc(d.ip)}" data-mac="${esc(d.mac)}">Register</button>
                               </div>`
                            : '<span class="muted-text">-</span>'}
                    </td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="6" class="muted-text">Waiting for first 10-second ARP scan...</td></tr>');
    }

    function renderAlerts() {
        const s = state.snapshot;
        const filter = ($("alertFilterSelect") && $("alertFilterSelect").value) || "ALL";
        const rows = ((s && s.alerts) || []).filter((a) => {
            if (filter === "Unresolved") return !a.resolved;
            if (filter === "Resolved") return a.resolved;
            return true;
        });
        setDisabled("resolveAllAlertsBtn", !state.espConnected || !s || (s.openAlerts || 0) === 0);

        setHtml("alertsTableBody", rows.map((a) => `
            <tr>
                <td>#${esc(a.id)}</td>
                <td><code>${esc(a.ip)}</code></td>
                <td><code>${esc(a.mac)}</code></td>
                <td><span class="badge ${a.manual ? "badge-amber" : "badge-danger"}">${esc(a.type)}</span></td>
                <td>${esc(a.description)}</td>
                <td><span class="badge ${a.resolved ? "badge-green" : "badge-danger"}">${a.resolved ? "Resolved" : "Unresolved"}</span></td>
                <td>
                    ${!a.resolved
                        ? `<button class="btn btn-success btn-sm" data-resolve-alert="${esc(a.id)}">Resolve</button>`
                        : '<span class="muted-text">Closed</span>'}
                </td>
            </tr>
        `).join("") || `<tr><td colspan="7" class="muted-text">${state.espConnected ? "No security alerts match the filter." : "Connect physical ESP32 via USB to view security alerts."}</td></tr>`);
    }

    function renderEsp32() {
        const s = state.snapshot;
        const connected = state.espConnected;

        toggleClass("espConnectBtn", "hidden", connected);
        toggleClass("espDisconnectBtn", "hidden", !connected);
        ["espCmdSafeBtn", "espCmdAlertBtn", "espCmdPingBtn", "espCmdScanBtn", "saveWifiBtn"].forEach((id) => setDisabled(id, !connected));

        setText("espConnBadge", connected ? "ESP32: CONNECTED (USB)" : "ESP32: DISCONNECTED");
        setClass("espConnBadge", "badge " + (connected ? "badge-green" : "badge-danger"));

        if (!connected || !s) {
            setText("espPhysicalStateVal", "DISCONNECTED");
            if ($("espPhysicalStateVal")) $("espPhysicalStateVal").style.color = "var(--red)";
            setText("espWifiVal", "OFFLINE");
            setText("espIpVal", "Not Connected");
            setText("espMacVal", "-");
            setText("espScanIntVal", "10s");
            setText("espScansVal", "0");
            setText("espCmdVal", "None");
            setText("espAckVal", "None");
            setText("espEventsLog", "Plug physical ESP32 into any USB port and click 'Connect ESP32 (USB)'.");
        } else {
            const pState = s.alertActive ? "CONNECTED · ALERT (RED + BUZZER)" : "CONNECTED · SAFE (GREEN)";
            setText("espPhysicalStateVal", pState);
            if ($("espPhysicalStateVal")) $("espPhysicalStateVal").style.color = s.alertActive ? "var(--red)" : "var(--green)";
            setText("espWifiVal", s.wifiConnected ? `ONLINE (${s.ssid})` : `CONNECTING (${s.ssid})`);
            setText("espIpVal", s.espIp || "-");
            setText("espMacVal", s.espMac || "-");
            setText("espScanIntVal", `${s.scanIntervalSec || 10}s`);
            setText("espScansVal", String(s.totalScans || 0));
            setText("espCmdVal", s.lastCommand || "None");
            setText("espAckVal", s.lastAck || "READY");
            setText("espEventsLog", (s.events && s.events.length) ? s.events.join("\n") : "Waiting for ESP32 events...");
            if ($("wifiSsidInput") && !$("wifiSsidInput").value && s.ssid) {
                $("wifiSsidInput").value = s.ssid;
            }
        }

        const hist = esp.commandHistory || [];
        setHtml("espCommandHistoryBody", hist.map((c) => {
            const cls = c.deliveryStatus === "ACKNOWLEDGED" ? "badge-green" : "badge-danger";
            return `
                <tr>
                    <td>#${esc(c.commandId)}</td>
                    <td><strong>${esc(c.command)}</strong></td>
                    <td>${esc(c.triggerSource)}</td>
                    <td><span class="badge ${cls}">${esc(c.deliveryStatus)}</span>${c.errorDetails ? `<div class="muted-text" style="font-size:0.72rem;">${esc(c.errorDetails)}</div>` : ""}</td>
                    <td><code>${esc(c.ackMessage)}</code></td>
                    <td><code>R:${c.redLedState} / G:${c.greenLedState} / B:${c.buzzerState}</code></td>
                    <td>${c.latencyMs} ms</td>
                    <td>${esc(c.sentAt)}</td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="8" class="muted-text">No commands sent in this session yet.</td></tr>');
    }

    function renderAppLogs() {
        const level = ($("logLevelFilter") && $("logLevelFilter").value) || "ALL";
        const rows = state.appLogs.filter((l) => level === "ALL" || l.level === level);
        setHtml("appLogsBody", rows.map((l) => {
            const cls = l.level === "ERROR" ? "badge-danger" : (l.level === "WARN" ? "badge-amber" : (l.level === "SECURITY" ? "badge-cyan" : "badge-green"));
            return `
                <tr>
                    <td><code>${esc(l.timestamp)}</code></td>
                    <td><span class="badge ${cls}">${esc(l.level)}</span></td>
                    <td><strong>${esc(l.component)}</strong></td>
                    <td>${esc(l.message)}</td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="4" class="muted-text">No events logged yet.</td></tr>');
    }

    function renderStaff() {
        const emps = loadEmployees();
        setHtml("employeesTableBody", emps.map((e) => `
            <tr>
                <td><code>${esc(e.employeeId)}</code></td>
                <td><strong>${esc(e.name)}</strong></td>
                <td>${esc(e.department || "-")}</td>
                <td>${esc(e.email || "-")}</td>
                <td><span class="badge badge-cyan">${esc(e.accessLevel || "Standard")}</span></td>
                <td><button class="btn btn-outline btn-sm" data-emp-del="${esc(e.employeeId)}">Delete</button></td>
            </tr>
        `).join("") || '<tr><td colspan="6" class="muted-text">No employees added yet.</td></tr>');

        const admins = loadAdmins();
        setHtml("adminsTableBody", admins.map((a) => `
            <tr>
                <td><strong>${esc(a.username)}</strong></td>
                <td>${esc(a.createdAt || "-")}</td>
            </tr>
        `).join("") || '<tr><td colspan="2" class="muted-text">No administrators registered.</td></tr>');
    }

    function renderBottomBar() {
        const s = state.snapshot;
        const m = computeLiveMetrics();
        const connected = state.espConnected;

        setText("footerEspBadge", connected && s ? `ESP32 CONNECTED (${s.espIp})` : "ESP32: DISCONNECTED");
        setClass("footerEspBadge", "badge " + (connected ? "badge-green" : "badge-amber"));

        if (m.available) {
            setText("footerSafetyBadge", `SAFETY ${m.safetyPct.toFixed(1)}% · RISK ${m.riskPct.toFixed(1)}% (${m.classification})`);
            setClass("footerSafetyBadge", "badge " + badgeForClass(m.classification));
            setText("footerSyncNote", `Hotspot: ${s.ssid} · 10s Scan #${s.totalScans}`);
        } else {
            setText("footerSafetyBadge", "CONNECT ESP32 (USB)");
            setClass("footerSafetyBadge", "badge badge-muted");
            setText("footerSyncNote", "Direct ESP32 USB");
        }
        ["footerSafeBtn", "footerAlertBtn", "footerPingBtn"].forEach((id) => setDisabled(id, !connected));
    }

    // =========================================================================
    // NAVIGATION & MODALS
    // =========================================================================

    function switchPage(pageId) {
        state.currentPage = pageId;
        document.querySelectorAll(".page").forEach((p) => p.classList.remove("active"));
        const target = $(`page-${pageId}`);
        if (target) target.classList.add("active");
        document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.page === pageId));
        const meta = PAGE_META[pageId] || ["WIFINEXUS", ""];
        setText("pageTitle", meta[0]);
        setText("pageSubtitle", meta[1]);
        toggleClass("sidebar", "open", false);
        toggleClass("mobileOverlay", "visible", false);
    }

    function openDeviceModal(prefill = null) {
        if ($("devNameInput")) $("devNameInput").value = (prefill && prefill.name) || "";
        if ($("devMacInput")) $("devMacInput").value = (prefill && prefill.mac) || "";
        if ($("devIpInput")) $("devIpInput").value = (prefill && prefill.ip) || "";
        if ($("devTypeInput")) $("devTypeInput").value = "Mobile";
        setText("deviceModalFeedback", "");
        toggleClass("deviceModal", "hidden", false);
    }

    // =========================================================================
    // EVENT WIRING
    // =========================================================================

    function bindEvents() {
        document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => switchPage(b.dataset.page)));
        document.querySelectorAll("[data-jump]").forEach((b) => b.addEventListener("click", () => switchPage(b.dataset.jump)));

        $("menuToggleBtn").addEventListener("click", () => {
            toggleClass("sidebar", "open", true);
            toggleClass("mobileOverlay", "visible", true);
        });
        $("closeSidebarBtn").addEventListener("click", () => {
            toggleClass("sidebar", "open", false);
            toggleClass("mobileOverlay", "visible", false);
        });
        $("mobileOverlay").addEventListener("click", () => {
            toggleClass("sidebar", "open", false);
            toggleClass("mobileOverlay", "visible", false);
        });

        // Auth forms
        $("setupForm").addEventListener("submit", async (e) => {
            e.preventDefault();
            try {
                const user = await createAdminRecord($("setupUsername").value, $("setupPassword").value);
                $("setupPassword").value = "";
                state.authenticated = true;
                state.username = user;
                sessionStorage.setItem(SESSION_USER, user);
                pushLog("SECURITY", "AUTH", `Initial admin '${user}' created & signed in`);
                showToast(`Admin '${user}' created. Now plug in ESP32 and click Connect ESP32 (USB).`);
                renderAll();
                esp.tryAutoReconnect();
            } catch (err) {
                setText("setupFeedback", err.message);
            }
        });

        $("loginForm").addEventListener("submit", async (e) => {
            e.preventDefault();
            setText("loginFeedback", "");
            const verified = await verifyAdminCredentials($("loginUsername").value, $("loginPassword").value);
            if (!verified) {
                setText("loginFeedback", "Invalid admin username or password.");
                return;
            }
            $("loginPassword").value = "";
            state.authenticated = true;
            state.username = verified;
            sessionStorage.setItem(SESSION_USER, verified);
            pushLog("SECURITY", "AUTH", `Admin '${verified}' signed in`);
            showToast(`Signed in as ${verified}.`);
            renderAll();
            esp.tryAutoReconnect();
        });

        $("logoutBtn").addEventListener("click", () => {
            state.authenticated = false;
            state.username = "";
            sessionStorage.removeItem(SESSION_USER);
            renderAll();
            showToast("Signed out.");
        });

        // ESP32 USB connect/disconnect buttons
        const toggleConnect = () => state.espConnected ? handleDisconnectEsp32() : handleConnectEsp32();
        $("sidebarConnectEspBtn").addEventListener("click", toggleConnect);
        $("topConnectEspBtn").addEventListener("click", toggleConnect);
        $("bannerConnectBtn").addEventListener("click", handleConnectEsp32);
        $("espConnectBtn").addEventListener("click", handleConnectEsp32);
        $("espDisconnectBtn").addEventListener("click", handleDisconnectEsp32);
        $("bannerSyncBtn").addEventListener("click", () => handleEsp32Command("SYNC"));

        // Scan & alert buttons
        $("intelScanBtn").addEventListener("click", () => handleEsp32Command("SCAN"));
        $("hsRefreshBtn").addEventListener("click", () => handleEsp32Command("SCAN"));
        $("runNetworkScanBtn").addEventListener("click", () => handleEsp32Command("SCAN"));
        $("resolveAllAlertsBtn").addEventListener("click", handleResolveAllAlerts);
        $("alertFilterSelect").addEventListener("change", renderAlerts);
        $("deviceSearchInput").addEventListener("input", renderDevices);
        $("logLevelFilter").addEventListener("change", renderAppLogs);
        $("clearLogsBtn").addEventListener("click", () => {
            state.appLogs = [];
            renderAppLogs();
        });

        // ESP32 Wi-Fi credentials form
        $("wifiConfigForm").addEventListener("submit", async (e) => {
            e.preventDefault();
            const ssid = $("wifiSsidInput").value.trim().replace(/[|]/g, "");
            const pass = $("wifiPassInput").value.replace(/[|]/g, "");
            if (!ssid) return;
            try {
                await esp.sendCommand(`WIFI:${ssid}|${pass}`, "WIFI", `ADMIN:${state.username}`);
                $("wifiPassInput").value = "";
                showToast(`Updated ESP32 hotspot Wi-Fi to '${ssid}' (saved in ESP32 flash).`);
            } catch (err) {
                showToast(`Wi-Fi update failed: ${err.message}`);
            }
        });

        // Device modal
        $("openAddDeviceBtn").addEventListener("click", () => openDeviceModal(null));
        $("saveDeviceBtn").addEventListener("click", async () => {
            const name = $("devNameInput").value.trim();
            const mac = $("devMacInput").value.trim().toUpperCase();
            const ip = $("devIpInput").value.trim();
            const type = $("devTypeInput").value;
            if (!name || (!mac && !ip)) {
                setText("deviceModalFeedback", "Device Name and MAC or IP address are required.");
                return;
            }
            setText("deviceModalFeedback", "Saving to physical ESP32 NVS Flash...");
            await handleAuthorizeHost(mac, ip, name, type);
            toggleClass("deviceModal", "hidden", true);
        });

        // Employee & admin forms
        $("openAddEmployeeBtn").addEventListener("click", () => {
            ["empIdInput", "empNameInput", "empDeptInput", "empEmailInput"].forEach((id) => { if ($(id)) $(id).value = ""; });
            setText("employeeModalFeedback", "");
            toggleClass("employeeModal", "hidden", false);
        });
        $("saveEmployeeBtn").addEventListener("click", () => {
            const employeeId = $("empIdInput").value.trim();
            const name = $("empNameInput").value.trim();
            if (!employeeId || !name) {
                setText("employeeModalFeedback", "Employee ID and Full Name are required.");
                return;
            }
            const emps = loadEmployees().filter((x) => x.employeeId !== employeeId);
            emps.push({
                employeeId,
                name,
                department: $("empDeptInput").value.trim(),
                email: $("empEmailInput").value.trim(),
                accessLevel: $("empAccessInput").value
            });
            saveEmployees(emps);
            toggleClass("employeeModal", "hidden", true);
            renderStaff();
            showToast(`Saved employee ${name}.`);
        });

        $("addAdminForm").addEventListener("submit", async (e) => {
            e.preventDefault();
            try {
                const u = await createAdminRecord($("newAdminUser").value, $("newAdminPass").value);
                $("newAdminUser").value = "";
                $("newAdminPass").value = "";
                setText("addAdminFeedback", `Administrator '${u}' created.`);
                renderStaff();
                showToast(`Created admin '${u}'.`);
            } catch (err) {
                setText("addAdminFeedback", err.message);
            }
        });

        // Delegated clicks
        document.body.addEventListener("click", (e) => {
            const espBtn = e.target.closest("[data-esp-cmd]");
            if (espBtn) {
                handleEsp32Command(espBtn.dataset.espCmd);
                return;
            }
            const resBtn = e.target.closest("[data-resolve-alert]");
            if (resBtn) {
                handleResolveAlert(resBtn.dataset.resolveAlert);
                return;
            }
            const authBtn = e.target.closest("[data-quick-authorize]");
            if (authBtn) {
                handleAuthorizeHost(authBtn.dataset.mac, authBtn.dataset.ip, authBtn.dataset.name, "Mobile");
                return;
            }
            const regBtn = e.target.closest("[data-open-register]");
            if (regBtn) {
                openDeviceModal({ ip: regBtn.dataset.ip, mac: regBtn.dataset.mac, name: `Device ${regBtn.dataset.ip}` });
                return;
            }
            const devAuth = e.target.closest("[data-dev-auth]");
            if (devAuth) {
                handleAuthorizeHost(devAuth.dataset.mac, devAuth.dataset.ip, devAuth.dataset.name, devAuth.dataset.type);
                return;
            }
            const devUnauth = e.target.closest("[data-dev-unauth]");
            if (devUnauth) {
                handleMarkUnauthorized(devUnauth.dataset.mac, devUnauth.dataset.ip);
                return;
            }
            const devDel = e.target.closest("[data-dev-del]");
            if (devDel) {
                handleDeleteDevice(devDel.dataset.mac, devDel.dataset.ip, devDel.dataset.name);
                return;
            }
            const empDel = e.target.closest("[data-emp-del]");
            if (empDel) {
                saveEmployees(loadEmployees().filter((x) => x.employeeId !== empDel.dataset.empDel));
                renderStaff();
                return;
            }
            const closeBtn = e.target.closest("[data-close-modal]");
            if (closeBtn) {
                toggleClass(closeBtn.dataset.closeModal, "hidden", true);
            }
        });

        // Subscribe to ESP32 Web Serial events
        esp.on("status", ({ connected }) => {
            state.espConnected = Boolean(connected);
            if (!connected) state.snapshot = null;
            renderAll();
        });
        esp.on("snapshot", (snap) => {
            state.snapshot = snap;
            renderAll();
        });
        esp.on("log", (entry) => {
            state.appLogs.unshift(entry);
            if (state.appLogs.length > 200) state.appLogs.length = 200;
            if (state.authenticated) renderAppLogs();
        });
    }

    document.addEventListener("DOMContentLoaded", () => {
        bindEvents();
        renderAll();
        if (state.authenticated) {
            esp.tryAutoReconnect();
        }
    });
})();
