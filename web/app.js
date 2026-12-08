/* ============================================================================
 * WIFINEXUS — Self-Contained Static GitHub Pages UI Controller
 * ----------------------------------------------------------------------------
 * Zero backend HTTP calls. Zero external server requests. Zero fake data.
 * Driven 100% by WifinexusDB (IndexedDB) and WifinexusService.
 * ============================================================================ */
(() => {
    "use strict";

    const DB = window.WifinexusDB;
    const SVC = window.WifinexusService;

    const $ = (id) => document.getElementById(id);

    const ui = {
        currentPage: "overview",
        editingDeviceId: null,
        editingEmployeeId: null,
        snapshot: null
    };

    const PAGE_META = {
        overview: ["Overview Dashboard", "Local IndexedDB Security Posture & Activity Summary"],
        intelligence: ["Risk Intelligence", "Deterministic Rule-Based Local Device Risk Assessment"],
        hotspot: ["Hotspot Clients", "LOCAL DEVICE INVENTORY – NOT LIVE HOTSPOT SCANNING"],
        devices: ["Wi-Fi Devices", "Local Device Registry (8 States, Honest Connectivity Separation)"],
        network: ["Network Monitor", "Feature-Detected Browser Connectivity & Manual Inventory Review"],
        alerts: ["Security Alerts", "Event-Driven Local Alert Engine & Resolution Workflow"],
        server: ["Runtime Monitor", "STATIC GITHUB PAGES APPLICATION – NO JAVA BACKEND SERVER"],
        esp32: ["ESP32 Controls", "Demonstration Mode Preview & Optional Direct Web Serial Hardware"],
        database: ["Database Monitor", "LOCAL BROWSER DATABASE – NOT MYSQL (IndexedDB)"],
        logs: ["Application Logs", "Persistent Local Activity, Security & Storage Audit Logs"],
        staff: ["Admin & Staff", "Local Browser Administrator & Employee Profiles (Not Synced Across Computers)"]
    };

    function esc(str) {
        return String(str ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function setText(id, val) { const el = $(id); if (el) el.textContent = val ?? ""; }
    function setHtml(id, html) { const el = $(id); if (el) el.innerHTML = html ?? ""; }
    function setClass(id, cls) { const el = $(id); if (el) el.className = cls ?? ""; }
    function toggleClass(id, cls, force) { const el = $(id); if (el) el.classList.toggle(cls, force); }
    function setValue(id, val) { const el = $(id); if (el) el.value = val ?? ""; }
    function setDisabled(id, dis) { const el = $(id); if (el) el.disabled = Boolean(dis); }
    function onEvent(id, evt, fn) { const el = $(id); if (el) el.addEventListener(evt, fn); }

    function showToast(msg) {
        const t = $("toast");
        if (!t) return;
        t.textContent = String(msg || "");
        t.classList.remove("hidden");
        clearTimeout(showToast._timer);
        showToast._timer = setTimeout(() => t.classList.add("hidden"), 4500);
    }

    function downloadTextFile(filename, content, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function fmtBytes(bytes) {
        if (!bytes || bytes <= 0) return "0 B";
        const units = ["B", "KB", "MB", "GB"];
        let i = 0;
        let v = bytes;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
        return `${v.toFixed(1)} ${units[i]}`;
    }

    function riskColor(category) {
        switch (String(category || "")) {
            case "Low Risk": return "#2ed582";
            case "Moderate Risk": return "#ffc14a";
            case "High Risk": return "#ff8c42";
            case "Critical Risk": return "#ff5263";
            default: return "#94a6c0";
        }
    }

    function badgeForRisk(category) {
        switch (String(category || "")) {
            case "Low Risk": return "badge-green";
            case "Moderate Risk": return "badge-amber";
            case "High Risk": return "badge-orange";
            case "Critical Risk": return "badge-danger";
            default: return "badge-muted";
        }
    }

    function badgeForStatus(status) {
        const s = String(status || "").toUpperCase();
        if (s === "TRUSTED" || s === "APPROVED" || s === "RESOLVED" || s === "ACTIVE" || s === "INFO" || s === "LOW") return "badge-green";
        if (s === "REGISTERED" || s === "ACKNOWLEDGED") return "badge-cyan";
        if (s === "UNDER REVIEW" || s === "PENDING" || s === "OFFLINE" || s === "UNKNOWN" || s === "MEDIUM" || s === "WARN") return "badge-amber";
        if (s === "SUSPICIOUS" || s === "HIGH") return "badge-orange";
        if (s === "BLOCKED" || s === "UNREGISTERED" || s === "REJECTED" || s === "CRITICAL" || s === "OPEN" || s === "ERROR" || s === "DISABLED") return "badge-danger";
        return "badge-muted";
    }

    // =========================================================================
    // SVG GAUGES & TREND CHART (Zero External Chart Libraries)
    // =========================================================================
    function renderGaugeSvg(value, available, label, isSafety) {
        const cx = 78, cy = 76, r = 56;
        const startAngle = 135;
        const totalSweep = 270;
        const polar = (deg) => {
            const rad = (deg * Math.PI) / 180;
            return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
        };
        const arcPath = (fromDeg, sweepDeg) => {
            const p1 = polar(fromDeg);
            const p2 = polar(fromDeg + sweepDeg);
            const large = sweepDeg > 180 ? 1 : 0;
            return `M ${p1.x.toFixed(1)} ${p1.y.toFixed(1)} A ${r} ${r} 0 ${large} 1 ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
        };
        const clamped = available ? Math.max(0, Math.min(100, Number(value || 0))) : 0;
        const sweep = (clamped / 100) * totalSweep;
        const color = !available ? "#94a6c0"
            : (isSafety ? (clamped >= 80 ? "#2ed582" : (clamped >= 60 ? "#ffc14a" : "#ff5263")) : riskColor(label));
        return `
            <svg class="gauge-svg" viewBox="0 0 156 132" role="img" aria-label="${esc(label)}">
                <path d="${arcPath(startAngle, totalSweep)}" fill="none" stroke="#283652" stroke-width="12" stroke-linecap="round"></path>
                ${available && sweep > 0.4 ? `<path d="${arcPath(startAngle, sweep)}" fill="none" stroke="${color}" stroke-width="12" stroke-linecap="round"></path>` : ""}
                <text x="${cx}" y="${cy + 5}" text-anchor="middle" fill="#ecf3fc" font-size="22" font-weight="800" font-family="sans-serif">${available ? `${clamped}%` : "0%"}</text>
                <text x="${cx}" y="122" text-anchor="middle" fill="${color}" font-size="10" font-weight="700" font-family="sans-serif">${esc(label)}</text>
            </svg>
        `;
    }

    function renderTrendSvg(assessments) {
        const pts = (assessments || []).slice(0, 20).reverse();
        if (pts.length === 0) {
            return '<div class="muted-text" style="padding:28px 12px;text-align:center;">No local risk snapshots yet. Register a device or click <strong>Run Risk Evaluation</strong> to record a baseline.</div>';
        }
        const W = 520, H = 180, padL = 36, padR = 14, padT = 18, padB = 28;
        const plotW = W - padL - padR, plotH = H - padT - padB;
        const xFor = (i) => pts.length === 1 ? padL + plotW / 2 : padL + (i / (pts.length - 1)) * plotW;
        const yFor = (v) => padT + plotH - (Math.max(0, Math.min(100, Number(v || 0))) / 100) * plotH;

        const safetyLine = pts.map((p, i) => `${xFor(i).toFixed(1)},${yFor(p.overallSafetyPercentage).toFixed(1)}`).join(" ");
        const riskLine = pts.map((p, i) => `${xFor(i).toFixed(1)},${yFor(p.overallRiskPercentage).toFixed(1)}`).join(" ");
        const grid = [0, 25, 50, 75, 100].map((v) => {
            const y = yFor(v).toFixed(1);
            return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#233758" stroke-dasharray="3 3" stroke-width="1"></line>
                    <text x="${padL - 6}" y="${Number(y) + 3}" text-anchor="end" fill="#94a6c0" font-size="9">${v}%</text>`;
        }).join("");
        const dots = pts.map((p, i) => {
            const x = xFor(i).toFixed(1);
            return `<circle cx="${x}" cy="${yFor(p.overallSafetyPercentage).toFixed(1)}" r="3.2" fill="#2ed582"><title>Safety: ${p.overallSafetyPercentage}%</title></circle>
                    <circle cx="${x}" cy="${yFor(p.overallRiskPercentage).toFixed(1)}" r="3.2" fill="#ff5263"><title>Risk: ${p.overallRiskPercentage}%</title></circle>`;
        }).join("");

        return `
            <svg class="trend-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Local Security Trend Chart">
                ${grid}
                ${pts.length > 1 ? `<polyline fill="none" stroke="#2ed582" stroke-width="2.4" points="${safetyLine}"></polyline>` : ""}
                ${pts.length > 1 ? `<polyline fill="none" stroke="#ff5263" stroke-width="2.4" points="${riskLine}"></polyline>` : ""}
                ${dots}
                <circle cx="${padL + 8}" cy="8" r="3.5" fill="#2ed582"></circle>
                <text x="${padL + 16}" y="11" fill="#2ed582" font-size="9.5" font-weight="700">Safety %</text>
                <circle cx="${padL + 78}" cy="8" r="3.5" fill="#ff5263"></circle>
                <text x="${padL + 86}" y="11" fill="#ff5263" font-size="9.5" font-weight="700">Risk %</text>
            </svg>
        `;
    }

    // =========================================================================
    // REFRESH & SAFE RENDER PIPELINE
    // =========================================================================
    function safeRender(name, fn) {
        try {
            fn();
        } catch (err) {
            console.error(`[WIFINEXUS] Render error in ${name}:`, err);
        }
    }

    async function refreshAndRender() {
        try {
            ui.snapshot = await SVC.loadDashboardState();
        } catch (err) {
            DB.recordError("loadDashboardState", err);
            showToast(`Local database error: ${err.message}`);
            return;
        }
        renderAll();
    }

    function renderAll() {
        const s = ui.snapshot;
        if (!s) return;

        safeRender("chrome", () => renderChrome(s));

        const loggedIn = Boolean(s.session);
        toggleClass("authGate", "hidden", loggedIn);
        toggleClass("dashboardMain", "hidden", !loggedIn);
        toggleClass("logoutBtn", "hidden", !loggedIn);

        // Enforce role-based UI permissions (Employee is read-only)
        const admin = SVC.isAdmin();
        document.querySelectorAll(".admin-only").forEach((el) => {
            if (el.tagName === "BUTTON" || el.tagName === "INPUT" || el.tagName === "SELECT") {
                el.disabled = !admin;
                el.title = admin ? "" : "Administrator role required (current profile is read-only Employee)";
            } else {
                el.classList.toggle("hidden", !admin);
            }
        });

        if (!loggedIn) return;

        safeRender("overview", () => renderOverview(s));
        safeRender("intelligence", () => renderIntelligence(s));
        safeRender("hotspot", () => renderHotspot(s));
        safeRender("devices", () => renderDevices(s));
        safeRender("network", () => renderNetwork(s));
        safeRender("alerts", () => renderAlerts(s));
        safeRender("runtime", () => renderRuntime(s));
        safeRender("esp32", () => renderEsp32(s));
        safeRender("database", () => renderDatabase(s));
        safeRender("logs", () => renderLogs(s));
        safeRender("staff", () => renderStaff(s));
    }

    function renderChrome(s) {
        const online = s.browserNetwork.online;
        const dbReady = s.dbStatus.available && s.dbStatus.open;
        const hb = s.runtime.hwBridge;
        const hwEspConnected = Boolean(hb && hb.connected && hb.esp32 && hb.esp32.connected);
        const hwAlertOn = Boolean(hwEspConnected && hb.esp32.confirmedAlertActive === true);
        const realEsp = hwEspConnected || s.runtime.serial.connected;

        setText("sidebarModeText", hb && hb.connected ? "LOCAL + LIVE ESP32" : "GITHUB PAGES · LOCAL");
        setText("sidebarDbText", dbReady ? "IndexedDB: READY" : "IndexedDB: UNAVAILABLE");
        setText("sidebarUserText", s.session ? `${s.session.username} (${s.session.role})` : "Not signed in");

        setText("browserNetPill", online ? "BROWSER: ONLINE" : "BROWSER: OFFLINE");
        setClass("browserNetPill", "status-pill " + (online ? "pill-safe" : "pill-alert"));

        if (hwEspConnected) {
            setText("hwPill", hwAlertOn
                ? `REAL ESP32 (${hb.esp32.esp32Ip}): ALERT + BUZZER`
                : `REAL ESP32 (${hb.esp32.esp32Ip}): SAFE`);
            setClass("hwPill", "status-pill " + (hwAlertOn ? "pill-alert" : "pill-live"));
        } else if (s.runtime.serial.connected) {
            setText("hwPill", "REAL ESP32: CONNECTED (SERIAL)");
            setClass("hwPill", "status-pill pill-live");
        } else {
            setText("hwPill", "REAL ESP32: NOT AVAILABLE");
            setClass("hwPill", "status-pill pill-demo");
        }

        setText("authDbBadge", dbReady ? "INDEXEDDB: READY" : "INDEXEDDB: ERROR");
        setClass("authDbBadge", "badge " + (dbReady ? "badge-green" : "badge-danger"));
        setText("authNetBadge", online ? "BROWSER: ONLINE" : "BROWSER: OFFLINE");
        setClass("authNetBadge", "badge " + (online ? "badge-cyan" : "badge-danger"));
        setText("authEspBadge", realEsp ? "REAL ESP32: CONNECTED" : "REAL ESP32: NOT AVAILABLE");

        const hwOpenAlerts = (hb && hb.connected && Array.isArray(hb.alerts))
            ? hb.alerts.filter((a) => a.status === "Unresolved").length
            : 0;
        const totalOpenAlerts = s.overview.openAlerts + hwOpenAlerts;

        setText("navRiskBadge", s.overview.totalDevices > 0 ? `${s.overview.overallRiskPct}%` : "0%");
        setClass("navRiskBadge", "badge " + badgeForRisk(s.overview.riskCategory));
        setText("navHotspotBadge", String(s.overview.hotspotInventoryCount));
        setText("navDevicesBadge", String(s.overview.totalDevices));
        setText("navAlertBadge", String(totalOpenAlerts));
        setClass("navAlertBadge", "badge " + (totalOpenAlerts > 0 ? "badge-danger" : "badge-green"));

        if (s.session) {
            const minsLeft = Math.max(0, Math.ceil((s.session.expiresAt - Date.now()) / 60000));
            setText("bannerRoleBadge", `${s.session.role} · LOCAL DEMO AUTH`);
            setClass("bannerRoleBadge", "badge " + (s.session.role === "ADMIN" ? "badge-cyan" : "badge-amber"));
            setText("bannerSessionExpiry", `Session expires in ${minsLeft}m`);
            toggleClass("bannerSessionExpiry", "hidden", false);
        } else {
            setText("bannerRoleBadge", "LOCAL DEMO AUTH");
            toggleClass("bannerSessionExpiry", "hidden", true);
        }
    }

    function renderOverview(s) {
        const o = s.overview;
        setText("ovTotalDevices", String(o.totalDevices));
        setText("ovKnownUnknownSub", `Known: ${o.knownDevices} · Unknown/Unreg: ${o.unknownDevices}`);
        setText("ovSafeDevices", String(o.safeDevices));
        setText("ovEmployeesSub", `Employees: ${o.totalEmployees} · Hotspot inv: ${o.hotspotInventoryCount}`);
        setText("ovSuspBlocked", `${o.suspiciousDevices} / ${o.blockedDevices}`);
        setText("ovRiskPct", `${o.overallRiskPct}%`);
        setText("ovAlertsSub", `Open Alerts: ${o.openAlerts} · ${o.riskCategory}`);

        const hasDevices = o.totalDevices > 0;
        setHtml("ovSafetyGauge", renderGaugeSvg(o.overallSafetyPct, hasDevices, hasDevices ? "SAFETY SCORE" : "NO DEVICES", true));
        setHtml("ovRiskGauge", renderGaugeSvg(o.overallRiskPct, hasDevices, o.riskCategory, false));
        setText("ovTrendCountBadge", `${s.riskAssessments.length} Snapshot(s)`);
        setHtml("ovTrendChart", renderTrendSvg(s.riskAssessments));

        setHtml("ovAlertsBody", s.alerts.slice(0, 6).map((a) => `
            <tr>
                <td>#${esc(a.alertId)}</td>
                <td><span class="badge ${badgeForStatus(a.severity)}">${esc(a.severity)}</span></td>
                <td>${esc(a.alertType)}</td>
                <td><code>${esc(a.target)}</code></td>
                <td><span class="badge ${badgeForStatus(a.status)}">${esc(a.status)}</span></td>
                <td>${esc(SVC.fmtTime(a.timestamp))}</td>
            </tr>
        `).join("") || '<tr><td colspan="6" class="muted-text">No security alerts recorded in IndexedDB.</td></tr>');

        setHtml("ovActivityBody", s.activityHistory.slice(0, 6).map((act) => `
            <tr>
                <td><strong>${esc(act.action)}</strong></td>
                <td>${esc(act.details)}</td>
                <td>${esc(act.actor)}</td>
                <td>${esc(SVC.fmtTime(act.timestamp))}</td>
            </tr>
        `).join("") || '<tr><td colspan="4" class="muted-text">No local activity recorded yet.</td></tr>');
    }

    function renderIntelligence(s) {
        const o = s.overview;
        setText("intelRiskPct", `${o.overallRiskPct}%`);
        setText("intelSafetyPct", `${o.overallSafetyPct}%`);
        setText("intelCategory", o.riskCategory);
        const highCnt = s.deviceRiskScores.filter((d) => d.riskPercentage >= 41).length;
        setText("intelHighCount", String(highCnt));

        setHtml("intelDeviceTableBody", s.deviceRiskScores.map((r) => `
            <tr>
                <td><strong>${esc(r.deviceName)}</strong><div class="muted-text" style="font-size:0.75rem;"><code>${esc(r.deviceId)}</code></div></td>
                <td><code>${esc(r.ipAddress)}</code><br><code>${esc(r.macAddress)}</code><div class="muted-text" style="font-size:0.74rem;">${esc(r.manufacturer)}</div></td>
                <td><strong>${esc(r.riskPercentage)}%</strong></td>
                <td>${esc(r.safetyPercentage)}%</td>
                <td><span class="badge ${badgeForRisk(r.category)}">${esc(r.category)}</span></td>
                <td><ul style="margin:0;padding-left:16px;font-size:0.8rem;">${r.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></td>
                <td style="font-size:0.8rem;">${esc(r.recommendedAction)}</td>
            </tr>
        `).join("") || '<tr><td colspan="7" class="muted-text">No devices registered yet. Add devices under Wi-Fi Devices to run deterministic risk assessments.</td></tr>');

        setHtml("intelHistoryBody", s.riskAssessments.slice(0, 20).map((h) => `
            <tr>
                <td>#${esc(h.assessmentId)}</td>
                <td>${esc(SVC.fmtTime(h.timestamp))}</td>
                <td>${esc(h.trigger)}</td>
                <td>${esc(h.deviceCount)}</td>
                <td><strong>${esc(h.overallRiskPercentage)}%</strong></td>
                <td>${esc(h.overallSafetyPercentage)}%</td>
                <td><span class="badge ${badgeForRisk(h.category)}">${esc(h.category)}</span></td>
            </tr>
        `).join("") || '<tr><td colspan="7" class="muted-text">No previous risk snapshots saved yet.</td></tr>');
    }

    function ownerName(employees, empId) {
        if (!empId) return "-";
        const found = (employees || []).find((e) => e.employeeId === empId);
        return found ? `${found.name} (${found.employeeId})` : empId;
    }

    function renderHotspot(s) {
        const admin = SVC.isAdmin();
        setHtml("hsTableBody", s.hotspotInventory.map((c) => `
            <tr>
                <td><strong>${esc(c.deviceName)}</strong><div class="muted-text" style="font-size:0.72rem;">Manual/CSV Entry</div></td>
                <td><code>${esc(c.ipAddress || "-")}</code></td>
                <td><code>${esc(c.macAddress || "-")}</code><div class="muted-text" style="font-size:0.74rem;">${esc(c.manufacturer || "Unknown")}</div></td>
                <td>${esc(ownerName(s.employees, c.ownerEmployeeId))}</td>
                <td><span class="badge ${badgeForStatus(c.approvalStatus)}">${esc(c.approvalStatus)}</span></td>
                <td><span class="badge ${badgeForStatus(c.trustStatus)}">${esc(c.trustStatus)}</span></td>
                <td>${esc(SVC.fmtTime(c.updatedAt))}</td>
                <td>
                    <div class="btn-row">
                        <button class="btn btn-success btn-sm" data-hs-action="approve" data-id="${esc(c.clientId)}" ${admin ? "" : "disabled"}>Approve</button>
                        <button class="btn btn-danger btn-sm" data-hs-action="reject" data-id="${esc(c.clientId)}" ${admin ? "" : "disabled"}>Reject</button>
                        <button class="btn btn-secondary btn-sm" data-hs-action="suspicious" data-id="${esc(c.clientId)}" ${admin ? "" : "disabled"}>Suspicious</button>
                        <button class="btn btn-outline btn-sm" data-hs-action="promote" data-id="${esc(c.clientId)}" ${admin ? "" : "disabled"}>To Registry</button>
                        <button class="btn btn-danger btn-sm" data-hs-action="delete" data-id="${esc(c.clientId)}" ${admin ? "" : "disabled"}>Del</button>
                    </div>
                </td>
            </tr>
        `).join("") || '<tr><td colspan="8" class="muted-text">No local hotspot client records stored. Click <strong>+ Add Hotspot Client</strong> or <strong>Import CSV</strong>.</td></tr>');
    }

    function renderDevices(s) {
        const q = ($("devSearchInput") ? $("devSearchInput").value : "").trim().toLowerCase();
        const stFilter = $("devStatusFilter") ? $("devStatusFilter").value : "ALL";
        const catFilter = $("devCategoryFilter") ? $("devCategoryFilter").value : "ALL";
        const admin = SVC.isAdmin();

        const riskMap = new Map(s.deviceRiskScores.map((r) => [r.deviceId, r]));
        const filtered = s.devices.filter((d) => {
            if (stFilter !== "ALL" && d.status !== stFilter) return false;
            if (catFilter !== "ALL" && d.category !== catFilter) return false;
            if (!q) return true;
            const hay = `${d.deviceId} ${d.deviceName} ${d.ipAddress} ${d.macAddress} ${d.manufacturer} ${d.ownerEmployeeId} ${d.status}`.toLowerCase();
            return hay.includes(q);
        });

        setHtml("devicesTableBody", filtered.map((d) => {
            const r = riskMap.get(d.deviceId);
            return `
                <tr>
                    <td><code>${esc(d.deviceId)}</code></td>
                    <td><strong>${esc(d.deviceName)}</strong><div class="muted-text" style="font-size:0.74rem;">${esc(d.category)} &middot; Review: ${esc(d.adminReviewStatus || "Pending")}</div></td>
                    <td><code>${esc(d.ipAddress || "-")}</code><br><code>${esc(d.macAddress || "-")}</code><div class="muted-text" style="font-size:0.74rem;">${esc(d.manufacturer || "Unknown")}</div></td>
                    <td>${esc(ownerName(s.employees, d.ownerEmployeeId))}</td>
                    <td><span class="badge ${badgeForStatus(d.status)}">${esc(d.status)}</span></td>
                    <td><span class="badge badge-muted">${esc(d.connectivityStatus || "Not Verified (Browser Local)")}</span></td>
                    <td>${r ? `<span class="badge ${badgeForRisk(r.category)}">${esc(r.riskPercentage)}%</span>` : "-"}</td>
                    <td>
                        <div class="btn-row">
                            <button class="btn btn-success btn-sm" data-dev-action="trust" data-id="${esc(d.deviceId)}" ${admin ? "" : "disabled"}>Trust</button>
                            <button class="btn btn-secondary btn-sm" data-dev-action="suspicious" data-id="${esc(d.deviceId)}" ${admin ? "" : "disabled"}>Suspicious</button>
                            <button class="btn btn-danger btn-sm" data-dev-action="block" data-id="${esc(d.deviceId)}" ${admin ? "" : "disabled"}>Block</button>
                            <button class="btn btn-outline btn-sm" data-dev-action="edit" data-id="${esc(d.deviceId)}" ${admin ? "" : "disabled"}>Edit</button>
                            <button class="btn btn-outline btn-sm" data-dev-action="history" data-id="${esc(d.deviceId)}">History</button>
                            <button class="btn btn-danger btn-sm" data-dev-action="delete" data-id="${esc(d.deviceId)}" ${admin ? "" : "disabled"}>Del</button>
                        </div>
                    </td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="8" class="muted-text">No devices match the current filters (0 local records). Click <strong>+ Register Device</strong> to add one.</td></tr>');
    }

    function renderNetwork(s) {
        const n = s.browserNetwork;
        setText("netOnlineVal", n.online ? "ONLINE" : "OFFLINE");
        setText("netTypeVal", n.effectiveType);
        setText("netDownlinkSub", `Downlink: ${n.downlinkMbps} · Type: ${n.type}`);
        setText("netRttVal", n.rttMs);
        setText("netSaveDataSub", `Save-Data: ${n.saveData}`);
        setText("netSecureVal", n.secureContext ? "HTTPS SECURE" : "NON-HTTPS");
        setText("netOriginSub", n.origin);

        setHtml("netInventoryReviewBody", s.devices.map((d) => `
            <tr>
                <td><strong>${esc(d.deviceName)}</strong></td>
                <td><code>${esc(d.ipAddress || "-")}</code></td>
                <td><code>${esc(d.macAddress || "-")}</code></td>
                <td><span class="badge ${badgeForStatus(d.status)}">${esc(d.status)}</span></td>
                <td><span class="badge ${badgeForStatus(d.adminReviewStatus)}">${esc(d.adminReviewStatus || "Pending")}</span></td>
            </tr>
        `).join("") || '<tr><td colspan="5" class="muted-text">No manually registered devices to review.</td></tr>');

        setHtml("netHistoryBody", s.networkHistory.slice(0, 20).map((ev) => `
            <tr>
                <td>${esc(SVC.fmtTime(ev.timestamp))}</td>
                <td><strong>${esc(ev.eventType)}</strong></td>
                <td><span class="badge ${ev.browserOnline ? "badge-green" : "badge-danger"}">${ev.browserOnline ? "ONLINE" : "OFFLINE"}</span></td>
                <td>${esc(ev.details)}</td>
            </tr>
        `).join("") || '<tr><td colspan="4" class="muted-text">No browser network events recorded yet.</td></tr>');
    }

    function renderAlerts(s) {
        const q = ($("alertSearchInput") ? $("alertSearchInput").value : "").trim().toLowerCase();
        const sev = $("alertSevFilter") ? $("alertSevFilter").value : "ALL";
        const st = $("alertStatusFilter") ? $("alertStatusFilter").value : "ALL";
        const admin = SVC.isAdmin();

        const filtered = s.alerts.filter((a) => {
            if (sev !== "ALL" && a.severity !== sev) return false;
            if (st !== "ALL" && a.status !== st) return false;
            if (!q) return true;
            return `${a.alertType} ${a.target} ${a.description} ${a.severity} ${a.status}`.toLowerCase().includes(q);
        });

        const notifBtn = $("enableBrowserNotifBtn");
        if (notifBtn) {
            if (typeof Notification === "undefined") {
                notifBtn.textContent = "Notifications Unsupported";
                notifBtn.disabled = true;
            } else if (Notification.permission === "granted") {
                notifBtn.textContent = "Browser Notifications: ON";
            } else if (Notification.permission === "denied") {
                notifBtn.textContent = "Notifications Blocked";
            } else {
                notifBtn.textContent = "Enable Browser Notifications";
            }
        }

        setHtml("alertsTableBody", filtered.map((a) => `
            <tr>
                <td>#${esc(a.alertId)}</td>
                <td><span class="badge ${badgeForStatus(a.severity)}">${esc(a.severity)}</span></td>
                <td><strong>${esc(a.alertType)}</strong></td>
                <td><code>${esc(a.target)}</code></td>
                <td>${esc(a.description)}${a.acknowledgedBy ? `<div class="muted-text" style="font-size:0.72rem;">Ack by ${esc(a.acknowledgedBy)}</div>` : ""}${a.resolvedBy ? `<div class="muted-text" style="font-size:0.72rem;">Resolved by ${esc(a.resolvedBy)}</div>` : ""}</td>
                <td><span class="badge ${badgeForStatus(a.status)}">${esc(a.status)}</span></td>
                <td>${esc(SVC.fmtTime(a.timestamp))}</td>
                <td>
                    <div class="btn-row">
                        ${a.status === "OPEN" ? `<button class="btn btn-secondary btn-sm" data-alert-action="ack" data-id="${esc(a.alertId)}" ${admin ? "" : "disabled"}>Acknowledge</button>` : ""}
                        ${a.status !== "RESOLVED" ? `<button class="btn btn-success btn-sm" data-alert-action="resolve" data-id="${esc(a.alertId)}" ${admin ? "" : "disabled"}>Resolve</button>` : '<span class="muted-text">Closed</span>'}
                    </div>
                </td>
            </tr>
        `).join("") || '<tr><td colspan="8" class="muted-text">No security alerts match the current filter.</td></tr>');

        // Render Live Physical Hotspot & ESP32 Security Alerts if Hardware Bridge is connected
        const hb = s.runtime.hwBridge;
        const hwActive = Boolean(hb && hb.connected);
        toggleClass("hwAlertsCard", "hidden", !hwActive);
        if (hwActive) {
            const hwAlerts = hb.alerts || [];
            const openCnt = hwAlerts.filter((a) => a.status === "Unresolved").length;
            setText("hwAlertsOpenBadge", `${openCnt} OPEN`);
            setClass("hwAlertsOpenBadge", "badge " + (openCnt > 0 ? "badge-danger" : "badge-green"));
            setHtml("hwAlertsTableBody", hwAlerts.slice(0, 30).map((a) => `
                <tr>
                    <td>#${esc(a.alertId)}</td>
                    <td><code>${esc(a.deviceIp)}</code></td>
                    <td><span class="badge ${a.alertType === "SAFE" ? "badge-green" : "badge-danger"}">${esc(a.alertType)}</span></td>
                    <td>${esc(a.description)}</td>
                    <td><span class="badge ${a.status === "Resolved" ? "badge-green" : "badge-danger"}">${esc(a.status)}</span></td>
                    <td>${esc(a.alertTime)}</td>
                    <td>
                        ${a.status === "Unresolved"
                            ? `<button class="btn btn-success btn-sm" data-hw-resolve="${esc(a.alertId)}" ${admin ? "" : "disabled"}>Resolve</button>`
                            : '<span class="muted-text">Resolved</span>'}
                    </td>
                </tr>
            `).join("") || '<tr><td colspan="7" class="muted-text">No physical hotspot/ESP32 alerts recorded in local MySQL.</td></tr>');
        }
    }

    function renderRuntime(s) {
        setText("rtLoadStatus", "LOADED");
        setText("rtLoadMsSub", `Startup init: ${s.runtime.loadDurationMs} ms`);
        setText("rtDbState", s.dbStatus.open ? "AVAILABLE" : "UNAVAILABLE");
        setText("rtDbErrorsSub", `Storage errors: ${s.dbStatus.storageErrors.length}`);
        setText("rtBrowserOnline", s.browserNetwork.online ? "ONLINE" : "OFFLINE");
        setText("rtVersionSub", `Version: ${s.runtime.appVersion}`);
        setText("rtLastActivity", SVC.fmtTime(s.runtime.lastActivityAt));
        setText("rtSessionSub", s.session ? `Signed in: ${s.session.username} (${s.session.role})` : "Not signed in");

        const items = [
            ["Deployment Type", "Static GitHub Pages (Zero Server / Zero Docker / Zero External API)"],
            ["Application Mode", "GITHUB PAGES – LOCAL MODE"],
            ["Application Version", s.runtime.appVersion],
            ["Hosted Origin & Path", window.location.origin + window.location.pathname],
            ["Browser Boot Time", SVC.fmtTime(s.runtime.bootTimeIso)],
            ["IndexedDB Database", `${s.dbStatus.dbName} (schema v${s.dbStatus.version})`],
            ["Web Serial Support", s.runtime.serial.supported ? "Supported by this browser (optional)" : "Not supported by this browser"],
            ["Notification API", typeof Notification !== "undefined" ? `Supported (${Notification.permission})` : "Not supported"]
        ];
        setHtml("runtimeInfoGrid", items.map(([k, v]) => `
            <div class="info-kv-item"><div class="mini-label">${esc(k)}</div><div class="mini-value">${esc(v)}</div></div>
        `).join(""));
    }

    function renderEsp32(s) {
        const demo = s.runtime.demoEsp32;
        const ser = s.runtime.serial;
        const cfg = s.esp32Config || {};
        const admin = SVC.isAdmin();

        // Mode A: Demonstration
        const demoAlert = demo.ledState === "ALERT";
        const demoSafe = demo.ledState === "SAFE";
        setText("demoOledStatus", `DEMO STATE: ${demo.ledState}`);
        setClass("demoOledStatus", "oled-line oled-status" + (demoAlert ? " alert" : ""));
        toggleClass("demoGreenLed", "on", demoSafe);
        toggleClass("demoRedLed", "on", demoAlert);
        toggleClass("demoBuzzerLed", "on", demo.buzzerActive);
        setText("demoGreenTxt", demoSafe ? "ON (DEMONSTRATION preview)" : "OFF (DEMONSTRATION)");
        setText("demoRedTxt", demoAlert ? "ON (DEMONSTRATION preview)" : "OFF (DEMONSTRATION)");
        setText("demoBuzzerTxt", demo.buzzerActive ? "ON (DEMONSTRATION preview — NOT physical buzzer)" : "OFF (DEMONSTRATION)");
        setText("demoEspLog", demo.events.length ? demo.events.join("\n") : "[DEMONSTRATION] No simulated events yet. Click a [DEMO] button above to preview.");

        // Mode B: Real Hardware (Local Java ESP32 Bridge OR Web Serial)
        const hb = s.runtime.hwBridge;
        const bridgeUp = Boolean(hb && hb.connected);
        const esp = bridgeUp ? hb.esp32 : null;
        const hwEspUp = Boolean(esp && esp.connected);
        const serialUp = Boolean(ser.connected);
        const anyRealUp = hwEspUp || serialUp;

        setDisabled("hwBridgeConnectBtn", !admin || bridgeUp);
        setDisabled("hwBridgeDisconnectBtn", !admin || !bridgeUp);
        setDisabled("realSerialConnectBtn", !admin || !ser.supported || serialUp);
        toggleClass("realSerialDisconnectBtn", "hidden", !serialUp);

        if (hwEspUp) {
            const confirmedAlert = esp.confirmedAlertActive === true;
            const confirmedSafe = esp.confirmedAlertActive === false;
            setText("espRealStatusBadge", `REAL ESP32: CONNECTED (${esp.esp32Ip})`);
            setClass("espRealStatusBadge", "badge badge-green");
            setText("serialApiBadge", `TCP :${esp.port || 5000} · ${esp.lastCommandStatus || "ONLINE"}`);
            setClass("serialApiBadge", "badge badge-green");
            setText("realOledWifi", `WIFI: CONNECTED (${esp.esp32Ip})`);
            setText("realOledStatus", confirmedAlert ? "STATUS: ALERT (ACK)" : (confirmedSafe ? "STATUS: SAFE (ACK)" : `STATUS: ${esp.lastCommandStatus || "SYNCING"}`));
            setClass("realOledStatus", "oled-line oled-status" + (confirmedAlert ? " alert" : ""));
            toggleClass("realGreenLed", "on", confirmedSafe);
            toggleClass("realRedLed", "on", confirmedAlert);
            toggleClass("realBuzzerLed", "on", confirmedAlert);
            setText("realGreenTxt", confirmedSafe ? "ON – Confirmed by ESP32 (ACK:SAFE)" : "OFF – Alert Active");
            setText("realRedTxt", confirmedAlert ? "ON – Confirmed by ESP32 (ACK:ALERT)" : "OFF – Network Safe");
            setText("realBuzzerTxt", confirmedAlert ? "ON – Physical Buzzer Sounding (Authorize or Resolve alerts to silence)" : "OFF – Silenced (ACK:SAFE)");
            setText("realEspConnVal", "CONNECTED (PHYSICAL ESP32)");
            setText("realEspPortVal", `${esp.esp32Ip} (TCP :${esp.port || 5000})`);
            setText("realEspCmdVal", esp.lastCommand || "None");
            setText("realEspAckVal", esp.lastAckMessage && esp.lastAckMessage !== "None" ? `${esp.lastAckMessage} (${esp.lastAckTime || "-"})` : "Awaiting ACK");
            setText("realEspLog", (esp.events && esp.events.length) ? esp.events.join("\n") : "Connected to physical ESP32.");
        } else if (serialUp) {
            setText("espRealStatusBadge", "REAL ESP32: CONNECTED (WEB SERIAL)");
            setClass("espRealStatusBadge", "badge badge-green");
            setText("serialApiBadge", "WEB SERIAL CONNECTED");
            setClass("serialApiBadge", "badge badge-cyan");
            setText("realOledWifi", "USB SERIAL: CONNECTED");
            setText("realOledStatus", `STATUS: ${ser.confirmedState || "UNVERIFIED"}`);
            toggleClass("realGreenLed", "on", ser.confirmedState === "SAFE");
            toggleClass("realRedLed", "on", ser.confirmedState === "ALERT");
            toggleClass("realBuzzerLed", "on", ser.confirmedState === "ALERT");
            setText("realEspConnVal", "CONNECTED (WEB SERIAL)");
            setText("realEspPortVal", ser.portLabel);
            setText("realEspCmdVal", ser.lastCommand);
            setText("realEspAckVal", ser.lastAck);
            setText("realEspLog", ser.events.length ? ser.events.join("\n") : "Web Serial connected.");
        } else {
            setText("espRealStatusBadge", bridgeUp ? "REAL ESP32: WAITING ON TCP :5000" : "REAL ESP32 CONNECTION: NOT AVAILABLE");
            setClass("espRealStatusBadge", "badge " + (bridgeUp ? "badge-amber" : "badge-danger"));
            setText("serialApiBadge", bridgeUp ? "BRIDGE ONLINE · ESP32 OFFLINE" : "DISCONNECTED");
            setClass("serialApiBadge", "badge " + (bridgeUp ? "badge-amber" : "badge-muted"));
            setText("realOledWifi", "ESP32: DISCONNECTED");
            setText("realOledStatus", "STATUS: OFFLINE");
            setClass("realOledStatus", "oled-line oled-status alert");
            toggleClass("realGreenLed", "on", false);
            toggleClass("realRedLed", "on", false);
            toggleClass("realBuzzerLed", "on", false);
            setText("realGreenTxt", "Unverified (ESP32 Disconnected)");
            setText("realRedTxt", "Unverified (ESP32 Disconnected)");
            setText("realBuzzerTxt", "Unverified (ESP32 Disconnected)");
            setText("realEspConnVal", bridgeUp ? "WAITING FOR ESP32" : "NOT AVAILABLE");
            setText("realEspPortVal", bridgeUp ? "TCP :5000 Listening" : "Not Connected");
            setText("realEspCmdVal", esp ? (esp.lastCommand || "None") : "None");
            setText("realEspAckVal", "None");
            setText("realEspLog", (esp && esp.events && esp.events.length) ? esp.events.join("\n") : "REAL ESP32 CONNECTION: NOT AVAILABLE. Enter your local admin login above and click 'Connect Physical ESP32 & 30s Monitor'.");
        }

        setDisabled("realSafeBtn", !admin || !anyRealUp);
        setDisabled("realAlertBtn", !admin || !anyRealUp);
        setDisabled("realStatusBtn", !admin || !anyRealUp);

        // Render Live 30s Hotspot Monitor & Command ACK History when bridge is connected
        toggleClass("hwHotspotCard", "hidden", !bridgeUp);
        toggleClass("hwCmdHistoryCard", "hidden", !bridgeUp);
        if (bridgeUp && hb.network) {
            const net = hb.network;
            const autoOn = Boolean(net.autoScanRunning);
            setText("hwAutoScanBadge", autoOn ? `AUTO-SCAN: ON (Every ${net.autoScanIntervalSeconds || 30}s)` : "AUTO-SCAN: PAUSED");
            setClass("hwAutoScanBadge", "badge " + (autoOn ? "badge-green" : "badge-amber"));
            setText("hwToggleScanBtn", autoOn ? "Pause 30s Auto-Scan" : "Start 30s Auto-Scan");
            setText("hwScanMsg", `${net.lastMessage || "Waiting for scan..."} | Subnet: ${net.scanSubnet || "-"} | Gateway: ${net.gatewayIp || "-"} | Last scan: ${net.lastTimestamp || "-"}`);
            setHtml("hwHotspotTableBody", (net.detected || []).map((d) => {
                const st = String(d.authorizationStatus || "");
                const upper = st.toUpperCase();
                const isUnregOrUnauth = upper.includes("UNREGISTERED") || upper.includes("UNAUTHORIZED");
                const isSafe = d.registered && upper.includes("AUTHORIZED") && !upper.includes("UNAUTHORIZED");
                const badgeCls = isUnregOrUnauth ? "badge-danger" : (isSafe ? "badge-green" : "badge-cyan");
                const label = isSafe ? "SAFE (Authorized)" : (isUnregOrUnauth ? "UNAUTHORIZED (Red LED + Buzzer)" : st);
                const cleanMac = String(d.macAddress || "").replace(/\s*\(.*\)$/, "").trim();
                return `
                    <tr>
                        <td><code>${esc(d.ipAddress)}</code></td>
                        <td>${esc(d.hostname || "-")}</td>
                        <td><code>${esc(d.macAddress || "-")}</code></td>
                        <td><span class="badge ${d.registered ? "badge-green" : "badge-danger"}">${d.registered ? "Registered" : "Unregistered"}</span></td>
                        <td><span class="badge ${badgeCls}">${esc(label)}</span></td>
                        <td>
                            ${isUnregOrUnauth
                                ? `<button class="btn btn-success btn-sm" data-hw-auth-ip="${esc(d.ipAddress)}" data-hw-auth-mac="${esc(cleanMac)}" data-hw-auth-host="${esc(d.hostname || "")}" ${admin ? "" : "disabled"}>Authorize</button>`
                                : '<span class="muted-text">-</span>'}
                        </td>
                    </tr>
                `;
            }).join("") || '<tr><td colspan="6" class="muted-text">No live hotspot hosts reported yet. Click Scan Hotspot Now.</td></tr>');
        }
        if (bridgeUp && esp && Array.isArray(esp.commandHistory)) {
            setHtml("hwCmdHistoryBody", esp.commandHistory.slice(0, 20).map((c) => `
                <tr>
                    <td>#${esc(c.commandId)}</td>
                    <td><strong>${esc(c.command)}</strong></td>
                    <td>${esc(c.triggerSource)}</td>
                    <td><span class="badge ${c.deliveryStatus === "ACKNOWLEDGED" ? "badge-green" : "badge-danger"}">${esc(c.deliveryStatus)}</span></td>
                    <td><code>${esc(c.ackMessage || "-")}</code></td>
                    <td><code>R:${esc(c.redLedState)} / G:${esc(c.greenLedState)} / B:${esc(c.buzzerState)}</code></td>
                    <td>${c.latencyMs !== null && c.latencyMs !== undefined ? `${esc(c.latencyMs)} ms` : "-"}</td>
                    <td>${esc(c.sentAt)}</td>
                </tr>
            `).join("") || '<tr><td colspan="8" class="muted-text">No ESP32 commands logged yet.</td></tr>');
        }

        // Config form
        setValue("espCfgName", cfg.deviceName || "ESP32-WROOM-32 Security Indicator");
        setValue("espCfgIp", cfg.deviceIp || "");
        setValue("espCfgMac", cfg.macAddress || "");
        setValue("espCfgBaud", cfg.baudRate || 115200);
        setHtml("espConfigHistoryBody", (cfg.history || []).map((h) => `
            <tr><td>${esc(SVC.fmtTime(h.timestamp))}</td><td>${esc(h.actor)}</td><td>${esc(h.change)}</td></tr>
        `).join("") || '<tr><td colspan="3" class="muted-text">No local ESP32 configuration changes recorded yet.</td></tr>');
    }

    function renderDatabase(s) {
        const db = s.dbStatus;
        const est = s.storageEstimate;
        setText("dbAvailVal", db.open ? "READY (LOCAL)" : "UNAVAILABLE");
        setText("dbNameSub", `${db.dbName} · schema v${db.version}`);
        setText("dbQuotaVal", est.supported ? fmtBytes(est.usageBytes) : "Not exposed");
        setText("dbQuotaSub", est.supported ? `of ${fmtBytes(est.quotaBytes)} browser quota` : "StorageManager API unavailable");
        setText("dbLastWriteVal", db.lastWriteAt ? SVC.fmtTime(db.lastWriteAt) : "No writes yet");
        setText("dbBackupSub", `Last JSON backup: ${db.lastBackupAt ? SVC.fmtTime(db.lastBackupAt) : "Never"}`);
        setText("dbErrCountVal", String(db.storageErrors.length));

        const storeDesc = {
            employees: "Local employee directory & device ownership",
            admins: "Local demonstration administrator & employee accounts",
            devices: "Managed Wi-Fi device inventory (8 states)",
            hotspotInventory: "Manual / CSV-imported hotspot client inventory",
            alerts: "Event-driven local security alerts & resolution history",
            riskAssessments: "Deterministic risk score snapshots & history",
            networkHistory: "Browser online/offline & diagnostic events",
            appLogs: "Persistent application, security & database logs",
            securitySettings: "Configurable deterministic risk rule weights",
            activityHistory: "Login attempts & administrator audit activity",
            esp32Config: "Local ESP32 configuration & change history",
            preferences: "Local backup timestamps & UI preferences"
        };

        setHtml("dbStoresBody", DB.STORE_NAMES.map((name) => `
            <tr>
                <td><code>${esc(name)}</code></td>
                <td>${esc(storeDesc[name] || "")}</td>
                <td><strong>${esc(s.storeCounts[name] ?? 0)}</strong></td>
            </tr>
        `).join(""));

        const errBox = $("dbErrorsBox");
        if (errBox) {
            if (db.storageErrors.length > 0) {
                errBox.classList.remove("hidden");
                errBox.innerHTML = `<strong>Recent Storage Errors:</strong><br>${db.storageErrors.slice(0, 5).map(esc).join("<br>")}`;
            } else {
                errBox.classList.add("hidden");
            }
        }
    }

    function renderLogs(s) {
        const dateVal = $("logDateFilter") ? $("logDateFilter").value : "";
        const sev = $("logLevelFilter") ? $("logLevelFilter").value : "ALL";
        const cat = $("logCatFilter") ? $("logCatFilter").value : "ALL";
        const q = ($("logSearchInput") ? $("logSearchInput").value : "").trim().toLowerCase();

        const filtered = s.appLogs.filter((l) => {
            if (sev !== "ALL" && l.level !== sev) return false;
            if (cat !== "ALL" && l.category !== cat) return false;
            if (dateVal && !String(l.timestamp || "").startsWith(dateVal)) return false;
            if (!q) return true;
            return `${l.level} ${l.category} ${l.actor} ${l.message}`.toLowerCase().includes(q);
        });

        setHtml("appLogsBody", filtered.slice(0, 200).map((l) => `
            <tr>
                <td><code>${esc(SVC.fmtTime(l.timestamp))}</code></td>
                <td><span class="badge ${badgeForStatus(l.level)}">${esc(l.level)}</span></td>
                <td><strong>${esc(l.category)}</strong></td>
                <td>${esc(l.actor)}</td>
                <td>${esc(l.message)}</td>
            </tr>
        `).join("") || '<tr><td colspan="5" class="muted-text">No application logs match the selected filters.</td></tr>');
    }

    function renderStaff(s) {
        const admin = SVC.isAdmin();
        setHtml("employeesTableBody", s.employees.map((e) => {
            const ownedCount = s.devices.filter((d) => d.ownerEmployeeId === e.employeeId).length;
            return `
                <tr>
                    <td><code>${esc(e.employeeId)}</code></td>
                    <td><strong>${esc(e.name)}</strong><div class="muted-text" style="font-size:0.74rem;">${esc(e.email || "-")}</div></td>
                    <td>${esc(e.department || "-")}</td>
                    <td><span class="badge badge-cyan">${esc(e.accessLevel)}</span></td>
                    <td><strong>${ownedCount}</strong></td>
                    <td>
                        <div class="btn-row">
                            <button class="btn btn-outline btn-sm" data-emp-action="edit" data-id="${esc(e.employeeId)}" ${admin ? "" : "disabled"}>Edit</button>
                            <button class="btn btn-danger btn-sm" data-emp-action="delete" data-id="${esc(e.employeeId)}" ${admin ? "" : "disabled"}>Del</button>
                        </div>
                    </td>
                </tr>
            `;
        }).join("") || '<tr><td colspan="6" class="muted-text">No employee profiles stored locally yet.</td></tr>');

        setHtml("adminsTableBody", s.admins.map((a) => `
            <tr>
                <td><strong>${esc(a.username)}</strong>${a.isDemoProfile ? ' <span class="badge badge-amber">DEMO</span>' : ""}</td>
                <td><span class="badge ${a.role === "ADMIN" ? "badge-cyan" : "badge-muted"}">${esc(a.role)}</span></td>
                <td><span class="badge ${badgeForStatus(a.status)}">${esc(a.status)}</span></td>
                <td>${esc(SVC.fmtTime(a.lastLoginAt))}</td>
                <td>
                    <div class="btn-row">
                        <button class="btn btn-secondary btn-sm" data-acc-action="toggle" data-id="${esc(a.username)}" ${admin ? "" : "disabled"}>${a.status === "Active" ? "Disable" : "Enable"}</button>
                        <button class="btn btn-danger btn-sm" data-acc-action="delete" data-id="${esc(a.username)}" ${admin ? "" : "disabled"}>Del</button>
                    </div>
                </td>
            </tr>
        `).join(""));

        setHtml("staffActivityBody", s.activityHistory.slice(0, 30).map((act) => `
            <tr>
                <td>${esc(SVC.fmtTime(act.timestamp))}</td>
                <td><strong>${esc(act.actor)}</strong></td>
                <td><span class="badge badge-cyan">${esc(act.action)}</span></td>
                <td>${esc(act.details)}</td>
            </tr>
        `).join("") || '<tr><td colspan="4" class="muted-text">No activity recorded yet.</td></tr>');
    }

    // =========================================================================
    // NAVIGATION & MODALS
    // =========================================================================
    function switchPage(pageId) {
        if (!PAGE_META[pageId]) return;
        ui.currentPage = pageId;
        document.querySelectorAll(".page").forEach((p) => p.classList.remove("active"));
        const target = $(`page-${pageId}`);
        if (target) target.classList.add("active");

        document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.page === pageId));
        setText("pageTitle", PAGE_META[pageId][0]);
        setText("pageSubtitle", PAGE_META[pageId][1]);

        if (window.location.hash !== `#${pageId}`) {
            history.replaceState(null, "", `#${pageId}`);
        }
        closeMobileSidebar();
    }

    function openMobileSidebar() {
        toggleClass("sidebar", "open", true);
        toggleClass("mobileOverlay", "active", true);
    }

    function closeMobileSidebar() {
        toggleClass("sidebar", "open", false);
        toggleClass("mobileOverlay", "active", false);
    }

    function populateOwnerSelect(selectId, selectedId) {
        const sel = $(selectId);
        if (!sel) return;
        const emps = (ui.snapshot && ui.snapshot.employees) || [];
        sel.innerHTML = '<option value="">-- Unassigned --</option>' + emps.map((e) =>
            `<option value="${esc(e.employeeId)}" ${e.employeeId === selectedId ? "selected" : ""}>${esc(e.name)} (${esc(e.employeeId)})</option>`
        ).join("");
    }

    function openDeviceModal(existing) {
        ui.editingDeviceId = existing ? existing.deviceId : null;
        setText("deviceModalTitle", existing ? `Edit Device: ${existing.deviceId}` : "Register Wi-Fi Device");
        setValue("devIdInput", existing ? existing.deviceId : "");
        setDisabled("devIdInput", Boolean(existing));
        setValue("devNameInput", existing ? existing.deviceName : "");
        setValue("devIpInput", existing ? existing.ipAddress : "");
        setValue("devMacInput", existing ? existing.macAddress : "");
        setValue("devCatInput", existing ? existing.category : "Laptop");
        populateOwnerSelect("devOwnerInput", existing ? existing.ownerEmployeeId : "");
        setValue("devStatusInput", existing ? existing.status : "Registered");
        setText("deviceModalFeedback", "");
        toggleClass("deviceModal", "hidden", false);
    }

    function openHotspotModal() {
        setValue("hsNameInput", "");
        setValue("hsIpInput", "");
        setValue("hsMacInput", "");
        populateOwnerSelect("hsOwnerInput", "");
        setValue("hsTrustInput", "Under Review");
        setText("hotspotModalFeedback", "");
        toggleClass("hotspotModal", "hidden", false);
    }

    function openEmployeeModal(existing) {
        ui.editingEmployeeId = existing ? existing.employeeId : null;
        setText("employeeModalTitle", existing ? `Edit Employee: ${existing.employeeId}` : "Add Employee Profile");
        setValue("empIdInput", existing ? existing.employeeId : "");
        setDisabled("empIdInput", Boolean(existing));
        setValue("empNameInput", existing ? existing.name : "");
        setValue("empDeptInput", existing ? existing.department : "");
        setValue("empEmailInput", existing ? existing.email : "");
        setValue("empAccessInput", existing ? existing.accessLevel : "Standard");
        setText("employeeModalFeedback", "");
        toggleClass("employeeModal", "hidden", false);
    }

    function openRulesModal() {
        const r = (ui.snapshot && ui.snapshot.riskRules) || SVC.DEFAULT_RISK_RULES;
        setValue("ruleUnreg", r.unregisteredWeight);
        setValue("ruleInvalidMac", r.invalidMacWeight);
        setValue("ruleRandMac", r.randomizedMacWeight);
        setValue("ruleInvalidIp", r.invalidIpWeight);
        setValue("ruleSuspicious", r.suspiciousStatusWeight);
        setValue("ruleBlocked", r.blockedStatusWeight);
        setValue("ruleTrusted", r.trustedCredit);
        setValue("ruleAlertOpen", r.alertHistoryPerOpen);
        setText("rulesModalFeedback", "");
        toggleClass("rulesModal", "hidden", false);
    }

    function openDeviceHistoryModal(device) {
        setText("historyModalTitle", `History: ${device.deviceName} (${device.deviceId})`);
        const hist = Array.isArray(device.history) ? device.history : [];
        setHtml("historyModalBody", hist.map((h) => `
            <tr><td>${esc(SVC.fmtTime(h.timestamp))}</td><td>${esc(h.actor)}</td><td>${esc(h.event)}</td></tr>
        `).join("") || '<tr><td colspan="3" class="muted-text">No history entries recorded yet.</td></tr>');
        toggleClass("historyModal", "hidden", false);
    }

    // =========================================================================
    // EVENT BINDINGS
    // =========================================================================
    function bindEvents() {
        // Navigation
        document.querySelectorAll(".nav-item").forEach((btn) => {
            btn.addEventListener("click", () => switchPage(btn.dataset.page));
        });
        document.querySelectorAll("[data-jump]").forEach((btn) => {
            btn.addEventListener("click", () => switchPage(btn.dataset.jump));
        });
        onEvent("menuToggleBtn", "click", openMobileSidebar);
        onEvent("closeSidebarBtn", "click", closeMobileSidebar);
        onEvent("mobileOverlay", "click", closeMobileSidebar);
        onEvent("refreshAllBtn", "click", async () => {
            await refreshAndRender();
            showToast("Refreshed local IndexedDB dashboard state.");
        });

        // Auth Gate Tabs & Demo Quick-Fill
        onEvent("tabSignInBtn", "click", () => {
            toggleClass("loginForm", "hidden", false);
            toggleClass("createProfileForm", "hidden", true);
            setClass("tabSignInBtn", "btn btn-primary btn-sm");
            setClass("tabCreateAccBtn", "btn btn-secondary btn-sm");
        });
        onEvent("tabCreateAccBtn", "click", () => {
            toggleClass("loginForm", "hidden", true);
            toggleClass("createProfileForm", "hidden", false);
            setClass("tabSignInBtn", "btn btn-secondary btn-sm");
            setClass("tabCreateAccBtn", "btn btn-primary btn-sm");
        });
        onEvent("fillDemoAdminBtn", "click", () => {
            setValue("loginUsername", "demo-admin");
            setValue("loginPassword", "AdminDemo@123");
            setText("loginFeedback", "Filled local Demo Administrator credentials.");
        });
        onEvent("fillDemoEmpBtn", "click", () => {
            setValue("loginUsername", "demo-employee");
            setValue("loginPassword", "EmployeeDemo@123");
            setText("loginFeedback", "Filled local Demo Employee (read-only) credentials.");
        });

        onEvent("loginForm", "submit", async (e) => {
            e.preventDefault();
            setText("loginFeedback", "Verifying local IndexedDB profile...");
            try {
                const session = await SVC.login($("loginUsername").value, $("loginPassword").value);
                setValue("loginPassword", "");
                setText("loginFeedback", "");
                showToast(`Signed in as ${session.username} (${session.role} · Local Demo Mode).`);
                await refreshAndRender();
            } catch (err) {
                setText("loginFeedback", err.message);
                await refreshAndRender();
            }
        });

        onEvent("createProfileForm", "submit", async (e) => {
            e.preventDefault();
            try {
                const rec = await SVC.registerLocalAccount({
                    username: $("regUsername").value,
                    displayName: $("regDisplayName").value,
                    role: $("regRole").value,
                    password: $("regPassword").value
                });
                setValue("regPassword", "");
                setValue("loginUsername", rec.username);
                setText("regFeedback", `Created local ${rec.role} account '${rec.username}'. Switch to Sign In.`);
                showToast(`Created local profile '${rec.username}'.`);
                await refreshAndRender();
            } catch (err) {
                setText("regFeedback", err.message);
            }
        });

        onEvent("logoutBtn", "click", async () => {
            await SVC.logout("Signed out by user");
            showToast("Signed out of local session.");
            await refreshAndRender();
        });

        // Overview & Risk Intelligence
        const doRecalc = async () => {
            try {
                const snap = await SVC.evaluateAllDevicesAndSnapshot("Manual evaluation");
                showToast(`Risk evaluated: ${snap.overallRiskPercentage}% (${snap.category}).`);
                await refreshAndRender();
            } catch (err) { showToast(err.message); }
        };
        onEvent("ovRecalcBtn", "click", doRecalc);
        onEvent("intelRecalcBtn", "click", doRecalc);
        onEvent("intelConfigRulesBtn", "click", openRulesModal);
        onEvent("saveRulesBtn", "click", async () => {
            try {
                await SVC.saveRiskRules({
                    unregisteredWeight: $("ruleUnreg").value,
                    invalidMacWeight: $("ruleInvalidMac").value,
                    randomizedMacWeight: $("ruleRandMac").value,
                    invalidIpWeight: $("ruleInvalidIp").value,
                    suspiciousStatusWeight: $("ruleSuspicious").value,
                    blockedStatusWeight: $("ruleBlocked").value,
                    trustedCredit: $("ruleTrusted").value,
                    alertHistoryPerOpen: $("ruleAlertOpen").value
                });
                toggleClass("rulesModal", "hidden", true);
                showToast("Updated local risk scoring rules.");
                await refreshAndRender();
            } catch (err) {
                setText("rulesModalFeedback", err.message);
            }
        });

        // Hotspot Clients
        onEvent("hsAddBtn", "click", openHotspotModal);
        onEvent("saveHotspotBtn", "click", async () => {
            try {
                await SVC.saveHotspotClient({
                    deviceName: $("hsNameInput").value,
                    ipAddress: $("hsIpInput").value,
                    macAddress: $("hsMacInput").value,
                    ownerEmployeeId: $("hsOwnerInput").value,
                    trustStatus: $("hsTrustInput").value,
                    approvalStatus: "Pending"
                });
                toggleClass("hotspotModal", "hidden", true);
                showToast("Saved local hotspot inventory client.");
                await refreshAndRender();
            } catch (err) {
                setText("hotspotModalFeedback", err.message);
            }
        });
        onEvent("hsCsvExportBtn", "click", () => {
            const list = (ui.snapshot && ui.snapshot.hotspotInventory) || [];
            const csv = SVC.toCsv(
                ["clientId", "deviceName", "ipAddress", "macAddress", "manufacturer", "ownerEmployeeId", "approvalStatus", "trustStatus", "updatedAt"],
                list.map((c) => [c.clientId, c.deviceName, c.ipAddress, c.macAddress, c.manufacturer, c.ownerEmployeeId, c.approvalStatus, c.trustStatus, c.updatedAt])
            );
            downloadTextFile(`wifinexus-hotspot-inventory-${Date.now()}.csv`, csv, "text/csv;charset=utf-8");
            showToast(`Exported ${list.length} hotspot inventory record(s) to CSV.`);
        });
        onEvent("hsCsvImportInput", "change", async (e) => {
            const file = e.target.files && e.target.files[0];
            e.target.value = "";
            if (!file) return;
            try {
                const text = await file.text();
                const res = await SVC.importHotspotCsv(text, file.size);
                showToast(`Imported ${res.imported} CSV client(s) (${res.skipped} skipped).`);
                await refreshAndRender();
            } catch (err) {
                showToast(`CSV import failed: ${err.message}`);
            }
        });

        // Wi-Fi Devices
        onEvent("openAddDeviceBtn", "click", () => openDeviceModal(null));
        onEvent("saveDeviceBtn", "click", async () => {
            try {
                await SVC.saveDevice({
                    deviceId: $("devIdInput").value,
                    deviceName: $("devNameInput").value,
                    ipAddress: $("devIpInput").value,
                    macAddress: $("devMacInput").value,
                    category: $("devCatInput").value,
                    ownerEmployeeId: $("devOwnerInput").value,
                    status: $("devStatusInput").value
                }, Boolean(ui.editingDeviceId));
                toggleClass("deviceModal", "hidden", true);
                showToast(ui.editingDeviceId ? "Updated Wi-Fi device in IndexedDB." : "Registered Wi-Fi device in IndexedDB.");
                await refreshAndRender();
            } catch (err) {
                setText("deviceModalFeedback", err.message);
            }
        });
        ["devSearchInput", "devStatusFilter", "devCategoryFilter"].forEach((id) => {
            onEvent(id, "input", () => ui.snapshot && renderDevices(ui.snapshot));
            onEvent(id, "change", () => ui.snapshot && renderDevices(ui.snapshot));
        });

        // Network Monitor
        onEvent("netRecordCheckBtn", "click", async () => {
            const diag = SVC.getBrowserNetworkDiagnostics();
            await SVC.recordNetworkEvent("MANUAL_CHECK", `online=${diag.online}, effectiveType=${diag.effectiveType}, downlink=${diag.downlinkMbps}`);
            showToast("Recorded live browser network diagnostic snapshot.");
            await refreshAndRender();
        });

        // Security Alerts
        ["alertSearchInput", "alertSevFilter", "alertStatusFilter"].forEach((id) => {
            onEvent(id, "input", () => ui.snapshot && renderAlerts(ui.snapshot));
            onEvent(id, "change", () => ui.snapshot && renderAlerts(ui.snapshot));
        });
        onEvent("resolveAllAlertsBtn", "click", async () => {
            try {
                const n = await SVC.resolveAllOpenAlerts();
                showToast(`Resolved ${n} open local alert(s).`);
                await refreshAndRender();
            } catch (err) { showToast(err.message); }
        });
        onEvent("enableBrowserNotifBtn", "click", async () => {
            if (typeof Notification === "undefined") {
                showToast("Browser Notification API is not supported.");
                return;
            }
            const perm = await Notification.requestPermission();
            showToast(`Browser notification permission: ${perm}`);
            await refreshAndRender();
        });

        // ESP32 Controls (Demo + Real Web Serial)
        onEvent("demoSafeBtn", "click", async () => {
            try {
                await SVC.triggerDemoEsp32Event("SAFE", false);
                showToast("[DEMONSTRATION] Previewed SAFE state (no real hardware).");
                await refreshAndRender();
            } catch (err) { showToast(err.message); }
        });
        onEvent("demoAlertBtn", "click", async () => {
            try {
                const withAudio = Boolean($("demoAudioCheck") && $("demoAudioCheck").checked);
                await SVC.triggerDemoEsp32Event("ALERT", withAudio);
                showToast("[DEMONSTRATION] Previewed ALERT + Buzzer (no real hardware).");
                await refreshAndRender();
            } catch (err) { showToast(err.message); }
        });
        onEvent("demoStatusBtn", "click", async () => {
            try {
                await SVC.triggerDemoEsp32Event("STATUS", false);
                showToast("[DEMONSTRATION] Recorded simulated status event.");
                await refreshAndRender();
            } catch (err) { showToast(err.message); }
        });
        onEvent("hwBridgeConnectForm", "submit", async (e) => {
            e.preventDefault();
            setText("realEspFeedback", "Connecting to local WIFINEXUS ESP32 & 30s Hotspot Monitor service...");
            try {
                await SVC.connectHardwareBridge(
                    $("hwBridgeUrlInput").value,
                    $("hwBridgeUserInput").value,
                    $("hwBridgePassInput").value
                );
                setValue("hwBridgePassInput", "");
                setText("realEspFeedback", "Connected to physical ESP32 & 30-second hotspot monitor!");
                showToast("Connected physical ESP32 & 30s hotspot monitor.");
                await refreshAndRender();
            } catch (err) {
                setText("realEspFeedback", `Connection failed: ${err.message}`);
                showToast(`Hardware bridge failed: ${err.message}`);
            }
        });
        onEvent("hwBridgeDisconnectBtn", "click", async () => {
            SVC.disconnectHardwareBridge();
            setText("realEspFeedback", "Disconnected local hardware bridge.");
            showToast("Disconnected local hardware bridge.");
            await refreshAndRender();
        });
        onEvent("hwScanNowBtn", "click", async () => {
            setText("hwScanMsg", "Running live Nmap + ARP hotspot scan...");
            try {
                await SVC.triggerHardwareScan();
                showToast("Live hotspot scan completed.");
                await refreshAndRender();
            } catch (err) { showToast(`Scan failed: ${err.message}`); }
        });
        onEvent("hwToggleScanBtn", "click", async () => {
            try {
                const running = Boolean(SVC.runtime.hwBridge.network && SVC.runtime.hwBridge.network.autoScanRunning);
                await SVC.toggleHardwareAutoScan(!running);
                showToast(!running ? "30-second hotspot auto-scan started." : "30-second hotspot auto-scan paused.");
                await refreshAndRender();
            } catch (err) { showToast(err.message); }
        });
        onEvent("hwResolveAllBtn", "click", async () => {
            try {
                const res = await SVC.resolveAllHardwareAlerts();
                showToast(`Resolved ${res.resolvedCount || 0} alert(s). ESP32 -> ${res.globalSafe ? "GREEN LED (SAFE, Buzzer OFF)" : "ALERT"}`);
                await refreshAndRender();
            } catch (err) { showToast(err.message); }
        });
        onEvent("realSerialConnectBtn", "click", async () => {
            try {
                const baud = $("espCfgBaud") ? $("espCfgBaud").value : 115200;
                await SVC.connectRealEsp32Serial(baud);
                setText("realEspFeedback", "Web Serial port opened. Send STATUS/SAFE/ALERT to verify real hardware ACK.");
                showToast("Connected USB ESP32 via Web Serial.");
                await refreshAndRender();
            } catch (err) {
                setText("realEspFeedback", err.message);
                showToast(err.message);
            }
        });
        onEvent("realSerialDisconnectBtn", "click", async () => {
            await SVC.disconnectRealEsp32Serial();
            setText("realEspFeedback", "Disconnected Web Serial port.");
            await refreshAndRender();
        });
        [["realSafeBtn", "SAFE"], ["realAlertBtn", "ALERT"], ["realStatusBtn", "PING"]].forEach(([id, cmd]) => {
            onEvent(id, "click", async () => {
                setText("realEspFeedback", `Sending ${cmd} to physical ESP32 and awaiting hardware ACK...`);
                try {
                    if (SVC.runtime.hwBridge.connected) {
                        const r = await SVC.sendHardwareEsp32Command(cmd);
                        setText("realEspFeedback", `CONFIRMED (${r.latencyMs ?? 0}ms): ${r.ackMessage || r.deliveryStatus} on ESP32 (${r.esp32Ip || "-"})`);
                        showToast(`Physical ESP32 confirmed ${cmd}: ${r.ackMessage || "ACK"}`);
                    } else {
                        const wire = cmd === "PING" ? "STATUS" : cmd;
                        const r = await SVC.sendRealEsp32SerialCommand(wire);
                        setText("realEspFeedback", `CONFIRMED (${r.latencyMs}ms): ${r.ackLine}`);
                        showToast(`Real ESP32 confirmed ${cmd}: ${r.ackLine}`);
                    }
                } catch (err) {
                    setText("realEspFeedback", `Not confirmed / Refused: ${err.message}`);
                    showToast(err.message);
                }
                await refreshAndRender();
            });
        });
        onEvent("espConfigForm", "submit", async (e) => {
            e.preventDefault();
            try {
                await SVC.saveEsp32Config({
                    deviceName: $("espCfgName").value,
                    deviceIp: $("espCfgIp").value,
                    macAddress: $("espCfgMac").value,
                    baudRate: $("espCfgBaud").value
                });
                showToast("Saved ESP32 configuration in local IndexedDB.");
                await refreshAndRender();
            } catch (err) { showToast(err.message); }
        });

        // Database Monitor: Export JSON, Import JSON, Reset All
        const doExportJson = async () => {
            try {
                const payload = await DB.exportAllJson();
                const ts = new Date().toISOString().replace(/[:.]/g, "-");
                downloadTextFile(`wifinexus-local-backup-${ts}.json`, JSON.stringify(payload, null, 2), "application/json");
                await SVC.log("INFO", "IMPORT", "Exported full local IndexedDB JSON backup.");
                showToast("Exported local IndexedDB JSON backup.");
                await refreshAndRender();
            } catch (err) { showToast(`Export failed: ${err.message}`); }
        };
        onEvent("dbExportJsonBtn", "click", doExportJson);
        onEvent("sidebarBackupBtn", "click", doExportJson);

        onEvent("dbImportJsonInput", "change", async (e) => {
            const file = e.target.files && e.target.files[0];
            e.target.value = "";
            if (!file) return;
            if (!window.confirm("Restore this JSON backup? Existing local IndexedDB records will be replaced with the backup contents.")) return;
            try {
                const text = await file.text();
                const res = await DB.importAllJson(text, file.size);
                await SVC.log("INFO", "IMPORT", `Restored ${res.importedTotal} record(s) from JSON backup (${res.exportedAt}).`);
                await SVC.createAlert({
                    severity: "LOW",
                    alertType: "IMPORTED DEVICE RECORDS",
                    target: "JSON_RESTORE",
                    description: `Restored ${res.importedTotal} record(s) from local JSON backup.`,
                    source: "DATABASE_MONITOR"
                });
                showToast(`Restored ${res.importedTotal} local record(s) from backup.`);
                await refreshAndRender();
            } catch (err) {
                showToast(`Import failed: ${err.message}`);
            }
        });

        onEvent("dbResetBtn", "click", async () => {
            if (!window.confirm("WARNING: Permanently erase ALL locally stored devices, employees, alerts, logs, and profiles from this browser's IndexedDB?")) return;
            if (!window.confirm("Confirm complete local data reset. This cannot be undone unless you exported a JSON backup.")) return;
            try {
                await DB.resetAllData();
                await SVC.logout("Local data reset");
                await SVC.initialize();
                showToast("All local IndexedDB data reset. Built-in demo profiles re-initialized.");
                await refreshAndRender();
            } catch (err) { showToast(`Reset failed: ${err.message}`); }
        });

        // Application Logs filtering & export
        ["logDateFilter", "logLevelFilter", "logCatFilter", "logSearchInput"].forEach((id) => {
            onEvent(id, "input", () => ui.snapshot && renderLogs(ui.snapshot));
            onEvent(id, "change", () => ui.snapshot && renderLogs(ui.snapshot));
        });
        onEvent("logsExportCsvBtn", "click", () => {
            const logs = (ui.snapshot && ui.snapshot.appLogs) || [];
            const csv = SVC.toCsv(
                ["logId", "timestamp", "level", "category", "actor", "message"],
                logs.map((l) => [l.logId, l.timestamp, l.level, l.category, l.actor, l.message])
            );
            downloadTextFile(`wifinexus-logs-${Date.now()}.csv`, csv, "text/csv;charset=utf-8");
            showToast(`Exported ${logs.length} log entries to CSV.`);
        });
        onEvent("logsExportJsonBtn", "click", () => {
            const logs = (ui.snapshot && ui.snapshot.appLogs) || [];
            downloadTextFile(`wifinexus-logs-${Date.now()}.json`, JSON.stringify(logs, null, 2), "application/json");
            showToast(`Exported ${logs.length} log entries to JSON.`);
        });

        // Admin & Staff
        onEvent("openAddEmployeeBtn", "click", () => openEmployeeModal(null));
        onEvent("saveEmployeeBtn", "click", async () => {
            try {
                await SVC.saveEmployee({
                    employeeId: $("empIdInput").value,
                    name: $("empNameInput").value,
                    department: $("empDeptInput").value,
                    email: $("empEmailInput").value,
                    accessLevel: $("empAccessInput").value
                }, Boolean(ui.editingEmployeeId));
                toggleClass("employeeModal", "hidden", true);
                showToast(ui.editingEmployeeId ? "Updated employee profile." : "Added employee profile.");
                await refreshAndRender();
            } catch (err) { setText("employeeModalFeedback", err.message); }
        });
        onEvent("addAdminForm", "submit", async (e) => {
            e.preventDefault();
            try {
                const rec = await SVC.registerLocalAccount({
                    username: $("newAdminUser").value,
                    displayName: $("newAdminUser").value,
                    role: $("newAdminRole").value,
                    password: $("newAdminPass").value
                });
                setValue("newAdminUser", "");
                setValue("newAdminPass", "");
                setText("addAdminFeedback", `Created local ${rec.role} account '${rec.username}'.`);
                showToast(`Created local ${rec.role} account '${rec.username}'.`);
                await refreshAndRender();
            } catch (err) { setText("addAdminFeedback", err.message); }
        });

        // Delegated Table Row & Modal Close Actions
        document.body.addEventListener("click", async (e) => {
            const closeBtn = e.target.closest("[data-close-modal]");
            if (closeBtn) {
                toggleClass(closeBtn.dataset.closeModal, "hidden", true);
                return;
            }

            const devBtn = e.target.closest("[data-dev-action]");
            if (devBtn) {
                const act = devBtn.dataset.devAction;
                const id = devBtn.dataset.id;
                const found = (ui.snapshot && ui.snapshot.devices || []).find((x) => x.deviceId === id);
                try {
                    if (act === "edit" && found) openDeviceModal(found);
                    else if (act === "history" && found) openDeviceHistoryModal(found);
                    else if (act === "trust") { await SVC.updateDeviceState(id, "Trusted", "Approved"); showToast(`Marked ${id} Trusted.`); await refreshAndRender(); }
                    else if (act === "suspicious") { await SVC.updateDeviceState(id, "Suspicious", "Pending"); showToast(`Marked ${id} Suspicious.`); await refreshAndRender(); }
                    else if (act === "block") { await SVC.updateDeviceState(id, "Blocked", "Rejected"); showToast(`Marked ${id} Blocked.`); await refreshAndRender(); }
                    else if (act === "delete") {
                        if (!window.confirm(`Delete device '${id}' from local IndexedDB?`)) return;
                        await SVC.deleteDevice(id);
                        showToast(`Deleted device '${id}'.`);
                        await refreshAndRender();
                    }
                } catch (err) { showToast(err.message); }
                return;
            }

            const hsBtn = e.target.closest("[data-hs-action]");
            if (hsBtn) {
                const act = hsBtn.dataset.hsAction;
                const id = hsBtn.dataset.id;
                try {
                    if (act === "delete") {
                        if (!window.confirm(`Delete hotspot inventory record '${id}'?`)) return;
                        await SVC.deleteHotspotClient(id);
                        showToast("Deleted hotspot client record.");
                    } else if (act === "promote") {
                        await SVC.promoteHotspotToDevice(id);
                        showToast("Registered hotspot client into Wi-Fi Devices.");
                    } else {
                        await SVC.reviewHotspotClient(id, act);
                        showToast(`Hotspot client updated (${act}).`);
                    }
                    await refreshAndRender();
                } catch (err) { showToast(err.message); }
                return;
            }

            const alertBtn = e.target.closest("[data-alert-action]");
            if (alertBtn) {
                const act = alertBtn.dataset.alertAction;
                const id = alertBtn.dataset.id;
                try {
                    if (act === "ack") { await SVC.acknowledgeAlert(id); showToast(`Acknowledged Alert #${id}.`); }
                    else if (act === "resolve") { await SVC.resolveAlert(id); showToast(`Resolved Alert #${id}.`); }
                    await refreshAndRender();
                } catch (err) { showToast(err.message); }
                return;
            }

            const empBtn = e.target.closest("[data-emp-action]");
            if (empBtn) {
                const act = empBtn.dataset.empAction;
                const id = empBtn.dataset.id;
                const found = (ui.snapshot && ui.snapshot.employees || []).find((x) => x.employeeId === id);
                try {
                    if (act === "edit" && found) openEmployeeModal(found);
                    else if (act === "delete") {
                        if (!window.confirm(`Delete employee '${id}'?`)) return;
                        await SVC.deleteEmployee(id);
                        showToast(`Deleted employee '${id}'.`);
                        await refreshAndRender();
                    }
                } catch (err) { showToast(err.message); }
                return;
            }

            const hwAuthBtn = e.target.closest("[data-hw-auth-ip]");
            if (hwAuthBtn) {
                try {
                    const res = await SVC.authorizeHardwareHost(
                        hwAuthBtn.dataset.hwAuthIp,
                        hwAuthBtn.dataset.hwAuthMac,
                        hwAuthBtn.dataset.hwAuthHost
                    );
                    showToast(`Authorized ${res.deviceName} (${res.ipAddress}). ESP32 -> ${res.globalSafe ? "GREEN LED (SAFE)" : "ALERT (other open alerts remain)"}`);
                    await refreshAndRender();
                } catch (err) { showToast(err.message); }
                return;
            }

            const hwResBtn = e.target.closest("[data-hw-resolve]");
            if (hwResBtn) {
                try {
                    const res = await SVC.resolveHardwareAlert(hwResBtn.dataset.hwResolve);
                    showToast(`Resolved Alert #${res.alertId}. ESP32 -> ${res.globalSafe ? "GREEN LED (SAFE, Buzzer OFF)" : "ALERT (other open alerts remain)"}`);
                    await refreshAndRender();
                } catch (err) { showToast(err.message); }
                return;
            }

            const accBtn = e.target.closest("[data-acc-action]");
            if (accBtn) {
                const act = accBtn.dataset.accAction;
                const id = accBtn.dataset.id;
                try {
                    if (act === "toggle") { await SVC.toggleAccountStatus(id); showToast(`Toggled status for '${id}'.`); }
                    else if (act === "delete") {
                        if (!window.confirm(`Delete local account '${id}'?`)) return;
                        await SVC.deleteLocalAccount(id);
                        showToast(`Deleted local account '${id}'.`);
                    }
                    await refreshAndRender();
                } catch (err) { showToast(err.message); }
            }
        });

        // Browser real online/offline listeners
        window.addEventListener("online", async () => {
            await SVC.recordNetworkEvent("BROWSER_ONLINE", "Browser connectivity restored (navigator.onLine=true)");
            await refreshAndRender();
        });
        window.addEventListener("offline", async () => {
            await SVC.recordNetworkEvent("BROWSER_OFFLINE", "Browser went offline (navigator.onLine=false) — local IndexedDB remains fully operational");
            await refreshAndRender();
        });
        window.addEventListener("hashchange", () => {
            const h = window.location.hash.replace(/^#/, "");
            if (PAGE_META[h]) switchPage(h);
        });
    }

    // =========================================================================
    // INIT (Instant Load — Zero Backend Wait)
    // =========================================================================
    async function init() {
        bindEvents();
        const initialHash = window.location.hash.replace(/^#/, "");
        if (PAGE_META[initialHash]) switchPage(initialHash);
        try {
            await SVC.initialize();
        } catch (err) {
            showToast(`Local storage initialization issue: ${err.message}`);
        }
        await refreshAndRender();

        // Poll live physical ESP32 + 30s hotspot scan + hardware alerts every 5s ONLY when user connected the hardware bridge
        setInterval(async () => {
            if (SVC.runtime.hwBridge.connected && SVC.getSession()) {
                try {
                    await SVC.syncHardwareBridge();
                    renderAll();
                } catch (_) {}
            }
        }, 5000);

        // Check session expiration every 30s
        setInterval(() => {
            if (ui.snapshot && ui.snapshot.session && !SVC.getSession()) {
                showToast("Local demonstration session expired. Please sign in again.");
                refreshAndRender();
            } else if (ui.snapshot && ui.snapshot.session) {
                renderChrome(ui.snapshot);
            }
        }, 30000);
    }

    document.addEventListener("DOMContentLoaded", init);
})();
