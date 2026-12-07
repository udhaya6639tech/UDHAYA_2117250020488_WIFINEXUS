package com.wifinexus.soc;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Pure Java HTML5 Server-Side Rendering (SSR) layout composer for WIFINEXUS Enterprise SOC.
 *
 * Security & Language Guarantees:
 *  - ZERO JavaScript (<script>, inline event handlers, external .js files).
 *  - Strict HTML entity escaping on all dynamic strings.
 *  - Server-controlled live auto-refresh via standard HTML <meta http-equiv="refresh">.
 *  - Pure CSS responsive mobile navigation via checkbox label toggle.
 */
public final class SocHtmlLayout {

    private static final DateTimeFormatter CLOCK_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static final String[][] NAV_GROUPS = {
            {"OPERATIONS",
                    "overview|/soc/overview|Security Overview",
                    "network|/soc/network|Live Network Monitoring",
                    "alerts|/soc/alerts|Alert Center",
                    "incidents|/soc/incidents|Incident Management"},
            {"IDENTITY & ASSETS",
                    "devices|/soc/devices|Device Management",
                    "employees|/soc/employees|Employee Management",
                    "policies|/soc/policies|Security Policies"},
            {"INTELLIGENCE & ANALYTICS",
                    "ai|/soc/ai|AI Security Intelligence",
                    "threats|/soc/threats|Threat Detection",
                    "analytics|/soc/analytics|Network Analytics"},
            {"GOVERNANCE & SYSTEM",
                    "reports|/soc/reports|Reports & Auditing",
                    "admin|/soc/admin|Administrator Control Center",
                    "health|/soc/health|System Health",
                    "settings|/soc/settings|Application Settings"}
    };

    private SocHtmlLayout() {
    }

    public static String esc(Object input) {
        if (input == null) {
            return "";
        }
        String s = String.valueOf(input);
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    public static String renderPage(
            String activeKey,
            String pageTitle,
            String pageSubtitle,
            SocSessionManager.Session session,
            SocOverviewService.OverviewSnapshot chrome,
            int refreshSeconds,
            String flashType,
            String flashMessage,
            String bodyHtml) {

        StringBuilder sb = new StringBuilder(8192);
        sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")
          .append("<meta charset=\"UTF-8\">\n")
          .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");

        if (refreshSeconds > 0) {
            sb.append("<meta http-equiv=\"refresh\" content=\"").append(refreshSeconds).append("\">\n");
        }

        sb.append("<title>").append(esc(pageTitle)).append(" | WIFINEXUS Enterprise SOC</title>\n")
          .append("<link rel=\"icon\" type=\"image/png\" href=\"/soc/assets/wifinexus.png\">\n")
          .append("<link rel=\"stylesheet\" href=\"/soc/assets/soc.css\">\n")
          .append("</head>\n<body>\n")
          .append("<div class=\"soc-shell\">\n")
          .append("<input type=\"checkbox\" id=\"nav-toggle\" class=\"nav-toggle-input\" aria-hidden=\"true\">\n");

        // Sidebar
        sb.append("<aside class=\"sidebar\" aria-label=\"SOC Navigation\">\n")
          .append("<div class=\"brand-bar\">\n")
          .append("<img src=\"/soc/assets/wifinexus.png\" alt=\"WIFINEXUS Logo\" class=\"brand-logo\">\n")
          .append("<div><div class=\"brand-name\">WIFINEXUS</div><div class=\"brand-tag\">ENTERPRISE WI-FI SOC</div></div>\n")
          .append("</div>\n<nav class=\"nav-scroll\">\n");

        for (String[] group : NAV_GROUPS) {
            sb.append("<div class=\"nav-group-label\">").append(esc(group[0])).append("</div>\n");
            for (int i = 1; i < group.length; i++) {
                String[] parts = group[i].split("\\|");
                String key = parts[0];
                String href = parts[1];
                String label = parts[2];
                String activeCls = key.equals(activeKey) ? " active" : "";
                String suffix = (refreshSeconds != 30) ? ("?refresh=" + refreshSeconds) : "";
                sb.append("<a class=\"nav-link").append(activeCls).append("\" href=\"").append(href).append(suffix).append("\">")
                  .append("<span class=\"nav-dot\"></span><span>").append(esc(label)).append("</span>");
                if ("alerts".equals(key) && chrome != null) {
                    String bCls = chrome.openAlerts > 0 ? " danger" : " safe";
                    sb.append("<span class=\"nav-badge").append(bCls).append("\">").append(chrome.openAlerts).append("</span>");
                }
                sb.append("</a>\n");
            }
        }

        sb.append("</nav>\n<div class=\"sidebar-footer\">\n")
          .append("<div class=\"user-box\"><strong>").append(esc(session.username)).append("</strong>")
          .append("<div class=\"user-role\">").append(esc(session.role)).append("</div></div>\n")
          .append("<form method=\"POST\" action=\"/soc/logout\">")
          .append("<input type=\"hidden\" name=\"csrf\" value=\"").append(esc(session.csrfToken)).append("\">")
          .append("<button type=\"submit\" class=\"btn btn-secondary btn-sm btn-full\">Sign Out</button>")
          .append("</form>\n")
          .append("<div class=\"muted\" style=\"font-size:0.7rem;text-align:center;\">Pure Java 21 SSR &middot; Zero JS</div>\n")
          .append("</div>\n</aside>\n");

        // Main Area + Topbar
        sb.append("<div class=\"main-area\">\n<header class=\"topbar\">\n<div class=\"topbar-left\">\n")
          .append("<label for=\"nav-toggle\" class=\"mobile-menu-btn\" aria-label=\"Toggle Menu\">&#9776;</label>\n")
          .append("<div><h1 class=\"page-title\">").append(esc(pageTitle)).append("</h1>")
          .append("<p class=\"page-subtitle\">").append(esc(pageSubtitle)).append("</p></div>\n")
          .append("</div>\n<div class=\"topbar-right\">\n");

        if (chrome != null) {
            sb.append(chrome.globalSafe
                    ? "<span class=\"pill pill-safe\">&#9679; NETWORK SAFE</span>"
                    : "<span class=\"pill pill-alert\">&#9679; SECURITY ALERT (" + chrome.openAlerts + " open)</span>");
            sb.append(chrome.esp32Connected
                    ? "<span class=\"pill pill-safe\">ESP32: ONLINE (" + esc(chrome.esp32Ip) + ")</span>"
                    : "<span class=\"pill pill-warn\">ESP32: DISCONNECTED</span>");
            sb.append(chrome.dbConnected
                    ? "<span class=\"pill pill-cyan\">MYSQL: OK (" + chrome.dbLatencyMs + " ms)</span>"
                    : "<span class=\"pill pill-alert\">MYSQL: OFFLINE</span>");
        }

        // Java-controlled auto-refresh selector (pure HTML links, zero JavaScript)
        String basePath = pathForKey(activeKey);
        sb.append("<span class=\"pill pill-muted\">Updated ").append(LocalDateTime.now().format(CLOCK_FMT)).append("</span>")
          .append("<a class=\"btn btn-secondary btn-sm\" href=\"").append(basePath)
          .append(refreshSeconds > 0 ? "?refresh=0" : "?refresh=30").append("\">")
          .append(refreshSeconds > 0 ? "Auto-Refresh: " + refreshSeconds + "s (Pause)" : "Auto-Refresh: Paused (Resume)")
          .append("</a>")
          .append("<a class=\"btn btn-primary btn-sm\" href=\"").append(basePath)
          .append(refreshSeconds != 30 ? "?refresh=" + refreshSeconds : "").append("\">Refresh Now</a>\n")
          .append("</div>\n</header>\n");

        sb.append("<main class=\"page-body\">\n");
        if (flashMessage != null && !flashMessage.isBlank()) {
            String fCls = (flashType != null && !flashType.isBlank()) ? (" " + esc(flashType)) : "";
            sb.append("<div class=\"flash-banner").append(fCls).append("\">").append(esc(flashMessage)).append("</div>\n");
        }
        sb.append(bodyHtml);
        sb.append("\n</main>\n</div>\n</div>\n</body>\n</html>\n");
        return sb.toString();
    }

    public static String renderLoginPage(String errorMessage, boolean dbConnected, boolean esp32Connected) {
        StringBuilder sb = new StringBuilder(2048);
        sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")
          .append("<meta charset=\"UTF-8\">\n")
          .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
          .append("<title>Administrator Sign-In | WIFINEXUS Enterprise SOC</title>\n")
          .append("<link rel=\"icon\" type=\"image/png\" href=\"/soc/assets/wifinexus.png\">\n")
          .append("<link rel=\"stylesheet\" href=\"/soc/assets/soc.css\">\n")
          .append("</head>\n<body>\n<div class=\"auth-page\">\n<div class=\"auth-card\">\n")
          .append("<div class=\"auth-brand\">\n")
          .append("<img src=\"/soc/assets/wifinexus.png\" alt=\"WIFINEXUS Logo\" class=\"brand-logo\">\n")
          .append("<div><div class=\"brand-name\">WIFINEXUS</div><div class=\"brand-tag\">ENTERPRISE CORPORATE WI-FI SOC</div></div>\n")
          .append("</div>\n")
          .append("<div class=\"btn-row\">")
          .append(dbConnected
                  ? "<span class=\"badge badge-green\">MYSQL 8.4: CONNECTED</span>"
                  : "<span class=\"badge badge-red\">MYSQL: DISCONNECTED</span>")
          .append(esp32Connected
                  ? "<span class=\"badge badge-green\">ESP32 IOT: CONNECTED</span>"
                  : "<span class=\"badge badge-amber\">ESP32 IOT: DISCONNECTED</span>")
          .append("<span class=\"badge badge-cyan\">PURE JAVA 21 SSR</span>")
          .append("</div>\n");

        if (errorMessage != null && !errorMessage.isBlank()) {
            sb.append("<div class=\"flash-banner error\">").append(esc(errorMessage)).append("</div>\n");
        }

        sb.append("<form method=\"POST\" action=\"/soc/login\" class=\"form-stack\">\n")
          .append("<div class=\"field\"><label for=\"username\">Administrator Username</label>")
          .append("<input id=\"username\" name=\"username\" type=\"text\" class=\"input\" required autocomplete=\"username\" placeholder=\"Enter MySQL administrator username\"></div>\n")
          .append("<div class=\"field\"><label for=\"password\">Password</label>")
          .append("<input id=\"password\" name=\"password\" type=\"password\" class=\"input\" required autocomplete=\"current-password\" placeholder=\"Enter administrator password\"></div>\n")
          .append("<button type=\"submit\" class=\"btn btn-primary btn-full\">Sign In to Enterprise SOC</button>\n")
          .append("</form>\n")
          .append("<p class=\"muted\" style=\"font-size:0.76rem;\">PBKDF2-SHA256 authentication backed directly by local MySQL <code>admins</code> table. Zero JavaScript enforced via <code>Content-Security-Policy: script-src 'none'</code>.</p>\n")
          .append("</div>\n</div>\n</body>\n</html>\n");
        return sb.toString();
    }

    private static String pathForKey(String key) {
        for (String[] group : NAV_GROUPS) {
            for (int i = 1; i < group.length; i++) {
                String[] parts = group[i].split("\\|");
                if (parts[0].equals(key)) {
                    return parts[1];
                }
            }
        }
        return "/soc/overview";
    }
}
