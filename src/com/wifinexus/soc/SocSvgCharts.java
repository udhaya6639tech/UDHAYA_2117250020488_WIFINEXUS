package com.wifinexus.soc;

import java.util.List;

/**
 * Pure Java server-side SVG chart generator (ZERO JavaScript).
 * Produces crisp, scalable vector charts embedded directly in server-rendered HTML.
 */
public final class SocSvgCharts {

    private SocSvgCharts() {
    }

    /**
     * Renders a radial Security Posture Score gauge (0-100) as pure inline SVG.
     */
    public static String renderPostureGauge(int score, String grade) {
        int clamped = Math.max(0, Math.min(100, score));
        double radius = 64.0;
        double circumference = 2.0 * Math.PI * radius;
        double filled = circumference * (clamped / 100.0);
        double remaining = circumference - filled;

        String color = clamped >= 85 ? "#22c55e"
                : (clamped >= 65 ? "#00d4e8"
                : (clamped >= 45 ? "#f59e0b" : "#ef4444"));

        return String.format(java.util.Locale.US,
                """
                <svg viewBox="0 0 180 180" width="176" height="176" role="img" aria-label="Security Posture Score %d of 100">
                  <circle cx="90" cy="90" r="64" fill="none" stroke="#1b2d4b" stroke-width="14"/>
                  <circle cx="90" cy="90" r="64" fill="none" stroke="%s" stroke-width="14"
                          stroke-linecap="round"
                          stroke-dasharray="%.2f %.2f"
                          transform="rotate(-90 90 90)"/>
                  <text x="90" y="88" text-anchor="middle" fill="#ffffff" font-size="34" font-weight="800" font-family="sans-serif">%d</text>
                  <text x="90" y="109" text-anchor="middle" fill="%s" font-size="11" font-weight="700" font-family="sans-serif">%s</text>
                  <text x="90" y="126" text-anchor="middle" fill="#8fa5c7" font-size="10" font-family="sans-serif">POSTURE / 100</text>
                </svg>
                """,
                clamped, color, filled, remaining, clamped, color, SocHtmlLayout.esc(grade)
        );
    }

    /**
     * Renders a 7-day real security alerts bar chart as pure inline SVG.
     */
    public static String renderDailyAlertsBarChart(List<SocOverviewService.DailyPoint> points) {
        if (points == null || points.isEmpty()) {
            return "<p class=\"muted\">No historical alert data available.</p>";
        }
        int max = 1;
        for (SocOverviewService.DailyPoint p : points) {
            if (p.count > max) {
                max = p.count;
            }
        }
        int width = 520;
        int height = 185;
        int plotTop = 22;
        int plotBottom = 148;
        int plotHeight = plotBottom - plotTop;
        int colSpace = (width - 40) / points.size();
        int barWidth = Math.max(22, colSpace - 24);

        StringBuilder sb = new StringBuilder();
        sb.append("<svg viewBox=\"0 0 ").append(width).append(" ").append(height)
          .append("\" width=\"100%\" height=\"185\" role=\"img\" aria-label=\"7-Day Security Alerts Chart\">");

        // Horizontal gridlines
        for (int g = 0; g <= 3; g++) {
            int y = plotTop + (plotHeight * g / 3);
            sb.append("<line x1=\"20\" y1=\"").append(y).append("\" x2=\"").append(width - 20)
              .append("\" y2=\"").append(y).append("\" stroke=\"#1a2d4c\" stroke-width=\"1\"/>");
        }

        for (int i = 0; i < points.size(); i++) {
            SocOverviewService.DailyPoint p = points.get(i);
            int x = 24 + i * colSpace + (colSpace - barWidth) / 2;
            int barH = p.count == 0 ? 3 : Math.max(6, (int) Math.round((p.count * 1.0 / max) * plotHeight));
            int y = plotBottom - barH;
            String fill = p.count == 0 ? "#243a5e" : (p.count >= 5 ? "#ef4444" : "#00d4e8");

            sb.append("<rect x=\"").append(x).append("\" y=\"").append(y)
              .append("\" width=\"").append(barWidth).append("\" height=\"").append(barH)
              .append("\" rx=\"5\" fill=\"").append(fill).append("\"/>");

            sb.append("<text x=\"").append(x + barWidth / 2).append("\" y=\"").append(y - 6)
              .append("\" text-anchor=\"middle\" fill=\"#e2ecf9\" font-size=\"11\" font-weight=\"700\" font-family=\"sans-serif\">")
              .append(p.count).append("</text>");

            sb.append("<text x=\"").append(x + barWidth / 2).append("\" y=\"").append(plotBottom + 18)
              .append("\" text-anchor=\"middle\" fill=\"#8fa5c7\" font-size=\"10\" font-family=\"sans-serif\">")
              .append(SocHtmlLayout.esc(p.label)).append("</text>");
        }
        sb.append("</svg>");
        return sb.toString();
    }

    /**
     * Renders a horizontal stacked/comparison bar chart for device authorization & online status.
     */
    public static String renderHorizontalBreakdown(String[][] rows) {
        int max = 1;
        for (String[] row : rows) {
            int val = Integer.parseInt(row[1]);
            if (val > max) {
                max = val;
            }
        }
        int width = 460;
        int rowH = 34;
        int height = rows.length * rowH + 14;
        int barMaxW = 240;

        StringBuilder sb = new StringBuilder();
        sb.append("<svg viewBox=\"0 0 ").append(width).append(" ").append(height)
          .append("\" width=\"100%\" height=\"").append(height).append("\" role=\"img\" aria-label=\"Security Breakdown Chart\">");

        for (int i = 0; i < rows.length; i++) {
            String label = rows[i][0];
            int val = Integer.parseInt(rows[i][1]);
            String color = rows[i][2];
            int y = 10 + i * rowH;
            int barW = val == 0 ? 4 : Math.max(8, (int) Math.round((val * 1.0 / max) * barMaxW));

            sb.append("<text x=\"6\" y=\"").append(y + 15)
              .append("\" fill=\"#cbd9f0\" font-size=\"12\" font-weight=\"600\" font-family=\"sans-serif\">")
              .append(SocHtmlLayout.esc(label)).append("</text>");

            sb.append("<rect x=\"158\" y=\"").append(y + 3).append("\" width=\"").append(barMaxW)
              .append("\" height=\"16\" rx=\"6\" fill=\"#0b1425\" stroke=\"#1e3354\"/>");

            sb.append("<rect x=\"158\" y=\"").append(y + 3).append("\" width=\"").append(barW)
              .append("\" height=\"16\" rx=\"6\" fill=\"").append(color).append("\"/>");

            sb.append("<text x=\"").append(158 + barMaxW + 12).append("\" y=\"").append(y + 15)
              .append("\" fill=\"#ffffff\" font-size=\"12\" font-weight=\"800\" font-family=\"sans-serif\">")
              .append(val).append("</text>");
        }
        sb.append("</svg>");
        return sb.toString();
    }
}
