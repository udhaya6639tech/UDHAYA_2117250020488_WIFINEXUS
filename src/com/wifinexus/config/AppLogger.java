package com.wifinexus.config;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Thread-safe application logger with an in-memory ring buffer so the
 * Dashboard Application Logs tab displays real-time system events.
 */
public final class AppLogger {

    public static final class LogEntry {
        public final String timestamp;
        public final String level;
        public final String component;
        public final String message;

        public LogEntry(String timestamp, String level, String component, String message) {
            this.timestamp = timestamp;
            this.level = level;
            this.component = component;
            this.message = message;
        }

        public String formatted() {
            return "[" + timestamp + "] [" + level + "] [" + component + "] " + message;
        }
    }

    private static final int MAX_ENTRIES = 1000;
    private static final DateTimeFormatter FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static final List<LogEntry> entries = new ArrayList<>();
    private static final CopyOnWriteArrayList<Consumer<LogEntry>> listeners =
            new CopyOnWriteArrayList<>();

    private AppLogger() {
    }

    public static void info(String component, String message) {
        log("INFO", component, message, false);
    }

    public static void warn(String component, String message) {
        log("WARN", component, message, false);
    }

    public static void error(String component, String message) {
        log("ERROR", component, message, true);
    }

    public static void error(String component, String message, Throwable t) {
        String detail = (t != null && t.getMessage() != null)
                ? message + " (" + t.getClass().getSimpleName() + ": " + sanitize(t.getMessage()) + ")"
                : message;
        log("ERROR", component, detail, true);
    }

    public static void security(String component, String message) {
        log("SECURITY", component, message, false);
    }

    private static void log(String level, String component, String message, boolean isErr) {
        String safeMessage = sanitize(message);
        LogEntry entry = new LogEntry(
                LocalDateTime.now().format(FORMATTER),
                level,
                component == null ? "SYSTEM" : component,
                safeMessage
        );

        synchronized (entries) {
            if (entries.size() >= MAX_ENTRIES) {
                entries.remove(0);
            }
            entries.add(entry);
        }

        if (isErr) {
            System.err.println(entry.formatted());
        } else {
            System.out.println(entry.formatted());
        }

        for (Consumer<LogEntry> listener : listeners) {
            try {
                listener.accept(entry);
            } catch (Exception ignored) {
                // Listener failures must never disrupt logging
            }
        }
    }

    private static String sanitize(String message) {
        if (message == null) {
            return "";
        }
        String sanitized = message.replaceAll("(?i)(password|secret\\s*[=:]\\s*)[^&\\s;,\"]+", "$1****");
        String[] secrets = {
                AppConfig.getDbPassword(),
                AppConfig.getRouterPassword(),
                AppConfig.getRadiusDbPassword(),
                AppConfig.getRadiusCoaSecret(),
                AppConfig.getAndroidToken(),
                AppConfig.getWebApiToken(),
                AppConfig.getBridgeToken(),
                AppConfig.getBootstrapAdminPassword()
        };
        for (String secret : secrets) {
            if (secret != null && !secret.isEmpty() && sanitized.contains(secret)) {
                sanitized = sanitized.replace(secret, "****");
            }
        }
        return sanitized;
    }

    public static List<LogEntry> getEntries() {
        synchronized (entries) {
            return new ArrayList<>(entries);
        }
    }

    public static void clear() {
        synchronized (entries) {
            entries.clear();
        }
    }

    public static void addListener(Consumer<LogEntry> listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public static void removeListener(Consumer<LogEntry> listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }
}
