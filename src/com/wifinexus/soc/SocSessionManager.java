package com.wifinexus.soc;

import com.sun.net.httpserver.HttpExchange;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.AdminManager;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pure Java server-side cookie session, CSRF token, and login lockout manager
 * for the JavaScript-free WIFINEXUS Enterprise SOC web interface.
 */
public final class SocSessionManager {

    public static final String COOKIE_NAME = "WIFINEXUS_SOC_SID";
    private static final long SESSION_TTL_SECONDS = 8 * 3600L;
    private static final int MAX_FAILED_LOGINS = 8;
    private static final long LOCKOUT_MS = 5 * 60 * 1000L;

    public static final class Session {
        public final String sessionId;
        public final String username;
        public final String role;
        public final String csrfToken;
        public final Instant createdAt;
        public volatile Instant expiresAt;

        Session(String sessionId, String username, String role, String csrfToken, Instant expiresAt) {
            this.sessionId = sessionId;
            this.username = username;
            this.role = role;
            this.csrfToken = csrfToken;
            this.createdAt = Instant.now();
            this.expiresAt = expiresAt;
        }
    }

    private static final class RateState {
        int failures;
        long windowStartMs;
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ConcurrentHashMap<String, Session> SESSIONS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, RateState> LOGIN_RATES = new ConcurrentHashMap<>();

    private SocSessionManager() {
    }

    public static Session getSession(HttpExchange ex) {
        purgeExpired();
        String sid = readCookie(ex, COOKIE_NAME);
        if (sid == null || sid.isBlank()) {
            return null;
        }
        Session s = SESSIONS.get(sid);
        if (s == null || s.expiresAt.isBefore(Instant.now())) {
            if (s != null) {
                SESSIONS.remove(sid);
            }
            return null;
        }
        s.expiresAt = Instant.now().plusSeconds(SESSION_TTL_SECONDS);
        return s;
    }

    public static boolean isLockedOut(String clientIp) {
        RateState state = LOGIN_RATES.get(clientIp);
        if (state == null) {
            return false;
        }
        synchronized (state) {
            long now = System.currentTimeMillis();
            if (now - state.windowStartMs > LOCKOUT_MS) {
                state.failures = 0;
                state.windowStartMs = now;
                return false;
            }
            return state.failures >= MAX_FAILED_LOGINS;
        }
    }

    public static Session authenticate(String username, String password, String clientIp) {
        if (isLockedOut(clientIp)) {
            return null;
        }
        if (username == null || username.isBlank() || password == null || password.isEmpty()) {
            return null;
        }
        boolean ok = AdminManager.loginAdmin(username.trim(), password);
        if (!ok) {
            recordFailure(clientIp);
            return null;
        }
        LOGIN_RATES.remove(clientIp);
        String sid = randomToken(32);
        String csrf = randomToken(24);
        Session session = new Session(
                sid,
                username.trim(),
                "SUPER_ADMIN",
                csrf,
                Instant.now().plusSeconds(SESSION_TTL_SECONDS)
        );
        SESSIONS.put(sid, session);
        AppLogger.security("SOC-AUTH", "Enterprise SOC login succeeded for '" + session.username + "' from " + clientIp);
        return session;
    }

    public static void destroySession(HttpExchange ex) {
        String sid = readCookie(ex, COOKIE_NAME);
        if (sid != null) {
            Session removed = SESSIONS.remove(sid);
            if (removed != null) {
                AppLogger.security("SOC-AUTH", "Enterprise SOC logout for '" + removed.username + "'");
            }
        }
    }

    public static boolean verifyCsrf(Session session, String submittedToken) {
        if (session == null || submittedToken == null || submittedToken.isBlank()) {
            return false;
        }
        return MessageDigest.isEqual(
                session.csrfToken.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                submittedToken.trim().getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
    }

    public static int getActiveSessionCount() {
        purgeExpired();
        return SESSIONS.size();
    }

    public static String buildSetCookieHeader(String sessionId) {
        return COOKIE_NAME + "=" + sessionId + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" + SESSION_TTL_SECONDS;
    }

    public static String buildClearCookieHeader() {
        return COOKIE_NAME + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0";
    }

    private static void recordFailure(String clientIp) {
        RateState state = LOGIN_RATES.computeIfAbsent(clientIp, k -> {
            RateState r = new RateState();
            r.windowStartMs = System.currentTimeMillis();
            return r;
        });
        synchronized (state) {
            long now = System.currentTimeMillis();
            if (now - state.windowStartMs > LOCKOUT_MS) {
                state.failures = 1;
                state.windowStartMs = now;
            } else {
                state.failures++;
            }
        }
    }

    private static void purgeExpired() {
        Instant now = Instant.now();
        SESSIONS.entrySet().removeIf(e -> e.getValue().expiresAt.isBefore(now));
    }

    private static String readCookie(HttpExchange ex, String name) {
        List<String> headers = ex.getRequestHeaders().get("Cookie");
        if (headers == null) {
            return null;
        }
        for (String header : headers) {
            for (String part : header.split(";")) {
                String trimmed = part.trim();
                int eq = trimmed.indexOf('=');
                if (eq > 0 && trimmed.substring(0, eq).trim().equals(name)) {
                    return trimmed.substring(eq + 1).trim();
                }
            }
        }
        return null;
    }

    private static String randomToken(int bytesLen) {
        byte[] b = new byte[bytesLen];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
}
