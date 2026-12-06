package com.wifinexus.hotspotcontroller;

import android.Manifest;
import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.List;

/**
 * Clean, dark-cybersecurity native Android interface for WIFINEXUS Hotspot Controller.
 * Runs directly on Samsung Galaxy A16 5G using documented Android APIs only.
 */
public class MainActivity extends Activity {

    private static final int BG_DARK = Color.parseColor("#0B101C");
    private static final int CARD_BG = Color.parseColor("#182236");
    private static final int CYAN = Color.parseColor("#00D4E8");
    private static final int GREEN = Color.parseColor("#2ED582");
    private static final int AMBER = Color.parseColor("#FFC14A");
    private static final int RED = Color.parseColor("#FF5263");
    private static final int TEXT_MAIN = Color.parseColor("#ECF3FC");
    private static final int TEXT_MUTED = Color.parseColor("#94A6C0");

    private CompanionStateStore store;

    private TextView hotspotStatusView;
    private TextView hotspotDetailsView;
    private TextView pairingStatusView;
    private TextView tokenValueView;
    private TextView capabilityTitleView;
    private TextView capabilityBodyView;
    private TextView lastResultView;
    private TextView logsView;
    private Button serviceToggleBtn;
    private LinearLayout devicesContainer;

    private final BroadcastReceiver stateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            refreshUi();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = CompanionStateStore.get(this);

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 101);
        }

        buildLayout();
        startCompanionService();
        refreshUi();
    }

    @Override
    protected void onResume() {
        super.onResume();
        IntentFilter filter = new IntentFilter(HotspotControllerService.ACTION_STATE_UPDATED);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(stateReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(stateReceiver, filter);
        }
        refreshUi();
    }

    @Override
    protected void onPause() {
        super.onPause();
        try {
            unregisterReceiver(stateReceiver);
        } catch (IllegalArgumentException ignored) {
        }
    }

    private void buildLayout() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG_DARK);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(22), dp(16), dp(28));
        scroll.addView(root);

        // Header
        TextView title = new TextView(this);
        title.setText("WIFINEXUS");
        title.setTextColor(CYAN);
        title.setTextSize(24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Hotspot Controller Companion (Samsung Galaxy A16 5G)");
        subtitle.setTextColor(TEXT_MUTED);
        subtitle.setTextSize(12);
        root.addView(subtitle);
        addSpacer(root, 14);

        // 1. Hotspot Status Card
        LinearLayout hotspotCard = createCard(CYAN);
        hotspotCard.addView(createCardTitle("MOBILE HOTSPOT STATUS"));
        hotspotStatusView = createBodyText("Checking hotspot...", 16, true, GREEN);
        hotspotDetailsView = createBodyText("", 12, false, TEXT_MUTED);
        hotspotCard.addView(hotspotStatusView);
        hotspotCard.addView(hotspotDetailsView);

        LinearLayout hotspotBtnRow = createRow();
        Button refreshBtn = createButton("REFRESH STATUS", "#263654", TEXT_MAIN);
        refreshBtn.setOnClickListener(v -> refreshUi());
        Button openHotspotBtn = createButton("OPEN HOTSPOT SETTINGS", "#008EA8", Color.WHITE);
        openHotspotBtn.setOnClickListener(v -> openNativeHotspotSettings());
        hotspotBtnRow.addView(refreshBtn);
        addHSpacer(hotspotBtnRow, 8);
        hotspotBtnRow.addView(openHotspotBtn);
        addSpacer(hotspotCard, 8);
        hotspotCard.addView(hotspotBtnRow);
        root.addView(hotspotCard);
        addSpacer(root, 12);

        // 2. Desktop Pairing & Service Card
        LinearLayout pairingCard = createCard(GREEN);
        pairingCard.addView(createCardTitle("WIFINEXUS DESKTOP PAIRING"));
        pairingStatusView = createBodyText("", 13, false, TEXT_MAIN);
        pairingCard.addView(pairingStatusView);

        TextView tokenLbl = createBodyText("PAIRING TOKEN (Enter in Desktop 'PAIR ANDROID PHONE'):", 11, true, TEXT_MUTED);
        addSpacer(pairingCard, 6);
        pairingCard.addView(tokenLbl);

        tokenValueView = createBodyText("", 18, true, CYAN);
        tokenValueView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        pairingCard.addView(tokenValueView);

        LinearLayout pairBtnRow = createRow();
        Button copyTokenBtn = createButton("COPY TOKEN", "#008EA8", Color.WHITE);
        copyTokenBtn.setOnClickListener(v -> copyTokenToClipboard());
        Button regenTokenBtn = createButton("NEW TOKEN", "#4A3A1A", AMBER);
        regenTokenBtn.setOnClickListener(v -> {
            store.regenerateToken();
            refreshUi();
            Toast.makeText(this, "New pairing token generated", Toast.LENGTH_SHORT).show();
        });
        serviceToggleBtn = createButton("STOP SERVICE", "#A52A38", Color.WHITE);
        serviceToggleBtn.setOnClickListener(v -> toggleService());

        pairBtnRow.addView(copyTokenBtn);
        addHSpacer(pairBtnRow, 6);
        pairBtnRow.addView(regenTokenBtn);
        addHSpacer(pairBtnRow, 6);
        pairBtnRow.addView(serviceToggleBtn);
        addSpacer(pairingCard, 8);
        pairingCard.addView(pairBtnRow);
        root.addView(pairingCard);
        addSpacer(root, 12);

        // 3. Honest Enforcement Capability Card
        LinearLayout capCard = createCard(AMBER);
        capCard.addView(createCardTitle("ENFORCEMENT CAPABILITY STATUS"));
        capabilityTitleView = createBodyText("", 14, true, AMBER);
        capabilityBodyView = createBodyText("", 12, false, TEXT_MAIN);
        capCard.addView(capabilityTitleView);
        addSpacer(capCard, 4);
        capCard.addView(capabilityBodyView);
        root.addView(capCard);
        addSpacer(root, 12);

        // 4. Tracked / Connected Hotspot Devices Card
        LinearLayout devCard = createCard(CYAN);
        devCard.addView(createCardTitle("HOTSPOT DEVICES (AUTHORIZED / UNAUTHORIZED)"));
        devicesContainer = new LinearLayout(this);
        devicesContainer.setOrientation(LinearLayout.VERTICAL);
        devCard.addView(devicesContainer);
        root.addView(devCard);
        addSpacer(root, 12);

        // 5. Last Operation Result & Command Log Card
        LinearLayout logCard = createCard(TEXT_MUTED);
        logCard.addView(createCardTitle("LAST OPERATION RESULT & COMMAND LOG"));
        lastResultView = createBodyText("", 13, true, TEXT_MAIN);
        logsView = createBodyText("", 11, false, TEXT_MUTED);
        logsView.setTypeface(Typeface.MONOSPACE);
        logCard.addView(lastResultView);
        addSpacer(logCard, 6);
        logCard.addView(logsView);
        root.addView(logCard);

        setContentView(scroll);
    }

    private void refreshUi() {
        HotspotStateInspector.HotspotInfo info = HotspotStateInspector.inspect(this);

        hotspotStatusView.setText(info.hotspotActive ? "● HOTSPOT ACTIVE" : "● HOTSPOT INACTIVE / STANDBY");
        hotspotStatusView.setTextColor(info.hotspotActive ? GREEN : AMBER);
        hotspotDetailsView.setText(
                "Phone: " + info.deviceModel + " (Android " + info.androidVersion + ", API " + info.apiLevel + ")\n"
                        + "Interface: " + info.interfaceName + "  |  Phone IP: " + info.gatewayIp + "/" + info.prefixLength
        );

        boolean running = HotspotControllerService.isServiceRunning();
        pairingStatusView.setText(
                "Companion Server: " + (running ? "RUNNING (http://" + info.gatewayIp + ":" + CompanionStateStore.DEFAULT_PORT + ")" : "STOPPED")
                        + "\nPaired Desktop IP: " + store.getPairedDesktopIp()
        );
        tokenValueView.setText(store.getPairingToken());

        serviceToggleBtn.setText(running ? "STOP" : "START");
        serviceToggleBtn.setBackgroundColor(Color.parseColor(running ? "#A52A38" : "#1C8C58"));

        capabilityTitleView.setText(info.hasTetherPrivileged
                ? "PRIVILEGED ENFORCEMENT AVAILABLE"
                : "MONITORING ONLY – INDIVIDUAL DISCONNECT RESTRICTED BY ANDROID OS");
        capabilityTitleView.setTextColor(info.hasTetherPrivileged ? GREEN : AMBER);
        capabilityBodyView.setText(info.capabilityExplanation);

        // Rebuild devices list
        devicesContainer.removeAllViews();
        List<CompanionStateStore.TrackedDevice> devices = store.getTrackedDevices();
        if (devices.isEmpty()) {
            TextView empty = createBodyText(
                    "No hotspot clients synchronized yet.\n"
                            + "Android 10+ restricts third-party apps from reading /proc/net/arp directly. "
                            + "Pair WIFINEXUS Desktop and mark or authorize devices to manage them here.",
                    12, false, TEXT_MUTED
            );
            devicesContainer.addView(empty);
        } else {
            for (CompanionStateStore.TrackedDevice d : devices) {
                devicesContainer.addView(createDeviceRow(d));
            }
        }

        lastResultView.setText("[" + store.getLastEnforcementStatus() + "] " + store.getLastResult());

        StringBuilder logText = new StringBuilder();
        List<String> logs = store.getLogs();
        int start = Math.max(0, logs.size() - 12);
        for (int i = logs.size() - 1; i >= start; i--) {
            logText.append(logs.get(i)).append('\n');
        }
        logsView.setText(logText.length() > 0 ? logText.toString() : "No commands received yet.");
    }

    private View createDeviceRow(CompanionStateStore.TrackedDevice d) {
        boolean isUnauth = "UNAUTHORIZED".equalsIgnoreCase(d.authorizationStatus);
        LinearLayout row = createCard(isUnauth ? RED : GREEN);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(6), 0, dp(4));
        row.setLayoutParams(lp);

        TextView header = createBodyText(
                d.name + "  [" + d.authorizationStatus + "]",
                14, true, isUnauth ? RED : GREEN);
        TextView detail = createBodyText(
                "IP: " + d.ip + "  |  MAC: " + d.mac + "\nEnforcement: " + d.enforcementStatus + "  (" + d.updatedAt + ")",
                12, false, TEXT_MUTED);
        row.addView(header);
        row.addView(detail);

        LinearLayout btnRow = createRow();
        Button unauthBtn = createButton("MARK UNAUTHORIZED", "#A52A38", Color.WHITE);
        unauthBtn.setOnClickListener(v -> {
            HotspotStateInspector.HotspotInfo info = HotspotStateInspector.inspect(this);
            store.upsertDevice(d.deviceId, d.name, d.ip, d.mac, "UNAUTHORIZED", "MONITORING_ONLY", "Phone UI");
            store.recordLastEnforcement("MONITORING_ONLY",
                    "Marked " + d.name + " UNAUTHORIZED locally. Open Hotspot Settings to manually disconnect.",
                    info.capabilityExplanation);
            refreshUi();
            Toast.makeText(this, "Android restricts auto-disconnect. Use 'OPEN HOTSPOT SETTINGS' to disconnect manually.", Toast.LENGTH_LONG).show();
        });

        Button authBtn = createButton("AUTHORIZE", "#1C8C58", Color.WHITE);
        authBtn.setOnClickListener(v -> {
            store.upsertDevice(d.deviceId, d.name, d.ip, d.mac, "AUTHORIZED", "MONITORING_ONLY", "Phone UI");
            store.recordLastEnforcement("MONITORING_ONLY",
                    "Marked " + d.name + " AUTHORIZED locally.", "");
            refreshUi();
        });

        btnRow.addView(unauthBtn);
        addHSpacer(btnRow, 6);
        btnRow.addView(authBtn);
        addSpacer(row, 6);
        row.addView(btnRow);
        return row;
    }

    private void startCompanionService() {
        Intent svc = new Intent(this, HotspotControllerService.class);
        startForegroundService(svc);
    }

    private void toggleService() {
        if (HotspotControllerService.isServiceRunning()) {
            Intent stop = new Intent(this, HotspotControllerService.class);
            stop.setAction(HotspotControllerService.ACTION_STOP);
            startService(stop);
        } else {
            startCompanionService();
        }
        refreshUi();
    }

    private void copyTokenToClipboard() {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("WIFINEXUS Pairing Token", store.getPairingToken()));
            Toast.makeText(this, "Pairing token copied to clipboard", Toast.LENGTH_SHORT).show();
        }
    }

    private void openNativeHotspotSettings() {
        try {
            Intent tether = new Intent();
            tether.setClassName("com.android.settings", "com.android.settings.TetherSettings");
            startActivity(tether);
        } catch (Exception e) {
            try {
                startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS));
            } catch (Exception ex) {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            }
        }
    }

    private LinearLayout createCard(int accentColor) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(CARD_BG);
        bg.setCornerRadius(dp(8));
        bg.setStroke(dp(1), accentColor);
        card.setBackground(bg);
        return card;
    }

    private TextView createCardTitle(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(CYAN);
        tv.setTextSize(11);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setPadding(0, 0, 0, dp(4));
        return tv;
    }

    private TextView createBodyText(String text, int sp, boolean bold, int color) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(color);
        tv.setTextSize(sp);
        if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private LinearLayout createRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        return row;
    }

    private Button createButton(String text, String hexBg, int fgColor) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(fgColor);
        b.setTextSize(11);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackgroundColor(Color.parseColor(hexBg));
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        b.setLayoutParams(lp);
        return b;
    }

    private void addSpacer(LinearLayout parent, int heightDp) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(heightDp)));
        parent.addView(v);
    }

    private void addHSpacer(LinearLayout parent, int widthDp) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(widthDp), 1));
        parent.addView(v);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
