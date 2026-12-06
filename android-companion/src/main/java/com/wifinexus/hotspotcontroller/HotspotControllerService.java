package com.wifinexus.hotspotcontroller;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.provider.Settings;

/**
 * Foreground service that keeps the authenticated WIFINEXUS companion server
 * alive while the Samsung mobile hotspot is running.
 */
public class HotspotControllerService extends Service {

    public static final String ACTION_STATE_UPDATED = "com.wifinexus.hotspotcontroller.STATE_UPDATED";
    public static final String ACTION_STOP = "com.wifinexus.hotspotcontroller.STOP_SERVICE";

    private static final String CHANNEL_SERVICE = "wifinexus_service_channel";
    private static final String CHANNEL_ALERTS = "wifinexus_security_alerts";
    private static final int SERVICE_NOTIFICATION_ID = 1001;

    private static volatile boolean serviceRunning = false;
    private HotspotCommandServer commandServer;

    public static boolean isServiceRunning() {
        return serviceRunning;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannels();

        commandServer = new HotspotCommandServer(this, CompanionStateStore.DEFAULT_PORT,
                new HotspotCommandServer.Listener() {
                    @Override
                    public void onStateChanged() {
                        Intent intent = new Intent(ACTION_STATE_UPDATED);
                        intent.setPackage(getPackageName());
                        sendBroadcast(intent);
                    }

                    @Override
                    public void onUnauthorizedDeviceAlert(String deviceName, String ip, String mac) {
                        showUnauthorizedAlertNotification(deviceName, ip, mac);
                    }

                    @Override
                    public void onDeviceAuthorized(String ip) {
                        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
                        if (nm != null && ip != null) {
                            nm.cancel(2000 + Math.abs(ip.hashCode() % 1000));
                        }
                    }
                });
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopSelf();
            return START_NOT_STICKY;
        }

        Notification notif = buildForegroundNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(SERVICE_NOTIFICATION_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(SERVICE_NOTIFICATION_ID, notif);
        }

        commandServer.start();
        serviceRunning = true;

        Intent broadcast = new Intent(ACTION_STATE_UPDATED);
        broadcast.setPackage(getPackageName());
        sendBroadcast(broadcast);
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        serviceRunning = false;
        if (commandServer != null) {
            commandServer.stop();
        }
        Intent broadcast = new Intent(ACTION_STATE_UPDATED);
        broadcast.setPackage(getPackageName());
        sendBroadcast(broadcast);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void createNotificationChannels() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm == null) return;

        NotificationChannel svcChannel = new NotificationChannel(
                CHANNEL_SERVICE,
                "WIFINEXUS Companion Service",
                NotificationManager.IMPORTANCE_LOW
        );
        svcChannel.setDescription("Keeps WIFINEXUS paired with your desktop dashboard.");
        nm.createNotificationChannel(svcChannel);

        NotificationChannel alertChannel = new NotificationChannel(
                CHANNEL_ALERTS,
                "WIFINEXUS Unauthorized Device Alerts",
                NotificationManager.IMPORTANCE_HIGH
        );
        alertChannel.setDescription("Notifies you when WIFINEXUS flags an unauthorized hotspot client.");
        nm.createNotificationChannel(alertChannel);
    }

    private Notification buildForegroundNotification() {
        Intent openApp = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, openApp, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        return new Notification.Builder(this, CHANNEL_SERVICE)
                .setContentTitle("WIFINEXUS Hotspot Controller Active")
                .setContentText("Listening securely on port " + CompanionStateStore.DEFAULT_PORT + " (Monitoring Only)")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }

    private void showUnauthorizedAlertNotification(String deviceName, String ip, String mac) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm == null) return;

        Intent hotspotSettings = new Intent(Settings.ACTION_WIRELESS_SETTINGS);
        hotspotSettings.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent settingsPi = PendingIntent.getActivity(
                this, 10, hotspotSettings, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        String text = "Flagged UNAUTHORIZED: " + deviceName + " (" + ip
                + (mac != null && !mac.isEmpty() ? ", " + mac : "")
                + "). Tap to open Mobile Hotspot Settings.";

        Notification alert = new Notification.Builder(this, CHANNEL_ALERTS)
                .setContentTitle("WIFINEXUS: Unauthorized Hotspot Device")
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentIntent(settingsPi)
                .setAutoCancel(true)
                .build();

        int notifId = 2000 + Math.abs((ip != null ? ip : deviceName).hashCode() % 1000);
        nm.notify(notifId, alert);
    }
}
