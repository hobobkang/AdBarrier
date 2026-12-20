package com.kang.adblocker;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.service.quicksettings.TileService;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Local DNS-filter VPN. Only DNS queries (to our fake DNS servers) enter the TUN;
 * all other traffic bypasses this app entirely. Allowed queries are forwarded to
 * the network's own DNS (fallback 1.1.1.1, then 8.8.8.8) via protect() sockets.
 * Nothing is sent to any server of ours; there is no such server.
 */
public class AdBlockVpnService extends VpnService {
    public static final String ACTION_START = "com.kang.adblocker.START";
    public static final String ACTION_STOP = "com.kang.adblocker.STOP";
    public static final String ACTION_PAUSE = "com.kang.adblocker.PAUSE";
    public static final String ACTION_RESUME = "com.kang.adblocker.RESUME";
    public static final String ACTION_RESTART = "com.kang.adblocker.RESTART";
    public static final long PAUSE_MS = 5 * 60 * 1000L;
    public static volatile boolean running = false;
    public static volatile long pausedUntil = 0;

    public static boolean isPaused() {
        return running && pausedUntil > System.currentTimeMillis();
    }

    private static final String DNS4 = "10.8.0.1";
    private static final String DNS6 = "fd00:1::1";
    private static final int NOTIF_ID = 1;
    private static final String CHANNEL = "adblocker";

    private ParcelFileDescriptor tun;
    private Thread reader;
    private ExecutorService pool;
    private volatile boolean stopFlag;
    private final BlockRules rules = new BlockRules();
    private final Object writeLock = new Object();
    private FileOutputStream tunOut;
    private List<InetAddress> upstreams = new ArrayList<InetAddress>();
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable resumeRunnable = new Runnable() {
        @Override public void run() { expirePause(); }
    };

    // stats (in-memory, flushed throttled)
    private String statDate;
    private int statToday;
    private int statTodayMalicious;
    private long statTotal;
    private final List<String> statRecent = new ArrayList<String>();
    private long lastFlush;
    // diagnostics (off by default): recent allowed queries, local only
    private volatile boolean diagEnabled;
    private final List<String> diagRecent = new ArrayList<String>();
    private long lastDiagFlush;

    public static void reloadRules(Context c) {
        // Service reads lists on each start; if running, ask it to refresh via intent.
        if (running) {
            Intent i = new Intent(c, AdBlockVpnService.class);
            i.setAction(ACTION_START);
            i.putExtra("reloadOnly", true);
            try { c.startService(i); } catch (Exception ignored) {}
        }
    }

    public static void clearDiag(Context c) {
        Prefs.clearDiagRecent(c);
        if (running) {
            Intent i = new Intent(c, AdBlockVpnService.class);
            i.setAction(ACTION_START);
            i.putExtra("reloadOnly", true);
            i.putExtra("clearDiag", true);
            try { c.startService(i); } catch (Exception ignored) {}
        }
    }

    /** Excluded-app list changed: restart TUN so new exclusions apply. Only DNS
     *  traffic uses the TUN, so other traffic is not interrupted. */
    public static void restartForExcludedApps(Context c) {
        if (running) {
            Intent i = new Intent(c, AdBlockVpnService.class);
            i.setAction(ACTION_RESTART);
            try { c.startService(i); } catch (Exception ignored) {}
        }
    }

    public static void requestTileUpdate(Context c) {
        try {
            TileService.requestListeningState(c,
                    new ComponentName(c, BarrierTileService.class));
        } catch (Exception ignored) {}
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_STOP.equals(action)) {
            stopVpn();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_PAUSE.equals(action) && running) {
            pausedUntil = System.currentTimeMillis() + PAUSE_MS;
            Prefs.setPausedUntil(this, pausedUntil);
            scheduleResume();
            updateNotification();
            requestTileUpdate(this);
            return START_STICKY;
        }
        if (ACTION_RESUME.equals(action) && running) {
            pausedUntil = 0;
            Prefs.setPausedUntil(this, 0);
            handler.removeCallbacks(resumeRunnable);
            updateNotification();
            requestTileUpdate(this);
            return START_STICKY;
        }
        if (ACTION_RESTART.equals(action) && running) {
            restartVpn();
            return START_STICKY;
        }
        if (running && intent != null && intent.getBooleanExtra("reloadOnly", false)) {
            rules.setUserLists(Prefs.whitelist(this), Prefs.userBlock(this));
            rules.setMaliciousEnabled(Prefs.maliciousEnabled(this));
            diagEnabled = Prefs.diagEnabled(this);
        pausedUntil = Prefs.pausedUntil(this);
        if (pausedUntil <= System.currentTimeMillis()) {
            pausedUntil = 0;
            Prefs.setPausedUntil(this, 0);
        }
            if (intent.getBooleanExtra("clearDiag", false)) {
                synchronized (diagRecent) { diagRecent.clear(); }
                Prefs.clearDiagRecent(this);
            }
            return START_STICKY;
        }
        if (!running) startVpn();
        return START_STICKY;
    }

    private void startVpn() {
        upstreams = detectUpstreams();
        rules.setUserLists(Prefs.whitelist(this), Prefs.userBlock(this));
        rules.setMaliciousEnabled(Prefs.maliciousEnabled(this));
        statDate = Prefs.todayKey();
        statToday = Prefs.todayCount(this);
        statTodayMalicious = Prefs.todayMaliciousCount(this);
        statTotal = Prefs.totalCount(this);
        statRecent.clear();
        statRecent.addAll(Prefs.recent(this));
        diagEnabled = Prefs.diagEnabled(this);
        synchronized (diagRecent) {
            diagRecent.clear();
            diagRecent.addAll(Prefs.diagRecent(this));
        }

        Builder b = new Builder();
        b.setSession("廣告結界");
        b.setMtu(1500);
        b.addAddress("10.8.0.2", 32);
        b.addDnsServer(DNS4);
        b.addRoute(DNS4, 32);              // only traffic to the fake DNS enters the TUN
        try {
            b.addAddress("fd00:1::2", 128);
            b.addDnsServer(DNS6);
            b.addRoute(DNS6, 128);
        } catch (Exception ignored) {
            // IPv6 setup unavailable: IPv4 DNS still filtered, IPv6 DNS bypasses (network stays up).
        }
        // Per-app exclusion: these apps' DNS bypasses the VPN entirely
        // (e.g. banking / payment apps). Uninstalled packages are skipped.
        for (String pkg : Prefs.excludedApps(this)) {
            if (pkg.equals(getPackageName())) continue;
            try { b.addDisallowedApplication(pkg); }
            catch (PackageManager.NameNotFoundException ignored) {}
        }
        b.setBlocking(true);
        tun = b.establish();
        if (tun == null) {
            Prefs.setRunning(this, false);
            stopSelf();
            return;
        }
        stopFlag = false;
        running = true;
        Prefs.setRunning(this, true);
        startForegroundCompat();
        pool = Executors.newFixedThreadPool(16);
        tunOut = new FileOutputStream(tun.getFileDescriptor());
        reader = new Thread(new Runnable() {
            @Override public void run() { readLoop(); }
        }, "dns-reader");
        reader.start();
        scheduleResume();
        requestTileUpdate(this);
    }

    private void scheduleResume() {
        handler.removeCallbacks(resumeRunnable);
        long left = pausedUntil - System.currentTimeMillis();
        if (left > 0) handler.postDelayed(resumeRunnable, left + 200);
    }

    private void expirePause() {
        if (pausedUntil != 0 && pausedUntil <= System.currentTimeMillis()) {
            pausedUntil = 0;
            Prefs.setPausedUntil(this, 0);
            if (running) {
                updateNotification();
                requestTileUpdate(this);
            }
        }
    }

    /** Rebuild TUN with current excluded-app list. Foreground state and stats
     *  are kept; only DNS lookups may briefly retry during the swap. */
    private void restartVpn() {
        flushStats();
        stopFlag = true;
        if (pool != null) { pool.shutdownNow(); pool = null; }
        if (tun != null) {
            try { tun.close(); } catch (IOException ignored) {}
            tun = null;
        }
        tunOut = null;
        running = false;
        startVpn();
        if (!running) stopSelf();
    }

    private List<InetAddress> detectUpstreams() {
        List<InetAddress> list = new ArrayList<InetAddress>();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            Network net = cm != null ? cm.getActiveNetwork() : null;
            LinkProperties lp = net != null ? cm.getLinkProperties(net) : null;
            if (lp != null) {
                for (InetAddress a : lp.getDnsServers()) {
                    String h = a.getHostAddress();
                    if (h != null && !h.equals(DNS4) && !h.startsWith("fd00:1:")) list.add(a);
                }
            }
        } catch (Exception ignored) {}
        try {
            InetAddress cf = InetAddress.getByName("1.1.1.1");
            InetAddress gg = InetAddress.getByName("8.8.8.8");
            if (!list.contains(cf)) list.add(cf);
            if (!list.contains(gg)) list.add(gg);
        } catch (Exception ignored) {}
        return list;
    }

    private void readLoop() {
        FileInputStream in = new FileInputStream(tun.getFileDescriptor());
        byte[] buf = new byte[32767];
        while (!stopFlag) {
            int len;
            try {
                len = in.read(buf);
            } catch (IOException e) {
                break;
            }
            if (len <= 0) {
                if (stopFlag) break;
                continue;
            }
            byte[] packet = new byte[len];
            System.arraycopy(buf, 0, packet, 0, len);
            handle(packet, len);
        }
    }

    private void handle(final byte[] packet, final int len) {
        IpUdp.Packet pk = IpUdp.parse(packet, len);
        if (pk == null || pk.dstPort != 53) return;
        Dns.Query q = Dns.parseQuery(pk.payload, pk.payloadLen);
        if (q == null) return;
        int cat = isPaused() ? BlockRules.CAT_ALLOW : rules.category(q.name);
        if (cat != BlockRules.CAT_ALLOW) {
            byte[] resp = Dns.buildBlockedResponse(pk.payload, pk.payloadLen, q);
            writeTun(IpUdp.buildReply(pk, resp, resp.length));
            recordBlocked(q.name, cat == BlockRules.CAT_MALICIOUS);
            return;
        }
        if (diagEnabled) recordAllowed(q.name);
        // Allowed: forward asynchronously so one slow upstream doesn't stall the reader.
        final IpUdp.Packet req = pk;
        try {
            pool.execute(new Runnable() {
                @Override public void run() { forward(req); }
            });
        } catch (Exception ignored) {}
    }

    private void forward(IpUdp.Packet req) {
        byte[] query = req.payload;
        for (InetAddress upstream : upstreams) {
            DatagramSocket socket = null;
            try {
                socket = new DatagramSocket();
                protect(socket);                       // bypass our own VPN
                socket.setSoTimeout(4000);
                socket.connect(upstream, 53);
                socket.send(new DatagramPacket(query, req.payloadLen));
                byte[] buf = new byte[4096];
                DatagramPacket resp = new DatagramPacket(buf, buf.length);
                socket.receive(resp);
                writeTun(IpUdp.buildReply(req, buf, resp.getLength()));
                return;
            } catch (Exception e) {
                // try next upstream
            } finally {
                if (socket != null) socket.close();
            }
        }
        // All upstreams failed: drop; the app's resolver will retry / fail over itself.
    }

    private void writeTun(byte[] packet) {
        synchronized (writeLock) {
            if (tunOut == null || stopFlag) return;
            try { tunOut.write(packet); } catch (IOException ignored) {}
        }
    }

    private synchronized void recordBlocked(String domain, boolean malicious) {
        String today = Prefs.todayKey();
        if (!today.equals(statDate)) { statDate = today; statToday = 0; statTodayMalicious = 0; }
        statToday++;
        if (malicious) statTodayMalicious++;
        statTotal++;
        String time = new SimpleDateFormat("HH:mm", Locale.US).format(new Date());
        String entry = time + "  " + (malicious ? "[惡意網站] " : "") + domain;
        if (statRecent.isEmpty() || !statRecent.get(0).endsWith("  " + domain)) {
            statRecent.add(0, entry);
            while (statRecent.size() > 50) statRecent.remove(statRecent.size() - 1);
        }
        long now = System.currentTimeMillis();
        if (now - lastFlush > 2000) {
            lastFlush = now;
            flushStats();
        }
    }

    private void recordAllowed(String domain) {
        String time = new SimpleDateFormat("HH:mm", Locale.US).format(new Date());
        synchronized (diagRecent) {
            // move-to-front dedupe so each domain appears once, newest first
            for (int i = diagRecent.size() - 1; i >= 0; i--) {
                if (diagRecent.get(i).endsWith("  " + domain)) diagRecent.remove(i);
            }
            diagRecent.add(0, time + "  " + domain);
            while (diagRecent.size() > 100) diagRecent.remove(diagRecent.size() - 1);
            long now = System.currentTimeMillis();
            if (now - lastDiagFlush > 2000) {
                lastDiagFlush = now;
                Prefs.saveDiagRecent(this, new ArrayList<String>(diagRecent));
            }
        }
    }

    private synchronized void flushStats() {
        Prefs.saveStats(this, statDate, statToday, statTodayMalicious, statTotal, new ArrayList<String>(statRecent));
    }

    private void stopVpn() {
        stopFlag = true;
        running = false;
        pausedUntil = 0;
        Prefs.setPausedUntil(this, 0);
        handler.removeCallbacks(resumeRunnable);
        Prefs.setRunning(this, false);
        requestTileUpdate(this);
        flushStats();
        synchronized (diagRecent) {
            Prefs.saveDiagRecent(this, new ArrayList<String>(diagRecent));
        }
        if (pool != null) { pool.shutdownNow(); pool = null; }
        if (tun != null) {
            try { tun.close(); } catch (IOException ignored) {}
            tun = null;
        }
        tunOut = null;
        stopForeground(true);
    }

    @Override
    public void onRevoke() {
        stopVpn();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        if (running) stopVpn();
        super.onDestroy();
    }

    private void startForegroundCompat() {
        Notification n = buildNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, n);
        }
    }

    private void updateNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && running) nm.notify(NOTIF_ID, buildNotification());
    }

    private Notification buildNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26 && nm != null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "廣告結界", NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Intent stop = new Intent(this, AdBlockVpnService.class);
        stop.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        boolean paused = isPaused();
        Intent pause = new Intent(this, AdBlockVpnService.class);
        pause.setAction(paused ? ACTION_RESUME : ACTION_PAUSE);
        PendingIntent pausePi = PendingIntent.getService(this, 2, pause,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder nb = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL)
                : new Notification.Builder(this);
        return nb
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle(paused ? "廣告結界暫停中" : "廣告結界運作中")
                .setContentText(paused
                        ? "約 " + Prefs.pauseMinutesLeft(pausedUntil, System.currentTimeMillis())
                                + " 分鐘後自動恢復擋廣告"
                        : "只過濾 DNS 查詢，流量不經過外部伺服器")
                .setContentIntent(openPi)
                .addAction(android.R.drawable.ic_media_pause,
                        paused ? "立即恢復" : "暫停 5 分鐘", pausePi)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "關閉", stopPi)
                .setOngoing(true)
                .build();
    }
}
