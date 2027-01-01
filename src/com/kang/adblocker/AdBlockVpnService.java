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
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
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
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Local DNS-filter VPN. Only DNS queries (to our fake DNS servers) enter the TUN;
 * all other traffic bypasses this app entirely. Allowed queries are forwarded to
 * the network's own DNS; public fallbacks (1.1.1.1 / 8.8.8.8) are only contacted
 * if the network DNS does not answer in time (see ForwardPolicy), via protect()
 * sockets. Nothing is sent to any server of ours; there is no such server.
 *
 * State invariants:
 *  - running == the barrier is logically on, including while paused.
 *  - tun != null only while actively filtering; paused means no TUN at all
 *    (real bypass), with a resume timer scheduled.
 *  - pausedUntil is restored from prefs on every start, so a pause survives
 *    process death / reboot and never ends up half-applied.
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
    /** Fail-open bypass deadline (0 = filtering normally). */
    public static volatile long bypassUntil = 0;
    public static volatile boolean readerAlive = false;

    public static boolean isPaused() {
        return running && pausedUntil > System.currentTimeMillis();
    }

    /** Automatic fail-open: TUN torn down after sustained failure so DNS
     *  goes straight to the system resolver until the retry time. */
    public static boolean isBypassed() {
        return running && bypassUntil > System.currentTimeMillis();
    }

    private static final String DNS4 = "10.8.0.1";
    private static final String DNS6 = "fd00:1::1";
    private static final int NOTIF_ID = 1;
    private static final String CHANNEL = "adblocker";

    // Public fallbacks, contacted only when the network's own DNS fails or
    // is too slow (ForwardPolicy.FALLBACK_DELAY_MS) -- never raced upfront.
    private static final List<InetAddress> FALLBACK_UPSTREAMS = buildFallbacks();

    private static List<InetAddress> buildFallbacks() {
        List<InetAddress> list = new ArrayList<InetAddress>();
        try {
            list.add(InetAddress.getByName("1.1.1.1"));
            list.add(InetAddress.getByName("8.8.8.8"));
        } catch (Exception ignored) {}
        return list;
    }

    /** Serializes lifecycle transitions (start/pause/resume/restart/stop). */
    private final Object lifecycleLock = new Object();
    /** Bumped on every TUN teardown/build; stale readers/forwards check it. */
    private volatile int generation = 0;
    private ParcelFileDescriptor tun;
    private FileInputStream tunIn;
    private FileOutputStream tunOut;
    private Thread reader;
    private ExecutorService pool;
    private volatile boolean stopFlag;
    private boolean stateLoaded;
    private final BlockRules rules = new BlockRules();
    private final Object writeLock = new Object();
    /** The network's own DNS servers only (no public fallbacks mixed in). */
    private volatile List<InetAddress> upstreams = new ArrayList<InetAddress>();
    private volatile long upstreamsAt = 0;
    private ConnectivityManager.NetworkCallback netCallback;
    // Upstreams go stale when the phone switches Wi-Fi/mobile or joins a new
    // network; a dead upstream used to stall every query for 4s per server.
    private static final long UPSTREAM_TTL_MS = 30 * 1000L;
    // Forwarding health check: many consecutive total failures mean the TUN /
    // upstream path is wedged; rebuild it instead of leaving the user with
    // dead DNS until they close the app. Throttled to once a minute and
    // single-triggered so a burst of failures queues only one rebuild.
    private final HealthPolicy.Tracker health = new HealthPolicy.Tracker();
    private volatile Network chosenNetwork;
    private volatile long lastSuccessAt = 0;
    private volatile long lastFailureAt = 0;
    private volatile String lastFailureReason = "";
    private volatile long lastHealthSave = 0;
    private String lastHealthText = "";
    private volatile Network bypassNetwork;
    private volatile long readerBusySince = 0;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable resumeRunnable = new Runnable() {
        @Override public void run() { expirePause(); }
    };
    private final Runnable bypassRunnable = new Runnable() {
        @Override public void run() { expireBypass(); }
    };
    // Watchdog: a dead reader with a live TUN is a black hole (fake DNS
    // still advertised, nothing reads queries). Check periodically in
    // case the reader's own death notice was somehow missed.
    private final Runnable watchdogRunnable = new Runnable() {
        @Override public void run() {
            synchronized (lifecycleLock) {
                if (!running) return;
                boolean rebuilt = false;
                if (tun != null && !isPaused() && !isBypassed()
                        && (reader == null || !reader.isAlive()
                            || (readerBusySince > 0
                                && System.currentTimeMillis() - readerBusySince > 10000))) {
                    // Dead, or alive but stuck handling one packet >10s.
                    onReaderDiedLocked(generation);
                    rebuilt = true;   // startVpnLocked already re-armed us
                }
                saveHealth(false);
                if (!rebuilt) handler.postDelayed(this, 30 * 1000L);
            }
        }
    };
    // refreshUpstreams throttling (network callbacks fire in bursts).
    private final Object refreshLock = new Object();
    private volatile long lastRefreshAttempt = 0;
    private boolean refreshScheduled;   // guarded by refreshLock
    private final Runnable refreshRunnable = new Runnable() {
        @Override public void run() {
            synchronized (refreshLock) { refreshScheduled = false; }
            refreshUpstreams();
        }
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

    /** Clear statistics in prefs and in the running service, so its next
     *  throttled flush does not resurrect the cleared numbers. */
    public static void clearStats(Context c) {
        Prefs.clearStats(c);
        if (running) {
            Intent i = new Intent(c, AdBlockVpnService.class);
            i.setAction(ACTION_START);
            i.putExtra("reloadOnly", true);
            i.putExtra("clearStats", true);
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
        boolean reloadOnly = intent != null
                && intent.getBooleanExtra("reloadOnly", false);
        synchronized (lifecycleLock) {
            if (ACTION_STOP.equals(action)) {
                if (running) stopVpnLocked();
                else {
                    pausedUntil = 0;
                    bypassUntil = 0;
                    Prefs.setPausedUntil(this, 0);
                    Prefs.setBypassUntil(this, 0);
                }
                stopSelf();
                return START_NOT_STICKY;
            }
            // Control actions never resurrect a stopped barrier: only an
            // explicit START (or a sticky restart with a null intent) may
            // bring the VPN up. A stray PAUSE/RESUME/RESTART/reload that
            // arrives after process death just ends this instance.
            boolean control = reloadOnly
                    || ACTION_PAUSE.equals(action)
                    || ACTION_RESUME.equals(action)
                    || ACTION_RESTART.equals(action);
            if (control && !running) {
                stopSelf();
                return START_NOT_STICKY;
            }
            if (ACTION_PAUSE.equals(action)) {
                bypassUntil = 0;
                Prefs.setBypassUntil(this, 0);
                handler.removeCallbacks(bypassRunnable);
                pausedUntil = System.currentTimeMillis() + PAUSE_MS;
                Prefs.setPausedUntil(this, pausedUntil);
                // Truly bypass: tear the TUN down so DNS goes straight to the
                // system resolver. (Merely allowing everything still routes DNS
                // through our forwarding path, so a wedged forwarder stayed
                // wedged during pause and only closing the app recovered.)
                teardownTunLocked();
                scheduleResume();
                updateNotification();
                requestTileUpdate(this);
                return START_STICKY;
            }
            if (ACTION_RESUME.equals(action)) {
                pausedUntil = 0;
                Prefs.setPausedUntil(this, 0);
                bypassUntil = 0;
                Prefs.setBypassUntil(this, 0);
                handler.removeCallbacks(resumeRunnable);
                handler.removeCallbacks(bypassRunnable);
                if (tun == null) startVpnLocked();   // rebuild TUN after a real pause
                if (!running) return START_NOT_STICKY;  // establish failed, already stopped
                updateNotification();
                requestTileUpdate(this);
                return START_STICKY;
            }
            if (ACTION_RESTART.equals(action)) {
                // While paused there is no TUN to restart; the new settings
                // are picked up when the pause expires and the TUN rebuilds.
                if (!isPaused() && !isBypassed()) restartVpnLocked();
                return running ? START_STICKY : START_NOT_STICKY;
            }
            if (reloadOnly) {
                // Refresh lists only. pausedUntil is owned by the lifecycle
                // transitions above and startVpn; never rewrite it here, or
                // the TUN/timer/notification fall out of sync with it.
                rules.setUserLists(Prefs.whitelist(this), Prefs.userBlock(this));
                rules.setMaliciousEnabled(Prefs.maliciousEnabled(this));
                diagEnabled = Prefs.diagEnabled(this);
                if (intent.getBooleanExtra("clearDiag", false)) {
                    synchronized (diagRecent) { diagRecent.clear(); }
                    Prefs.clearDiagRecent(this);
                }
                if (intent.getBooleanExtra("clearStats", false)) {
                    synchronized (this) {
                        statDate = Prefs.todayKey();
                        statToday = 0;
                        statTodayMalicious = 0;
                        statTotal = 0;
                        statRecent.clear();
                    }
                    Prefs.clearStats(this);
                }
                return START_STICKY;
            }
            if (ACTION_START.equals(action) || action == null) {
                if (ACTION_START.equals(action) && isBypassed()) {
                    // Explicit user start means filter now, not keep bypass.
                    bypassUntil = 0;
                    Prefs.setBypassUntil(this, 0);
                    handler.removeCallbacks(bypassRunnable);
                }
                if (tun == null && !isPaused() && !isBypassed()) startVpnLocked();
                else if (!running) startVpnLocked();
                return running ? START_STICKY : START_NOT_STICKY;
            }
            // Unknown action: ignore it; never start the VPN for it.
            if (!running) {
                stopSelf();
                return START_NOT_STICKY;
            }
            return START_STICKY;
        }
    }

    /**
     * Bring the barrier up (or rebuild the TUN after pause/restart).
     * Restores any unexpired pause from prefs first: if still paused, stay
     * in real bypass (foreground + resume timer, no TUN). Returns running.
     * Caller must hold lifecycleLock.
     */
    private boolean startVpnLocked() {
        if (tun != null) return true;
        if (stateLoaded) flushStats();   // don't lose unflushed counts on reload

        // Restore pause before anything else: process death / reboot must
        // not silently end a pause, and an expired pause must not linger.
        long now = System.currentTimeMillis();
        long stored = Prefs.pausedUntil(this);
        pausedUntil = Prefs.normalizeUntil(stored, now, PAUSE_MS);
        if (stored != pausedUntil) Prefs.setPausedUntil(this, pausedUntil);
        long storedBypass = Prefs.bypassUntil(this);
        bypassUntil = Prefs.normalizeUntil(storedBypass, now,
                HealthPolicy.BYPASS_MS[HealthPolicy.BYPASS_MS.length - 1]);
        if (storedBypass != bypassUntil) Prefs.setBypassUntil(this, bypassUntil);

        upstreams = detectUpstreams();
        upstreamsAt = now;
        lastRefreshAttempt = now;
        rules.setUserLists(Prefs.whitelist(this), Prefs.userBlock(this));
        rules.setMaliciousEnabled(Prefs.maliciousEnabled(this));
        synchronized (this) {
            statDate = Prefs.todayKey();
            statToday = Prefs.todayCount(this);
            statTodayMalicious = Prefs.todayMaliciousCount(this);
            statTotal = Prefs.totalCount(this);
            statRecent.clear();
            statRecent.addAll(Prefs.recent(this));
        }
        diagEnabled = Prefs.diagEnabled(this);
        synchronized (diagRecent) {
            diagRecent.clear();
            diagRecent.addAll(Prefs.diagRecent(this));
        }
        stateLoaded = true;

        running = true;
        stopFlag = false;
        Prefs.setRunning(this, true);
        // Foreground first (also satisfies startForegroundService's deadline
        // even if establish() is slow), then build the TUN.
        try {
            startForegroundCompat();
        } catch (Exception e) {
            stopVpnLocked();
            stopSelf();
            return false;
        }
        registerNetworkCallback();

        handler.removeCallbacks(watchdogRunnable);
        handler.postDelayed(watchdogRunnable, 30 * 1000L);
        if (isPaused() || isBypassed()) {
            // Still paused / auto-bypassed: no TUN, just timers + notice.
            scheduleResume();
            scheduleBypassRetry();
            requestTileUpdate(this);
            return true;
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
        ParcelFileDescriptor established;
        try {
            established = b.establish();
        } catch (Exception e) {
            established = null;
        }
        if (established == null) {
            // Honest failure: full cleanup (running=false, callback
            // unregistered, foreground notification removed, tile updated)
            // instead of claiming to run with no TUN.
            stopVpnLocked();
            stopSelf();
            return false;
        }
        tun = established;
        generation++;
        final int gen = generation;
        stopFlag = false;
        // Bounded queue: if a slow upstream backs queries up, excess queries
        // get an immediate SERVFAIL instead of queueing until everything stalls.
        pool = new ThreadPoolExecutor(ForwardPolicy.POOL_CORE, ForwardPolicy.POOL_MAX,
                30, TimeUnit.SECONDS,
                new ArrayBlockingQueue<Runnable>(ForwardPolicy.POOL_QUEUE));
        tunOut = new FileOutputStream(tun.getFileDescriptor());
        tunIn = new FileInputStream(tun.getFileDescriptor());
        final FileInputStream in = tunIn;
        reader = new Thread(new Runnable() {
            @Override public void run() { readLoop(in, gen); }
        }, "dns-reader");
        reader.start();
        applyUnderlyingNetworks();
        scheduleResume();
        requestTileUpdate(this);
        return true;
    }

    private void scheduleResume() {
        handler.removeCallbacks(resumeRunnable);
        long left = pausedUntil - System.currentTimeMillis();
        if (left > 0) handler.postDelayed(resumeRunnable, left + 200);
    }

    private void expirePause() {
        synchronized (lifecycleLock) {
            if (pausedUntil != 0 && pausedUntil <= System.currentTimeMillis()) {
                pausedUntil = 0;
                Prefs.setPausedUntil(this, 0);
                if (running) {
                    if (tun == null) startVpnLocked();   // pause had torn the TUN down
                    if (running) {
                        updateNotification();
                        requestTileUpdate(this);
                    }
                }
            }
        }
    }

    private void scheduleBypassRetry() {
        handler.removeCallbacks(bypassRunnable);
        long left = bypassUntil - System.currentTimeMillis();
        if (left > 0) handler.postDelayed(bypassRunnable, left + 200);
    }

    private void expireBypass() {
        synchronized (lifecycleLock) {
            if (bypassUntil != 0 && bypassUntil <= System.currentTimeMillis()) {
                bypassUntil = 0;
                Prefs.setBypassUntil(this, 0);
                if (running && !isPaused()) {
                    if (tun == null) startVpnLocked();  // retry filtering
                    if (running) {
                        updateNotification();
                        requestTileUpdate(this);
                    }
                }
            }
        }
    }

    /**
     * Fail-open: tear the TUN down so DNS bypasses us entirely, tell the
     * user plainly, and retry filtering after a backoff. The barrier must
     * never be the reason the phone has no network. Caller holds lock.
     */
    private void enterBypassLocked(String reason) {
        if (!running || isPaused() || isBypassed()) return;
        long ms = health.nextBypassMs();
        bypassNetwork = chosenNetwork;
        teardownTunLocked();
        bypassUntil = System.currentTimeMillis() + ms;
        Prefs.setBypassUntil(this, bypassUntil);
        String time = new SimpleDateFormat("MM-dd HH:mm", Locale.US).format(new Date());
        Prefs.addBypassEvent(this, time + "  " + reason + "，自動放行 "
                + (ms / 1000) + " 秒");
        scheduleBypassRetry();
        saveHealth(true);
        updateNotification();
        requestTileUpdate(this);
    }

    /** Reader died while its TUN should be alive: rebuild a few times,
     *  then fail-open instead of looping. Caller holds lock. */
    private void onReaderDiedLocked(int gen) {
        if (!running || isPaused() || isBypassed() || tun == null) return;
        if (gen != generation) return;
        lastFailureAt = System.currentTimeMillis();
        lastFailureReason = "讀取執行緒停止";
        if (health.onReaderDeath(System.currentTimeMillis())
                == HealthPolicy.ACTION_BYPASS) {
            enterBypassLocked("讀取異常反覆發生");
        } else {
            restartVpnLocked();
        }
        saveHealth(true);
    }

    /** Close TUN + pool but keep the service (and foreground notification)
     *  alive. Used by pause (real bypass) and restart. Caller holds lock. */
    private void teardownTunLocked() {
        generation++;            // stale readers/forwards stop touching state
        stopFlag = true;
        readerAlive = false;
        readerBusySince = 0;
        health.resetStreak();    // pre-teardown failures must not re-trigger
        flushStats();
        if (pool != null) { pool.shutdownNow(); pool = null; }
        ParcelFileDescriptor pfd = tun;
        tun = null;
        tunIn = null;
        // Close the PFD (and input stream) OUTSIDE writeLock first: a
        // writeTun caller may be blocked inside tunOut.write() holding
        // writeLock (blocking TUN, full queue), so acquiring writeLock
        // before closing anything would stall this thread -- often the
        // main thread -- until the write unblocks on its own (ANR).
        // Closing the descriptor wakes the blocked reader/writer, which
        // then fails with IOException and releases writeLock.
        // No race with a new TUN: the caller holds lifecycleLock for the
        // whole teardown, so startVpnLocked cannot rebuild until we
        // return; and generation++/stopFlag above (both volatile) make
        // any writeTun that enters writeLock from now on return without
        // writing, even though tunOut is not nulled yet. Only the
        // pre-existing lock holder can still be inside write(), and it
        // is writing to this same (now closing) descriptor, never to a
        // future generation's stream.
        // Close only the PFD: tunIn/tunOut wrap the same fd, and closing
        // the streams too risks closing a reused fd number.
        if (pfd != null) {
            try { pfd.close(); } catch (IOException ignored) {}
        }
        synchronized (writeLock) {
            tunOut = null;
        }
        reader = null;
    }

    /** Rebuild TUN with current excluded-app list. Foreground state and stats
     *  are kept; only DNS lookups may briefly retry during the swap.
     *  Caller must hold lifecycleLock and not be paused. */
    private void restartVpnLocked() {
        teardownTunLocked();
        startVpnLocked();   // on establish failure it cleans up and stopSelf()s
    }

    /** DNS servers of the current underlying (non-VPN) networks only.
     *  Public fallbacks are kept separate and contacted lazily, so normal
     *  queries are never sent to Cloudflare/Google. Re-run on network
     *  changes and periodically, because the servers captured at start stop
     *  answering after a network switch. */
    /** Pick the one underlying network whose DNS we forward to and whose
     *  route our sockets use. Mixing several networks' DNS (old home
     *  gateway + new Wi-Fi + cellular) sent queries to servers that do
     *  not answer on the current network. */
    private Network chooseUnderlyingNetwork(ConnectivityManager cm) {
        Network best = null;
        int bestScore = -1;
        try {
            Network active = cm.getActiveNetwork();
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps == null) continue;
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                boolean wifiEth = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET);
                int score = HealthPolicy.networkScore(
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                        wifiEth,
                        !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                        n.equals(active));
                if (score > bestScore) { bestScore = score; best = n; }
            }
        } catch (Exception ignored) {}
        return bestScore < 0 ? null : best;
    }

    private List<InetAddress> detectUpstreams() {
        List<InetAddress> list = new ArrayList<InetAddress>();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network chosen = chooseUnderlyingNetwork(cm);
                chosenNetwork = chosen;
                if (chosen != null) {
                    LinkProperties lp = cm.getLinkProperties(chosen);
                    if (lp != null) {
                        for (InetAddress a : lp.getDnsServers()) {
                            String h = a.getHostAddress();
                            if (h != null && !h.equals(DNS4) && !h.startsWith("fd00:1:")
                                    && !list.contains(a)) list.add(a);
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
        return list;
    }

    /** Tell the system which physical network sits under the VPN, so a
     *  Wi-Fi/mobile switch re-routes instead of leaving the VPN bound to
     *  the old network. Null lets the system choose. */
    private void applyUnderlyingNetworks() {
        if (tun == null) return;
        try {
            Network n = chosenNetwork;
            setUnderlyingNetworks(n != null ? new Network[]{n} : null);
        } catch (Exception ignored) {}
    }

    /** Synchronized + throttled: network callbacks arrive in bursts, and
     *  every forwarding thread may notice a stale TTL at the same time.
     *  A throttled call schedules one trailing refresh so the final
     *  LinkProperties of a burst is not lost. */
    private void refreshUpstreams() {
        synchronized (refreshLock) {
            long now = System.currentTimeMillis();
            if (now - lastRefreshAttempt < 1000) {
                if (!refreshScheduled) {
                    refreshScheduled = true;
                    handler.postDelayed(refreshRunnable, 1100);
                }
                return;
            }
            lastRefreshAttempt = now;
            Network before = chosenNetwork;
            List<InetAddress> fresh = detectUpstreams();
            // A different underlying network replaces the old DNS even if
            // its list is momentarily empty (fallbacks serve meanwhile);
            // keeping the old network's DNS is what wedged queries after
            // a switch. Same network + empty list is a transient
            // LinkProperties gap: keep what we have.
            if (!fresh.isEmpty() || !java.util.Objects.equals(before, chosenNetwork)) {
                upstreams = fresh;
                upstreamsAt = System.currentTimeMillis();
            }
            applyUnderlyingNetworks();
            saveHealth(false);
            if (isBypassed() && chosenNetwork != null
                    && !chosenNetwork.equals(bypassNetwork)) {
                try {
                    ConnectivityManager cm2 = (ConnectivityManager)
                            getSystemService(CONNECTIVITY_SERVICE);
                    NetworkCapabilities caps = cm2 != null
                            ? cm2.getNetworkCapabilities(chosenNetwork) : null;
                    if (caps != null && caps.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                        // Moved to a working network during bypass: retry
                        // filtering now instead of waiting out the backoff.
                        handler.post(new Runnable() {
                            @Override public void run() {
                                synchronized (lifecycleLock) {
                                    if (isBypassed()) {
                                        bypassUntil = 0;
                                        Prefs.setBypassUntil(
                                                AdBlockVpnService.this, 0);
                                        handler.removeCallbacks(bypassRunnable);
                                        if (running && !isPaused() && tun == null) {
                                            startVpnLocked();
                                            updateNotification();
                                            requestTileUpdate(AdBlockVpnService.this);
                                        }
                                    }
                                }
                            }
                        });
                    }
                } catch (Exception ignored) {}
            }
        }
    }

    /** Refresh upstream DNS whenever the underlying network changes. */
    private void registerNetworkCallback() {
        if (netCallback != null) return;
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return;
            netCallback = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network n) { refreshUpstreams(); }
                @Override public void onLost(Network n) { refreshUpstreams(); }
                @Override public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
                    refreshUpstreams();
                }
                @Override public void onCapabilitiesChanged(Network n,
                        NetworkCapabilities caps) {
                    // Validation state changed (e.g. login page passed):
                    // the best underlying network may have changed.
                    refreshUpstreams();
                }
            };
            NetworkRequest req = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            cm.registerNetworkCallback(req, netCallback);
        } catch (Exception ignored) {
            netCallback = null;   // periodic TTL refresh in forward() still applies
        }
    }

    private void unregisterNetworkCallback() {
        if (netCallback == null) return;
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm != null) cm.unregisterNetworkCallback(netCallback);
        } catch (Exception ignored) {}
        netCallback = null;
    }

    private void readLoop(FileInputStream in, int gen) {
        readerAlive = true;
        byte[] buf = new byte[32767];
        try {
            while (!stopFlag && gen == generation) {
                int len;
                try {
                    len = in.read(buf);
                } catch (IOException e) {
                    break;
                }
                if (len <= 0) {
                    if (stopFlag || gen != generation) break;
                    continue;
                }
                byte[] packet = new byte[len];
                System.arraycopy(buf, 0, packet, 0, len);
                readerBusySince = System.currentTimeMillis();
                try { handle(packet, len, gen); }
                finally { readerBusySince = 0; }
            }
        } finally {
            if (gen == generation) readerAlive = false;
            // Died while this TUN should still be alive (not a teardown we
            // initiated, which bumps generation first): a live TUN with a
            // dead reader is a DNS black hole, so rebuild / fail-open.
            if (gen == generation && running && !stopFlag) {
                final int deadGen = gen;
                handler.post(new Runnable() {
                    @Override public void run() {
                        synchronized (lifecycleLock) {
                            onReaderDiedLocked(deadGen);
                        }
                    }
                });
            }
        }
    }

    private void handle(final byte[] packet, final int len, final int gen) {
        if (gen != generation) return;
        IpUdp.Packet pk = IpUdp.parse(packet, len);
        if (pk == null || pk.dstPort != 53) return;
        Dns.Query q = Dns.parseQuery(pk.payload, pk.payloadLen);
        if (q == null) return;
        int cat = isPaused() ? BlockRules.CAT_ALLOW : rules.category(q.name);
        if (cat != BlockRules.CAT_ALLOW) {
            byte[] resp = Dns.buildBlockedResponse(pk.payload, pk.payloadLen, q);
            writeTun(IpUdp.buildReply(pk, resp, resp.length), gen);
            recordBlocked(q.name, cat == BlockRules.CAT_MALICIOUS);
            return;
        }
        if (diagEnabled) recordAllowed(q.name);
        // Allowed: forward asynchronously so one slow upstream doesn't stall the reader.
        final IpUdp.Packet req = pk;
        final Dns.Query query = q;
        ExecutorService p = pool;
        if (p == null || gen != generation) return;
        try {
            p.execute(new Runnable() {
                @Override public void run() { forward(req, query, gen); }
            });
        } catch (RejectedExecutionException e) {
            // Pool saturated by a slow upstream: fail fast so the resolver
            // retries instead of this query queueing behind hundreds more.
            byte[] resp = Dns.buildServfailResponse(pk.payload, pk.payloadLen, q);
            writeTun(IpUdp.buildReply(pk, resp, resp.length), gen);
        } catch (Exception ignored) {}
    }

    /** Send the query to one upstream; on any failure the socket is closed
     *  before returning null (no FD leak on the send-failure path). */
    private DatagramSocket sendTo(InetAddress upstream, byte[] payload, int payloadLen) {
        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket();
            protect(socket);       // bypass our own VPN
            Network n = chosenNetwork;
            if (n != null) {
                // Send via the chosen underlying network, not whatever
                // route a stale default would pick after a switch.
                try { n.bindSocket(socket); } catch (Exception ignored) {}
            }
            socket.setSoTimeout(50);
            socket.connect(upstream, 53);
            socket.send(new DatagramPacket(payload, payloadLen));
            return socket;
        } catch (Exception e) {
            if (socket != null) socket.close();
            return null;
        }
    }

    /**
     * Forward to the network's own DNS first. Public fallbacks are only
     * sent the query if the network DNS has not answered usefully within
     * ForwardPolicy.FALLBACK_DELAY_MS (or has already failed outright), so
     * normal queries never go to Cloudflare/Google. A fast SERVFAIL/REFUSED
     * is held back and only adopted when every upstream failed or the
     * deadline expires, so it cannot beat a slower good answer. On total
     * failure answer SERVFAIL so the resolver retries promptly.
     */
    private void forward(IpUdp.Packet req, Dns.Query q, int gen) {
        if (gen != generation || stopFlag) return;
        if (System.currentTimeMillis() - upstreamsAt > UPSTREAM_TTL_MS) refreshUpstreams();
        List<InetAddress> network = upstreams;
        List<DatagramSocket> sockets = new ArrayList<DatagramSocket>();
        IdentityHashMap<DatagramSocket, Boolean> isFallback =
                new IdentityHashMap<DatagramSocket, Boolean>();
        byte[] heldFailure = null;   // first SERVFAIL/REFUSED, adopted only at the end
        int heldLen = 0;
        long start = System.currentTimeMillis();
        long deadline = start + ForwardPolicy.DEADLINE_MS;
        boolean fallbackSent = false;
        int networkSent = 0;
        try {
            for (InetAddress upstream : network) {
                if (networkSent >= 3) break;      // network DNS servers are enough
                DatagramSocket socket = sendTo(upstream, req.payload, req.payloadLen);
                if (socket != null) {
                    sockets.add(socket);
                    isFallback.put(socket, Boolean.FALSE);
                    networkSent++;
                }
            }
            byte[] buf = new byte[4096];
            while (gen == generation && !stopFlag) {
                long now = System.currentTimeMillis();
                if (now >= deadline) break;
                int networkPending = 0;
                for (DatagramSocket s : sockets) {
                    if (!Boolean.TRUE.equals(isFallback.get(s))) networkPending++;
                }
                if (ForwardPolicy.fallbackDue(now - start, fallbackSent,
                        networkSent, networkPending)) {
                    fallbackSent = true;
                    for (InetAddress upstream : FALLBACK_UPSTREAMS) {
                        DatagramSocket socket = sendTo(upstream, req.payload, req.payloadLen);
                        if (socket != null) {
                            sockets.add(socket);
                            isFallback.put(socket, Boolean.TRUE);
                        }
                    }
                }
                if (sockets.isEmpty()) break;
                for (int i = sockets.size() - 1; i >= 0; i--) {
                    if (gen != generation || stopFlag) break;
                    // Re-check the fallback timer between sockets so it
                    // fires near FALLBACK_DELAY_MS, not a full poll cycle late.
                    now = System.currentTimeMillis();
                    if (now >= deadline) break;
                    networkPending = 0;
                    for (DatagramSocket s : sockets) {
                        if (!Boolean.TRUE.equals(isFallback.get(s))) networkPending++;
                    }
                    if (ForwardPolicy.fallbackDue(now - start, fallbackSent,
                            networkSent, networkPending)) break;
                    DatagramSocket socket = sockets.get(i);
                    try {
                        DatagramPacket resp = new DatagramPacket(buf, buf.length);
                        socket.receive(resp);
                        if (!Dns.isResponseTo(buf, resp.getLength(), q.id)) continue;
                        if (ForwardPolicy.isHeldFailureRcode(
                                Dns.rcode(buf, resp.getLength()))) {
                            // Hold it: another upstream may still answer well.
                            if (heldFailure == null) {
                                heldFailure = new byte[resp.getLength()];
                                System.arraycopy(buf, 0, heldFailure, 0, resp.getLength());
                                heldLen = resp.getLength();
                            }
                            sockets.remove(i).close();
                            isFallback.remove(socket);
                            continue;
                        }
                        if (gen == generation) health.onSuccess();
                        lastSuccessAt = System.currentTimeMillis();
                        saveHealth(false);
                        writeTun(IpUdp.buildReply(req, buf, resp.getLength()), gen);
                        return;
                    } catch (java.net.SocketTimeoutException e) {
                        // keep polling the others until the deadline
                    } catch (Exception e) {
                        sockets.remove(i).close();   // unreachable upstream: drop it
                        isFallback.remove(socket);
                    }
                }
            }
        } finally {
            for (DatagramSocket socket : sockets) socket.close();
        }
        if (gen != generation || stopFlag) return;
        // Every upstream failed (or the deadline hit): adopt the held
        // SERVFAIL/REFUSED if there is one, else synthesize SERVFAIL.
        if (heldFailure != null) {
            writeTun(IpUdp.buildReply(req, heldFailure, heldLen), gen);
        } else {
            byte[] resp = Dns.buildServfailResponse(req.payload, req.payloadLen, q);
            writeTun(IpUdp.buildReply(req, resp, resp.length), gen);
        }
        // Every upstream failed: they may be stale (network switch the
        // callback missed), so re-detect before the resolver retries.
        refreshUpstreams();
        lastFailureAt = System.currentTimeMillis();
        lastFailureReason = heldFailure != null ? "上游 DNS 回錯誤" : "上游 DNS 沒回應";
        saveHealth(false);
        if (heldFailure != null) {
            // Upstream answered with an error code: the path works, this
            // is not wedge evidence and must not trigger bypass.
            health.onSuccess();
        } else if (chosenNetwork == null) {
            // No underlying network at all: fail-open has nowhere to go;
            // wait for a network instead of flapping TUN + notifications.
            health.resetStreak();
        } else if (health.onFailure(System.currentTimeMillis())
                && running && !isPaused()) {
            // Sustained total failure with zero successes: fail-open.
            // Rebuilding the same wedged path (the old behaviour) left
            // the user offline until they closed the app by hand.
            final int failedGen = gen;
            handler.post(new Runnable() {
                @Override public void run() {
                    synchronized (lifecycleLock) {
                        if (running && !isPaused() && failedGen == generation) {
                            enterBypassLocked("網路查詢持續失敗");
                        }
                    }
                }
            });
        }
    }

    private void writeTun(byte[] packet, int gen) {
        synchronized (writeLock) {
            if (tunOut == null || stopFlag || gen != generation) return;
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
        if (!stateLoaded || statDate == null) return;   // never zero stored stats
        Prefs.saveStats(this, statDate, statToday, statTodayMalicious, statTotal,
                new ArrayList<String>(statRecent));
    }

    /** Full stop with honest state. Caller must hold lifecycleLock. */
    private void stopVpnLocked() {
        unregisterNetworkCallback();
        handler.removeCallbacks(resumeRunnable);
        handler.removeCallbacks(bypassRunnable);
        handler.removeCallbacks(watchdogRunnable);
        teardownTunLocked();
        running = false;
        readerAlive = false;
        pausedUntil = 0;
        bypassUntil = 0;
        Prefs.setPausedUntil(this, 0);
        Prefs.setBypassUntil(this, 0);
        Prefs.setRunning(this, false);
        if (stateLoaded) {
            synchronized (diagRecent) {
                Prefs.saveDiagRecent(this, new ArrayList<String>(diagRecent));
            }
        }
        saveHealth(true);
        stopForeground(true);
        requestTileUpdate(this);
    }

    @Override
    public void onRevoke() {
        synchronized (lifecycleLock) {
            if (running) stopVpnLocked();
        }
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        synchronized (lifecycleLock) {
            // Only a service that actually ran cleans up; an instance that
            // was created by a stray control intent must not clear a
            // persisted pause or stored stats.
            if (running) stopVpnLocked();
        }
        super.onDestroy();
    }

    /** Persist a plain diagnostics snapshot (local only). Throttled unless
     *  forced, since forwarding threads call this often. */
    private void saveHealth(boolean force) {
        long now = System.currentTimeMillis();
        if (!force && now - lastHealthSave < 5000) return;
        lastHealthSave = now;
        SimpleDateFormat fmt = new SimpleDateFormat("MM-dd HH:mm:ss", Locale.US);
        StringBuilder sb = new StringBuilder();
        sb.append("目前上游 DNS：");
        List<InetAddress> ups = upstreams;
        if (ups == null || ups.isEmpty()) sb.append("（無，改問備援）");
        else {
            for (int i = 0; i < ups.size(); i++) {
                if (i > 0) sb.append("、");
                sb.append(ups.get(i).getHostAddress());
            }
        }
        sb.append("\n讀取執行緒：").append(readerAlive ? "運作中" : "未運作");
        sb.append("\n最後成功：").append(lastSuccessAt > 0
                ? fmt.format(new Date(lastSuccessAt)) : "（尚無）");
        sb.append("\n最後失敗：").append(lastFailureAt > 0
                ? fmt.format(new Date(lastFailureAt)) + "（" + lastFailureReason + "）"
                : "（尚無）");
        if (isBypassed()) {
            sb.append("\n自動放行中，約 ")
              .append(Prefs.pauseMinutesLeft(bypassUntil, now))
              .append(" 分鐘後自動恢復擋廣告");
        }
        List<String> log = Prefs.bypassLog(this);
        if (!log.isEmpty()) {
            sb.append("\n自動放行紀錄：");
            for (String e : log) sb.append("\n・").append(e);
        }
        String text = sb.toString();
        if (!text.equals(lastHealthText)) {
            lastHealthText = text;
            Prefs.saveHealth(this, text);
        }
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
        boolean bypassed = isBypassed();
        Intent pause = new Intent(this, AdBlockVpnService.class);
        pause.setAction((paused || bypassed) ? ACTION_RESUME : ACTION_PAUSE);
        PendingIntent pausePi = PendingIntent.getService(this, 2, pause,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder nb = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL)
                : new Notification.Builder(this);
        return nb
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle(bypassed ? "廣告結界自動放行中"
                        : paused ? "廣告結界暫停中" : "廣告結界運作中")
                .setContentText(bypassed
                        ? "網路異常，已自動暫停擋廣告，稍後自動恢復"
                        : paused
                        ? "約 " + Prefs.pauseMinutesLeft(pausedUntil, System.currentTimeMillis())
                                + " 分鐘後自動恢復擋廣告"
                        : "只過濾 DNS 查詢；網路 DNS 沒回應時改問備援 DNS（1.1.1.1、8.8.8.8）")
                .setContentIntent(openPi)
                .addAction(android.R.drawable.ic_media_pause,
                        (paused || bypassed) ? "立即恢復" : "暫停 5 分鐘", pausePi)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "關閉", stopPi)
                .setOngoing(true)
                .build();
    }
}
