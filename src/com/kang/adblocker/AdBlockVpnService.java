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

    public static boolean isPaused() {
        return running && pausedUntil > System.currentTimeMillis();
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
    private final java.util.concurrent.atomic.AtomicInteger consecutiveFailures =
            new java.util.concurrent.atomic.AtomicInteger(0);
    private final java.util.concurrent.atomic.AtomicBoolean autoRestartPending =
            new java.util.concurrent.atomic.AtomicBoolean(false);
    private volatile long lastAutoRestart = 0;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable resumeRunnable = new Runnable() {
        @Override public void run() { expirePause(); }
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
                handler.removeCallbacks(resumeRunnable);
                if (tun == null) startVpnLocked();   // rebuild TUN after a real pause
                if (!running) return START_NOT_STICKY;  // establish failed, already stopped
                updateNotification();
                requestTileUpdate(this);
                return START_STICKY;
            }
            if (ACTION_RESTART.equals(action)) {
                // While paused there is no TUN to restart; the new settings
                // are picked up when the pause expires and the TUN rebuilds.
                if (!isPaused()) restartVpnLocked();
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
                if (tun == null && !isPaused()) startVpnLocked();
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
        pausedUntil = Prefs.normalizePausedUntil(stored, now);
        if (stored != pausedUntil) Prefs.setPausedUntil(this, pausedUntil);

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

        if (isPaused()) {
            // Still paused: no TUN, just the resume timer + honest notice.
            scheduleResume();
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

    /** Close TUN + pool but keep the service (and foreground notification)
     *  alive. Used by pause (real bypass) and restart. Caller holds lock. */
    private void teardownTunLocked() {
        generation++;            // stale readers/forwards stop touching state
        stopFlag = true;
        flushStats();
        if (pool != null) { pool.shutdownNow(); pool = null; }
        ParcelFileDescriptor pfd = tun;
        tun = null;
        FileInputStream in = tunIn;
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
        if (pfd != null) {
            try { pfd.close(); } catch (IOException ignored) {}
        }
        if (in != null) {
            try { in.close(); } catch (IOException ignored) {}
        }
        synchronized (writeLock) {
            if (tunOut != null) {
                try { tunOut.close(); } catch (IOException ignored) {}
                tunOut = null;
            }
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
    private List<InetAddress> detectUpstreams() {
        List<InetAddress> list = new ArrayList<InetAddress>();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                // Active network first (when it is not our own VPN), then the rest.
                List<Network> nets = new ArrayList<Network>();
                if (active != null) nets.add(active);
                for (Network n : cm.getAllNetworks()) if (!n.equals(active)) nets.add(n);
                for (Network n : nets) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                    LinkProperties lp = cm.getLinkProperties(n);
                    if (lp == null) continue;
                    for (InetAddress a : lp.getDnsServers()) {
                        String h = a.getHostAddress();
                        if (h != null && !h.equals(DNS4) && !h.startsWith("fd00:1:")
                                && !list.contains(a)) list.add(a);
                    }
                    if (!list.isEmpty() && n.equals(active)) break;
                }
            }
        } catch (Exception ignored) {}
        return list;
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
            List<InetAddress> fresh = detectUpstreams();
            if (!fresh.isEmpty()) {
                upstreams = fresh;
                upstreamsAt = System.currentTimeMillis();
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
        byte[] buf = new byte[32767];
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
            handle(packet, len, gen);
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
                        consecutiveFailures.set(0);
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
        if (consecutiveFailures.incrementAndGet() >= 8
                && System.currentTimeMillis() - lastAutoRestart > 60 * 1000L
                && running && !isPaused()
                && autoRestartPending.compareAndSet(false, true)) {
            lastAutoRestart = System.currentTimeMillis();
            consecutiveFailures.set(0);
            final int failedGen = gen;
            handler.post(new Runnable() {
                @Override public void run() {
                    autoRestartPending.set(false);
                    synchronized (lifecycleLock) {
                        // Only rebuild the same TUN generation that failed;
                        // a pause/restart in between makes this stale.
                        if (running && !isPaused() && failedGen == generation) {
                            restartVpnLocked();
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
        teardownTunLocked();
        running = false;
        pausedUntil = 0;
        Prefs.setPausedUntil(this, 0);
        Prefs.setRunning(this, false);
        if (stateLoaded) {
            synchronized (diagRecent) {
                Prefs.saveDiagRecent(this, new ArrayList<String>(diagRecent));
            }
        }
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
                        : "只過濾 DNS 查詢；網路 DNS 沒回應時改問備援 DNS（1.1.1.1、8.8.8.8）")
                .setContentIntent(openPi)
                .addAction(android.R.drawable.ic_media_pause,
                        paused ? "立即恢復" : "暫停 5 分鐘", pausePi)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "關閉", stopPi)
                .setOngoing(true)
                .build();
    }
}
