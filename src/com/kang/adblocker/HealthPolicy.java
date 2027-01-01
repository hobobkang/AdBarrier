package com.kang.adblocker;

import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Pure failure-exit decisions (no Android deps, desktop-testable).
 *
 * A resident DNS filter must never drag the whole device offline: when
 * forwarding keeps failing with zero successes, the service tears the TUN
 * down and lets DNS go straight to the system resolver (fail-open), then
 * retries after a while. A burst of failures during a network switch is
 * not enough -- failures must be sustained, so a switch that recovers in
 * a few seconds never triggers a bypass.
 */
public final class HealthPolicy {
    private HealthPolicy() {}

    /** Consecutive total forwarding failures needed before bypass. */
    public static final int FAIL_COUNT = 8;
    /** ...sustained over at least this long with zero successes. */
    public static final long FAIL_WINDOW_MS = 15 * 1000L;
    /** Bypass lengths; repeated failures back off so a broken network does
     *  not flap between filtering and bypass every minute. */
    public static final long[] BYPASS_MS = {60 * 1000L, 120 * 1000L, 300 * 1000L};
    /** Reader-thread deaths inside the window that still get a rebuild;
     *  beyond that, bypass instead of rebuilding in a loop. */
    public static final int READER_REBUILD_LIMIT = 3;
    public static final long READER_DEATH_WINDOW_MS = 5 * 60 * 1000L;

    public static final int ACTION_REBUILD = 1;
    public static final int ACTION_BYPASS = 2;

    public static long bypassDurationMs(int level) {
        if (level < 0) level = 0;
        if (level >= BYPASS_MS.length) level = BYPASS_MS.length - 1;
        return BYPASS_MS[level];
    }

    /**
     * Score a candidate underlying network; higher wins. Validated internet
     * matters most (a Wi-Fi stuck behind a login page must not beat working
     * mobile data), then unmetered Wi-Fi/Ethernet over cellular.
     */
    public static int networkScore(boolean internet, boolean validated,
                                   boolean wifiOrEthernet, boolean metered,
                                   boolean isActive) {
        if (!internet) return -1;
        int score = 0;
        if (validated) score += 100;
        if (wifiOrEthernet) score += 10;
        if (!metered) score += 5;
        if (isActive) score += 1;
        return score;
    }

    /** Stateful tracker; all times are caller-supplied epoch millis. */
    public static final class Tracker {
        private int failStreak = 0;
        private long streakStart = 0;
        private int bypassLevel = 0;
        private final Deque<Long> readerDeaths = new ArrayDeque<Long>();

        /** A usable upstream answer: the path works, forget failures and
         *  reset bypass backoff. */
        public synchronized void onSuccess() {
            failStreak = 0;
            streakStart = 0;
            bypassLevel = 0;
        }

        /**
         * One query failed on every upstream. Returns true exactly once
         * when failures are sustained enough to enter fail-open bypass.
         */
        public synchronized boolean onFailure(long now) {
            if (failStreak == 0) streakStart = now;
            failStreak++;
            if (failStreak >= FAIL_COUNT && now - streakStart >= FAIL_WINDOW_MS) {
                failStreak = 0;
                streakStart = 0;
                return true;
            }
            return false;
        }

        public synchronized int failStreak() { return failStreak; }

        /** Forget the current failure streak without touching bypass
         *  backoff. Called on every TUN teardown/rebuild: failures from
         *  before a bypass/pause must not combine with one failure after
         *  recovery to re-trigger bypass instantly. */
        public synchronized void resetStreak() {
            failStreak = 0;
            streakStart = 0;
        }

        /** Duration for the next bypass; each bypass without an intervening
         *  success backs off further. */
        public synchronized long nextBypassMs() {
            long ms = bypassDurationMs(bypassLevel);
            if (bypassLevel < BYPASS_MS.length - 1) bypassLevel++;
            return ms;
        }

        public synchronized int bypassLevel() { return bypassLevel; }

        /**
         * The TUN reader thread died while it should be alive. Rebuild a
         * few times; if it keeps dying, bypass instead of looping.
         */
        public synchronized int onReaderDeath(long now) {
            while (!readerDeaths.isEmpty()
                    && now - readerDeaths.peekFirst() > READER_DEATH_WINDOW_MS) {
                readerDeaths.pollFirst();
            }
            readerDeaths.addLast(now);
            return readerDeaths.size() <= READER_REBUILD_LIMIT
                    ? ACTION_REBUILD : ACTION_BYPASS;
        }
    }
}
