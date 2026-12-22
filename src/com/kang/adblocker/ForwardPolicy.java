package com.kang.adblocker;

/**
 * Pure forwarding decisions (no Android deps, desktop-testable): when public
 * fallback resolvers may be contacted, which upstream answers must be held
 * back instead of winning the race, and the forwarding pool sizing.
 */
public final class ForwardPolicy {
    private ForwardPolicy() {}

    // core == max so the pool actually grows to 32 workers before queueing;
    // with core < max, ThreadPoolExecutor fills the queue first and the
    // extra threads (and fail-fast rejection) never happen.
    public static final int POOL_CORE = 32;
    public static final int POOL_MAX = 32;
    public static final int POOL_QUEUE = 64;

    // Public fallbacks (1.1.1.1 / 8.8.8.8) are only contacted if the
    // network's own DNS has not produced a usable answer within this delay,
    // so normal queries never leave the network's own resolver.
    public static final long FALLBACK_DELAY_MS = 400;
    public static final int DEADLINE_MS = 2500;

    public static final int RCODE_SERVFAIL = 2;
    public static final int RCODE_REFUSED = 5;

    /**
     * SERVFAIL / REFUSED from one upstream must not beat a slower good
     * answer from another: hold it and only adopt it when every upstream
     * has failed or the deadline expires. NXDOMAIN etc. are real answers.
     */
    public static boolean isHeldFailureRcode(int rcode) {
        return rcode == RCODE_SERVFAIL || rcode == RCODE_REFUSED;
    }

    /**
     * Whether fallback resolvers should be sent the query now.
     *
     * @param elapsedMs     time since the query was first sent
     * @param fallbackSent  fallbacks already contacted for this query
     * @param networkSent   network DNS servers successfully sent to
     * @param networkPending network sockets still awaiting an answer
     */
    public static boolean fallbackDue(long elapsedMs, boolean fallbackSent,
                                      int networkSent, int networkPending) {
        if (fallbackSent) return false;
        if (networkSent == 0) return true;        // no network DNS at all
        if (networkPending == 0) return true;     // all network DNS failed fast
        return elapsedMs >= FALLBACK_DELAY_MS;    // network DNS too slow
    }
}
