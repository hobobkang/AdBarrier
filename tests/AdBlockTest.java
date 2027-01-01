import com.kang.adblocker.BlockRules;
import com.kang.adblocker.Dns;
import com.kang.adblocker.ForwardPolicy;
import com.kang.adblocker.HealthPolicy;
import com.kang.adblocker.IpUdp;
import com.kang.adblocker.Prefs;
import com.kang.adblocker.UpdateCheck;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.HashSet;

/** Desktop tests: DNS parse/blocked-response, IPv4/IPv6 UDP round-trip + checksums, rule matching. */
public class AdBlockTest {
    static int checks = 0;

    static void ok(boolean cond, String msg) {
        checks++;
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    static byte[] dnsQuery(int id, String name, int qtype, boolean edns) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(id >> 8); o.write(id & 0xff);
        o.write(0x01); o.write(0x00);            // RD
        o.write(0); o.write(1);                  // QDCOUNT
        o.write(0); o.write(0);
        o.write(0); o.write(0);
        o.write(0); o.write(edns ? 1 : 0);       // ARCOUNT
        for (String label : name.split("\\.")) {
            o.write(label.length());
            for (char c : label.toCharArray()) o.write(c);
        }
        o.write(0);
        o.write(qtype >> 8); o.write(qtype & 0xff);
        o.write(0); o.write(1);
        if (edns) {                              // OPT record
            o.write(0); o.write(0); o.write(41);
            o.write(0x10); o.write(0x00);
            o.write(0); o.write(0); o.write(0); o.write(0);
            o.write(0); o.write(0);
        }
        return o.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        // --- DNS parsing ---
        byte[] q1 = dnsQuery(0x1234, "googleads.g.doubleclick.net", 1, true);
        Dns.Query p1 = Dns.parseQuery(q1, q1.length);
        ok(p1 != null, "parse A query");
        ok(p1.id == 0x1234, "id");
        ok("googleads.g.doubleclick.net".equals(p1.name), "name: " + p1.name);
        ok(p1.qtype == 1, "qtype A");

        byte[] q2 = dnsQuery(0x99, "Example.COM", 28, false);
        Dns.Query p2 = Dns.parseQuery(q2, q2.length);
        ok(p2 != null && "example.com".equals(p2.name) && p2.qtype == 28, "parse AAAA + lowercase");

        ok(Dns.parseQuery(new byte[10], 10) == null, "short packet rejected");
        byte[] resp = dnsQuery(1, "a.com", 1, false);
        resp[2] = (byte) 0x81; resp[3] = (byte) 0x80;   // QR=1
        ok(Dns.parseQuery(resp, resp.length) == null, "response rejected as query");
        byte[] trunc = Arrays.copyOf(q1, 16);
        ok(Dns.parseQuery(trunc, trunc.length) == null, "truncated rejected");

        // --- Blocked responses ---
        byte[] blocked = Dns.buildBlockedResponse(q1, q1.length, p1);
        ok(((blocked[2] & 0x80) != 0), "QR set");
        ok((blocked[3] & 0x0f) == 0, "RCODE NOERROR");
        ok((((blocked[6] & 0xff) << 8) | (blocked[7] & 0xff)) == 1, "ANCOUNT=1");
        ok((((blocked[10] & 0xff) << 8) | (blocked[11] & 0xff)) == 0, "ARCOUNT=0 (EDNS dropped)");
        int ansOff = p1.questionEnd;
        ok((blocked[ansOff] & 0xff) == 0xc0 && (blocked[ansOff + 1] & 0xff) == 0x0c, "answer name pointer");
        ok(blocked[blocked.length - 1] == 0 && blocked[blocked.length - 4] == 0, "A answer 0.0.0.0");

        byte[] blocked6 = Dns.buildBlockedResponse(q2, q2.length, p2);
        ok(blocked6.length == p2.questionEnd + 12 + 16, "AAAA answer length");
        boolean allZero = true;
        for (int i = blocked6.length - 16; i < blocked6.length; i++) if (blocked6[i] != 0) allZero = false;
        ok(allZero, "AAAA answer ::");

        byte[] qHttps = dnsQuery(7, "example.com", 65, false);   // HTTPS/SVCB
        Dns.Query pH = Dns.parseQuery(qHttps, qHttps.length);
        byte[] blockedH = Dns.buildBlockedResponse(qHttps, qHttps.length, pH);
        ok((((blockedH[6] & 0xff) << 8) | (blockedH[7] & 0xff)) == 0, "HTTPS type -> NODATA");

        // --- IPv4 UDP round trip ---
        byte[] src4 = {10, 8, 0, 2}, dst4 = {10, 8, 0, 1};
        byte[] pkt4 = IpUdp.build4(src4, dst4, 53000, 53, q1, q1.length);
        IpUdp.Packet pk4 = IpUdp.parse(pkt4, pkt4.length);
        ok(pk4 != null && pk4.version == 4 && pk4.dstPort == 53 && pk4.srcPort == 53000, "v4 parse");
        ok(Arrays.equals(pk4.payload, q1), "v4 payload intact");
        ok(IpUdp.checksum(pkt4, 0, 20) == 0, "v4 header checksum valid");
        ok(verifyUdpChecksum(4, pkt4, 20) == 0, "v4 UDP checksum valid");
        byte[] reply4 = IpUdp.buildReply(pk4, blocked, blocked.length);
        IpUdp.Packet rp4 = IpUdp.parse(reply4, reply4.length);
        ok(rp4 != null && rp4.srcPort == 53 && rp4.dstPort == 53000, "v4 reply ports swapped");
        ok(Arrays.equals(rp4.srcAddr, dst4) && Arrays.equals(rp4.dstAddr, src4), "v4 reply addrs swapped");
        ok(verifyUdpChecksum(4, reply4, 20) == 0, "v4 reply UDP checksum valid");

        // --- IPv6 UDP round trip ---
        byte[] src6 = new byte[16], dst6 = new byte[16];
        src6[0] = (byte) 0xfd; src6[15] = 2;
        dst6[0] = (byte) 0xfd; dst6[15] = 1;
        byte[] pkt6 = IpUdp.build6(src6, dst6, 53001, 53, q2, q2.length);
        IpUdp.Packet pk6 = IpUdp.parse(pkt6, pkt6.length);
        ok(pk6 != null && pk6.version == 6 && pk6.dstPort == 53, "v6 parse");
        ok(Arrays.equals(pk6.payload, q2), "v6 payload intact");
        ok(verifyUdpChecksum(6, pkt6, 40) == 0, "v6 UDP checksum valid");
        byte[] reply6 = IpUdp.buildReply(pk6, blocked6, blocked6.length);
        ok(verifyUdpChecksum(6, reply6, 40) == 0, "v6 reply UDP checksum valid");
        ok(IpUdp.parse(new byte[]{0x60, 0, 0}, 3) == null, "short v6 rejected");
        byte[] tcp = IpUdp.build4(src4, dst4, 1, 2, q1, q1.length);
        tcp[9] = 6;
        ok(IpUdp.parse(tcp, tcp.length) == null, "non-UDP rejected");

        // --- Rules ---
        BlockRules rules = new BlockRules();
        ok(rules.isBlocked("doubleclick.net"), "builtin exact");
        ok(rules.isBlocked("googleads.g.doubleclick.net"), "builtin subdomain");
        ok(!rules.isBlocked("example.com"), "normal domain allowed");
        ok(!rules.isBlocked("notdoubleclick.net"), "suffix must be label-aligned");
        ok(!rules.isBlocked("doubleclick.net.evil.com"), "blocked name as subdomain of other allowed");
        ok(rules.builtinCount() > 150, "builtin count " + rules.builtinCount());
        // Taiwan ad networks added vc2
        ok(rules.isBlocked("ssp.tenmax.io"), "tenmax ssp blocked");
        ok(rules.isBlocked("api.popin.cc"), "popin blocked");
        ok(rules.isBlocked("onead.onevision.com.tw"), "onead blocked");
        ok(rules.isBlocked("ussp.hinet.net"), "hinet ussp blocked");
        ok(!rules.isBlocked("www.hinet.net"), "hinet content not blocked");
        ok(!rules.isBlocked("www.4gamers.com.tw"), "4gamers itself not blocked");
        ok(!rules.isBlocked("www.google.com"), "google content not blocked");
        // DoH endpoints added vc3 (secure DNS bypass)
        ok(rules.isBlocked("dns.google"), "google doh blocked");
        ok(rules.isBlocked("cloudflare-dns.com"), "cloudflare doh blocked");
        ok(rules.isBlocked("mozilla.cloudflare-dns.com"), "mozilla doh blocked");
        ok(rules.isBlocked("chrome.cloudflare-dns.com"), "chrome doh blocked");
        ok(rules.isBlocked("dns.quad9.net"), "quad9 doh blocked");
        ok(rules.isBlocked("doh.opendns.com"), "opendns doh blocked");
        ok(rules.isBlocked("dns.adguard-dns.com"), "adguard doh blocked");
        ok(rules.isBlocked("dns.nextdns.io"), "nextdns doh blocked");
        ok(rules.isBlocked("dns.alidns.com"), "alidns doh blocked");
        ok(rules.isBlocked("doh.pub"), "dnspod doh blocked");
        ok(!rules.isBlocked("google.com"), "google.com itself not blocked");
        ok(!rules.isBlocked("www.cloudflare.com"), "cloudflare.com itself not blocked");
        ok(!rules.isBlocked("nextdns.io"), "nextdns.io itself not blocked");

        rules.setUserLists(new HashSet<String>(Arrays.asList("doubleclick.net")),
                new HashSet<String>(Arrays.asList("ads.example.com")));
        ok(!rules.isBlocked("googleads.g.doubleclick.net"), "whitelist wins over builtin");
        ok(rules.isBlocked("x.ads.example.com"), "user block subdomain");
        ok(!rules.isBlocked("example.com"), "user block does not overreach");

        ok("ads.example.com".equals(BlockRules.normalize("https://Ads.Example.com/path")), "normalize url");
        ok("example.com".equals(BlockRules.normalize("*.example.com.")), "normalize wildcard/dot");
        ok(BlockRules.normalize("not a domain") == null, "normalize rejects spaces");
        ok(BlockRules.normalize("localhost") == null, "normalize rejects no-dot");
        ok(BlockRules.normalize("") == null, "normalize rejects empty");

        // Malicious / scam blocking (vc7)
        BlockRules mal = new BlockRules();
        ok(mal.category("cathay-tw.com") == BlockRules.CAT_MALICIOUS, "scam domain malicious");
        ok(mal.category("park.cathay-tw.com") == BlockRules.CAT_MALICIOUS, "scam subdomain malicious");
        ok(mal.category("amazon-taiwan.shop") == BlockRules.CAT_MALICIOUS, "fake amazon malicious");
        ok(mal.category("myship-711-com-tw.example.top") == BlockRules.CAT_MALICIOUS, "fake myship pattern");
        ok(mal.category("famistore.famiport.com.tw.example.fun") == BlockRules.CAT_MALICIOUS, "fake famistore pattern");
        ok(mal.category("www.cathaybk.com.tw") == BlockRules.CAT_ALLOW, "real cathay bank allowed");
        ok(mal.category("www.7-11.com.tw") == BlockRules.CAT_ALLOW, "real 7-11 allowed");
        ok(mal.category("doubleclick.net") == BlockRules.CAT_AD, "ad category distinct");
        ok(BlockRules.maliciousCount() > 100, "malicious count " + BlockRules.maliciousCount());
        mal.setMaliciousEnabled(false);
        ok(mal.category("cathay-tw.com") == BlockRules.CAT_ALLOW, "malicious toggle off allows");
        mal.setMaliciousEnabled(true);
        mal.setUserLists(new HashSet<String>(Arrays.asList("cathay-tw.com")), null);
        ok(mal.category("park.cathay-tw.com") == BlockRules.CAT_ALLOW, "whitelist wins over malicious");

        // Pause countdown helper (vc6)
        ok(Prefs.pauseMinutesLeft(0, 1000) == 0, "not paused -> 0");
        ok(Prefs.pauseMinutesLeft(1000, 2000) == 0, "expired -> 0");
        ok(Prefs.pauseMinutesLeft(1000 + 5 * 60000, 1000) == 5, "5 min left");
        ok(Prefs.pauseMinutesLeft(1000 + 4 * 60000 + 1, 1000) == 5, "rounds up");
        ok(Prefs.pauseMinutesLeft(1000 + 30000, 1000) == 1, "last minute -> 1");


        // SERVFAIL on upstream failure (vc8): fail fast instead of dropping
        byte[] sf = Dns.buildServfailResponse(q1, q1.length, p1);
        ok((sf[2] & 0x80) != 0, "servfail QR set");
        ok((sf[3] & 0x0f) == 2, "servfail RCODE=2");
        ok((((sf[0] & 0xff) << 8) | (sf[1] & 0xff)) == 0x1234, "servfail id copied");
        ok((((sf[6] & 0xff) << 8) | (sf[7] & 0xff)) == 0, "servfail ANCOUNT=0");
        ok(sf.length == p1.questionEnd, "servfail keeps question only");
        ok(Dns.isResponseTo(sf, sf.length, 0x1234), "isResponseTo match");
        ok(!Dns.isResponseTo(sf, sf.length, 0x9999), "isResponseTo wrong id");
        ok(!Dns.isResponseTo(q1, q1.length, 0x1234), "isResponseTo query is not response");
        ok(!Dns.isResponseTo(new byte[5], 5, 1), "isResponseTo short rejected");
        // YT Music / Google content domains must not be blocked (vc8 regression)
        ok(!rules.isBlocked("music.youtube.com"), "yt music allowed");
        ok(!rules.isBlocked("rr1---sn.googlevideo.com"), "googlevideo allowed");
        ok(!rules.isBlocked("i.ytimg.com"), "ytimg allowed");
        ok(!rules.isBlocked("www.googleapis.com"), "googleapis allowed");

        // --- vc9 / v1.1: RCODE handling (B4) ---
        ok(Dns.rcode(sf, sf.length) == 2, "rcode servfail=2");
        ok(Dns.rcode(blocked, blocked.length) == 0, "rcode noerror=0");
        byte[] refused = Dns.buildServfailResponse(q1, q1.length, p1);
        refused[3] = (byte) ((refused[3] & 0xf0) | 5);   // RCODE=REFUSED
        ok(Dns.rcode(refused, refused.length) == 5, "rcode refused=5");
        byte[] nxdomain = Dns.buildServfailResponse(q1, q1.length, p1);
        nxdomain[3] = (byte) ((nxdomain[3] & 0xf0) | 3);  // RCODE=NXDOMAIN
        ok(Dns.rcode(nxdomain, nxdomain.length) == 3, "rcode nxdomain=3");
        ok(Dns.rcode(new byte[5], 5) == -1, "rcode short=-1");
        ok(Dns.rcode(null, 0) == -1, "rcode null=-1");
        ok(ForwardPolicy.isHeldFailureRcode(2), "SERVFAIL held back");
        ok(ForwardPolicy.isHeldFailureRcode(5), "REFUSED held back");
        ok(!ForwardPolicy.isHeldFailureRcode(0), "NOERROR wins immediately");
        ok(!ForwardPolicy.isHeldFailureRcode(3), "NXDOMAIN is a real answer");
        ok(!ForwardPolicy.isHeldFailureRcode(1), "FORMERR not held");
        ok(!ForwardPolicy.isHeldFailureRcode(-1), "invalid rcode not held");

        // --- vc9: fallback only when network DNS fails / is slow (B4) ---
        ok(ForwardPolicy.FALLBACK_DELAY_MS >= 300 && ForwardPolicy.FALLBACK_DELAY_MS <= 500,
                "fallback delay 300-500ms: " + ForwardPolicy.FALLBACK_DELAY_MS);
        ok(!ForwardPolicy.fallbackDue(0, false, 2, 2), "no fallback at t=0");
        ok(!ForwardPolicy.fallbackDue(ForwardPolicy.FALLBACK_DELAY_MS - 1, false, 2, 2),
                "no fallback before delay while network pending");
        ok(ForwardPolicy.fallbackDue(ForwardPolicy.FALLBACK_DELAY_MS, false, 2, 2),
                "fallback due at delay while network pending");
        ok(ForwardPolicy.fallbackDue(0, false, 0, 0), "fallback immediate if no network DNS");
        ok(ForwardPolicy.fallbackDue(10, false, 2, 0),
                "fallback immediate once all network DNS failed fast");
        ok(!ForwardPolicy.fallbackDue(10000, true, 2, 0), "fallback sent only once");

        // --- vc9: pause restore normalization (B1) ---
        ok(Prefs.normalizePausedUntil(5000, 1000) == 5000, "unexpired pause honoured");
        ok(Prefs.normalizePausedUntil(1000, 1000) == 0, "pause expiring now cleared");
        ok(Prefs.normalizePausedUntil(500, 1000) == 0, "expired pause cleared");
        ok(Prefs.normalizePausedUntil(0, 1000) == 0, "no pause stays none");

        // --- vc9: pool sizing actually reaches max and rejects (B5) ---
        ok(ForwardPolicy.POOL_CORE == ForwardPolicy.POOL_MAX, "pool core==max");
        ok(ForwardPolicy.POOL_MAX == 32, "pool max 32");
        testPoolSaturation();


        // --- v1.2 update check: parse + compare (local ahead must not prompt) ---
        StringBuilder digest = new StringBuilder();
        for (int i = 0; i < 64; i++) digest.append('a');
        String json = "{\"tag_name\":\"v1.2\",\"body\":\"notes\\nversionCode: 12\","
                + "\"assets\":[{\"name\":\"AdBarrier-v1.2.apk\",\"size\":812455,"
                + "\"digest\":\"sha256:" + digest + "\","
                + "\"browser_download_url\":\"https://github.com/hobobkang/AdBarrier/releases/download/v1.2/AdBarrier-v1.2.apk\"}]}";
        UpdateCheck.Release rel = UpdateCheck.parseLatest(json);
        ok(rel != null && "1.2".equals(rel.version) && rel.versionCode == 12
                && rel.assetSize == 812455 && rel.sha256.length() == 64
                && rel.downloadUrl.endsWith(".apk"), "update parse");
        ok(UpdateCheck.isNewer(rel, "1.1", 9), "1.2 newer than 1.1");
        ok(!UpdateCheck.isNewer(rel, "1.2", 12), "same build not newer");
        UpdateCheck.Release sameName = UpdateCheck.parseLatest(
                "{\"tag_name\":\"v1.1\",\"body\":\"versionCode: 9\"}");
        ok(!UpdateCheck.isNewer(sameName, "1.1", 11), "local vc11 ahead of gh vc9");
        ok(UpdateCheck.isNewer(sameName, "1.1", 8), "same name higher vc newer");
        ok(UpdateCheck.parseLatest("{\"tag_name\":\"v9.9\",\"assets\":[{\"name\":\"x.apk\","
                + "\"browser_download_url\":\"https://evil.example/x.apk\"}]}")
                .downloadUrl.equals(UpdateCheck.RELEASES_PAGE), "foreign download rejected");
        ok(UpdateCheck.shouldCheck(0, 1000) && !UpdateCheck.shouldCheck(1000, 2000),
                "daily gate");


        // Multi-asset: size/digest must pair with the APK asset, not the first.
        String multi = "{\"tag_name\":\"v1.3\",\"body\":\"x\",\"assets\":["
                + "{\"name\":\"checksum.txt\",\"size\":111,"
                + "\"browser_download_url\":\"https://github.com/hobobkang/AdBarrier/releases/download/v1.3/checksum.txt\"},"
                + "{\"name\":\"AdBarrier-v1.3.apk\",\"size\":222,"
                + "\"digest\":\"sha256:" + digest + "\","
                + "\"browser_download_url\":\"https://github.com/hobobkang/AdBarrier/releases/download/v1.3/AdBarrier-v1.3.apk\"}]}";
        UpdateCheck.Release m = UpdateCheck.parseLatest(multi);
        ok(m.assetSize == 222 && m.sha256.length() == 64
                && m.downloadUrl.endsWith("AdBarrier-v1.3.apk"), "multi-asset pairing");
        ok(!UpdateCheck.isOfficialApkUrl(
                "https://github.com/hobobkang/AdBarrier/../../evil/x/releases/download/v1/x.apk"),
                "traversal rejected");
        ok(!UpdateCheck.isOfficialApkUrl(
                "https://github.com/hobobkang/AdBarrier/releases/download/v1.3/x.apk?y=1"),
                "query rejected");
        ok(UpdateCheck.isOfficialApkUrl(
                "https://github.com/hobobkang/AdBarrier/releases/download/v1.3/AdBarrier-v1.3.apk"),
                "official url accepted");

        // --- vc14: fail-open health policy ---
        // Network switch burst: many failures in 2s, then success -> no bypass.
        HealthPolicy.Tracker h1 = new HealthPolicy.Tracker();
        boolean bypass = false;
        for (int i = 0; i < 20; i++) bypass |= h1.onFailure(1000 + i * 100);
        ok(!bypass, "switch burst failures do not bypass");
        h1.onSuccess();
        ok(h1.failStreak() == 0, "success resets failure streak");
        // Sustained failure: 8+ failures spanning >=15s, zero success -> bypass once.
        HealthPolicy.Tracker h2 = new HealthPolicy.Tracker();
        bypass = false;
        for (int i = 0; i < 7; i++) bypass |= h2.onFailure(i * 3000L);
        ok(!bypass, "7 sustained failures not yet bypass");
        ok(h2.onFailure(21000), "8th sustained failure triggers bypass");
        ok(!h2.onFailure(22000), "bypass triggers once, streak reset");
        // Backoff escalates without success, resets after success.
        HealthPolicy.Tracker h3 = new HealthPolicy.Tracker();
        ok(h3.nextBypassMs() == 60000, "first bypass 60s");
        ok(h3.nextBypassMs() == 120000, "second bypass 120s");
        ok(h3.nextBypassMs() == 300000, "third bypass 300s");
        ok(h3.nextBypassMs() == 300000, "bypass capped at 300s");
        h3.onSuccess();
        ok(h3.nextBypassMs() == 60000, "success resets bypass backoff");
        // Reader deaths: rebuild a few times, then bypass; old deaths expire.
        HealthPolicy.Tracker h4 = new HealthPolicy.Tracker();
        ok(h4.onReaderDeath(0) == HealthPolicy.ACTION_REBUILD, "reader death 1 rebuild");
        ok(h4.onReaderDeath(1000) == HealthPolicy.ACTION_REBUILD, "reader death 2 rebuild");
        ok(h4.onReaderDeath(2000) == HealthPolicy.ACTION_REBUILD, "reader death 3 rebuild");
        ok(h4.onReaderDeath(3000) == HealthPolicy.ACTION_BYPASS, "reader death 4 bypass");
        HealthPolicy.Tracker h5 = new HealthPolicy.Tracker();
        h5.onReaderDeath(0); h5.onReaderDeath(1000); h5.onReaderDeath(2000);
        ok(h5.onReaderDeath(HealthPolicy.READER_DEATH_WINDOW_MS + 3000)
                == HealthPolicy.ACTION_REBUILD, "old reader deaths expire from window");
        // Underlying network choice: validated beats unvalidated Wi-Fi
        // (login page), Wi-Fi beats cellular when both validated.
        ok(HealthPolicy.networkScore(true, true, false, true, false)
                > HealthPolicy.networkScore(true, false, true, false, false),
                "validated cellular beats unvalidated wifi");
        ok(HealthPolicy.networkScore(true, true, true, false, false)
                > HealthPolicy.networkScore(true, true, false, true, false),
                "validated wifi beats validated cellular");
        ok(HealthPolicy.networkScore(false, true, true, false, true) == -1,
                "no-internet network rejected");

        // Streak must not survive bypass/pause teardown (review blocker):
        // trigger bypass, feed more in-flight failures, teardown resets,
        // one failure after recovery must not re-trigger.
        HealthPolicy.Tracker h6 = new HealthPolicy.Tracker();
        for (int i = 0; i < 7; i++) h6.onFailure(i * 3000L);
        ok(h6.onFailure(21000), "h6 bypass triggered");
        for (int i = 0; i < 20; i++) h6.onFailure(21500 + i * 10);
        h6.resetStreak();   // enterBypassLocked / teardown
        ok(!h6.onFailure(90000), "one failure after bypass recovery no re-trigger");
        ok(h6.failStreak() == 1, "streak restarts from zero after teardown");
        // Pause path: 7 failures, pause teardown resets, 1 failure after
        // resume must not bypass.
        HealthPolicy.Tracker h7 = new HealthPolicy.Tracker();
        for (int i = 0; i < 7; i++) h7.onFailure(i * 3000L);
        h7.resetStreak();
        ok(!h7.onFailure(400000), "one failure after pause resume no bypass");
        // resetStreak keeps bypass backoff level.
        HealthPolicy.Tracker h8 = new HealthPolicy.Tracker();
        ok(h8.nextBypassMs() == 60000, "h8 first bypass");
        h8.resetStreak();
        ok(h8.nextBypassMs() == 120000, "resetStreak keeps backoff level");
        // Clock-jump cap on persisted pause/bypass.
        ok(Prefs.normalizeUntil(1000 + 86400000L, 1000, 300000) == 301000,
                "persisted bypass capped at 5 min");
        ok(Prefs.normalizeUntil(1000 + 60000, 1000, 300000) == 61000,
                "normal persisted bypass honoured");
        ok(Prefs.normalizeUntil(500, 1000, 300000) == 0, "expired bypass cleared");

        System.out.println("AdBlockTest OK (" + checks + " checks), builtin=" + rules.builtinCount()
                + ", malicious=" + BlockRules.maliciousCount());
    }

    /** With core==max, workers fill first, then the bounded queue, then
     *  rejection (fail-fast SERVFAIL) actually happens. */
    static void testPoolSaturation() throws Exception {
        final java.util.concurrent.CountDownLatch started =
                new java.util.concurrent.CountDownLatch(ForwardPolicy.POOL_CORE);
        final java.util.concurrent.CountDownLatch release =
                new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.ThreadPoolExecutor pool =
                new java.util.concurrent.ThreadPoolExecutor(
                        ForwardPolicy.POOL_CORE, ForwardPolicy.POOL_MAX,
                        30, java.util.concurrent.TimeUnit.SECONDS,
                        new java.util.concurrent.ArrayBlockingQueue<Runnable>(
                                ForwardPolicy.POOL_QUEUE));
        try {
            for (int i = 0; i < ForwardPolicy.POOL_CORE; i++) {
                pool.execute(new Runnable() {
                    @Override public void run() {
                        started.countDown();
                        try { release.await(10, java.util.concurrent.TimeUnit.SECONDS); }
                        catch (InterruptedException ignored) {}
                    }
                });
            }
            ok(started.await(10, java.util.concurrent.TimeUnit.SECONDS),
                    "all core workers started");
            for (int i = 0; i < ForwardPolicy.POOL_QUEUE; i++) {
                pool.execute(new Runnable() { @Override public void run() {} });
            }
            ok(pool.getQueue().size() == ForwardPolicy.POOL_QUEUE, "queue filled to bound");
            boolean rejected = false;
            try {
                pool.execute(new Runnable() { @Override public void run() {} });
            } catch (java.util.concurrent.RejectedExecutionException e) {
                rejected = true;
            }
            ok(rejected, "excess query rejected (fail-fast) instead of queueing forever");
        } finally {
            release.countDown();
            pool.shutdownNow();
        }
    }

    /** Recompute checksum over pseudo-header + UDP segment; valid packet sums to 0. */
    static int verifyUdpChecksum(int version, byte[] pkt, int udpOff) {
        int udpLen = ((pkt[udpOff + 4] & 0xff) << 8) | (pkt[udpOff + 5] & 0xff);
        byte[] src = version == 4 ? Arrays.copyOfRange(pkt, 12, 16) : Arrays.copyOfRange(pkt, 8, 24);
        byte[] dst = version == 4 ? Arrays.copyOfRange(pkt, 16, 20) : Arrays.copyOfRange(pkt, 24, 40);
        return IpUdp.udpChecksum(version, src, dst, pkt, udpOff, udpLen);
    }
}
