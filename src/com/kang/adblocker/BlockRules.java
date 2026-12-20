package com.kang.adblocker;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Block decision: whitelist wins, then user block list, then built-in list.
 * Matching is by domain suffix, so "doubleclick.net" also covers "googleads.g.doubleclick.net".
 *
 * Built-in list provenance: hand-curated for this app from well-known advertising /
 * tracking endpoints (domain names are factual identifiers; no third-party list was
 * copied wholesale). It is intentionally small; users extend it with custom rules.
 */
public final class BlockRules {
    public static final int CAT_ALLOW = 0;
    public static final int CAT_AD = 1;
    public static final int CAT_MALICIOUS = 2;
    private final Set<String> whitelist = new HashSet<String>();
    private final Set<String> userBlock = new HashSet<String>();
    private volatile boolean maliciousEnabled = true;
    private static final Set<String> BUILTIN = new HashSet<String>();
    private static final Set<String> MALICIOUS = new HashSet<String>();

    public void setMaliciousEnabled(boolean enabled) { maliciousEnabled = enabled; }

    public synchronized void setUserLists(Set<String> white, Set<String> block) {
        whitelist.clear();
        userBlock.clear();
        if (white != null) for (String d : white) { String n = normalize(d); if (n != null) whitelist.add(n); }
        if (block != null) for (String d : block) { String n = normalize(d); if (n != null) userBlock.add(n); }
    }

    public boolean isBlocked(String domain) { return category(domain) != CAT_ALLOW; }

    /** Whitelist wins over everything, so a false positive can always be undone. */
    public int category(String domain) {
        if (domain == null) return CAT_ALLOW;
        String d = domain.toLowerCase(Locale.US);
        synchronized (this) {
            if (suffixMatch(whitelist, d)) return CAT_ALLOW;
            if (suffixMatch(userBlock, d)) return CAT_AD;
        }
        if (maliciousEnabled && isMalicious(d)) return CAT_MALICIOUS;
        return suffixMatch(BUILTIN, d) ? CAT_AD : CAT_ALLOW;
    }

    static boolean isMalicious(String d) {
        if (suffixMatch(MALICIOUS, d)) return true;
        // Impersonation patterns seen in Taiwan scam SMS: fake 7-11 myship /
        // FamilyMart famistore hostnames hung under an attacker domain, e.g.
        // myship-711-com-tw.example.top, famistore.famiport.com.tw.example.fun
        if (d.contains("myship-711") || d.contains("myship7-11")
                || d.contains("myship.711") || d.contains("myship-7-11")) return true;
        if (d.contains(".famiport.com.tw.") || d.contains(".711.com.tw.")) return true;
        return false;
    }

    public static int maliciousCount() { return MALICIOUS.size(); }

    static boolean suffixMatch(Set<String> set, String domain) {
        String d = domain;
        while (true) {
            if (set.contains(d)) return true;
            int dot = d.indexOf('.');
            if (dot < 0) return false;
            d = d.substring(dot + 1);
            if (d.length() == 0) return false;
        }
    }

    /** Normalize user input ("https://Ads.Example.com/path" -> "ads.example.com"); null if invalid. */
    public static String normalize(String input) {
        if (input == null) return null;
        String s = input.trim().toLowerCase(Locale.US);
        if (s.startsWith("http://")) s = s.substring(7);
        else if (s.startsWith("https://")) s = s.substring(8);
        int slash = s.indexOf('/');
        if (slash >= 0) s = s.substring(0, slash);
        int colon = s.indexOf(':');
        if (colon >= 0) s = s.substring(0, colon);
        if (s.startsWith("*.")) s = s.substring(2);
        if (s.startsWith(".")) s = s.substring(1);
        if (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        if (s.length() < 4 || s.indexOf('.') < 0) return null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_')) return null;
        }
        if (s.startsWith("-") || s.contains("..")) return null;
        return s;
    }

    public static int builtinCount() { return BUILTIN.size(); }

    // Hand-curated major ad / tracking endpoints. Suffix matching covers subdomains.
    static final String[] BUILTIN_DOMAINS = {
        // Google advertising & measurement
        "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "google-analytics.com", "googletagmanager.com", "googletagservices.com",
        "adservice.google.com", "ads.google.com", "adtrafficquality.google",
        "fundingchoicesmessages.google.com", "app-measurement.com",
        // Meta / social trackers
        "connect.facebook.net", "ads.facebook.com", "an.facebook.com",
        "ads.twitter.com", "analytics.twitter.com", "ads.linkedin.com",
        "px.ads.linkedin.com", "ads.pinterest.com", "analytics.pinterest.com",
        "analytics.tiktok.com", "ads.tiktok.com", "ads.yahoo.com",
        "analytics.yahoo.com", "gemini.yahoo.com", "bat.bing.com",
        "clarity.ms", "ads.reddit.com", "ads.snapchat.com", "tr.snapchat.com",
        // Mobile ad SDKs
        "applovin.com", "ironsrc.com", "supersonicads.com", "vungle.com",
        "chartboost.com", "inmobi.com", "tapjoy.com", "fyber.com",
        "inner-active.mobi", "adcolony.com", "unityads.unity3d.com",
        "startappservice.com", "startapp.com", "airpush.com", "leadbolt.com",
        "mobfox.com", "smaato.net", "pubnative.net", "liftoff.io",
        "moloco.com", "mintegral.com", "pangle.io", "verve.com",
        // Attribution / analytics SDKs
        "appsflyersdk.com", "appsflyer.com", "adjust.com", "kochava.com",
        "singular.net", "tenjin.io", "mixpanel.com", "segment.io",
        "segment.com", "amplitude.com", "hotjar.com", "fullstory.com",
        "mouseflow.com", "luckyorange.com", "crazyegg.com", "optimizely.com",
        "visualwebsiteoptimizer.com", "abtasty.com", "dynamicyield.com",
        "chartbeat.com", "scorecardresearch.com", "quantserve.com",
        "quantcount.com", 
        // Ad exchanges / networks
        "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
        "pubmatic.com", "rubiconproject.com", "openx.net", "appnexus.com",
        "adnxs.com", "casalemedia.com", "smartadserver.com", "teads.tv",
        "triplelift.com", "sharethrough.com", "indexww.com", "33across.com",
        "gumgum.com", "sovrn.com", "lijit.com", "media.net",
        "amazon-adsystem.com", "adsrvr.org", "demdex.net", "omtrdc.net",
        "everesttech.net", "moatads.com", "adsafeprotected.com",
        "doubleverify.com", "serving-sys.com", "flashtalking.com",
        "sizmek.com", "yieldmo.com", "districtm.io", "revcontent.com",
        "mgid.com", "content.ad", "zergnet.com", "plista.com",
        "bluekai.com", "exelator.com", "krxd.net", "turn.com",
        "rlcdn.com", "agkn.com", "bidswitch.net", "contextweb.com",
        "pulsepoint.com", "yieldlab.net", "adform.net", "adition.com",
        "smartclip.net", "spotxchange.com", "spotx.tv", "tremorhub.com",
        "unrulymedia.com", "dable.io", "adroll.com", "mathtag.com",
        "bidr.io", "adsymptotic.com", "undertone.com", "conversantmedia.com",
        "dotomi.com", "valueclick.com", "zedo.com", "adtech.de",
        "adtechus.com", "advertising.com", "atdmt.com", "bluestreak.com",
        "eyeblaster.com", "pointroll.com", "richmedia.yahoo.com",
        "imrworldwide.com",
        "globaltrack.com", "statcounter.com", "histats.com",
        "clicky.com", "getclicky.com", "woopra.com", "kissmetrics.com",
        "heapanalytics.com", 
        // Misc trackers
        "addthis.com", "sharethis.com", "sumome.com", "privy.com",
        "justuno.com", 
        "clicktale.net", "decibelinsight.net", "sessioncam.com",
        "inspectlet.com", "smartlook.com", "logrocket.com", "pendo.io",
        "appcues.com",
        // Taiwan / Asia ad networks & SSPs (hand-checked 2026-12-20 against
        // publisher ads.txt files, e.g. 4gamers.com.tw, and the networks' own
        // ad-serving hostnames; only ad endpoints, no content/CDN domains)
        "tenmax.io", "cacafly.net", "onead.onevision.com.tw",
        "cdn.onead.com.tw", "guoshipartners.com", "appier.net",
        "popin.cc", "clickforce.com.tw", "avivid.ai", "intowow.com",
        "vpon.com", "vmfive.com", "aotter.net", "aottercdn.com",
        "ucfunnel.com", "aralego.com", "adiiix.com", "ussp.hinet.net",
        "truvid.com", "truvidplayer.com", "gammassp.com", "onetag.com",
        "rhythmone.com", "indexexchange.com", "improvedigital.com",
        "openx.com", "smartnews-ads.com", "futurekey.com.tw",
        // Common DNS-over-HTTPS endpoints: browsers using secure DNS bypass
        // local DNS filtering, so block the endpoint hostnames to make them
        // fall back to system DNS (which this app filters). Only the DoH
        // hostnames, not the providers' general domains.
        "dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
        "chrome.cloudflare-dns.com", "one.one.one.one", "dns.quad9.net",
        "doh.opendns.com", "dns.adguard-dns.com", "dns.nextdns.io",
        "doh.cleanbrowsing.org", "dns.alidns.com", "doh.pub",
        "doh.360.cn", "doh.dns.sb", "common.dot.dns.yandex.net",
    };


    // Scam / phishing / malicious domains. Source: subset hand-picked
    // 2026-12-20 from 內政部警政署「165反詐騙諮詢專線_遭停止解析涉詐網站」
    // (data.gov.tw dataset 176455, 政府資料開放授權條款-第1版; attribution:
    // 內政部警政署). Only a subset is embedded; the full list is tens of
    // thousands of short-lived domains. Shared-infrastructure parents
    // (cloudflare.net, netlify.app, myqcloud.com) are deliberately excluded.
    static final String[] MALICIOUS_DOMAINS = {
        "088gloadsh.vip", "1qcg.top", "360npac.com", "539starcar04.com",
        "53bix.cc", "57nkj.cc", "5xtr.top", "686golasbss.top",
        "7gzser.top", "7r40s.xyz", "a-stock.top", "a-stoct.top",
        "aapier.icu", "ai-sctt.com", "ai-web3.org", "akwr.top",
        "al-stock.icu", "amazon-giftcard.tw", "amazon-taiwan.shop",
        "appcoin.click", "atfxesweb.com", "atfxreg.com", "awee11.cc",
        "awee44.cc", "awee55.cc", "axhge.top", "belmoria.vip",
        "bitcokeproe.top", "bitmain-ex.xyz", "bitmart-tw.com.tw",
        "bor6666.xyz", "bsc-defi.com", "btcfxc.top", "bybitcoina.xyz",
        "bybitcoinc.xyz", "bybitcoine.xyz", "bybitcoini.xyz",
        "bybitcoink.xyz", "caidapay.com", "cat-tet.top", "cat-vvn.top",
        "cathay-loan.com", "cathay-tw.com", "changwa-perpay.cyou",
        "changwa-quikup.icu", "citics3013.com", "cmcfinsever.vip",
        "coin-check.net", "coin-gpts.top", "coin-mart.top",
        "coinusdt2.shop", "coinusdt3.shop", "comine002.cc", "comtw.top",
        "confluxdefii.com", "couponmono.com", "couponmonoa.com",
        "cryptonexusx.cyou", "cto3330.xyz", "cwgtw.com", "dalingapp.xin",
        "darlingapp.xin", "dashdeexi.com", "dashdeexo.com", "dashit.one",
        "dass11.cc", "dass33.cc", "dass44.cc", "dass55.cc",
        "datawallt.com", "deribitk.com", "dex-tradingx.cc", "dkhuttw.vip",
        "e-ainvoicemanaged.com", "e-invoiceplatformr-tw.com",
        "e-invoiceplatforms-tw.com", "e-invoiceplatformt-tw.com",
        "e-invoiceplatformu-tw.com", "e-invoiceplatformw-tw.com",
        "e-invoiceplatformy-tw.com", "e-invoicepltfof-tw.com",
        "eass55.cc", "ebox22.cc", "ebox44.cc", "einvoice-bss-natgov-tw.eu.cc",
        "einvoiceplatformb-tw.com", "einvoiceplatformd-tw.com",
        "einvoiceplatforme-tw.com", "einvoiceplatformh-tw.com",
        "einvoiceplatformi.com", "einvolae-viptw.com", "einvolaem.com",
        "eioo11.cc", "eioo22.cc", "eioo33.cc", "emoneyaz.com",
        "emoneyqza.com", "emoneywsx.com", "etfcoins.vip", "etororcweb.com",
        "ex-coin.net", "exmarketusa.net", "exmarketvp.com", "exmo-coin.net",
        "familys-mart.top", "fast-okx-shf.com", "fast-okx-shi.com",
        "findstock.icu", "ftkmarts.com", "futureiptw.com", "fxcoinb.top",
        "fxcoindh.top", "fz165.com", "galaxyark.vip", "gopax.site",
        "greatre.tw", "gree11.cc", "helpazinvest.com", "hivemicro.one",
        "hook-vip.cc", "hoome.icu", "igoldtw.top", "j-tw.fun",
        "jollywiza.com.tw", "jollywizij.com.tw", "jollywizio.com.tw",
        "jollywizmx.com.tw", "jollywiznv.com.tw", "jollywizow.com.tw",
        "jollywizpz.com.tw", "jollywizs.com.tw", "k-tw.fun", "kerryxprress.top",
        "kkt2266.com", "l-tw.fun", "50bwu.cc", "539889.net",
        "darkcnfa.com", "dragon8888.win", "dsgj168.top", "fs9888.xyz",
        "gs168.net", "huihuangclub.com", "qxrstfj.cn", "rs777.net",
        "tonego.net", "welove999.com", "yl69688.com",
    };

    static {
        for (String d : BUILTIN_DOMAINS) BUILTIN.add(d);
        for (String d : MALICIOUS_DOMAINS) MALICIOUS.add(d);
    }
}
