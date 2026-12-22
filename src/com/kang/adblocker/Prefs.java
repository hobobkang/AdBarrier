package com.kang.adblocker;

import android.content.Context;
import android.content.SharedPreferences;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Local-only storage: user lists + block statistics. Nothing leaves the device. */
public final class Prefs {
    private Prefs() {}

    private static SharedPreferences sp(Context c) {
        return c.getSharedPreferences("adblocker", Context.MODE_PRIVATE);
    }

    public static Set<String> whitelist(Context c) {
        return new HashSet<String>(sp(c).getStringSet("whitelist", new HashSet<String>()));
    }

    public static Set<String> userBlock(Context c) {
        return new HashSet<String>(sp(c).getStringSet("userblock", new HashSet<String>()));
    }

    public static void saveWhitelist(Context c, Set<String> s) {
        sp(c).edit().putStringSet("whitelist", new HashSet<String>(s)).apply();
    }

    public static void saveUserBlock(Context c, Set<String> s) {
        sp(c).edit().putStringSet("userblock", new HashSet<String>(s)).apply();
    }

    public static String todayKey() {
        return new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
    }

    public static int todayCount(Context c) {
        SharedPreferences p = sp(c);
        if (!todayKey().equals(p.getString("countDate", ""))) return 0;
        return p.getInt("todayCount", 0);
    }

    public static int todayMaliciousCount(Context c) {
        SharedPreferences p = sp(c);
        if (!todayKey().equals(p.getString("countDate", ""))) return 0;
        return p.getInt("todayMalicious", 0);
    }

    public static long totalCount(Context c) {
        return sp(c).getLong("totalCount", 0);
    }

    /** Recent blocked entries, newest first, each "HH:mm  domain". */
    public static List<String> recent(Context c) {
        String raw = sp(c).getString("recent", "");
        List<String> list = new ArrayList<String>();
        if (raw != null && raw.length() > 0) {
            for (String line : raw.split("\n")) if (line.length() > 0) list.add(line);
        }
        return list;
    }

    public static void saveStats(Context c, String date, int today, long total, List<String> recent) {
        saveStats(c, date, today, todayMaliciousCount(c), total, recent);
    }

    public static void saveStats(Context c, String date, int today, int todayMalicious,
                                 long total, List<String> recent) {
        StringBuilder sb = new StringBuilder();
        for (String line : recent) { if (sb.length() > 0) sb.append('\n'); sb.append(line); }
        sp(c).edit()
                .putString("countDate", date)
                .putInt("todayCount", today)
                .putInt("todayMalicious", todayMalicious)
                .putLong("totalCount", total)
                .putString("recent", sb.toString())
                .apply();
    }

    public static void clearStats(Context c) {
        sp(c).edit()
                .putString("countDate", todayKey())
                .putInt("todayCount", 0)
                .putInt("todayMalicious", 0)
                .putLong("totalCount", 0)
                .putString("recent", "")
                .apply();
    }

    // Diagnostics: recent allowed queries, off by default, local only.
    public static boolean diagEnabled(Context c) {
        return sp(c).getBoolean("diagEnabled", false);
    }

    public static void setDiagEnabled(Context c, boolean enabled) {
        sp(c).edit().putBoolean("diagEnabled", enabled).apply();
    }

    /** Recent allowed-query entries, newest first, each "HH:mm  domain". */
    public static List<String> diagRecent(Context c) {
        String raw = sp(c).getString("diagRecent", "");
        List<String> list = new ArrayList<String>();
        if (raw != null && raw.length() > 0) {
            for (String line : raw.split("\n")) if (line.length() > 0) list.add(line);
        }
        return list;
    }

    public static void saveDiagRecent(Context c, List<String> entries) {
        StringBuilder sb = new StringBuilder();
        for (String line : entries) { if (sb.length() > 0) sb.append('\n'); sb.append(line); }
        sp(c).edit().putString("diagRecent", sb.toString()).apply();
    }

    public static void clearDiagRecent(Context c) {
        sp(c).edit().putString("diagRecent", "").apply();
    }

    // Per-app exclusion: packages that bypass the VPN entirely. Local only.
    public static Set<String> excludedApps(Context c) {
        return new HashSet<String>(sp(c).getStringSet("excludedApps", new HashSet<String>()));
    }

    public static void saveExcludedApps(Context c, Set<String> s) {
        sp(c).edit().putStringSet("excludedApps", new HashSet<String>(s)).apply();
    }

    // Pause: epoch millis until which blocking is paused (0 = not paused).
    public static long pausedUntil(Context c) {
        return sp(c).getLong("pausedUntil", 0);
    }

    public static void setPausedUntil(Context c, long until) {
        // commit(), not apply(): the pause must survive the process being
        // killed or the phone rebooting right after the user taps pause.
        sp(c).edit().putLong("pausedUntil", until).commit();
    }

    /** Pure helper (desktop-testable): a stored pause is only honoured
     *  while it is still in the future; expired/absent means not paused. */
    public static long normalizePausedUntil(long stored, long now) {
        return stored > now ? stored : 0;
    }

    /** Pure helper (desktop-testable): minutes remaining, rounded up; 0 if not paused. */
    public static int pauseMinutesLeft(long pausedUntil, long now) {
        if (pausedUntil <= now) return 0;
        return (int) ((pausedUntil - now + 59999) / 60000);
    }

    // Boot auto-start: off by default, only when the user turns it on.
    public static boolean bootAutoStart(Context c) {
        return sp(c).getBoolean("bootAutoStart", false);
    }

    public static void setBootAutoStart(Context c, boolean enabled) {
        sp(c).edit().putBoolean("bootAutoStart", enabled).apply();
    }

    // Scam / malicious site blocking: on by default.
    public static boolean maliciousEnabled(Context c) {
        return sp(c).getBoolean("maliciousEnabled", true);
    }

    public static void setMaliciousEnabled(Context c, boolean enabled) {
        sp(c).edit().putBoolean("maliciousEnabled", enabled).apply();
    }

    public static void setRunning(Context c, boolean running) {
        sp(c).edit().putBoolean("running", running).apply();
    }

    public static boolean wasRunning(Context c) {
        return sp(c).getBoolean("running", false);
    }
}
