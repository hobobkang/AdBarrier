package com.kang.adblocker;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pure-Java update-check logic (desktop-testable), modelled on
 *  HabaoReader: parse GitHub's latest-release JSON for
 *  hobobkang/AdBarrier and decide whether it is newer than the
 *  installed build. Only the version is queried; nothing about
 *  the user (queries, exclusion list) is sent. No forced update:
 *  the user sees the changelog first and chooses. */
public final class UpdateCheck {
    private UpdateCheck() {}

    public static final String LATEST_RELEASE_API =
            "https://api.github.com/repos/hobobkang/AdBarrier/releases/latest";
    public static final String RELEASES_PAGE =
            "https://github.com/hobobkang/AdBarrier/releases";
    /** At most one automatic network check per day. */
    public static final long CHECK_INTERVAL_MS = 24L * 60 * 60 * 1000;

    public static final class Release {
        public String version = "";      // tag without leading v
        public int versionCode = 0;      // 0 = unknown
        public String downloadUrl = "";  // APK asset, else releases page
        public long assetSize = 0;       // bytes, 0 = unknown
        public String sha256 = "";       // hex digest if GitHub provides one
        public String notes = "";        // Release body = changelog
    }

    private static final Pattern TAG = Pattern.compile(
            "\"tag_name\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern HTML_URL = Pattern.compile(
            "\"html_url\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern DOWNLOAD_URL = Pattern.compile(
            "\"browser_download_url\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern BODY = Pattern.compile(
            "\"body\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
    private static final Pattern ASSET_NAME = Pattern.compile(
            "\"name\"\\s*:\\s*\"([^\"]+\\.apk)\"");
    private static final Pattern VC_IN_NAME = Pattern.compile(
            "(?i)(?:vc|versioncode)[-_ ]?(\\d+)");
    private static final Pattern VC_IN_BODY = Pattern.compile(
            "(?i)versionCode\\s*[:：]\\s*(\\d+)");
    private static final Pattern SIZE = Pattern.compile(
            "\"size\"\\s*:\\s*(\\d+)");
    private static final Pattern DIGEST = Pattern.compile(
            "\"digest\"\\s*:\\s*\"sha256:([0-9a-fA-F]{64})\"");

    /** Parse latest-release JSON; null if no usable tag. Only
     *  download URLs on github.com are accepted. */
    public static Release parseLatest(String json) {
        if (json == null) return null;
        Matcher tag = TAG.matcher(json);
        if (!tag.find()) return null;
        Release r = new Release();
        r.version = normalize(tag.group(1));
        if (r.version.isEmpty()) return null;
        Matcher body = BODY.matcher(json);
        if (body.find()) r.notes = unescapeJson(body.group(1)).trim();
        // Parse per-asset: name/size/digest/download_url must come from
        // the same asset object, never first-match across the whole JSON.
        for (String asset : assetObjects(json)) {
            Matcher dl = DOWNLOAD_URL.matcher(asset);
            if (!dl.find()) continue;
            String url = dl.group(1).replace("\\/", "/");
            if (!isOfficialApkUrl(url)) continue;
            r.downloadUrl = url;
            Matcher name = ASSET_NAME.matcher(asset);
            if (name.find()) {
                Matcher vc = VC_IN_NAME.matcher(name.group(1));
                if (vc.find()) r.versionCode = parseInt(vc.group(1));
            }
            Matcher size = SIZE.matcher(asset);
            if (size.find()) {
                try { r.assetSize = Long.parseLong(size.group(1)); }
                catch (NumberFormatException ignored) {}
            }
            Matcher digest = DIGEST.matcher(asset);
            if (digest.find()) r.sha256 = digest.group(1).toLowerCase();
            break;
        }
        if (r.downloadUrl.isEmpty()) r.downloadUrl = RELEASES_PAGE;
        if (r.versionCode == 0 && !r.notes.isEmpty()) {
            Matcher vc = VC_IN_BODY.matcher(r.notes);
            if (vc.find()) r.versionCode = parseInt(vc.group(1));
        }
        return r;
    }

    /** Split the "assets" array into its top-level objects. */
    static java.util.List<String> assetObjects(String json) {
        java.util.List<String> out = new java.util.ArrayList<String>();
        int start = json.indexOf("\"assets\"");
        if (start < 0) return out;
        int i = json.indexOf('[', start);
        if (i < 0) return out;
        int depth = 0, objStart = -1;
        boolean inStr = false, esc = false;
        for (; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
                continue;
            }
            if (c == '"') inStr = true;
            else if (c == '{') { if (depth == 0) objStart = i; depth++; }
            else if (c == '}') {
                depth--;
                if (depth == 0 && objStart >= 0) {
                    out.add(json.substring(objStart, i + 1));
                    objStart = -1;
                }
            } else if (c == ']' && depth == 0) break;
        }
        return out;
    }

    /** Only https://github.com/hobobkang/AdBarrier/releases/download/
     *  <tag>/<file>.apk — segment-checked, no traversal/encoding tricks. */
    public static boolean isOfficialApkUrl(String url) {
        if (url == null) return false;
        String prefix = "https://github.com/hobobkang/AdBarrier/releases/download/";
        if (!url.startsWith(prefix)) return false;
        String rest = url.substring(prefix.length());
        if (rest.contains("?") || rest.contains("#") || rest.contains("@")
                || rest.contains("\\") || rest.contains("%")) return false;
        String[] seg = rest.split("/");
        if (seg.length != 2) return false;
        for (String part : seg) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) return false;
        }
        return seg[1].toLowerCase().endsWith(".apk");
    }

    static String unescapeJson(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\' || i + 1 >= s.length()) { out.append(c); continue; }
            char e = s.charAt(++i);
            switch (e) {
                case 'n': out.append('\n'); break;
                case 'r': out.append('\r'); break;
                case 't': out.append('\t'); break;
                case 'b': out.append('\b'); break;
                case 'f': out.append('\f'); break;
                case 'u':
                    if (i + 4 < s.length()) {
                        try {
                            out.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
                            i += 4;
                        } catch (NumberFormatException ex) { out.append('u'); }
                    } else out.append('u');
                    break;
                default: out.append(e); break;
            }
        }
        return out.toString();
    }

    /** "v1.1" / " V1.1 " -> "1.1"; junk -> "". */
    public static String normalize(String version) {
        if (version == null) return "";
        String v = version.trim();
        if (v.startsWith("v") || v.startsWith("V")) v = v.substring(1).trim();
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (Character.isDigit(c) || c == '.') out.append(c);
            else break;
        }
        String s = out.toString();
        while (s.startsWith(".")) s = s.substring(1);
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        return s;
    }

    public static int compare(String a, String b) {
        String[] pa = normalize(a).split("\\.");
        String[] pb = normalize(b).split("\\.");
        int n = Math.max(pa.length, pb.length);
        for (int i = 0; i < n; i++) {
            int x = i < pa.length ? parseInt(pa[i]) : 0;
            int y = i < pb.length ? parseInt(pb[i]) : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    private static int parseInt(String s) {
        try { return s.isEmpty() ? 0 : Integer.parseInt(s); }
        catch (NumberFormatException e) { return 0; }
    }

    /** Newer = higher version name, or same name with a known
     *  higher versionCode (same-name fix releases). A local build
     *  ahead of GitHub (e.g. vc11 local vs v1.1 vc9 on GitHub)
     *  is never told to "update" backwards. */
    public static boolean isNewer(Release rel, String currentVersion, int currentCode) {
        if (rel == null || normalize(rel.version).isEmpty()
                || normalize(currentVersion).isEmpty()) return false;
        int c = compare(rel.version, currentVersion);
        if (c < 0) return false;
        if (rel.versionCode > 0) return rel.versionCode > currentCode;
        return c > 0;
    }

    public static boolean shouldCheck(long lastAttemptAt, long now) {
        return lastAttemptAt <= 0 || now < lastAttemptAt
                || now - lastAttemptAt >= CHECK_INTERVAL_MS;
    }
}
