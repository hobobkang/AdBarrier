package com.kang.adblocker;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import android.util.LruCache;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pick apps that bypass the barrier entirely (e.g. banking / payment apps).
 * Lists every installed app (QUERY_ALL_PACKAGES), not only launcher apps;
 * system apps are behind a toggle so the list is not flooded. The installed
 * app names are read only to show this picker and store exclusions locally;
 * nothing is uploaded.
 */
public class AppExcludeActivity extends Activity {

    static final class AppItem {
        String label;
        String pkg;
        boolean system;
    }

    /** System component that was never updated by the user. Updated system
     *  apps (e.g. Chrome) count as user apps so they show by default. */
    static boolean isSystemApp(int flags) {
        return (flags & ApplicationInfo.FLAG_SYSTEM) != 0
                && (flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0;
    }

    private final List<AppItem> all = new ArrayList<AppItem>();
    private final List<AppItem> shown = new ArrayList<AppItem>();
    private final LruCache<String, Drawable> iconCache = new LruCache<String, Drawable>(64);
    private final Set<String> iconInFlight = new HashSet<String>();
    private Set<String> excluded;
    private boolean changed = false;
    private boolean showSystem = false;
    private String query = "";
    private BaseAdapter adapter;
    private TextView loadingText;
    private final Handler handler = new Handler(Looper.getMainLooper());
    // Bounded queue: stale icon tasks are dropped instead of piling up
    // when the user scrolls fast through hundreds of apps.
    private final ExecutorService bg = new java.util.concurrent.ThreadPoolExecutor(
            2, 4, 30, java.util.concurrent.TimeUnit.SECONDS,
            new java.util.concurrent.ArrayBlockingQueue<Runnable>(64),
            new java.util.concurrent.ThreadPoolExecutor.DiscardOldestPolicy());
    private volatile boolean destroyed = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        excluded = Prefs.excludedApps(this);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        root.setPadding(pad, pad, pad, pad);
        root.setBackgroundColor(Color.rgb(232, 242, 251));

        TextView title = new TextView(this);
        title.setText("排除的 App");
        title.setTextSize(22);
        title.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        title.setTextColor(Color.rgb(30, 45, 60));
        root.addView(title);

        TextView desc = new TextView(this);
        desc.setText("勾選的 App 不進廣告結界，廣告和查詢都不擋。"
                + "銀行、支付這類 App 可以排除，避免擋廣告影響登入或付款。"
                + "為了列出全部 App，本頁會讀取已安裝 App 的名稱，"
                + "只在本機顯示與儲存排除清單，不上傳。");
        desc.setTextSize(14);
        desc.setTextColor(Color.rgb(30, 45, 60));
        desc.setPadding(0, dp(6), 0, dp(8));
        root.addView(desc);

        final EditText search = new EditText(this);
        search.setHint("搜尋 App 名稱");
        search.setSingleLine(true);
        root.addView(search);

        final CheckBox systemToggle = new CheckBox(this);
        systemToggle.setText("顯示系統 App");
        systemToggle.setTextSize(15);
        systemToggle.setTextColor(Color.rgb(30, 45, 60));
        systemToggle.setOnCheckedChangeListener(
                new android.widget.CompoundButton.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(
                            android.widget.CompoundButton b, boolean checked) {
                        showSystem = checked;
                        filter(query);
                    }
                });
        root.addView(systemToggle);

        loadingText = new TextView(this);
        loadingText.setText("載入 App 清單中…");
        loadingText.setTextSize(15);
        loadingText.setTextColor(Color.rgb(110, 125, 140));
        loadingText.setPadding(0, dp(10), 0, dp(10));
        root.addView(loadingText);

        ListView list = new ListView(this);
        adapter = new BaseAdapter() {
            @Override public int getCount() { return shown.size(); }
            @Override public Object getItem(int pos) { return shown.get(pos); }
            @Override public long getItemId(int pos) { return pos; }
            @Override public View getView(int pos, View convert, ViewGroup parent) {
                return row(shown.get(pos), convert);
            }
        };
        list.setAdapter(adapter);
        root.addView(list, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {
                query = s.toString();
                filter(query);
            }
            @Override public void afterTextChanged(Editable s) {}
        });

        Button done = new Button(this);
        done.setText("完成");
        done.setTextSize(17);
        done.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        LinearLayout.LayoutParams doneLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        doneLp.topMargin = dp(10);
        root.addView(done, doneLp);

        setContentView(root);
        loadAppsAsync();
    }

    /** Load the installed-app list off the main thread so the screen shows
     *  immediately with a loading hint instead of freezing for seconds. */
    private void loadAppsAsync() {
        final Set<String> excludedSnapshot = new HashSet<String>(excluded);
        try {
        bg.execute(new Runnable() {
            @Override public void run() {
                List<AppItem> loaded;
                try {
                    loaded = loadApps(excludedSnapshot);
                } catch (Exception e) {
                    loaded = new ArrayList<AppItem>();
                }
                final List<AppItem> loadedFinal = loaded;
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (destroyed) return;
                        all.clear();
                        all.addAll(loadedFinal);
                        sortAll();
                        loadingText.setVisibility(View.GONE);
                        filter(query);
                    }
                });
            }
        });
        } catch (java.util.concurrent.RejectedExecutionException ignored) {}
    }

    private void sortAll() {
        Collections.sort(all, new Comparator<AppItem>() {
            @Override public int compare(AppItem a, AppItem b) {
                boolean ea = excluded.contains(a.pkg);
                boolean eb = excluded.contains(b.pkg);
                if (ea != eb) return ea ? -1 : 1;
                return a.label.compareToIgnoreCase(b.label);
            }
        });
    }

    private List<AppItem> loadApps(Set<String> excludedSnapshot) {
        List<AppItem> result = new ArrayList<AppItem>();
        PackageManager pm = getPackageManager();
        Set<String> seen = new HashSet<String>();
        for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
            String pkg = ai.packageName;
            if (pkg.equals(getPackageName()) || !seen.add(pkg)) continue;
            AppItem item = new AppItem();
            item.pkg = pkg;
            item.system = isSystemApp(ai.flags);
            CharSequence label = pm.getApplicationLabel(ai);
            item.label = label != null ? label.toString() : pkg;
            result.add(item);
        }
        // Excluded packages that are no longer installed still show,
        // so they can be un-excluded.
        for (String pkg : excludedSnapshot) {
            if (seen.contains(pkg) || pkg.equals(getPackageName())) continue;
            AppItem item = new AppItem();
            item.pkg = pkg;
            item.label = pkg;
            result.add(item);
        }
        return result;
    }

    private void filter(String query) {
        String q = query.trim().toLowerCase(Locale.US);
        shown.clear();
        for (AppItem item : all) {
            if (item.system && !showSystem && !excluded.contains(item.pkg)) continue;
            if (q.length() == 0
                    || item.label.toLowerCase(Locale.US).contains(q)
                    || item.pkg.toLowerCase(Locale.US).contains(q)) {
                shown.add(item);
            }
        }
        if (adapter != null) adapter.notifyDataSetChanged();
    }

    private static final class Holder {
        ImageView icon;
        TextView name;
        TextView pkg;
        CheckBox check;
    }

    private View row(final AppItem item, View convert) {
        LinearLayout row;
        final Holder h;
        if (convert instanceof LinearLayout && convert.getTag() instanceof Holder) {
            row = (LinearLayout) convert;
            h = (Holder) convert.getTag();
        } else {
            row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(android.view.Gravity.CENTER_VERTICAL);
            row.setPadding(dp(4), dp(8), dp(4), dp(8));
            h = new Holder();
            h.icon = new ImageView(this);
            row.addView(h.icon, new LinearLayout.LayoutParams(dp(40), dp(40)));
            LinearLayout texts = new LinearLayout(this);
            texts.setOrientation(LinearLayout.VERTICAL);
            texts.setPadding(dp(12), 0, dp(8), 0);
            h.name = new TextView(this);
            h.name.setTextSize(16);
            h.name.setTextColor(Color.rgb(30, 45, 60));
            texts.addView(h.name);
            h.pkg = new TextView(this);
            h.pkg.setTextSize(12);
            h.pkg.setTextColor(Color.rgb(110, 125, 140));
            texts.addView(h.pkg);
            row.addView(texts, new LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            h.check = new CheckBox(this);
            h.check.setFocusable(false);
            // The checkbox must not swallow the tap: tapping it used to only
            // flip its own visual state without saving the exclusion.
            h.check.setClickable(false);
            row.addView(h.check);
            row.setTag(h);
        }
        h.name.setText(item.label);
        h.pkg.setText(item.pkg);
        h.check.setChecked(excluded.contains(item.pkg));
        row.setContentDescription(item.label
                + (excluded.contains(item.pkg) ? "，已排除" : "，未排除"));
        h.icon.setTag(item.pkg);
        Drawable cached = iconCache.get(item.pkg);
        if (cached != null) {
            h.icon.setImageDrawable(cached);
        } else {
            h.icon.setImageResource(android.R.drawable.sym_def_app_icon);
            loadIconAsync(item.pkg, h.icon);
        }
        row.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                boolean now = !excluded.contains(item.pkg);
                if (now) excluded.add(item.pkg);
                else excluded.remove(item.pkg);
                if (!Prefs.saveExcludedApps(AppExcludeActivity.this, excluded)) {
                    // Save failed: revert so the UI never lies about exclusion.
                    if (now) excluded.remove(item.pkg);
                    else excluded.add(item.pkg);
                    android.widget.Toast.makeText(AppExcludeActivity.this,
                            "儲存失敗，請再試一次", android.widget.Toast.LENGTH_LONG).show();
                    return;
                }
                changed = true;
                // Only flip the checkbox in place: re-sorting here made the
                // list jump on every tap. Excluded apps are sorted to the
                // top when the picker is opened next time (sortAll on load).
                h.check.setChecked(now);
                v.setContentDescription(item.label
                        + (now ? "，已排除" : "，未排除"));
            }
        });
        return row;
    }

    /** Icons load lazily in the background; the row shows a placeholder
     *  until its icon arrives, and only if the row still shows that app. */
    private void loadIconAsync(final String pkg, final ImageView icon) {
        if (destroyed || !iconInFlight.add(pkg)) return;
        try {
        bg.execute(new Runnable() {
            @Override public void run() {
                Drawable d;
                try {
                    d = getPackageManager().getApplicationIcon(pkg);
                } catch (Exception e) {
                    d = getResources().getDrawable(android.R.drawable.sym_def_app_icon);
                }
                final Drawable drawable = d;
                handler.post(new Runnable() {
                    @Override public void run() {
                        iconInFlight.remove(pkg);
                        iconCache.put(pkg, drawable);
                        // Row may have been recycled; the icon is cached and
                        // will show next time that row binds. No full rebind.
                        if (!destroyed && pkg.equals(icon.getTag())) {
                            icon.setImageDrawable(drawable);
                        }
                    }
                });
            }
        });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            iconInFlight.remove(pkg);
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        bg.shutdownNow();
        super.onDestroy();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (changed) {
            changed = false;
            // Apply once when leaving the picker; only DNS lookups may
            // briefly retry while the TUN is rebuilt.
            AdBlockVpnService.restartForExcludedApps(this);
        }
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }
}
