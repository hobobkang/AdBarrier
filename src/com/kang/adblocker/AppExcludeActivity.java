package com.kang.adblocker;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Color;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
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
import java.util.Set;

/**
 * Pick apps that bypass the barrier entirely (e.g. banking / payment apps).
 * Lists launcher apps only, so no broad package-visibility permission is
 * needed. The exclusion list is stored only on this device.
 */
public class AppExcludeActivity extends Activity {

    static final class AppItem {
        String label;
        String pkg;
    }

    private final List<AppItem> all = new ArrayList<AppItem>();
    private final List<AppItem> shown = new ArrayList<AppItem>();
    private final Map<String, Drawable> iconCache = new HashMap<String, Drawable>();
    private Set<String> excluded;
    private boolean changed = false;
    private BaseAdapter adapter;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        excluded = Prefs.excludedApps(this);
        loadApps();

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
                + "清單只存在這支手機，不上傳。");
        desc.setTextSize(14);
        desc.setTextColor(Color.rgb(30, 45, 60));
        desc.setPadding(0, dp(6), 0, dp(8));
        root.addView(desc);

        final EditText search = new EditText(this);
        search.setHint("搜尋 App 名稱");
        search.setSingleLine(true);
        root.addView(search);

        ListView list = new ListView(this);
        adapter = new BaseAdapter() {
            @Override public int getCount() { return shown.size(); }
            @Override public Object getItem(int pos) { return shown.get(pos); }
            @Override public long getItemId(int pos) { return pos; }
            @Override public View getView(int pos, View convert, ViewGroup parent) {
                return row(shown.get(pos));
            }
        };
        list.setAdapter(adapter);
        root.addView(list, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {
                filter(s.toString());
            }
            @Override public void afterTextChanged(Editable s) {}
        });

        filter("");
        setContentView(root);
    }

    private void loadApps() {
        PackageManager pm = getPackageManager();
        Intent launcher = new Intent(Intent.ACTION_MAIN);
        launcher.addCategory(Intent.CATEGORY_LAUNCHER);
        Set<String> seen = new HashSet<String>();
        for (ResolveInfo ri : pm.queryIntentActivities(launcher, 0)) {
            String pkg = ri.activityInfo.packageName;
            if (pkg.equals(getPackageName()) || !seen.add(pkg)) continue;
            AppItem item = new AppItem();
            item.pkg = pkg;
            CharSequence label = ri.loadLabel(pm);
            item.label = label != null ? label.toString() : pkg;
            all.add(item);
        }
        // Excluded packages with no launcher entry still show, so they can be un-excluded.
        for (String pkg : excluded) {
            if (seen.contains(pkg) || pkg.equals(getPackageName())) continue;
            AppItem item = new AppItem();
            item.pkg = pkg;
            item.label = pkg;
            all.add(item);
        }
        Collections.sort(all, new Comparator<AppItem>() {
            @Override public int compare(AppItem a, AppItem b) {
                boolean ea = excluded.contains(a.pkg);
                boolean eb = excluded.contains(b.pkg);
                if (ea != eb) return ea ? -1 : 1;
                return a.label.compareToIgnoreCase(b.label);
            }
        });
    }

    private void filter(String query) {
        String q = query.trim().toLowerCase(Locale.US);
        shown.clear();
        for (AppItem item : all) {
            if (q.length() == 0
                    || item.label.toLowerCase(Locale.US).contains(q)
                    || item.pkg.toLowerCase(Locale.US).contains(q)) {
                shown.add(item);
            }
        }
        if (adapter != null) adapter.notifyDataSetChanged();
    }

    private View row(final AppItem item) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(android.view.Gravity.CENTER_VERTICAL);
        row.setPadding(dp(4), dp(8), dp(4), dp(8));

        ImageView icon = new ImageView(this);
        icon.setImageDrawable(iconFor(item.pkg));
        row.addView(icon, new LinearLayout.LayoutParams(dp(40), dp(40)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(dp(12), 0, dp(8), 0);
        TextView name = new TextView(this);
        name.setText(item.label);
        name.setTextSize(16);
        name.setTextColor(Color.rgb(30, 45, 60));
        texts.addView(name);
        TextView pkg = new TextView(this);
        pkg.setText(item.pkg);
        pkg.setTextSize(12);
        pkg.setTextColor(Color.rgb(110, 125, 140));
        texts.addView(pkg);
        row.addView(texts, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        final CheckBox check = new CheckBox(this);
        check.setChecked(excluded.contains(item.pkg));
        check.setFocusable(false);
        row.addView(check);

        row.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                boolean now = !excluded.contains(item.pkg);
                if (now) excluded.add(item.pkg);
                else excluded.remove(item.pkg);
                check.setChecked(now);
                changed = true;
                Prefs.saveExcludedApps(AppExcludeActivity.this, excluded);
            }
        });
        return row;
    }

    private Drawable iconFor(String pkg) {
        Drawable d = iconCache.get(pkg);
        if (d == null) {
            try {
                d = getPackageManager().getApplicationIcon(pkg);
            } catch (Exception e) {
                d = getResources().getDrawable(android.R.drawable.sym_def_app_icon);
            }
            iconCache.put(pkg, d);
        }
        return d;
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
