package com.kang.adblocker;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Color;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.method.LinkMovementMethod;
import android.text.style.ClickableSpan;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 1;
    private static final int REQ_NOTIF = 2;

    private TextView statusView;
    private TextView statsView;
    private TextView recentView;
    private Button toggleBtn;
    private Button pauseBtn;
    private Button excludeBtn;
    private Button bootBtn;
    private Button malBtn;
    private LinearLayout diagBox;
    private Button diagToggleBtn;
    private String diagSignature = "";
    private LinearLayout whiteBox;
    private LinearLayout blockBox;
    private final Handler handler = new Handler();
    private final Runnable refresher = new Runnable() {
        @Override public void run() {
            refresh();
            handler.postDelayed(this, 2000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        root.setPadding(pad, pad, pad, pad);
        root.setBackgroundColor(Color.rgb(232, 242, 251));
        scroll.addView(root);

        TextView title = text("廣告結界", 26, true);
        root.addView(title);
        root.addView(subtitle());

        statusView = text("", 17, true);
        statusView.setPadding(0, dp(14), 0, dp(4));
        root.addView(statusView);

        toggleBtn = new Button(this);
        toggleBtn.setTextSize(19);
        toggleBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onToggle(); }
        });
        root.addView(toggleBtn);

        pauseBtn = smallButton("");
        pauseBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Intent i = new Intent(MainActivity.this, AdBlockVpnService.class);
                i.setAction(AdBlockVpnService.isPaused()
                        ? AdBlockVpnService.ACTION_RESUME
                        : AdBlockVpnService.ACTION_PAUSE);
                startService(i);
                handler.postDelayed(new Runnable() {
                    @Override public void run() { refresh(); }
                }, 400);
            }
        });
        root.addView(pauseBtn);

        root.addView(section("排除的 App"));
        root.addView(text("勾選的 App 不進廣告結界。銀行、支付這類 App 可以排除，"
                + "避免擋廣告影響登入或付款。清單只存在這支手機。", 14, false));
        excludeBtn = smallButton("");
        excludeBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, AppExcludeActivity.class));
            }
        });
        root.addView(excludeBtn);
        if (Build.VERSION.SDK_INT >= 33) {
            Button tileBtn = smallButton("把快速開關加到下拉通知欄");
            tileBtn.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { requestAddTile(); }
            });
            root.addView(tileBtn);
        }

        root.addView(section("設定"));
        bootBtn = smallButton("");
        bootBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Prefs.setBootAutoStart(MainActivity.this, !Prefs.bootAutoStart(MainActivity.this));
                refresh();
            }
        });
        root.addView(bootBtn);
        root.addView(text("開啟後，重新開機且 VPN 已授權時會自動開啟結界。"
                + "少數手機要另外允許本 App 自啟動；也可以在系統設定把本 App 設為「永遠開啟的 VPN」。", 14, false));
        malBtn = smallButton("");
        malBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Prefs.setMaliciousEnabled(MainActivity.this, !Prefs.maliciousEnabled(MainActivity.this));
                AdBlockVpnService.reloadRules(MainActivity.this);
                refresh();
            }
        });
        root.addView(malBtn);
        root.addView(text("擋下詐騙、釣魚與惡意網站（清單節錄自內政部警政署 165 涉詐網站資料，"
                + "政府資料開放授權）。誤擋時把網域加進白名單即可解除。", 14, false));

        statsView = text("", 16, false);
        statsView.setPadding(0, dp(12), 0, dp(2));
        root.addView(statsView);

        root.addView(section("最近擋下的網域（只存在這支手機）"));
        recentView = text("", 14, false);
        root.addView(recentView);
        Button clearBtn = smallButton("清除紀錄");
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                AdBlockVpnService.clearStats(MainActivity.this);
                refresh();
            }
        });
        root.addView(clearBtn);

        root.addView(section("診斷：最近查詢的網域"));
        root.addView(text("廣告沒擋住時打開這個，再重開那個網頁，下面會列出沒被擋下的查詢；"
                + "看到像廣告的網域，點一下就能加入封鎖。紀錄只存在這支手機，不上傳；"
                + "預設關閉，不開就不記錄。", 14, false));
        diagToggleBtn = smallButton("");
        diagToggleBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                Prefs.setDiagEnabled(MainActivity.this, !Prefs.diagEnabled(MainActivity.this));
                AdBlockVpnService.reloadRules(MainActivity.this);
                refresh();
            }
        });
        root.addView(diagToggleBtn);
        diagBox = new LinearLayout(this);
        diagBox.setOrientation(LinearLayout.VERTICAL);
        root.addView(diagBox);
        Button diagClearBtn = smallButton("清除診斷紀錄");
        diagClearBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                AdBlockVpnService.clearDiag(MainActivity.this);
                diagSignature = "";
                refresh();
            }
        });
        root.addView(diagClearBtn);

        root.addView(section("白名單（這些網域不擋，點一下刪除）"));
        whiteBox = new LinearLayout(this);
        whiteBox.setOrientation(LinearLayout.VERTICAL);
        root.addView(whiteBox);
        root.addView(addRow(true));

        root.addView(section("自訂封鎖（額外要擋的網域，點一下刪除）"));
        blockBox = new LinearLayout(this);
        blockBox.setOrientation(LinearLayout.VERTICAL);
        root.addView(blockBox);
        root.addView(addRow(false));

        root.addView(section("說明"));
        TextView help = text(
                "開啟後，手機的 DNS 查詢會先經過這支手機自己檢查：廣告與追蹤網域直接擋下，"
                + "正常查詢送到你網路原本的 DNS；網路 DNS 沒回應時，會改問備援 DNS（1.1.1.1、8.8.8.8），"
                + "避免網路卡住。查詢紀錄不外傳、不保存到外部。\n\n"
                + "限制先講清：\n"
                + "・YouTube、Facebook 這類廣告和內容用同一個網域的，擋不乾淨。\n"
                + "・Android 同時間只能開一個 VPN，開這個就不能同時用其他 VPN。\n"
                + "・瀏覽器安全 DNS 會繞過擋廣告，已自動封鎖常見安全 DNS 端點；若仍擋不住，請關閉瀏覽器安全 DNS。\n"
                + "・有些 App 被擋廣告後可能功能異常，把它的網域加進白名單即可。\n"
                + "・內建清單 " + BlockRules.builtinCount() + " 個廣告／追蹤網域（手工整理），不夠的用自訂封鎖補。\n"
                + "・開機自動開啟要先在上面設定打開；少數手機還要允許本 App 自啟動，"
                + "或在系統設定把本 App 設為永遠開啟的 VPN。\n"
                + "・惡意網站清單節錄自內政部警政署 165 涉詐網站資料（政府資料開放授權條款-第1版），"
                + "只收錄一部分，新詐騙網站可能還沒進清單，不能當作保證安全。",
                14, false);
        root.addView(help);

        setContentView(scroll);
        refresh();
    }

    private TextView subtitle() {
        String s = "AdBarrier v1.1 (Changelog) (授權)";
        SpannableString ss = new SpannableString(s);
        int c1 = s.indexOf("(Changelog)");
        int c2 = s.indexOf("(授權)");
        ss.setSpan(new ClickableSpan() {
            @Override public void onClick(View v) { showChangelog(); }
        }, c1, c1 + "(Changelog)".length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ss.setSpan(new ClickableSpan() {
            @Override public void onClick(View v) { showLicense(); }
        }, c2, c2 + "(授權)".length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        TextView tv = text("", 14, false);
        tv.setText(ss);
        tv.setMovementMethod(LinkMovementMethod.getInstance());
        tv.setTextColor(Color.rgb(70, 110, 150));
        return tv;
    }

    private void showChangelog() {
        new AlertDialog.Builder(this)
                .setTitle("改版履歷")
                .setMessage("v1.1\n"
                        + "・修正偶爾擋住正常網路\n"
                        + "\n"
                        + "v1.0\n"
                        + "・本機 VPN 擋廣告與追蹤網域，不上傳查詢紀錄\n"
                        + "・可加白名單與自訂封鎖網域\n"
                        + "・顯示今日擋下次數與最近擋下的網域\n"
                        + "・診斷可看最近查詢，點一下封鎖漏網廣告\n"
                        + "・可排除銀行等 App 不擋\n"
                        + "・下拉通知欄快速開關，可暫停五分鐘\n"
                        + "・開機自動開啟結界\n"
                        + "・封鎖詐騙與惡意網站")
                .setPositiveButton("好", null)
                .show();
    }

    private void showLicense() {
        new AlertDialog.Builder(this)
                .setTitle("授權")
                .setMessage("廣告結界（AdBarrier）僅供個人非商業使用。\n\n"
                        + "你可以免費下載、安裝與使用本軟體，也可以查看、修改與分享原始碼供個人學習研究；"
                        + "引用或修改本程式碼時，須附上來源與作者名稱（hobobkang／廣告結界），並保留本授權聲明。\n\n"
                        + "未經作者書面同意，禁止：\n"
                        + "- 將本軟體或其修改版本用於任何商業用途，包括販售、付費下載、廣告營利、內建於商品販售\n"
                        + "- 重新打包後上架應用商店或以其他名稱發布\n\n"
                        + "本軟體按「現況」提供，不附任何擔保；使用造成的損失作者不負責任。")
                .setPositiveButton("好", null)
                .show();
    }

    private void requestAddTile() {
        if (Build.VERSION.SDK_INT < 33) return;
        try {
            android.app.StatusBarManager sbm =
                    (android.app.StatusBarManager) getSystemService(STATUS_BAR_SERVICE);
            if (sbm == null) return;
            sbm.requestAddTileService(
                    new android.content.ComponentName(this, BarrierTileService.class),
                    "廣告結界",
                    android.graphics.drawable.Icon.createWithResource(this, R.drawable.ic_tile),
                    new java.util.concurrent.Executor() {
                        @Override public void execute(Runnable r) { r.run(); }
                    },
                    new java.util.function.Consumer<Integer>() {
                        @Override public void accept(Integer result) {}
                    });
        } catch (Exception e) {
            Toast.makeText(this, "請下拉通知欄，編輯磚塊手動加入「廣告結界」",
                    Toast.LENGTH_LONG).show();
        }
    }

    private void onToggle() {
        if (AdBlockVpnService.running) {
            Intent i = new Intent(this, AdBlockVpnService.class);
            i.setAction(AdBlockVpnService.ACTION_STOP);
            startService(i);
            handler.postDelayed(new Runnable() {
                @Override public void run() { refresh(); }
            }, 400);
            return;
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                        != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
        }
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, REQ_VPN);
        } else {
            startVpnService();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) startVpnService();
            else Toast.makeText(this, "沒有授權 VPN，無法開啟廣告結界", Toast.LENGTH_LONG).show();
        }
    }

    private void startVpnService() {
        Intent i = new Intent(this, AdBlockVpnService.class);
        i.setAction(AdBlockVpnService.ACTION_START);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
        else startService(i);
        handler.postDelayed(new Runnable() {
            @Override public void run() { refresh(); }
        }, 600);
    }

    private LinearLayout addRow(final boolean white) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        final EditText input = new EditText(this);
        input.setHint(white ? "例如 example.com" : "例如 ads.example.com");
        input.setSingleLine(true);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        row.addView(input, lp);
        Button add = smallButton("加入");
        add.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String domain = BlockRules.normalize(input.getText().toString());
                if (domain == null) {
                    Toast.makeText(MainActivity.this, "網域格式不對，例如 example.com", Toast.LENGTH_SHORT).show();
                    return;
                }
                Set<String> set = white ? Prefs.whitelist(MainActivity.this)
                        : Prefs.userBlock(MainActivity.this);
                set.add(domain);
                if (white) Prefs.saveWhitelist(MainActivity.this, set);
                else Prefs.saveUserBlock(MainActivity.this, set);
                AdBlockVpnService.reloadRules(MainActivity.this);
                input.setText("");
                refresh();
            }
        });
        row.addView(add);
        return row;
    }

    private void fillList(LinearLayout box, final boolean white) {
        box.removeAllViews();
        Set<String> set = white ? Prefs.whitelist(this) : Prefs.userBlock(this);
        List<String> list = new ArrayList<String>(set);
        Collections.sort(list);
        if (list.isEmpty()) {
            box.addView(text("（沒有）", 14, false));
            return;
        }
        for (final String domain : list) {
            TextView tv = text("・" + domain, 15, false);
            tv.setPadding(dp(4), dp(6), dp(4), dp(6));
            tv.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    Set<String> s = white ? Prefs.whitelist(MainActivity.this)
                            : Prefs.userBlock(MainActivity.this);
                    s.remove(domain);
                    if (white) Prefs.saveWhitelist(MainActivity.this, s);
                    else Prefs.saveUserBlock(MainActivity.this, s);
                    AdBlockVpnService.reloadRules(MainActivity.this);
                    refresh();
                }
            });
            box.addView(tv);
        }
    }

    private void refresh() {
        boolean running = AdBlockVpnService.running;
        boolean paused = AdBlockVpnService.isPaused();
        statusView.setText(paused
                ? "狀態：暫停中（約 " + Prefs.pauseMinutesLeft(
                        AdBlockVpnService.pausedUntil, System.currentTimeMillis())
                        + " 分鐘後自動恢復）"
                : (running ? "狀態：運作中" : "狀態：未開啟"));
        statusView.setTextColor(paused ? Color.rgb(200, 130, 20)
                : running ? Color.rgb(20, 110, 180) : Color.rgb(120, 120, 120));
        toggleBtn.setText(running ? "關閉廣告結界" : "開啟廣告結界");
        pauseBtn.setVisibility(running ? View.VISIBLE : View.GONE);
        pauseBtn.setText(paused ? "立即恢復擋廣告" : "暫停 5 分鐘");
        int excludedCount = Prefs.excludedApps(this).size();
        excludeBtn.setText("選擇要排除的 App（已排除 " + excludedCount + " 個）");
        boolean bootOn = Prefs.bootAutoStart(this);
        boolean vpnAuthorized = VpnService.prepare(this) == null;
        bootBtn.setText("開機自動開啟結界：" + (bootOn ? "開" : "關")
                + (bootOn && !vpnAuthorized ? "（尚未授權 VPN，請先開啟一次結界）" : ""));
        malBtn.setText("封鎖詐騙與惡意網站：" + (Prefs.maliciousEnabled(this) ? "開" : "關"));
        statsView.setText("今日擋下 " + Prefs.todayCount(this) + " 次（其中惡意網站 "
                + Prefs.todayMaliciousCount(this) + " 次）　累計 " + Prefs.totalCount(this) + " 次");
        List<String> recent = Prefs.recent(this);
        if (recent.isEmpty()) {
            recentView.setText("（還沒有紀錄）");
        } else {
            StringBuilder sb = new StringBuilder();
            int n = Math.min(recent.size(), 15);
            for (int i = 0; i < n; i++) {
                if (sb.length() > 0) sb.append('\n');
                sb.append(recent.get(i));
            }
            recentView.setText(sb.toString());
        }
        refreshDiag();
        fillList(whiteBox, true);
        fillList(blockBox, false);
    }

    private void refreshDiag() {
        boolean on = Prefs.diagEnabled(this);
        diagToggleBtn.setText(on ? "關閉診斷" : "開啟診斷");
        List<String> entries = Prefs.diagRecent(this);
        StringBuilder sig = new StringBuilder(on ? "1" : "0");
        for (String e : entries) sig.append('|').append(e);
        if (sig.toString().equals(diagSignature)) return;
        diagSignature = sig.toString();
        diagBox.removeAllViews();
        if (!on && entries.isEmpty()) {
            diagBox.addView(text("（診斷未開啟）", 14, false));
            return;
        }
        if (entries.isEmpty()) {
            diagBox.addView(text("（還沒有紀錄，開啟廣告結界後重開網頁）", 14, false));
            return;
        }
        int n = Math.min(entries.size(), 50);
        for (int i = 0; i < n; i++) {
            String entry = entries.get(i);
            int sep = entry.indexOf("  ");
            final String domain = sep >= 0 ? entry.substring(sep + 2) : entry;
            TextView tv = text(entry, 14, false);
            tv.setPadding(dp(4), dp(6), dp(4), dp(6));
            tv.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { confirmBlock(domain); }
            });
            diagBox.addView(tv);
        }
    }

    private void confirmBlock(final String domain) {
        new AlertDialog.Builder(this)
                .setTitle("封鎖這個網域？")
                .setMessage(domain + "\n\n加入自訂封鎖後，這個網域和它的子網域都會被擋下。"
                        + "如果之後網站或 App 異常，到下面自訂封鎖點一下即可移除。")
                .setPositiveButton("封鎖", new android.content.DialogInterface.OnClickListener() {
                    @Override public void onClick(android.content.DialogInterface d, int w) {
                        String norm = BlockRules.normalize(domain);
                        if (norm == null) return;
                        Set<String> set = Prefs.userBlock(MainActivity.this);
                        set.add(norm);
                        Prefs.saveUserBlock(MainActivity.this, set);
                        AdBlockVpnService.reloadRules(MainActivity.this);
                        Toast.makeText(MainActivity.this, "已封鎖 " + norm, Toast.LENGTH_SHORT).show();
                        refresh();
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
        handler.postDelayed(refresher, 2000);
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(refresher);
        super.onPause();
    }

    private TextView text(String s, int sp, boolean bold) {
        TextView tv = new TextView(this);
        tv.setText(s);
        tv.setTextSize(sp);
        tv.setTextColor(Color.rgb(30, 45, 60));
        if (bold) tv.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        return tv;
    }

    private TextView section(String s) {
        TextView tv = text(s, 16, true);
        tv.setPadding(0, dp(18), 0, dp(4));
        return tv;
    }

    private Button smallButton(String s) {
        Button b = new Button(this);
        b.setText(s);
        b.setTextSize(15);
        b.setGravity(Gravity.CENTER);
        return b;
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }
}
