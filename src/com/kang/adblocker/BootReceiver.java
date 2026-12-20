package com.kang.adblocker;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;

/** Starts the barrier after reboot, only if the user enabled it and VPN
 *  permission was already granted. Never pops up UI on boot. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent != null ? intent.getAction() : null;
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !"android.intent.action.QUICKBOOT_POWERON".equals(action)) return;
        if (!Prefs.bootAutoStart(context)) return;
        if (AdBlockVpnService.running) return;
        try {
            if (VpnService.prepare(context) != null) return; // not authorized yet
            Intent i = new Intent(context, AdBlockVpnService.class);
            i.setAction(AdBlockVpnService.ACTION_START);
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(i);
            else context.startService(i);
        } catch (Exception ignored) {
            // Some OEMs restrict boot starts; user can open the app manually.
        }
    }
}
