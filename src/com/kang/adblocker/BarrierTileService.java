package com.kang.adblocker;

import android.app.PendingIntent;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/** Quick Settings tile: one tap toggles the barrier. */
public class BarrierTileService extends TileService {

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTile();
    }

    @Override
    public void onClick() {
        super.onClick();
        if (AdBlockVpnService.running) {
            Intent i = new Intent(this, AdBlockVpnService.class);
            i.setAction(AdBlockVpnService.ACTION_STOP);
            startService(i);
        } else if (VpnService.prepare(this) != null) {
            // VPN not yet authorized: open the app so the user can grant it.
            Intent open = new Intent(this, MainActivity.class);
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (Build.VERSION.SDK_INT >= 34) {
                PendingIntent pi = PendingIntent.getActivity(this, 0, open,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                startActivityAndCollapse(pi);
            } else {
                startActivityAndCollapse(open);
            }
            return;
        } else {
            Intent i = new Intent(this, AdBlockVpnService.class);
            i.setAction(AdBlockVpnService.ACTION_START);
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
            else startService(i);
        }
        updateTile();
    }

    private void updateTile() {
        Tile tile = getQsTile();
        if (tile == null) return;
        boolean running = AdBlockVpnService.running;
        boolean paused = AdBlockVpnService.isPaused();
        tile.setState(running ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        tile.setLabel("廣告結界");
        if (Build.VERSION.SDK_INT >= 29) {
            tile.setSubtitle(AdBlockVpnService.isBypassed() ? "自動放行中"
                    : paused ? "暫停中" : (running ? "運作中" : "未開啟"));
        }
        tile.setIcon(Icon.createWithResource(this, R.drawable.ic_tile));
        tile.updateTile();
    }
}
