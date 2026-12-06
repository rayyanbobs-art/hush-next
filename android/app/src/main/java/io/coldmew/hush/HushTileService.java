/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/**
 * Quick Settings tile for one-tap toggling of Hush Next protection from the shade or lock screen.
 */
public class HushTileService extends TileService {

    static void requestSync(Context c) {
        try {
            TileService.requestListeningState(c.getApplicationContext(),
                    new ComponentName(c.getApplicationContext(), HushTileService.class));
        } catch (Throwable ignored) {}
    }

    @Override public void onStartListening() {
        syncTile();
    }

    @Override public void onClick() {
        Prefs p = new Prefs(this);
        boolean next = !p.enabled();
        if (next && p.dns() && VpnService.prepare(this) != null) {
            Intent open = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            openActivity(open);
            return;
        }
        Hush.setEnabled(this, next);
        syncTile();
    }

    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    private void openActivity(Intent i) {
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 10, i,
                    PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        } else {
            startActivityAndCollapse(i);
        }
    }

    private void syncTile() {
        Tile t = getQsTile();
        if (t == null) return;
        Prefs p = new Prefs(this);
        boolean on = p.enabled();
        String mode = p.mode();
        t.setState(on ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        t.setLabel(getString(R.string.app_name));
        if (Build.VERSION.SDK_INT >= 29) {
            String sub;
            if (!on) sub = getString(R.string.state_off);
            else if (Prefs.MODE_OFF.equals(mode)) sub = getString(R.string.tile_dns_only);
            else if (Prefs.MODE_MUTE.equals(mode) || !Shell.ready()) sub = getString(R.string.v_mute);
            else sub = p.dns() ? getString(R.string.tile_skip_dns) : getString(R.string.v_skip);
            t.setSubtitle(sub);
        }
        t.updateTile();
    }
}
