/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import android.content.Context;
import android.media.AudioDeviceCallback;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.net.VpnService;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

/**
 * Zero-permission AudioDeviceCallback observer that re-checks NotificationListener binding and
 * optionally auto-enables protection whenever Bluetooth/wired audio outputs connect.
 */
final class AudioOutputTrigger {
    private static final long STARTUP_GRACE_MS = 1500L;
    private static boolean installed;

    private AudioOutputTrigger() {}

    static boolean isExternalAudioType(int type) {
        return type == AudioDeviceInfo.TYPE_BLUETOOTH_A2DP
                || type == AudioDeviceInfo.TYPE_WIRED_HEADSET
                || type == AudioDeviceInfo.TYPE_WIRED_HEADPHONES
                || type == AudioDeviceInfo.TYPE_USB_HEADSET
                || type == AudioDeviceInfo.TYPE_USB_DEVICE
                || type == AudioDeviceInfo.TYPE_HEARING_AID
                || type == 26   // AudioDeviceInfo.TYPE_BLE_HEADSET (API 31)
                || type == 27   // AudioDeviceInfo.TYPE_BLE_SPEAKER (API 31)
                || type == 30;  // AudioDeviceInfo.TYPE_BLE_BROADCAST (API 33)
    }

    static synchronized void install(Context ctx) {
        if (installed) return;
        Context app = ctx.getApplicationContext();
        AudioManager am = app.getSystemService(AudioManager.class);
        if (am == null) return;
        installed = true;
        final long installedAt = SystemClock.elapsedRealtime();
        am.registerAudioDeviceCallback(new AudioDeviceCallback() {
            @Override public void onAudioDevicesAdded(AudioDeviceInfo[] addedDevices) {
                if (SystemClock.elapsedRealtime() - installedAt < STARTUP_GRACE_MS) return;
                if (addedDevices == null) return;
                boolean external = false;
                for (AudioDeviceInfo d : addedDevices) {
                    if (d != null && d.isSink() && isExternalAudioType(d.getType())) {
                        external = true;
                        break;
                    }
                }
                if (!external) return;
                AdWatcher.ensureConnected(app);
                Prefs p = new Prefs(app);
                if (p.autoArmAudio() && !p.enabled() && (!p.dns() || VpnService.prepare(app) == null)) {
                    Events.add(app, Events.INFO, "Audio device connected: protection armed");
                    Hush.setEnabled(app, true);
                }
                if (p.enabled() && Prefs.MODE_RESTART.equals(p.mode()) && HelperControl.supported()
                        && (p.paired() || p.root()) && !Shell.ready()) {
                    HelperControl.ensure(app, p.autoRestart() && HelperControl.canToggleDebugging(app), false);
                }
            }
        }, new Handler(Looper.getMainLooper()));
    }
}
