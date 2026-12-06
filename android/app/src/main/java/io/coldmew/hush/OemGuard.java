/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;
import java.util.Locale;

/**
 * OEM detection and survival diagnostics (OPPO/OnePlus/Realme ColorOS, Xiaomi HyperOS/MIUI, Huawei, Meizu).
 * Separates pure classification logic so behavior is unit-testable on the JVM.
 */
final class OemGuard {
    enum Vendor {
        COLOROS,
        XIAOMI,
        HUAWEI,
        MEIZU,
        SAMSUNG,
        STOCK
    }

    private OemGuard() {}

    static Vendor currentVendor() {
        return classifyVendor(Build.MANUFACTURER, Build.BRAND,
                prop("ro.build.version.opporom"),
                prop("ro.oplus.version.base"),
                prop("ro.miui.ui.version.name"));
    }

    static Vendor classifyVendor(String manufacturer, String brand, String opporom, String oplusBase, String miuiName) {
        String m = lower(manufacturer);
        String b = lower(brand);
        if (nonEmpty(opporom) || nonEmpty(oplusBase)
                || containsAny(m, "oppo", "oneplus", "realme")
                || containsAny(b, "oppo", "oneplus", "realme")) {
            return Vendor.COLOROS;
        }
        if (nonEmpty(miuiName) || containsAny(m, "xiaomi", "redmi", "poco") || containsAny(b, "xiaomi", "redmi", "poco")) {
            return Vendor.XIAOMI;
        }
        if (containsAny(m, "huawei", "honor") || containsAny(b, "huawei", "honor")) {
            return Vendor.HUAWEI;
        }
        if (containsAny(m, "meizu") || containsAny(b, "meizu")) {
            return Vendor.MEIZU;
        }
        if (containsAny(m, "samsung") || containsAny(b, "samsung")) {
            return Vendor.SAMSUNG;
        }
        return Vendor.STOCK;
    }

    static String vendorLabel(Vendor v) {
        switch (v) {
            case COLOROS: return "OPPO / ColorOS / Oplus";
            case XIAOMI: return "Xiaomi / HyperOS / MIUI";
            case HUAWEI: return "Huawei / EMUI";
            case MEIZU: return "Meizu / Flyme";
            case SAMSUNG: return "Samsung One UI";
            default: return "Standard Android";
        }
    }

    /**
     * Detects when shell uid 2000 cannot modify appops on ColorOS / RealmeUI / OxygenOS because
     * "Disable permission monitoring" in Developer options is still turned off.
     */
    static boolean isPermissionMonitoringBlocked(String probeOut) {
        if (probeOut == null || probeOut.isEmpty()) return false;
        String low = probeOut.toLowerCase(Locale.ROOT);
        return low.contains("manage_app_ops_modes")
                || (low.contains("securityexception") && low.contains("uid 2000"))
                || low.contains("permission monitoring");
    }

    static boolean batteryUnrestricted(Context c) {
        PowerManager pm = c.getSystemService(PowerManager.class);
        return pm != null && pm.isIgnoringBatteryOptimizations(c.getPackageName());
    }

    static Intent intentBatteryOptimization(Context c) {
        return new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                Uri.parse("package:" + c.getPackageName()));
    }

    static Intent intentAppDetails(Context c, String pkg) {
        return new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + pkg));
    }

    static String checklist(Context c, boolean permMonitorBlocked, boolean spotifyBgRestricted) {
        Vendor v = currentVendor();
        boolean whitelisted = batteryUnrestricted(c);
        StringBuilder sb = new StringBuilder();
        sb.append("Device family: ").append(vendorLabel(v)).append("\n");
        sb.append("Hush Next battery whitelist: ").append(whitelisted ? "Allowed (unrestricted)" : "Restricted — tap Optimize battery").append("\n");
        sb.append("Spotify background state: ").append(spotifyBgRestricted ? "Restricted (needs Allow background)" : "Allowed").append("\n");
        if (v == Vendor.COLOROS) {
            sb.append("ColorOS permission monitoring: ")
                    .append(permMonitorBlocked
                            ? "Blocking appops — turn ON 'Disable permission monitoring' in Developer options for per-app mute & auto-repair."
                            : "OK (or helper handles fallback cleanly).").append("\n");
            sb.append("ColorOS tip: Lock Hush Next in Recents (three dots -> Lock) and allow Auto-launch in Battery / App info so OplusHansManager keeps notifications alive.");
        } else if (v == Vendor.XIAOMI) {
            sb.append("Xiaomi tip: Enable Autostart for both Hush Next and Spotify, enable USB debugging (Security settings), and set Battery saver to No restrictions.");
        } else if (v == Vendor.HUAWEI) {
            sb.append("Huawei tip: In Developer options, allow ADB debugging in charge-only mode and set App launch to Manual for Hush Next.");
        } else {
            sb.append("Recommendation: Keep battery optimization Unrestricted for reliable ad detection on lock screen.");
        }
        return sb.toString().trim();
    }

    private static String prop(String key) {
        try {
            return (String) Class.forName("android.os.SystemProperties")
                    .getMethod("get", String.class, String.class)
                    .invoke(null, key, "");
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String lower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.ROOT);
    }

    private static boolean nonEmpty(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static boolean containsAny(String haystack, String... needles) {
        for (String n : needles) {
            if (haystack.contains(n)) return true;
        }
        return false;
    }
}
