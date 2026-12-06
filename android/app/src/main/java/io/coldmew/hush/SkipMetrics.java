/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Structured skip-stage timing, DNS telemetry, and exportable JSON/text diagnostics.
 * Stores bounded history cleanly inside {@link SharedPreferences} with pure formatting helpers.
 */
final class SkipMetrics {
    private static final String PREFS = "hush_metrics";
    private static final String KEY_SAMPLES = "skip_samples";
    private static final String KEY_DNS_HOSTS = "dns_top_hosts";
    private static final String KEY_LAST_RTT = "dns_last_rtt_ms";
    private static final String KEY_PERM_BLOCKED = "perm_monitor_blocked";
    private static final int MAX_SAMPLES = 20;
    private static final int MAX_HOSTS = 25;

    static final class Sample {
        final long ts;
        final long detectMs;
        final long stopMs;
        final long sessionMs;
        final long resumeMs;
        final long totalMs;
        final String outcome;
        final String sourceKind;
        final boolean preMuted;

        Sample(long ts, long detectMs, long stopMs, long sessionMs, long resumeMs, long totalMs,
               String outcome, String sourceKind, boolean preMuted) {
            this.ts = ts;
            this.detectMs = Math.max(0, detectMs);
            this.stopMs = Math.max(0, stopMs);
            this.sessionMs = Math.max(0, sessionMs);
            this.resumeMs = Math.max(0, resumeMs);
            this.totalMs = Math.max(0, totalMs);
            this.outcome = sanitize(outcome);
            this.sourceKind = sanitize(sourceKind);
            this.preMuted = preMuted;
        }

        String encode() {
            return ts + "|" + detectMs + "|" + stopMs + "|" + sessionMs + "|" + resumeMs + "|" + totalMs
                    + "|" + outcome + "|" + sourceKind + "|" + (preMuted ? 1 : 0);
        }

        static Sample decode(String line) {
            if (line == null || line.isEmpty()) return null;
            String[] p = line.split("\\|");
            if (p.length < 9) return null;
            try {
                return new Sample(
                        Long.parseLong(p[0]),
                        Long.parseLong(p[1]),
                        Long.parseLong(p[2]),
                        Long.parseLong(p[3]),
                        Long.parseLong(p[4]),
                        Long.parseLong(p[5]),
                        p[6],
                        p[7],
                        "1".equals(p[8]));
            } catch (NumberFormatException ignored) {
                return null;
            }
        }

        String formatBreakdown() {
            return String.format(Locale.US, "detect %d ms · stop %d ms · session %d ms · resume %d ms (total %d ms)",
                    detectMs, stopMs, sessionMs, resumeMs, totalMs);
        }

        private static String sanitize(String s) {
            if (s == null || s.isEmpty()) return "none";
            return s.replace('|', '_').replace('\n', ' ');
        }
    }

    private SkipMetrics() {}

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static synchronized void recordSkip(Context c, Sample sample) {
        List<Sample> list = samples(c);
        list.add(0, sample);
        if (list.size() > MAX_SAMPLES) list = new ArrayList<>(list.subList(0, MAX_SAMPLES));
        StringBuilder sb = new StringBuilder();
        for (Sample s : list) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(s.encode());
        }
        prefs(c).edit().putString(KEY_SAMPLES, sb.toString()).apply();
    }

    static List<Sample> samples(Context c) {
        String raw = prefs(c).getString(KEY_SAMPLES, "");
        return parseSamples(raw);
    }

    static List<Sample> parseSamples(String raw) {
        List<Sample> out = new ArrayList<>();
        if (raw == null || raw.isEmpty()) return out;
        for (String line : raw.split("\n")) {
            Sample s = Sample.decode(line);
            if (s != null) out.add(s);
        }
        return out;
    }

    static long averageTotalMs(List<Sample> samples) {
        long sum = 0;
        int n = 0;
        for (Sample s : samples) {
            if (s.totalMs > 0 && ("skipped".equals(s.outcome) || "test_ok".equals(s.outcome))) {
                sum += s.totalMs;
                n++;
            }
        }
        return n == 0 ? 0 : Math.round((double) sum / n);
    }

    static synchronized void recordDnsHosts(Context c, Map<String, Integer> delta, long lastUpstreamMs) {
        SharedPreferences p = prefs(c);
        Map<String, Integer> counts = parseHostCounts(p.getString(KEY_DNS_HOSTS, ""));
        if (delta != null) {
            for (Map.Entry<String, Integer> e : delta.entrySet()) {
                String host = e.getKey().replace('|', '_').replace('\n', ' ');
                counts.put(host, counts.getOrDefault(host, 0) + e.getValue());
            }
        }
        String encoded = encodeHostCounts(counts, MAX_HOSTS);
        SharedPreferences.Editor ed = p.edit().putString(KEY_DNS_HOSTS, encoded);
        if (lastUpstreamMs >= 0) ed.putLong(KEY_LAST_RTT, lastUpstreamMs);
        ed.apply();
    }

    static long lastUpstreamRttMs(Context c) {
        return prefs(c).getLong(KEY_LAST_RTT, -1);
    }

    static void setPermissionMonitoringBlocked(Context c, boolean blocked) {
        prefs(c).edit().putBoolean(KEY_PERM_BLOCKED, blocked).apply();
    }

    static boolean permissionMonitoringBlocked(Context c) {
        return prefs(c).getBoolean(KEY_PERM_BLOCKED, false);
    }

    static Map<String, Integer> topDnsHosts(Context c) {
        return parseHostCounts(prefs(c).getString(KEY_DNS_HOSTS, ""));
    }

    static Map<String, Integer> parseHostCounts(String raw) {
        Map<String, Integer> out = new LinkedHashMap<>();
        if (raw == null || raw.isEmpty()) return out;
        for (String line : raw.split("\n")) {
            int sep = line.indexOf('|');
            if (sep <= 0 || sep + 1 >= line.length()) continue;
            try {
                out.put(line.substring(0, sep), Integer.parseInt(line.substring(sep + 1)));
            } catch (NumberFormatException ignored) {}
        }
        return out;
    }

    static String encodeHostCounts(Map<String, Integer> counts, int cap) {
        List<Map.Entry<String, Integer>> sorted = new ArrayList<>(counts.entrySet());
        sorted.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        StringBuilder sb = new StringBuilder();
        int n = Math.min(cap, sorted.size());
        for (int i = 0; i < n; i++) {
            if (i > 0) sb.append('\n');
            Map.Entry<String, Integer> e = sorted.get(i);
            sb.append(e.getKey()).append('|').append(e.getValue());
        }
        return sb.toString();
    }

    static String formatTopHosts(Map<String, Integer> counts, int limit) {
        if (counts == null || counts.isEmpty()) return "none yet";
        List<Map.Entry<String, Integer>> sorted = new ArrayList<>(counts.entrySet());
        sorted.sort((a, b) -> Integer.compare(b.getValue(), a.getValue()));
        StringBuilder sb = new StringBuilder();
        int n = Math.min(limit, sorted.size());
        for (int i = 0; i < n; i++) {
            if (i > 0) sb.append(", ");
            sb.append(sorted.get(i).getKey()).append(" (").append(sorted.get(i).getValue()).append(')');
        }
        return sb.toString();
    }

    static void clear(Context c) {
        prefs(c).edit().remove(KEY_SAMPLES).remove(KEY_DNS_HOSTS).remove(KEY_LAST_RTT).apply();
    }

    static String buildDiagnosticsText(Context c, String helperDiag, String watcherDiag,
                                       int skipped, int muted, int blocked, List<Events.Event> events) {
        Prefs p = new Prefs(c);
        List<Sample> samples = samples(c);
        long avgMs = averageTotalMs(samples);
        Map<String, Integer> topHosts = topDnsHosts(c);
        StringBuilder out = new StringBuilder();
        out.append("Hush Next ").append(BuildConfig.VERSION_NAME)
                .append(" (").append(BuildConfig.VERSION_CODE).append(", ").append(BuildConfig.APPLICATION_ID).append(")\n");
        out.append("Phone: ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL)
                .append(" · Android ").append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        out.append("OEM family: ").append(OemGuard.vendorLabel(OemGuard.currentVendor()))
                .append(" · battery=").append(OemGuard.batteryUnrestricted(c) ? "unrestricted" : "restricted")
                .append(" · permMonitoringBlocked=").append(permissionMonitoringBlocked(c)).append('\n');
        out.append("Enabled: ").append(p.enabled()).append(" · mode=").append(p.mode())
                .append(" · dnsFilter=").append(p.dns()).append(" · preMute=").append(p.preStopMute()).append('\n');
        out.append("Totals: skipped=").append(skipped).append(" · muted=").append(muted)
                .append(" · dnsBlocked=").append(blocked)
                .append(" · avgSkipMs=").append(avgMs)
                .append(" · lastDnsRttMs=").append(lastUpstreamRttMs(c)).append('\n');
        out.append("Top blocked hosts: ").append(formatTopHosts(topHosts, 5)).append('\n');
        out.append("Last skip: ").append(samples.isEmpty() ? "none" : samples.get(0).formatBreakdown()).append('\n');
        out.append(helperDiag).append('\n');
        out.append(watcherDiag).append('\n');
        out.append("--- Recent activity (").append(events == null ? 0 : events.size()).append(") ---\n");
        if (events != null) {
            java.text.SimpleDateFormat fmt = new java.text.SimpleDateFormat("MM-dd HH:mm:ss", Locale.US);
            int max = Math.min(15, events.size());
            for (int i = 0; i < max; i++) {
                Events.Event e = events.get(i);
                out.append(fmt.format(new java.util.Date(e.time))).append('\t')
                        .append(e.kind).append('\t').append(e.msg).append('\n');
            }
        }
        return out.toString();
    }

    static String buildDiagnosticsJson(String versionName, int versionCode, String appId,
                                       String oemLabel, boolean batteryOk, boolean permBlocked,
                                       boolean enabled, String mode, boolean dnsEnabled, boolean preMute,
                                       int skipped, int muted, int blocked, long lastRttMs,
                                       List<Sample> samples, Map<String, Integer> topHosts) {
        StringBuilder sb = new StringBuilder(512);
        sb.append("{\n");
        sb.append("  \"version\": \"").append(jsonEscape(versionName)).append("\",\n");
        sb.append("  \"versionCode\": ").append(versionCode).append(",\n");
        sb.append("  \"applicationId\": \"").append(jsonEscape(appId)).append("\",\n");
        sb.append("  \"oem\": \"").append(jsonEscape(oemLabel)).append("\",\n");
        sb.append("  \"batteryUnrestricted\": ").append(batteryOk).append(",\n");
        sb.append("  \"permissionMonitoringBlocked\": ").append(permBlocked).append(",\n");
        sb.append("  \"enabled\": ").append(enabled).append(",\n");
        sb.append("  \"mode\": \"").append(jsonEscape(mode)).append("\",\n");
        sb.append("  \"dnsEnabled\": ").append(dnsEnabled).append(",\n");
        sb.append("  \"preStopMute\": ").append(preMute).append(",\n");
        sb.append("  \"totals\": {\"skipped\": ").append(skipped)
                .append(", \"muted\": ").append(muted)
                .append(", \"dnsBlocked\": ").append(blocked)
                .append(", \"avgSkipMs\": ").append(averageTotalMs(samples))
                .append(", \"lastDnsRttMs\": ").append(lastRttMs).append("},\n");
        sb.append("  \"topBlockedHosts\": {");
        if (topHosts != null && !topHosts.isEmpty()) {
            int i = 0;
            for (Map.Entry<String, Integer> e : topHosts.entrySet()) {
                if (i++ > 0) sb.append(", ");
                sb.append('"').append(jsonEscape(e.getKey())).append("\": ").append(e.getValue());
            }
        }
        sb.append("},\n");
        sb.append("  \"recentSkips\": [");
        if (samples != null) {
            int max = Math.min(10, samples.size());
            for (int i = 0; i < max; i++) {
                Sample s = samples.get(i);
                if (i > 0) sb.append(", ");
                sb.append("{\"ts\": ").append(s.ts)
                        .append(", \"detectMs\": ").append(s.detectMs)
                        .append(", \"stopMs\": ").append(s.stopMs)
                        .append(", \"sessionMs\": ").append(s.sessionMs)
                        .append(", \"resumeMs\": ").append(s.resumeMs)
                        .append(", \"totalMs\": ").append(s.totalMs)
                        .append(", \"outcome\": \"").append(jsonEscape(s.outcome)).append('"')
                        .append(", \"source\": \"").append(jsonEscape(s.sourceKind)).append("\"}");
            }
        }
        sb.append("]\n}");
        return sb.toString();
    }

    private static String jsonEscape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }
}
