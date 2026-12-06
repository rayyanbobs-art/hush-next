/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Curated Spotify-only DNS rule packs and upstream resolver presets.
 * Operates purely on rule text buffers while keeping any custom user rules intact.
 */
final class RulePacks {
    enum Pack {
        VIDEO("# --- PACK: VIDEO ---", new String[]{
                "block video-fa.scdn.co",
                "block video-cf.spotifycdn.com",
                "block s0.2mdn.net",
                "redirect adstudio-assets.scdn.co misc.scdn.co"
        }),
        BEACONS("# --- PACK: BEACONS ---", new String[]{
                "block adeventtracker.spotify.com",
                "block pixel.spotify.com",
                "block ads-fa.spotify.com",
                "block pagead2.googlesyndication.com",
                "block googleads.g.doubleclick.net",
                "block pubads.g.doubleclick.net",
                "block securepubads.g.doubleclick.net"
        }),
        PODCAST_ADS("# --- PACK: PODCAST_ADS ---", new String[]{
                "block megaphone.fm",
                "block dts.podtrac.com",
                "block adswizz.com",
                "block pdst.fm",
                "block claritas.com",
                "block chartable.com",
                "block swap.fm",
                "block chrt.fm"
        });

        final String header;
        final String[] lines;

        Pack(String header, String[] lines) {
            this.header = header;
            this.lines = lines;
        }
    }

    static final String[] UPSTREAM_IPS = {"1.1.1.1", "94.140.14.14", "9.9.9.9", "8.8.8.8"};
    static final String[] UPSTREAM_LABELS = {
            "Cloudflare (1.1.1.1)",
            "AdGuard DNS (94.140.14.14)",
            "Quad9 (9.9.9.9)",
            "Google (8.8.8.8)"
    };

    private RulePacks() {}

    static boolean isEnabled(String text, Pack pack) {
        if (text == null || text.isEmpty()) return false;
        Set<String> active = new HashSet<>();
        for (String raw : text.split("\n", -1)) {
            String stripped = stripComment(raw);
            if (!stripped.isEmpty()) active.add(stripped);
        }
        for (String rule : pack.lines) {
            if (!active.contains(rule)) return false;
        }
        return true;
    }

    static String setEnabled(String text, Pack pack, boolean enabled) {
        String base = text == null ? "" : text;
        Set<String> packRules = new HashSet<>(Arrays.asList(pack.lines));
        List<String> kept = new ArrayList<>();
        for (String raw : base.split("\n", -1)) {
            String t = raw.trim();
            if (t.equals(pack.header)) continue;
            if (packRules.contains(stripComment(raw))) continue;
            kept.add(raw);
        }
        // Trim trailing blank lines for tidy formatting before insertion
        while (!kept.isEmpty() && kept.get(kept.size() - 1).trim().isEmpty()) {
            kept.remove(kept.size() - 1);
        }
        if (enabled) {
            int insertAt = kept.size();
            for (int i = 0; i < kept.size(); i++) {
                if (stripComment(kept.get(i)).startsWith("upstream ")) {
                    insertAt = i;
                    break;
                }
            }
            List<String> block = new ArrayList<>();
            block.add(pack.header);
            block.addAll(Arrays.asList(pack.lines));
            kept.addAll(insertAt, block);
        }
        StringBuilder out = new StringBuilder();
        for (String line : kept) {
            out.append(line).append('\n');
        }
        return out.toString();
    }

    static String currentUpstream(String text) {
        String up = "1.1.1.1";
        if (text == null) return up;
        for (String raw : text.split("\n", -1)) {
            String s = stripComment(raw);
            if (s.startsWith("upstream ")) {
                String[] p = s.split("\\s+");
                if (p.length >= 2 && Rules.isIpv4(p[1])) up = p[1];
            }
        }
        return up;
    }

    static String setUpstream(String text, String ip) {
        if (!Rules.isIpv4(ip)) return text;
        String base = text == null ? "" : text;
        List<String> out = new ArrayList<>();
        boolean replaced = false;
        for (String raw : base.split("\n", -1)) {
            if (stripComment(raw).startsWith("upstream ")) {
                if (!replaced) {
                    out.add("upstream " + ip);
                    replaced = true;
                }
                continue;
            }
            out.add(raw);
        }
        while (!out.isEmpty() && out.get(out.size() - 1).trim().isEmpty()) {
            out.remove(out.size() - 1);
        }
        if (!replaced) out.add("upstream " + ip);
        StringBuilder sb = new StringBuilder();
        for (String line : out) sb.append(line).append('\n');
        return sb.toString();
    }

    private static String stripComment(String line) {
        int h = line.indexOf('#');
        String sub = h >= 0 ? line.substring(0, h) : line;
        return sub.trim().replaceAll("\\s+", " ");
    }
}
