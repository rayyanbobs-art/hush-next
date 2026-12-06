/*
 * Copyright (C) 2026 Hush Next contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.Test;

public class HushNextModulesTest {

    @Test public void mediaUriSupportsAllSafePlaybackEntitiesAndBlocksInjection() {
        assertTrue(MediaUri.isPlayable("spotify:playlist:37i9dQZF1DXcBWIGoYBM5M"));
        assertTrue(MediaUri.isPlayable("spotify:album:4aawyAB9vmqN3uQ7FjRGTy"));
        assertTrue(MediaUri.isPlayable("spotify:track:6rqhFgbbKwnb9MLmUQDhG6"));
        assertTrue(MediaUri.isPlayable("spotify:artist:1vCWHaC5f2uS3yhpwWbIA6"));
        assertTrue(MediaUri.isPlayable("spotify:show:4rOoJ6Egrf8K2IrywzwOMk"));
        assertTrue(MediaUri.isPlayable("spotify:episode:512ojhOuo1ktJprKbVcKyQ"));
        assertTrue(MediaUri.isPlayable("spotify:user:demo_user:collection"));
        assertTrue(MediaUri.isPlayable("spotify:station:artist:1vCWHaC5f2uS3yhpwWbIA6"));
        assertTrue(MediaUri.isPlayable("spotify:collection"));
        assertTrue(MediaUri.isPlayable("spotify:collection:tracks"));

        assertFalse(MediaUri.isPlayable("spotify:list:popular-release:artist_1"));
        assertFalse(MediaUri.isPlayable("spotify:playlist:abc;reboot"));
        assertFalse(MediaUri.isPlayable("spotify:track:$(id)"));
        assertFalse(MediaUri.isPlayable("spotify:track:abc' OR '1"));
        assertFalse(MediaUri.isPlayable(null));
        assertFalse(MediaUri.isPlayable(""));

        assertEquals("spotify:track:123:play", MediaUri.toPlayActionUri("spotify:track:123"));
        assertEquals("playlist", MediaUri.kindOf("spotify:playlist:abc"));
        assertEquals("track", MediaUri.kindOf("spotify:track:123"));
        assertFalse(MediaUri.isContext("spotify:track:123"));
        assertTrue(MediaUri.isContext("spotify:artist:123"));
    }

    @Test public void oemGuardDetectsColorOsAndPermissionMonitoringBlock() {
        assertEquals(OemGuard.Vendor.COLOROS,
                OemGuard.classifyVendor("OPPO", "OPPO", "V13.0", "10.3.00013013", ""));
        assertEquals(OemGuard.Vendor.COLOROS,
                OemGuard.classifyVendor("OnePlus", "OnePlus", "", "", ""));
        assertEquals(OemGuard.Vendor.XIAOMI,
                OemGuard.classifyVendor("Xiaomi", "Redmi", "", "", "V140"));
        assertEquals(OemGuard.Vendor.STOCK,
                OemGuard.classifyVendor("Google", "google", "", "", ""));

        String realOppoError = "Exception occurred while executing 'set':\n"
                + "java.lang.SecurityException: uid 2000 does not have android.permission.MANAGE_APP_OPS_MODES.";
        assertTrue(OemGuard.isPermissionMonitoringBlocked(realOppoError));
        assertTrue(io.coldmew.hush.helper.Commands.build(io.coldmew.hush.helper.Commands.CHECK_APPOPS_PERM, null).endsWith("2>&1"));
        assertFalse(OemGuard.isPermissionMonitoringBlocked("Default mode: allow"));
        assertFalse(OemGuard.isPermissionMonitoringBlocked(""));
        assertFalse(OemGuard.isPermissionMonitoringBlocked(null));
    }

    @Test public void skipMetricsRoundTripAndFormatting() {
        SkipMetrics.Sample s1 = new SkipMetrics.Sample(1700000000L, 12, 180, 390, 410, 992, "skipped", "playlist", true);
        SkipMetrics.Sample s2 = new SkipMetrics.Sample(1700000100L, 8, 160, 340, 300, 808, "test_ok", "track", true);
        SkipMetrics.Sample sFail = new SkipMetrics.Sample(1700000200L, 10, 200, 0, 5000, 5210, "failed", "album", true);

        String encoded = s1.encode() + "\n" + s2.encode() + "\nbad|line\n" + sFail.encode();
        List<SkipMetrics.Sample> parsed = SkipMetrics.parseSamples(encoded);
        assertEquals(3, parsed.size());
        assertEquals(992, parsed.get(0).totalMs);
        assertEquals("playlist", parsed.get(0).sourceKind);
        assertTrue(parsed.get(0).preMuted);

        assertEquals(900, SkipMetrics.averageTotalMs(parsed));
        assertEquals("detect 12 ms · stop 180 ms · session 390 ms · resume 410 ms (total 992 ms)",
                parsed.get(0).formatBreakdown());

        Map<String, Integer> counts = new LinkedHashMap<>();
        counts.put("pixel.spotify.com", 4);
        counts.put("video-fa.scdn.co", 19);
        counts.put("s0.2mdn.net", 2);
        String top = SkipMetrics.formatTopHosts(counts, 2);
        assertEquals("video-fa.scdn.co (19), pixel.spotify.com (4)", top);
    }

    @Test public void rulesDefaultsCoverAdBeaconsAndVideoCdns() {
        assertNull(Rules.validate(Rules.DEFAULTS));
        assertTrue(Rules.DEFAULTS.contains("adeventtracker.spotify.com"));
        assertTrue(Rules.DEFAULTS.contains("pixel.spotify.com"));
        assertTrue(Rules.DEFAULTS.contains("video-fa.scdn.co"));
        assertTrue(Rules.DEFAULTS.contains("redirect adstudio-assets.scdn.co misc.scdn.co"));
    }
}
