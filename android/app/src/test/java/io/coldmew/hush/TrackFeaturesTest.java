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

import android.media.AudioDeviceInfo;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.Test;

public class TrackFeaturesTest {

    private static byte[] buildDnsAReply(int id, String host, int ttlSec, int rcode, boolean truncated) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((id >>> 8) & 0xFF);
        out.write(id & 0xFF);
        out.write(0x81 | (truncated ? 0x02 : 0x00));
        out.write(0x80 | (rcode & 0x0F));
        out.write(0x00); out.write(0x01); // QD=1
        out.write(0x00); out.write(0x01); // AN=1
        out.write(0x00); out.write(0x00);
        out.write(0x00); out.write(0x00);
        for (String lbl : host.split("\\.")) {
            byte[] b = lbl.getBytes(StandardCharsets.US_ASCII);
            out.write(b.length);
            out.write(b);
        }
        out.write(0);
        out.write(0x00); out.write(0x01); // QTYPE A
        out.write(0x00); out.write(0x01); // IN
        out.write(0xC0); out.write(12);   // Name ptr
        out.write(0x00); out.write(0x01); // A
        out.write(0x00); out.write(0x01); // IN
        out.write((ttlSec >>> 24) & 0xFF);
        out.write((ttlSec >>> 16) & 0xFF);
        out.write((ttlSec >>> 8) & 0xFF);
        out.write(ttlSec & 0xFF);
        out.write(0x00); out.write(0x04);
        out.write(new byte[]{1, 2, 3, 4});
        return out.toByteArray();
    }

    @Test public void dnsCacheHonorsTtlPatchesIdAndRejectsErrors() throws Exception {
        DnsCache cache = new DnsCache();
        byte[] ok = buildDnsAReply(0x1111, "spclient.wg.spotify.com", 120, 0, false);
        cache.put("spclient.wg.spotify.com", DnsPacket.Q_A, ok, 1_000L);
        byte[] hit = cache.get("SPCLIENT.wg.spotify.com", DnsPacket.Q_A, 0xABCD, 50_000L);
        assertNotNull(hit);
        assertEquals(0xAB, hit[0] & 0xFF);
        assertEquals(0xCD, hit[1] & 0xFF);
        // Expired at 121_000L
        assertNull(cache.get("spclient.wg.spotify.com", DnsPacket.Q_A, 0xABCD, 121_000L));

        // Clamps short TTL up to 30s
        byte[] shortTtl = buildDnsAReply(0x2222, "edge.spotify.com", 2, 0, false);
        cache.put("edge.spotify.com", DnsPacket.Q_A, shortTtl, 1_000L);
        assertNotNull(cache.get("edge.spotify.com", DnsPacket.Q_A, 1, 20_000L));

        // Rejects NXDOMAIN and TC=1
        cache.put("bad.spotify.com", DnsPacket.Q_A, buildDnsAReply(1, "bad.spotify.com", 60, 3, false), 1_000L);
        cache.put("tc.spotify.com", DnsPacket.Q_A, buildDnsAReply(1, "tc.spotify.com", 60, 0, true), 1_000L);
        assertNull(cache.get("bad.spotify.com", DnsPacket.Q_A, 1, 2_000L));
        assertNull(cache.get("tc.spotify.com", DnsPacket.Q_A, 1, 2_000L));
    }

    @Test public void dnsQueryLogRingBufferCapsAt50() {
        DnsQueryLog.clear();
        for (int i = 0; i < 65; i++) {
            DnsQueryLog.record(1000L + i, "host" + i + ".scdn.co", DnsPacket.Q_HTTPS, "FWD", i);
        }
        List<DnsQueryLog.Entry> snap = DnsQueryLog.snapshot();
        assertEquals(DnsQueryLog.MAX_ENTRIES, snap.size());
        assertEquals("host64.scdn.co", snap.get(0).domain);
        assertEquals("HTTPS", snap.get(0).qtype);
        assertEquals("host15.scdn.co", snap.get(snap.size() - 1).domain);
        DnsQueryLog.clear();
    }

    @Test public void rulePacksToggleAndPreserveCustomLines() {
        assertTrue(RulePacks.isEnabled(Rules.DEFAULTS, RulePacks.Pack.VIDEO));
        assertTrue(RulePacks.isEnabled(Rules.DEFAULTS, RulePacks.Pack.BEACONS));
        assertFalse(RulePacks.isEnabled(Rules.DEFAULTS, RulePacks.Pack.PODCAST_ADS));

        String withCustom = "block custom.ad.example\n" + Rules.DEFAULTS;
        String withPodcast = RulePacks.setEnabled(withCustom, RulePacks.Pack.PODCAST_ADS, true);
        assertNull(Rules.validate(withPodcast));
        assertTrue(RulePacks.isEnabled(withPodcast, RulePacks.Pack.PODCAST_ADS));
        assertNotNull(Rules.matchString(withPodcast, "media.megaphone.fm"));
        assertNotNull(Rules.matchString(withPodcast, "custom.ad.example"));

        String removedPodcast = RulePacks.setEnabled(withPodcast, RulePacks.Pack.PODCAST_ADS, false);
        assertFalse(RulePacks.isEnabled(removedPodcast, RulePacks.Pack.PODCAST_ADS));
        assertNull(Rules.matchString(removedPodcast, "media.megaphone.fm"));
        assertNotNull(Rules.matchString(removedPodcast, "custom.ad.example"));

        String adguard = RulePacks.setUpstream(removedPodcast, "94.140.14.14");
        assertEquals("94.140.14.14", RulePacks.currentUpstream(adguard));
        assertNull(Rules.validate(adguard));
    }

    @Test public void podcastPositionGuardAndTimestamps() {
        String ep = "spotify:episode:4rOoJ6Egrf8K2IrywzwOMk";
        assertTrue(PodcastPositionGuard.isEpisodeUri(ep));
        assertFalse(PodcastPositionGuard.isEpisodeUri("spotify:track:123"));

        assertTrue(PodcastPositionGuard.shouldRestorePosition(ep, 65_000L, ep, 400L));
        assertFalse(PodcastPositionGuard.shouldRestorePosition(ep, 8_000L, ep, 400L));
        assertFalse(PodcastPositionGuard.shouldRestorePosition(ep, 65_000L, ep, 12_000L));
        assertFalse(PodcastPositionGuard.shouldRestorePosition(ep, 65_000L, "spotify:episode:other", 0L));

        assertEquals("2:05", PodcastPositionGuard.formatTimestamp(125_000L));
        assertEquals("1:01:05", PodcastPositionGuard.formatTimestamp(3_665_000L));
    }

    @Test public void audioTriggerAndDiagnosticsJson() {
        assertTrue(AudioOutputTrigger.isExternalAudioType(AudioDeviceInfo.TYPE_BLUETOOTH_A2DP));
        assertTrue(AudioOutputTrigger.isExternalAudioType(AudioDeviceInfo.TYPE_WIRED_HEADSET));
        assertFalse(AudioOutputTrigger.isExternalAudioType(AudioDeviceInfo.TYPE_BUILTIN_SPEAKER));

        Map<String, Integer> top = new LinkedHashMap<>();
        top.put("video-fa.scdn.co", 3);
        SkipMetrics.Sample s = new SkipMetrics.Sample(1700000L, 5, 110, 420, 1200, 1735, "test_ok", "episode", true);
        String json = SkipMetrics.buildDiagnosticsJson(
                "3.0.0-next", 300, "io.hushnext.app.staging",
                "OPPO / ColorOS / Oplus", true, false, true, "restart", true, true,
                4, 1, 7, 8, Collections.singletonList(s), top);
        assertTrue(json.contains("\"version\": \"3.0.0-next\""));
        assertTrue(json.contains("\"video-fa.scdn.co\": 3"));
        assertTrue(json.contains("\"totalMs\": 1735"));
        assertTrue(json.contains("\"source\": \"episode\""));
    }
}
