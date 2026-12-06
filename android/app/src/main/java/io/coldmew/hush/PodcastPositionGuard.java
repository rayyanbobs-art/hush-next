/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import java.util.Locale;

/**
 * Pure state/threshold checks for preserving Spotify podcast/episode playhead timestamps across skips.
 */
final class PodcastPositionGuard {
    static final long MIN_SAVED_POSITION_MS = 15_000L;
    static final long RESET_DETECT_THRESHOLD_MS = 5_000L;

    private PodcastPositionGuard() {}

    static boolean isEpisodeUri(String uri) {
        return uri != null && uri.startsWith("spotify:episode:");
    }

    static boolean shouldRestorePosition(String beforeUri, long savedPosMs, String afterUri, long currentPosMs) {
        return isEpisodeUri(beforeUri)
                && beforeUri.equals(afterUri)
                && savedPosMs >= MIN_SAVED_POSITION_MS
                && currentPosMs >= 0L
                && currentPosMs < RESET_DETECT_THRESHOLD_MS;
    }

    static String formatTimestamp(long ms) {
        long totalSec = Math.max(0L, ms / 1000L);
        long hours = totalSec / 3600L;
        long mins = (totalSec % 3600L) / 60L;
        long secs = totalSec % 60L;
        if (hours > 0) return String.format(Locale.US, "%d:%02d:%02d", hours, mins, secs);
        return String.format(Locale.US, "%d:%02d", mins, secs);
    }
}
