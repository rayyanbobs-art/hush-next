/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import java.util.regex.Pattern;

/**
 * Strict allowlist validation and URI normalization for Spotify playback context and track restoration.
 * Rejects any shell metacharacters, spaces, quotes, or unrecognized scheme forms before shell quoting.
 */
public final class MediaUri {
    private static final Pattern STD_ENTITY =
            Pattern.compile("spotify:(playlist|album|artist|track|show|episode):[A-Za-z0-9]{1,64}");
    private static final Pattern USER_COLLECTION =
            Pattern.compile("spotify:user:[A-Za-z0-9._-]{1,64}:collection");
    private static final Pattern STATION =
            Pattern.compile("spotify:station:[A-Za-z0-9:_-]{1,96}");
    private static final Pattern ROOT_COLLECTION =
            Pattern.compile("spotify:collection(:tracks)?");

    private MediaUri() {}

    /** True if {@code s} is a safe Spotify URI suitable for direct playback restoration. */
    public static boolean isPlayable(String s) {
        if (s == null || s.isEmpty()) return false;
        return STD_ENTITY.matcher(s).matches()
                || USER_COLLECTION.matcher(s).matches()
                || STATION.matcher(s).matches()
                || ROOT_COLLECTION.matcher(s).matches();
    }

    /** True if {@code s} is strictly a container/context URI (excludes individual track IDs). */
    public static boolean isContext(String s) {
        return isPlayable(s) && !s.startsWith("spotify:track:");
    }

    /** Formats a validated Spotify URI for {@code am start -d <uri>}. */
    public static String toPlayActionUri(String s) {
        if (!isPlayable(s)) throw new IllegalArgumentException("unsupported URI");
        if (s.endsWith(":play")) return s;
        return s + ":play";
    }

    /** Concise human-readable kind for telemetry and logs (e.g. "playlist", "album", "track"). */
    public static String kindOf(String s) {
        if (s == null || !s.startsWith("spotify:")) return "none";
        int second = s.indexOf(':', "spotify:".length());
        return second > 8 ? s.substring(8, second) : s.substring(8);
    }
}
