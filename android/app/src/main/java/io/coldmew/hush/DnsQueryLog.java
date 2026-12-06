/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArraySet;

/**
 * In-memory 50-entry circular ring buffer of recent Spotify DNS queries for Live DNS Inspector.
 * Nothing in this buffer is persisted to disk automatically.
 */
final class DnsQueryLog {
    static final int MAX_ENTRIES = 50;

    static final class Entry {
        final long ts;
        final String domain;
        final String qtype;
        final String action;
        final long rttMs;

        Entry(long ts, String domain, String qtype, String action, long rttMs) {
            this.ts = ts;
            this.domain = domain;
            this.qtype = qtype;
            this.action = action;
            this.rttMs = rttMs;
        }
    }

    private static final ArrayDeque<Entry> ring = new ArrayDeque<>(MAX_ENTRIES);
    private static final CopyOnWriteArraySet<Runnable> listeners = new CopyOnWriteArraySet<>();

    private DnsQueryLog() {}

    static String qtypeName(int qtype) {
        switch (qtype) {
            case DnsPacket.Q_A: return "A";
            case DnsPacket.Q_AAAA: return "AAAA";
            case DnsPacket.Q_SVCB: return "SVCB";
            case DnsPacket.Q_HTTPS: return "HTTPS";
            default: return "T" + qtype;
        }
    }

    static void record(long ts, String domain, int qtype, String action, long rttMs) {
        if (domain == null || domain.isEmpty()) return;
        synchronized (ring) {
            if (ring.size() >= MAX_ENTRIES) ring.removeLast();
            ring.addFirst(new Entry(ts, domain, qtypeName(qtype), action, Math.max(0L, rttMs)));
        }
        notifyListeners();
    }

    static List<Entry> snapshot() {
        synchronized (ring) {
            return new ArrayList<>(ring);
        }
    }

    static void clear() {
        synchronized (ring) {
            ring.clear();
        }
        notifyListeners();
    }

    static void addListener(Runnable r) { listeners.add(r); }
    static void removeListener(Runnable r) { listeners.remove(r); }

    private static void notifyListeners() {
        for (Runnable r : listeners) {
            try { r.run(); } catch (RuntimeException ignored) {}
        }
    }
}
