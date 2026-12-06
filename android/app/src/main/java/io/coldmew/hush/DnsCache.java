/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Bounded LRU in-memory DNS response cache honoring RFC 1035 answer TTLs (clamped 30 s .. 3600 s).
 * Eliminates repeat upstream RTT on track switches while staying strictly in memory.
 */
final class DnsCache {
    static final int MAX_ENTRIES = 256;
    static final long MIN_TTL_SECONDS = 30L;
    static final long MAX_TTL_SECONDS = 3600L;

    private static final class Record {
        final byte[] reply;
        final long expiresAtMs;

        Record(byte[] reply, long expiresAtMs) {
            this.reply = reply;
            this.expiresAtMs = expiresAtMs;
        }
    }

    private final Map<String, Record> map = new LinkedHashMap<String, Record>(64, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, Record> eldest) {
            return size() > MAX_ENTRIES;
        }
    };

    synchronized void put(String qname, int qtype, byte[] reply, long nowMs) {
        if (qname == null || reply == null || reply.length < 12) return;
        if ((reply[2] & 0x02) != 0) return; // truncated (TC=1)
        if ((reply[3] & 0x0F) != 0) return; // only cache NOERROR replies
        int ancount = u16(reply, 6);
        if (ancount <= 0) return;
        long ttlSec = extractMinTtlSeconds(reply);
        if (ttlSec <= 0) ttlSec = MIN_TTL_SECONDS;
        long clamped = Math.max(MIN_TTL_SECONDS, Math.min(MAX_TTL_SECONDS, ttlSec));
        map.put(key(qname, qtype), new Record(Arrays.copyOf(reply, reply.length), nowMs + clamped * 1000L));
    }

    synchronized byte[] get(String qname, int qtype, int requestId, long nowMs) {
        if (qname == null) return null;
        String k = key(qname, qtype);
        Record e = map.get(k);
        if (e == null) return null;
        if (nowMs >= e.expiresAtMs) {
            map.remove(k);
            return null;
        }
        byte[] copy = Arrays.copyOf(e.reply, e.reply.length);
        copy[0] = (byte) (requestId >>> 8);
        copy[1] = (byte) requestId;
        return copy;
    }

    synchronized void clear() {
        map.clear();
    }

    synchronized int size() {
        return map.size();
    }

    static long extractMinTtlSeconds(byte[] dns) {
        if (dns == null || dns.length < 12) return -1;
        int qd = u16(dns, 4);
        int an = u16(dns, 6);
        if (an <= 0) return -1;
        int p = 12;
        for (int i = 0; i < qd; i++) {
            p = skipName(dns, p);
            if (p < 0 || p + 4 > dns.length) return -1;
            p += 4;
        }
        long minTtl = Long.MAX_VALUE;
        for (int i = 0; i < an; i++) {
            p = skipName(dns, p);
            if (p < 0 || p + 10 > dns.length) return -1;
            long ttl = ((dns[p + 4] & 0xFFL) << 24)
                    | ((dns[p + 5] & 0xFFL) << 16)
                    | ((dns[p + 6] & 0xFFL) << 8)
                    | (dns[p + 7] & 0xFFL);
            int rdLen = u16(dns, p + 8);
            p += 10 + rdLen;
            if (p > dns.length) return -1;
            if (ttl < minTtl) minTtl = ttl;
        }
        return minTtl == Long.MAX_VALUE ? -1 : minTtl;
    }

    private static int skipName(byte[] dns, int start) {
        int p = start;
        for (int guard = 0; guard < 128; guard++) {
            if (p >= dns.length) return -1;
            int len = dns[p] & 0xFF;
            if (len == 0) return p + 1;
            if ((len & 0xC0) == 0xC0) return (p + 1 < dns.length) ? p + 2 : -1;
            if ((len & 0xC0) != 0) return -1;
            p += 1 + len;
        }
        return -1;
    }

    private static String key(String qname, int qtype) {
        return qname.toLowerCase(Locale.ROOT) + "|" + qtype;
    }

    private static int u16(byte[] b, int i) {
        return ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
    }
}
