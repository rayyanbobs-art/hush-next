/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import java.net.InetAddress;
import java.util.List;

/** Thin compatibility delegate forwarding to {@link DnsPacket}. */
final class Dns {
    static final class Query {
        final DnsPacket.Query raw;
        final String name;
        final int qtype;

        Query(DnsPacket.Query raw) {
            this.raw = raw;
            this.name = raw.qname;
            this.qtype = raw.qtype;
        }
    }

    private Dns() {}

    static Query parse(byte[] p, int len) {
        DnsPacket.Query q = DnsPacket.parseUdpDns(p, len);
        return q == null ? null : new Query(q);
    }

    static byte[] answer(Query q, int rcode, List<byte[]> ips) {
        if (rcode == 3) return DnsPacket.answerNxdomain(q.raw);
        if (ips == null || ips.isEmpty()) return DnsPacket.answerBlock(q.raw);
        try {
            return DnsPacket.answerIp(q.raw, InetAddress.getByAddress(ips.get(0)));
        } catch (Exception e) {
            return DnsPacket.answerBlock(q.raw);
        }
    }

    static byte[] wrap(Query q, byte[] payload, int plen) {
        return DnsPacket.rewrapUpstreamReply(q.raw, payload, plen);
    }
}
