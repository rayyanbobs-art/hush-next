/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Arrays;

/**
 * Codec for IPv4 and IPv6 UDP/53 DNS queries and synthetic responses (RFC 1035 / RFC 8200 / RFC 9460).
 * Keeps packet parsing and checksum calculation allocation-light and testable on the JVM.
 */
final class DnsPacket {
    static final int Q_A = 1;
    static final int Q_AAAA = 28;
    static final int Q_SVCB = 64;
    static final int Q_HTTPS = 65;

    static final int IP_V4 = 4;
    static final int IP_V6 = 6;
    private static final int PROTO_UDP = 17;
    private static final int DNS_PORT = 53;
    private static final int TTL_SECONDS = 60;

    static final class Query {
        final int ipVersion;
        final byte[] srcIp;
        final byte[] dstIp;
        final int srcPort;
        final int dstPort;
        final int id;
        final boolean rd;
        final int qtype;
        final int qclass;
        final String qname;
        final int questionEnd;
        final byte[] dnsPayload;

        Query(int ipVersion, byte[] srcIp, byte[] dstIp, int srcPort, int dstPort, int id, boolean rd,
              int qtype, int qclass, String qname, int questionEnd, byte[] dnsPayload) {
            this.ipVersion = ipVersion;
            this.srcIp = srcIp;
            this.dstIp = dstIp;
            this.srcPort = srcPort;
            this.dstPort = dstPort;
            this.id = id;
            this.rd = rd;
            this.qtype = qtype;
            this.qclass = qclass;
            this.qname = qname;
            this.questionEnd = questionEnd;
            this.dnsPayload = dnsPayload;
        }
    }

    private DnsPacket() {}

    static Query parseUdpDns(byte[] pkt, int len) {
        if (pkt == null || len < 28 || pkt.length < len) return null;
        int version = (pkt[0] >>> 4) & 0xF;
        if (version == IP_V4) return parseIpv4(pkt, len);
        if (version == IP_V6) return parseIpv6(pkt, len);
        return null;
    }

    private static Query parseIpv4(byte[] pkt, int len) {
        int ihl = (pkt[0] & 0x0F) * 4;
        if (ihl < 20 || len < ihl + 8 + 12) return null;
        if ((pkt[9] & 0xFF) != PROTO_UDP) return null;
        byte[] srcIp = Arrays.copyOfRange(pkt, 12, 16);
        byte[] dstIp = Arrays.copyOfRange(pkt, 16, 20);
        return parseUdpPayload(IP_V4, srcIp, dstIp, pkt, ihl, len);
    }

    private static Query parseIpv6(byte[] pkt, int len) {
        if (len < 40 + 8 + 12) return null;
        int nextHeader = pkt[6] & 0xFF;
        int offset = 40;
        // Walk common fixed-format extension headers safely if present before UDP.
        for (int hops = 0; hops < 4 && nextHeader != PROTO_UDP; hops++) {
            if (nextHeader == 0 || nextHeader == 43 || nextHeader == 60) {
                if (offset + 2 > len) return null;
                int hdrLen = ((pkt[offset + 1] & 0xFF) + 1) * 8;
                nextHeader = pkt[offset] & 0xFF;
                offset += hdrLen;
            } else if (nextHeader == 44) {
                if (offset + 8 > len) return null;
                nextHeader = pkt[offset] & 0xFF;
                offset += 8;
            } else {
                return null;
            }
        }
        if (nextHeader != PROTO_UDP || len < offset + 8 + 12) return null;
        byte[] srcIp = Arrays.copyOfRange(pkt, 8, 24);
        byte[] dstIp = Arrays.copyOfRange(pkt, 24, 40);
        return parseUdpPayload(IP_V6, srcIp, dstIp, pkt, offset, len);
    }

    private static Query parseUdpPayload(int ipVersion, byte[] srcIp, byte[] dstIp, byte[] pkt, int udpOff, int pktLen) {
        int srcPort = u16(pkt, udpOff);
        int dstPort = u16(pkt, udpOff + 2);
        int udpLen = u16(pkt, udpOff + 4);
        if (dstPort != DNS_PORT || udpLen < 20 || udpOff + udpLen > pktLen) return null;
        int dnsOff = udpOff + 8;
        int dnsLen = udpLen - 8;
        byte[] dnsPayload = Arrays.copyOfRange(pkt, dnsOff, dnsOff + dnsLen);
        return parseDnsPayload(ipVersion, srcIp, dstIp, srcPort, dstPort, dnsPayload);
    }

    static Query parseDnsPayload(int ipVersion, byte[] srcIp, byte[] dstIp, int srcPort, int dstPort, byte[] dns) {
        if (dns == null || dns.length < 12) return null;
        int flags = u16(dns, 2);
        if ((flags & 0x8000) != 0) return null; // Not a DNS query
        int qdcount = u16(dns, 4);
        if (qdcount < 1) return null;
        StringBuilder name = new StringBuilder();
        int p = readQname(dns, 12, name);
        if (p < 0 || p + 4 > dns.length) return null;
        int qtype = u16(dns, p);
        int qclass = u16(dns, p + 2);
        int id = u16(dns, 0);
        boolean rd = (dns[2] & 1) != 0;
        return new Query(ipVersion, srcIp, dstIp, srcPort, dstPort, id, rd,
                qtype, qclass, name.toString(), p + 4, dns);
    }

    private static int readQname(byte[] dns, int start, StringBuilder out) {
        int p = start;
        int endAfterFirstName = -1;
        for (int guard = 0; guard < 128; guard++) {
            if (p >= dns.length) return -1;
            int labelLen = dns[p] & 0xFF;
            if (labelLen == 0) {
                if (endAfterFirstName < 0) endAfterFirstName = p + 1;
                return endAfterFirstName;
            }
            if ((labelLen & 0xC0) == 0xC0) {
                if (p + 1 >= dns.length) return -1;
                if (endAfterFirstName < 0) endAfterFirstName = p + 2;
                p = ((labelLen & 0x3F) << 8) | (dns[p + 1] & 0xFF);
                continue;
            }
            if ((labelLen & 0xC0) != 0 || p + 1 + labelLen > dns.length) return -1;
            if (out.length() > 0) out.append('.');
            for (int i = 0; i < labelLen; i++) {
                out.append((char) Character.toLowerCase(dns[p + 1 + i] & 0xFF));
            }
            p += 1 + labelLen;
        }
        return -1;
    }

    /**
     * Synthesizes a block response for the query type:
     * A -> 0.0.0.0, AAAA -> ::, HTTPS/SVCB/others -> empty NOERROR (NODATA) to stop DoH/H3 bypass & hangs.
     */
    static byte[] answerBlock(Query q) {
        if (q.qtype == Q_A) return answerRecord(q, Q_A, new byte[4]);
        if (q.qtype == Q_AAAA) return answerRecord(q, Q_AAAA, new byte[16]);
        return answerEmpty(q, 0);
    }

    /**
     * Synthesizes an IP/Redirect answer matching A or AAAA when available; returns NODATA (not passthrough!)
     * when the queried record family differs so Chromium/OkHttp does not leak AAAA/HTTPS upstream.
     */
    static byte[] answerIp(Query q, InetAddress addr) {
        if (addr == null) return answerEmpty(q, 0);
        if (q.qtype == Q_A && addr instanceof Inet4Address) {
            return answerRecord(q, Q_A, addr.getAddress());
        }
        if (q.qtype == Q_AAAA && addr instanceof Inet6Address) {
            return answerRecord(q, Q_AAAA, addr.getAddress());
        }
        return answerEmpty(q, 0);
    }

    /**
     * Matches against all resolved addresses of a redirected host (supports both IPv4 A and IPv6 AAAA).
     */
    static byte[] answerRedirect(Query q, InetAddress[] addrs) {
        if (addrs == null || addrs.length == 0) return null;
        if (q.qtype == Q_A) {
            for (InetAddress a : addrs) {
                if (a instanceof Inet4Address) return answerRecord(q, Q_A, a.getAddress());
            }
            return answerEmpty(q, 0);
        }
        if (q.qtype == Q_AAAA) {
            for (InetAddress a : addrs) {
                if (a instanceof Inet6Address) return answerRecord(q, Q_AAAA, a.getAddress());
            }
            // No IPv6 address on redirect target (or IPv4 preferred): return empty NODATA instead of leaking ad host AAAA.
            return answerEmpty(q, 0);
        }
        if (q.qtype == Q_HTTPS || q.qtype == Q_SVCB) {
            return answerEmpty(q, 0);
        }
        return null;
    }

    static byte[] answerNxdomain(Query q) {
        return answerEmpty(q, 3);
    }

    static byte[] rewrapUpstreamReply(Query q, byte[] dnsReply, int len) {
        if (dnsReply == null || len <= 0 || dnsReply.length < len) return null;
        return wrapUdp(q.ipVersion, q.dstIp, q.srcIp, q.dstPort, q.srcPort, dnsReply, len);
    }

    private static byte[] answerRecord(Query q, int rrType, byte[] rdata) {
        int qLen = q.questionEnd - 12;
        byte[] dns = new byte[12 + qLen + 12 + rdata.length];
        writeHeader(dns, q.id, q.rd, 1, 0);
        System.arraycopy(q.dnsPayload, 12, dns, 12, qLen);
        int a = 12 + qLen;
        dns[a] = (byte) 0xC0;
        dns[a + 1] = 12;
        put16(dns, a + 2, rrType);
        put16(dns, a + 4, q.qclass);
        put32(dns, a + 6, TTL_SECONDS);
        put16(dns, a + 10, rdata.length);
        System.arraycopy(rdata, 0, dns, a + 12, rdata.length);
        return wrapUdp(q.ipVersion, q.dstIp, q.srcIp, q.dstPort, q.srcPort, dns, dns.length);
    }

    private static byte[] answerEmpty(Query q, int rcode) {
        int qLen = q.questionEnd - 12;
        byte[] dns = new byte[12 + qLen];
        writeHeader(dns, q.id, q.rd, 0, rcode);
        System.arraycopy(q.dnsPayload, 12, dns, 12, qLen);
        return wrapUdp(q.ipVersion, q.dstIp, q.srcIp, q.dstPort, q.srcPort, dns, dns.length);
    }

    private static void writeHeader(byte[] dns, int id, boolean rd, int ancount, int rcode) {
        put16(dns, 0, id);
        dns[2] = (byte) (0x81 | (rd ? 0x01 : 0));
        dns[3] = (byte) (0x80 | (rcode & 0x0F));
        put16(dns, 4, 1); // QDCOUNT = 1
        put16(dns, 6, ancount);
    }

    static byte[] wrapUdp(int ipVersion, byte[] srcIp, byte[] dstIp, int srcPort, int dstPort, byte[] payload, int payloadLen) {
        if (ipVersion == IP_V4) {
            return wrapUdp4(srcIp, dstIp, srcPort, dstPort, payload, payloadLen);
        }
        return wrapUdp6(srcIp, dstIp, srcPort, dstPort, payload, payloadLen);
    }

    private static byte[] wrapUdp4(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort, byte[] payload, int payloadLen) {
        int udpLen = 8 + payloadLen;
        int totalLen = 20 + udpLen;
        byte[] pkt = new byte[totalLen];
        pkt[0] = 0x45;
        put16(pkt, 2, totalLen);
        pkt[8] = 64;
        pkt[9] = PROTO_UDP;
        System.arraycopy(srcIp, 0, pkt, 12, 4);
        System.arraycopy(dstIp, 0, pkt, 16, 4);
        put16(pkt, 10, checksum(pkt, 0, 20));
        writeUdpHeaderAndBody(pkt, 20, srcIp, dstIp, srcPort, dstPort, udpLen, payload, payloadLen, false);
        return pkt;
    }

    private static byte[] wrapUdp6(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort, byte[] payload, int payloadLen) {
        int udpLen = 8 + payloadLen;
        int totalLen = 40 + udpLen;
        byte[] pkt = new byte[totalLen];
        pkt[0] = 0x60;
        put16(pkt, 4, udpLen);
        pkt[6] = PROTO_UDP;
        pkt[7] = 64;
        System.arraycopy(srcIp, 0, pkt, 8, 16);
        System.arraycopy(dstIp, 0, pkt, 24, 16);
        writeUdpHeaderAndBody(pkt, 40, srcIp, dstIp, srcPort, dstPort, udpLen, payload, payloadLen, true);
        return pkt;
    }

    private static void writeUdpHeaderAndBody(byte[] pkt, int udpOff, byte[] srcIp, byte[] dstIp,
                                              int srcPort, int dstPort, int udpLen,
                                              byte[] payload, int payloadLen, boolean computeChecksum) {
        put16(pkt, udpOff, srcPort);
        put16(pkt, udpOff + 2, dstPort);
        put16(pkt, udpOff + 4, udpLen);
        System.arraycopy(payload, 0, pkt, udpOff + 8, payloadLen);
        if (!computeChecksum) {
            // Valid in IPv4; computing pseudo-header checksum works on both, enabled when needed.
            put16(pkt, udpOff + 6, 0);
            return;
        }
        int sum = udpChecksum(srcIp, dstIp, pkt, udpOff, udpLen);
        put16(pkt, udpOff + 6, sum);
    }

    static int udpChecksum(byte[] srcIp, byte[] dstIp, byte[] pkt, int udpOff, int udpLen) {
        long sum = 0;
        for (int i = 0; i < srcIp.length; i += 2) sum += u16(srcIp, i);
        for (int i = 0; i < dstIp.length; i += 2) sum += u16(dstIp, i);
        sum += PROTO_UDP;
        sum += udpLen;
        for (int i = 0; i < udpLen; i += 2) {
            if (i == 6) continue; // skip checksum field itself
            int hi = pkt[udpOff + i] & 0xFF;
            int lo = (i + 1 < udpLen) ? (pkt[udpOff + i + 1] & 0xFF) : 0;
            sum += (hi << 8) | lo;
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >>> 16);
        int c = (~(int) sum) & 0xFFFF;
        return c == 0 ? 0xFFFF : c;
    }

    private static int checksum(byte[] b, int off, int len) {
        int s = 0;
        for (int i = 0; i < len; i += 2) {
            s += u16(b, off + i);
        }
        while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >>> 16);
        return (~s) & 0xFFFF;
    }

    static int u16(byte[] b, int i) {
        return ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
    }

    static void put16(byte[] b, int i, int v) {
        b[i] = (byte) (v >>> 8);
        b[i + 1] = (byte) v;
    }

    private static void put32(byte[] b, int i, int v) {
        b[i] = (byte) (v >>> 24);
        b[i + 1] = (byte) (v >>> 16);
        b[i + 2] = (byte) (v >>> 8);
        b[i + 3] = (byte) v;
    }
}
