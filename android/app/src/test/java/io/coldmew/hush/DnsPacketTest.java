/*
 * Copyright (C) 2026 Hush Next contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class DnsPacketTest {

    private static byte[] buildDnsQueryPayload(int id, String domain, int qtype) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((id >>> 8) & 0xFF);
        out.write(id & 0xFF);
        out.write(0x01); // RD=1
        out.write(0x00);
        out.write(0x00); out.write(0x01); // QDCOUNT=1
        out.write(0x00); out.write(0x00); // ANCOUNT
        out.write(0x00); out.write(0x00); // NSCOUNT
        out.write(0x00); out.write(0x00); // ARCOUNT
        for (String label : domain.split("\\.")) {
            byte[] b = label.getBytes(StandardCharsets.US_ASCII);
            out.write(b.length);
            out.write(b);
        }
        out.write(0x00);
        out.write((qtype >>> 8) & 0xFF);
        out.write(qtype & 0xFF);
        out.write(0x00); out.write(0x01); // IN
        return out.toByteArray();
    }

    @Test public void parsesAndBlocksIpv4AAndHttpsQueries() throws Exception {
        byte[] src = new byte[]{10, 111, 0, 1};
        byte[] dst = new byte[]{10, 111, 0, 2};
        byte[] dnsA = buildDnsQueryPayload(0x1234, "video-fa.scdn.co", DnsPacket.Q_A);
        byte[] pktA = DnsPacket.wrapUdp(DnsPacket.IP_V4, src, dst, 55123, 53, dnsA, dnsA.length);
        DnsPacket.Query qA = DnsPacket.parseUdpDns(pktA, pktA.length);
        assertNotNull(qA);
        assertEquals(DnsPacket.IP_V4, qA.ipVersion);
        assertEquals("video-fa.scdn.co", qA.qname);
        assertEquals(DnsPacket.Q_A, qA.qtype);

        byte[] replyA = DnsPacket.answerBlock(qA);
        assertNotNull(replyA);
        // Header swaps src/dst IPs and sets ANCOUNT=1, RCODE=0, RDATA=0.0.0.0
        assertEquals(10, replyA[12] & 0xFF);
        assertEquals(2, replyA[15] & 0xFF);
        assertEquals(1, DnsPacket.u16(replyA, 28 + 6));
        assertEquals(0, replyA[replyA.length - 1] & 0xFF);
        assertEquals(0, replyA[replyA.length - 4] & 0xFF);

        // HTTPS (SVCB qtype=65) returns empty NOERROR instead of passing DoH/H3 upstream
        byte[] dnsHttps = buildDnsQueryPayload(0x4321, "Video-FA.scdn.co", DnsPacket.Q_HTTPS);
        byte[] pktH = DnsPacket.wrapUdp(DnsPacket.IP_V4, src, dst, 55124, 53, dnsHttps, dnsHttps.length);
        DnsPacket.Query qH = DnsPacket.parseUdpDns(pktH, pktH.length);
        assertNotNull(qH);
        assertEquals("video-fa.scdn.co", qH.qname);
        byte[] replyH = DnsPacket.answerBlock(qH);
        assertEquals(0, DnsPacket.u16(replyH, 28 + 6)); // ANCOUNT = 0
        assertEquals(0, replyH[28 + 3] & 0x0F);         // RCODE = 0
    }

    @Test public void parsesIpv6AndExtensionHeaderAndComputesChecksum() throws Exception {
        byte[] src6 = InetAddress.getByName("fd00:10:111::1").getAddress();
        byte[] dst6 = InetAddress.getByName("fd00:10:111::2").getAddress();
        byte[] dns6 = buildDnsQueryPayload(0xBEEF, "adeventtracker.spotify.com", DnsPacket.Q_AAAA);
        byte[] pkt6 = DnsPacket.wrapUdp(DnsPacket.IP_V6, src6, dst6, 51000, 53, dns6, dns6.length);

        DnsPacket.Query q6 = DnsPacket.parseUdpDns(pkt6, pkt6.length);
        assertNotNull(q6);
        assertEquals(DnsPacket.IP_V6, q6.ipVersion);
        assertEquals(DnsPacket.Q_AAAA, q6.qtype);
        assertEquals("adeventtracker.spotify.com", q6.qname);

        byte[] reply6 = DnsPacket.answerBlock(q6);
        assertNotNull(reply6);
        // RFC 8200: IPv6 UDP checksum (bytes 46..47) must be non-zero
        int udpChecksum = DnsPacket.u16(reply6, 46);
        assertTrue(udpChecksum != 0);
        // ANCOUNT = 1, 16 zero bytes for ::
        assertEquals(1, DnsPacket.u16(reply6, 48 + 6));
        assertEquals(16, DnsPacket.u16(reply6, reply6.length - 18));
        assertArrayEquals(new byte[16], java.util.Arrays.copyOfRange(reply6, reply6.length - 16, reply6.length));

        // Wrap same DNS payload with an 8-byte IPv6 Hop-by-Hop extension header (Next Header = 0 -> 17)
        byte[] withExt = new byte[pkt6.length + 8];
        System.arraycopy(pkt6, 0, withExt, 0, 40);
        withExt[6] = 0; // Hop-by-Hop
        DnsPacket.put16(withExt, 4, DnsPacket.u16(pkt6, 4) + 8);
        withExt[40] = 17; // UDP next
        withExt[41] = 0;  // 8 bytes
        System.arraycopy(pkt6, 40, withExt, 48, pkt6.length - 40);
        DnsPacket.Query qExt = DnsPacket.parseUdpDns(withExt, withExt.length);
        assertNotNull(qExt);
        assertEquals("adeventtracker.spotify.com", qExt.qname);
    }

    @Test public void redirectStopsDualStackLeakOnMissingIpv6Target() throws Exception {
        byte[] src = new byte[]{10, 111, 0, 1};
        byte[] dst = new byte[]{10, 111, 0, 2};
        InetAddress[] ipv4Only = new InetAddress[]{InetAddress.getByAddress(new byte[]{1, 2, 3, 4})};

        byte[] qAaaaBytes = buildDnsQueryPayload(0x77, "adstudio-assets.scdn.co", DnsPacket.Q_AAAA);
        byte[] pktAaaa = DnsPacket.wrapUdp(DnsPacket.IP_V4, src, dst, 40000, 53, qAaaaBytes, qAaaaBytes.length);
        DnsPacket.Query qAaaa = DnsPacket.parseUdpDns(pktAaaa, pktAaaa.length);
        byte[] resp = DnsPacket.answerRedirect(qAaaa, ipv4Only);
        assertNotNull(resp);
        assertEquals(0, DnsPacket.u16(resp, 28 + 6)); // empty NODATA prevents fallback leak

        byte[] qABytes = buildDnsQueryPayload(0x78, "adstudio-assets.scdn.co", DnsPacket.Q_A);
        byte[] pktA = DnsPacket.wrapUdp(DnsPacket.IP_V4, src, dst, 40000, 53, qABytes, qABytes.length);
        DnsPacket.Query qA = DnsPacket.parseUdpDns(pktA, pktA.length);
        byte[] respA = DnsPacket.answerRedirect(qA, ipv4Only);
        assertNotNull(respA);
        assertEquals(1, DnsPacket.u16(respA, 28 + 6));
        assertArrayEquals(new byte[]{1, 2, 3, 4}, java.util.Arrays.copyOfRange(respA, respA.length - 4, respA.length));
    }

    @Test public void nxdomainAndMalformedRejection() throws Exception {
        byte[] src = new byte[]{10, 111, 0, 1};
        byte[] dst = new byte[]{10, 111, 0, 2};
        byte[] qBytes = buildDnsQueryPayload(0x99, "doubleclick.net", DnsPacket.Q_A);
        byte[] pkt = DnsPacket.wrapUdp(DnsPacket.IP_V4, src, dst, 50000, 53, qBytes, qBytes.length);
        DnsPacket.Query q = DnsPacket.parseUdpDns(pkt, pkt.length);
        byte[] nx = DnsPacket.answerNxdomain(q);
        assertEquals(3, nx[28 + 3] & 0x0F);

        // Wrong port
        byte[] wrongPort = DnsPacket.wrapUdp(DnsPacket.IP_V4, src, dst, 50000, 5353, qBytes, qBytes.length);
        assertNull(DnsPacket.parseUdpDns(wrongPort, wrongPort.length));
        // Truncated
        assertNull(DnsPacket.parseUdpDns(new byte[10], 10));
        // Looping compression pointer
        byte[] loopDns = new byte[]{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, (byte) 0xC0, 12, 0, 1, 0, 1};
        byte[] loopPkt = DnsPacket.wrapUdp(DnsPacket.IP_V4, src, dst, 50000, 53, loopDns, loopDns.length);
        assertNull(DnsPacket.parseUdpDns(loopPkt, loopPkt.length));
    }
}
