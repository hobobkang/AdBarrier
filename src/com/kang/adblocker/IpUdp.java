package com.kang.adblocker;

/** IPv4/IPv6 UDP packet parse + build for the DNS-only TUN. No Android deps (desktop-testable). */
public final class IpUdp {
    private IpUdp() {}

    public static final class Packet {
        public int version;          // 4 or 6
        public byte[] srcAddr;
        public byte[] dstAddr;
        public int srcPort;
        public int dstPort;
        public byte[] payload;
        public int payloadLen;
    }

    /** Parse an IP packet; returns null unless it is a plain UDP packet we can handle. */
    public static Packet parse(byte[] p, int len) {
        if (p == null || len < 20) return null;
        int version = (p[0] >> 4) & 0x0f;
        Packet pk = new Packet();
        pk.version = version;
        int udpOff;
        if (version == 4) {
            int ihl = (p[0] & 0x0f) * 4;
            if (ihl < 20 || len < ihl + 8) return null;
            if ((p[9] & 0xff) != 17) return null;                 // not UDP
            int total = Dns.u16(p, 2);
            if (total > len) total = len;
            if (total < ihl + 8) return null;
            pk.srcAddr = slice(p, 12, 4);
            pk.dstAddr = slice(p, 16, 4);
            udpOff = ihl;
            int udpLen = Dns.u16(p, udpOff + 4);
            int avail = total - udpOff;
            if (udpLen < 8 || udpLen > avail) udpLen = avail;
            pk.payloadLen = udpLen - 8;
        } else if (version == 6) {
            if (len < 48) return null;
            if ((p[6] & 0xff) != 17) return null;                 // next header not UDP (no ext headers)
            int payLen = Dns.u16(p, 4);
            int total = 40 + payLen;
            if (total > len) total = len;
            if (total < 48) return null;
            pk.srcAddr = slice(p, 8, 16);
            pk.dstAddr = slice(p, 24, 16);
            udpOff = 40;
            int udpLen = Dns.u16(p, udpOff + 4);
            int avail = total - udpOff;
            if (udpLen < 8 || udpLen > avail) udpLen = avail;
            pk.payloadLen = udpLen - 8;
        } else {
            return null;
        }
        pk.srcPort = Dns.u16(p, udpOff);
        pk.dstPort = Dns.u16(p, udpOff + 2);
        pk.payload = slice(p, udpOff + 8, pk.payloadLen);
        return pk;
    }

    /** Build the reply packet: addresses/ports swapped relative to the request. */
    public static byte[] buildReply(Packet req, byte[] payload, int payloadLen) {
        if (req.version == 4) return build4(req.dstAddr, req.srcAddr, req.dstPort, req.srcPort, payload, payloadLen);
        return build6(req.dstAddr, req.srcAddr, req.dstPort, req.srcPort, payload, payloadLen);
    }

    public static byte[] build4(byte[] src, byte[] dst, int srcPort, int dstPort, byte[] payload, int payloadLen) {
        int udpLen = 8 + payloadLen;
        int total = 20 + udpLen;
        byte[] p = new byte[total];
        p[0] = 0x45;
        put16(p, 2, total);
        put16(p, 4, 0);                 // identification
        put16(p, 6, 0x4000);            // DF, no fragmentation
        p[8] = 64;                      // TTL
        p[9] = 17;                      // UDP
        System.arraycopy(src, 0, p, 12, 4);
        System.arraycopy(dst, 0, p, 16, 4);
        put16(p, 10, checksum(p, 0, 20));
        put16(p, 20, srcPort);
        put16(p, 22, dstPort);
        put16(p, 24, udpLen);
        System.arraycopy(payload, 0, p, 28, payloadLen);
        put16(p, 26, udpChecksum(4, src, dst, p, 20, udpLen));
        return p;
    }

    public static byte[] build6(byte[] src, byte[] dst, int srcPort, int dstPort, byte[] payload, int payloadLen) {
        int udpLen = 8 + payloadLen;
        byte[] p = new byte[40 + udpLen];
        p[0] = 0x60;
        put16(p, 4, udpLen);
        p[6] = 17;                      // next header UDP
        p[7] = 64;                      // hop limit
        System.arraycopy(src, 0, p, 8, 16);
        System.arraycopy(dst, 0, p, 24, 16);
        put16(p, 40, srcPort);
        put16(p, 42, dstPort);
        put16(p, 44, udpLen);
        System.arraycopy(payload, 0, p, 48, payloadLen);
        int cs = udpChecksum(6, src, dst, p, 40, udpLen);
        if (cs == 0) cs = 0xffff;       // 0 means "no checksum" in IPv4 only; illegal in IPv6
        put16(p, 46, cs);
        return p;
    }

    public static int udpChecksum(int version, byte[] src, byte[] dst, byte[] udp, int off, int udpLen) {
        long sum = 0;
        sum += words(src, 0, src.length);
        sum += words(dst, 0, dst.length);
        if (version == 6) {
            sum += (udpLen >> 16) & 0xffff;
            sum += udpLen & 0xffff;
            sum += 17;
        } else {
            sum += 17;
            sum += udpLen;
        }
        sum += words(udp, off, udpLen);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (int) (~sum & 0xffff);
    }

    public static int checksum(byte[] p, int off, int len) {
        long sum = words(p, off, len);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (int) (~sum & 0xffff);
    }

    private static long words(byte[] p, int off, int len) {
        long sum = 0;
        int i = 0;
        while (i + 1 < len) {
            sum += ((p[off + i] & 0xff) << 8) | (p[off + i + 1] & 0xff);
            i += 2;
        }
        if (i < len) sum += (p[off + i] & 0xff) << 8;
        return sum;
    }

    private static byte[] slice(byte[] p, int off, int len) {
        byte[] r = new byte[len];
        System.arraycopy(p, off, r, 0, len);
        return r;
    }

    private static void put16(byte[] p, int off, int v) {
        p[off] = (byte) ((v >> 8) & 0xff);
        p[off + 1] = (byte) (v & 0xff);
    }
}
