package com.kang.adblocker;

import java.io.ByteArrayOutputStream;
import java.util.Locale;

/** Minimal DNS query parsing and blocked-response building. No Android deps (desktop-testable). */
public final class Dns {
    private Dns() {}

    public static final class Query {
        public int id;
        public int flags;
        public String name;      // lower-case, no trailing dot
        public int qtype;
        public int qclass;
        public int questionEnd;  // offset just past the question section
    }

    /** Parse the first question of a DNS query. Returns null if malformed / not a query. */
    public static Query parseQuery(byte[] p, int len) {
        if (p == null || len < 17) return null;
        int flags = u16(p, 2);
        if ((flags & 0x8000) != 0) return null;            // QR=1: a response, not a query
        int qd = u16(p, 4);
        if (qd < 1) return null;
        Query q = new Query();
        q.id = u16(p, 0);
        q.flags = flags;
        StringBuilder sb = new StringBuilder();
        int off = 12;
        int jumps = 0;
        int endOfName = -1;
        while (true) {
            if (off >= len) return null;
            int l = p[off] & 0xff;
            if (l == 0) { off++; if (endOfName < 0) endOfName = off; break; }
            if ((l & 0xc0) == 0xc0) {
                if (off + 1 >= len) return null;
                int ptr = ((l & 0x3f) << 8) | (p[off + 1] & 0xff);
                if (endOfName < 0) endOfName = off + 2;
                off = ptr;
                if (++jumps > 8) return null;
                continue;
            }
            if ((l & 0xc0) != 0) return null;
            off++;
            if (off + l > len) return null;
            if (sb.length() > 0) sb.append('.');
            for (int i = 0; i < l; i++) sb.append((char) (p[off + i] & 0xff));
            off += l;
            if (sb.length() > 253) return null;
        }
        if (endOfName + 4 > len) return null;
        q.name = sb.toString().toLowerCase(Locale.US);
        q.qtype = u16(p, endOfName);
        q.qclass = u16(p, endOfName + 2);
        q.questionEnd = endOfName + 4;
        if (q.name.length() == 0) return null;
        return q;
    }

    /**
     * Build a "blocked" response: NOERROR with 0.0.0.0 (A) / :: (AAAA), NODATA for other types.
     * 0.0.0.0 makes apps fail fast instead of retrying like NXDOMAIN often triggers.
     */
    public static byte[] buildBlockedResponse(byte[] query, int len, Query q) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        out.write((q.id >> 8) & 0xff); out.write(q.id & 0xff);
        int flags = 0x8000                    // QR
                | (q.flags & 0x7800)          // opcode
                | (q.flags & 0x0100)          // RD copied
                | 0x0080;                     // RA
        out.write((flags >> 8) & 0xff); out.write(flags & 0xff);
        write16(out, 1);                      // QDCOUNT
        boolean answer = (q.qtype == 1 || q.qtype == 28);
        write16(out, answer ? 1 : 0);         // ANCOUNT
        write16(out, 0);                      // NSCOUNT
        write16(out, 0);                      // ARCOUNT (EDNS dropped)
        out.write(query, 12, q.questionEnd - 12);
        if (answer) {
            out.write(0xc0); out.write(0x0c); // name pointer to question
            write16(out, q.qtype);
            write16(out, 1);                  // class IN
            write16(out, 0); write16(out, 60);// TTL 60s
            if (q.qtype == 1) {
                write16(out, 4);
                out.write(0); out.write(0); out.write(0); out.write(0);
            } else {
                write16(out, 16);
                for (int i = 0; i < 16; i++) out.write(0);
            }
        }
        return out.toByteArray();
    }

    /**
     * SERVFAIL response for when every upstream failed. Answering (instead of
     * dropping the query) lets the system resolver fail fast and retry on its
     * own schedule, instead of waiting out its full timeout and piling up
     * duplicate queries that saturate the forwarding pool.
     */
    public static byte[] buildServfailResponse(byte[] query, int len, Query q) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        out.write((q.id >> 8) & 0xff); out.write(q.id & 0xff);
        int flags = 0x8000                    // QR
                | (q.flags & 0x7800)          // opcode
                | (q.flags & 0x0100)          // RD copied
                | 0x0080                      // RA
                | 0x0002;                     // RCODE = SERVFAIL
        out.write((flags >> 8) & 0xff); out.write(flags & 0xff);
        write16(out, 1);                      // QDCOUNT
        write16(out, 0);                      // ANCOUNT
        write16(out, 0);                      // NSCOUNT
        write16(out, 0);                      // ARCOUNT
        out.write(query, 12, q.questionEnd - 12);
        return out.toByteArray();
    }

    /** RCODE of a DNS message (low 4 bits of flags), or -1 if too short. */
    public static int rcode(byte[] p, int len) {
        if (p == null || len < 12) return -1;
        return u16(p, 2) & 0x000f;
    }

    /** True if {@code p} looks like a response to query {@code id}. */
    public static boolean isResponseTo(byte[] p, int len, int id) {
        if (p == null || len < 12) return false;
        if (u16(p, 0) != id) return false;
        return (u16(p, 2) & 0x8000) != 0;     // QR=1
    }

    static int u16(byte[] p, int off) {
        return ((p[off] & 0xff) << 8) | (p[off + 1] & 0xff);
    }

    private static void write16(ByteArrayOutputStream out, int v) {
        out.write((v >> 8) & 0xff); out.write(v & 0xff);
    }
}
