#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_rtp_record.

Input layout (see fuzz_rtp_record.c): [op byte][rname_len byte][rname][chunks...],
chunks = rfz_get_chunk() framing of [16-byte sockaddr_in][RTP packet bytes].

Seeds cover the dark rtpp_record.c dimensions: NULL vs explicit recording
names (including path-shaped names), RTP/RTCP/BOTH record types, pcap vs
ad-hoc header modes, rbuf batching vs oversized synchronous writev, and the
control-protocol "R" command path.
"""
import os
import struct
import sys


def chunk(payload: bytes) -> bytes:
    n = len(payload) - 1
    parts = []
    while n >= 255:
        parts.append(255)
        n -= 255
    parts.append(n)
    return bytes(parts) + payload


def addr(port: int, ip: bytes = b"\x01\x02\x03\x04") -> bytes:
    return ip + struct.pack(">H", port) + b"\x00" * 10


def rtp(seq: int, ts: int, ssrc: int, pt: int = 0, marker: int = 0,
        payload: bytes = b"\x00" * 160) -> bytes:
    return struct.pack(">BBHII", 0x80 | 0, (marker << 7) | (pt & 0x7F),
                       seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc) + payload


def rtcp_sr(seq: int) -> bytes:
    # RTCP SR: v=2, p=0, count=0, PT=200, length=6 (bogus-but-parseable)
    hdr = struct.pack(">BBH", 0x80, 200, 6)
    return hdr + struct.pack(">II", 0xDEADBEEF, 1234) + b"\x00" * 20


def seed(op: int, rname: bytes, packets) -> bytes:
    data = bytes([op, len(rname)]) + rname
    for i, pkt in enumerate(packets):
        data += chunk(addr(1234) + pkt)
    return data


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "rtp_record_seed_corpus"
    os.makedirs(outdir, exist_ok=True)

    def put(name, blob):
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(blob)

    stream20 = [rtp(i, i * 160, 0xABCD0001) for i in range(20)]
    bigpkts = [rtp(i, i * 160, 0xABCD0002, payload=b"\x41" * 900) for i in range(6)]
    tiny = [rtp(i, i * 160, 0xABCD0003, payload=b"\x00" * 4) for i in range(30)]
    mixed = [rtp(0, 0, 0xABCD0004), rtcp_sr(0), rtp(1, 160, 0xABCD0004), rtcp_sr(1)]

    # 1. NULL name (session-derived), RTP mode, ad-hoc headers.
    put("nullname_rtp", seed(0x00, b"", stream20))
    # 2. Explicit short name, BOTH mode (single-file), ad-hoc.
    put("name_both", seed(0x14, b"rec1", stream20))
    # 3. Path-shaped name, pcap mode.
    put("pcap_pathname", seed(0x22, b"sub/dir/rec", stream20))
    # 4. Traversal attempt + oversized packets (sync writev + flush paths).
    put("trav_big", seed(0x05, b"../rec", bigpkts))
    # 5. RTCP type, tiny packets (rbuf batching).
    put("rtcp_tiny", seed(0x08, b"r1", tiny))
    # 6. Control-protocol "R" command bit + mixed RTP/RTCP content.
    put("rcmd_mixed", seed(0x30, b"", mixed))
    # 7. orig suffix variant.
    put("orig_rtp", seed(0x04, b"origrec", stream20[:8]))

    print(f"wrote seeds to {outdir}")


if __name__ == "__main__":
    main()
