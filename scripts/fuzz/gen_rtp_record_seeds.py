#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_rtp_record.

Input layout (see fuzz_rtp_record.c): [op byte][rname_len byte][rname][chunks...],
chunks = rfz_get_chunk() framing of [16-byte sockaddr_in][RTP/RTCP packet
bytes]; the chunk/addr/rtp primitives come from gen_common.

Seeds cover the rtpp_record.c dimensions: NULL vs explicit recording names
(including path-shaped names that the harness must reject), RTP/RTCP/BOTH
record types, pcap vs ad-hoc header modes, rbuf batching vs oversized
synchronous writev, and the control-protocol "R" command path.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_common

# Op byte flags (see fuzz_rtp_record.c).
RESEED = 0x01
PCAP = 0x02
ORIG = 0x04
RTYPE0 = 0x08  # record-type bit 0: 0=RTP, 1=RTCP
RTYPE1 = 0x10  # record-type bit 1: BOTH sets both bits
RUN_RCMD = 0x20


def rtcp_sr(seq: int) -> bytes:
    # RTCP SR: v=2, p=0, count=0, PT=200, length=6 (bogus-but-parseable)
    hdr = struct.pack(">BBH", 0x80, 200, 6)
    return hdr + struct.pack(">II", seq, 1234) + b"\x00" * 20


def seed(op: int, rname: bytes, packets) -> bytes:
    data = bytes([op, len(rname)]) + rname
    for pkt in packets:
        data += gen_common.chunk(gen_common.addr(1234) + pkt)
    return data


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "rtp_record_seed_corpus"
    os.makedirs(outdir, exist_ok=True)

    def put(name, blob):
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(blob)

    rtp = gen_common.rtp
    stream20 = [rtp(i, i * 160, 0xABCD0001) for i in range(20)]
    bigpkts = [rtp(i, i * 160, 0xABCD0002, payload=b"\x41" * 900) for i in range(6)]
    tiny = [rtp(i, i * 160, 0xABCD0003, payload=b"\x00" * 4) for i in range(30)]
    mixed = [rtp(0, 0, 0xABCD0004), rtcp_sr(0),
             rtp(1, 160, 0xABCD0004), rtcp_sr(1)]

    # 1. NULL name (session-derived), RTP mode, ad-hoc headers.
    put("nullname_rtp", seed(0x00, b"", stream20))
    # 2. Explicit short name, BOTH mode (single file), ad-hoc.
    put("name_both", seed(RTYPE0 | RTYPE1, b"rec1", stream20))
    # 3. Path-shaped name (the harness rejects it and falls back to the
    #    session-derived name), pcap mode.
    put("pcap_pathname", seed(PCAP, b"sub/dir/rec", stream20))
    # 4. Traversal attempt + oversized packets (sync writev + flush paths).
    put("trav_big", seed(RESEED | ORIG, b"../rec", bigpkts))
    # 5. RTCP type, tiny packets (rbuf batching).
    put("rtcp_tiny", seed(RTYPE0, b"r1", tiny))
    # 6. Control-protocol "R" command bit + mixed RTP/RTCP content.
    put("rcmd_mixed", seed(RUN_RCMD, b"", mixed))
    # 7. orig suffix variant.
    put("orig_rtp", seed(ORIG, b"origrec", stream20[:8]))
    # 8. Session-derived name in pcap mode (single-file ".pcap" suffix path).
    put("pcap_nullname", seed(PCAP | RTYPE0 | RTYPE1, b"", stream20))
    # 9. Explicit name in pcap mode.
    put("pcap_name", seed(PCAP, b"recpcap", stream20[:12]))

    print(f"wrote seeds to {outdir}")


if __name__ == "__main__":
    main()
