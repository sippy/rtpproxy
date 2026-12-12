#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_rtp_record.

Input layout (see fuzz_rtp_record.c): [op byte][rname_len byte][rname]
[chunks...], chunks = rfz_get_chunk() framing of [16-byte sockaddr_in][RTP/
RTCP packet bytes]; the chunk/addr/rtp primitives come from gen_common.

Seeds cover the rtpp_record.c dimensions: NULL vs explicit recording names
(including path-shaped names that the harness must reject), RTP/RTCP/BOTH
record types, pcap vs ad-hoc header modes, rbuf batching vs oversized
synchronous writev (a ~4200-byte payload exceeds the 4KB rbuf together with
the RTP header and the ad-hoc record header), the face != 0 single-file
pcap header path (recording into the RTCP stream), and the control-protocol "R"
command path with the fuzz-selected modifier.
"""
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_common
from gen_common import _chunk_decode

MAX_RPKT_LEN = 8192          # src/rtp_packet.h: the harness drops larger chunks
ADDR_LEN = 16               # 16-byte sockaddr_in in front of each packet

# Op byte flags (see fuzz_rtp_record.c).
RESEED = 0x01
PCAP = 0x02
ORIG = 0x04
RTCP = 0x08   # record-type bit 0: type 1 = RTCP
BOTH = 0x10   # record-type bit 1: type 2 = RECORD_BOTH (single file)
RUN_RCMD = 0x20
FACE = 0x40   # record into the RTCP stream (face != 0 for single-file pcap)
# Bits 6-7 select the "R" command modifier: 00="R", 01="Rs", 10="Rp",
# 11="Rx" (see fz_rcmd_mods in fuzz_rtp_record.c).


def rtcp_sr(seq: int) -> bytes:
    # RTCP SR: v=2, p=0, count=0, PT=200, length=6 (bogus-but-parseable)
    hdr = struct.pack(">BBH", 0x80, 200, 6)
    return hdr + struct.pack(">II", seq, 1234) + b"\x00" * 20


def seed(op: int, rname: bytes, packets) -> bytes:
    data = bytes([op, len(rname)]) + rname
    for pkt in packets:
        data += gen_common.chunk(gen_common.addr(1234) + pkt)
    return data


def selftest() -> None:
    with tempfile.TemporaryDirectory(prefix="rtp_record_seeds.") as d:
        seeds = main(d)
    for name, blob in seeds.items():
        assert len(blob) >= 2, f"{name}: too short"
        rname_len = blob[1]
        assert 2 + rname_len <= len(blob), f"{name}: truncated rname"
        rem = blob[2 + rname_len:]
        assert rem, f"{name}: no chunks"
        while rem:
            got, rem = _chunk_decode(rem)
            assert ADDR_LEN + 12 <= len(got) <= ADDR_LEN + MAX_RPKT_LEN, \
                f"{name}: chunk of {len(got) - ADDR_LEN} packet bytes " \
                "out of range"
        # The single-file (BOTH) seeds must set only bit4 (type 2), never
        # both type bits (0x18 would compose the invalid type 3).
        if name in ("name_both", "pcap_nullname", "face_both_rtcp"):
            assert blob[0] & 0x18 == 0x10, \
                f"{name}: BOTH must be op bit 0x10 only, got {blob[0]:#04x}"
    # The writev seed carries a payload that cannot fit into the 4KB rbuf
    # even before the record header (12-byte RTP header + 4200 > 4096).
    tb = seeds["trav_big"]
    first = _chunk_decode(tb[2 + tb[1]:])[0]
    assert len(first) - ADDR_LEN > 4096 - 12, \
        "trav_big: first packet cannot reach the synchronous writev path"
    print(f"gen_rtp_record_seeds.py self-test: OK ({len(seeds)} seeds)")


def main(outdir: str = "rtp_record_seed_corpus") -> dict:
    os.makedirs(outdir, exist_ok=True)

    seeds = {}
    rtp = gen_common.rtp
    stream20 = [rtp(i, i * 160, 0xABCD0001) for i in range(20)]
    # ~4200-byte payloads: 12-byte RTP header + 4200 already exceeds the
    # 4KB rbuf, so every packet takes the synchronous writev path in
    # rtpp_record.c (stays under MAX_RPKT_LEN = 8192).
    bigpkts = [rtp(i, i * 160, 0xABCD0002, payload=b"\x41" * 4200)
               for i in range(6)]
    tiny = [rtp(i, i * 160, 0xABCD0003, payload=b"\x00" * 4) for i in range(30)]
    mixed = [rtp(0, 0, 0xABCD0004), rtcp_sr(0),
             rtp(1, 160, 0xABCD0004), rtcp_sr(1)]

    # 1. NULL name (session-derived), RTP mode, ad-hoc headers.
    seeds["nullname_rtp"] = seed(0x00, b"", stream20)
    # 2. Explicit short name, BOTH mode (single file), ad-hoc. Type 2 is
    #    op bit 0x10 only (0x08|0x10 would be the invalid type 3).
    seeds["name_both"] = seed(BOTH, b"rec1", stream20)
    # 3. Path-shaped name (the harness rejects it and falls back to the
    #    session-derived name), pcap mode.
    seeds["pcap_pathname"] = seed(PCAP, b"sub/dir/rec", stream20)
    # 4. Traversal attempt + oversized packets (sync writev + flush paths).
    seeds["trav_big"] = seed(RESEED | ORIG, b"../rec", bigpkts)
    # 5. RTCP type, tiny packets (rbuf batching).
    seeds["rtcp_tiny"] = seed(RTCP, b"r1", tiny)
    # 6. Control-protocol "R" command (default modifier) + mixed RTP/RTCP
    #    content.
    seeds["rcmd_mixed"] = seed(RUN_RCMD, b"", mixed)
    # 7. orig suffix variant.
    seeds["orig_rtp"] = seed(ORIG, b"origrec", stream20[:8])
    # 8. Session-derived name in pcap mode (single-file ".pcap" suffix path).
    seeds["pcap_nullname"] = seed(PCAP | BOTH, b"", stream20)
    # 9. Explicit name in pcap mode.
    seeds["pcap_name"] = seed(PCAP, b"recpcap", stream20[:12])
    # 10. BOTH (single-file pcap) recorded into the RTCP stream: the
    #     face != 0 header path of prepare_pkt_hdr_pcap(). All addresses stay IPv4, so this does not cover PR #210's
    #     mixed-family single-file bug (tests/recording singlefile_mixed
    #     does).
    seeds["face_both_rtcp"] = seed(PCAP | BOTH | FACE, b"", mixed)
    # 11. "Rs" modifier (bits6-7 = 01) with pcap mode: the record command's
    #     single-file path (RSF_MODE_DFLT only applies when record_pcap is
    #     set).
    seeds["rcmd_rs_pcap"] = seed(PCAP | RUN_RCMD | 0x40, b"", mixed)
    # 12. "Rp" modifier (bits6-7 = 10): not allowed in RECORD, the parse
    #     error path (ECODE_PARSE_2).
    seeds["rcmd_p_mod"] = seed(RUN_RCMD | 0x80, b"", mixed)
    # 13. Unknown modifier (bits6-7 = 11): ECODE_PARSE_3 path.
    seeds["rcmd_x_mod"] = seed(RUN_RCMD | 0xC0, b"", mixed)

    for name, blob in seeds.items():
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(blob)

    if len(sys.argv) > 1 and sys.argv[1] != "--selftest":
        print(f"wrote {len(seeds)} seeds to {outdir}")
    return seeds


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        selftest()
    elif len(sys.argv) > 1 and sys.argv[1].startswith("-"):
        sys.exit(f"usage: {sys.argv[0]} [--selftest | OUTDIR]")
    else:
        main(sys.argv[1] if len(sys.argv) > 1 else "rtp_record_seed_corpus")
