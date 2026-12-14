#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_rtp_record.

Input layout (see fuzz_rtp_record.c): [op byte][rname_len byte][rname]
[setup byte][chunks...], chunks = rfz_get_chunk() framing of [16-byte
sockaddr_in][RTP/RTCP packet bytes]; the chunk/addr/rtp primitives come
from gen_common. The setup byte selects the session/source address
families: bit0 creates the session with an IPv6 local address (U6l[::1]/
L6), bit1 overrides the packet source address with a fixed IPv6 one.

Seeds cover the rtpp_record.c dimensions: NULL vs explicit recording names
(including path-shaped names that the harness must reject), RTP/RTCP/BOTH
record types, pcap vs ad-hoc header modes, rbuf batching vs oversized
synchronous writev (a ~4200-byte payload exceeds the 4KB rbuf together with
the RTP header and the ad-hoc record header), the face != 0 single-file
pcap header path (recording into the RTCP stream), the mixed
address-family single-file bug fixed by PR #210 (laddr/raddr family
mismatch on the face != 0 path, in both directions), and the control-
protocol "R" command path with the fuzz-selected modifier.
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

# rtpp_record.c rbuf and (PCAP_FORMAT == DLT_EN10MB) pcap record header
# sizes, used by the self-test to prove the PR #210 seeds hit the
# pre-fix overrun.
RBUF_SIZE = 4096
HDR_V4 = 58                 # struct pkt_hdr_pcap_en10t
HDR_V6 = 78                 # struct pkt_hdr_pcap_en10t_v6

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

# Setup byte flags (see fuzz_rtp_record.c).
SETUP_V6SESS = 0x01  # session with an IPv6 local address (U6l[::1]/L6)
SETUP_V6SRC = 0x02   # override the packet source address to a fixed v6 one


def rtcp_sr(seq: int) -> bytes:
    # RTCP SR: v=2, p=0, count=0, PT=200, length=6 (bogus-but-parseable)
    hdr = struct.pack(">BBH", 0x80, 200, 6)
    return hdr + struct.pack(">II", seq, 1234) + b"\x00" * 20


def seed(op: int, rname: bytes, packets, setup: int = 0) -> bytes:
    data = bytes([op, len(rname)]) + rname + bytes([setup])
    for pkt in packets:
        data += gen_common.chunk(gen_common.addr(1234) + pkt)
    return data


def tiny_mixed_rtp() -> list:
    #
    # 13-byte (1-byte payload) and 12-byte (0-byte payload) RTP packets
    # crafted to drive the pre-fix rtpp_record_write_locked() rbuf into
    # the PR #210 overrun. Under the pre-fix accounting each 13-byte
    # packet advances rbuf_len by 71 and each 12-byte one by 70 (the
    # 58-byte v4-sized reserved header + packet), while
    # prepare_pkt_hdr_pcap() writes the 78-byte v6 header for the
    # stream's IPv6 laddr. The first 57 packets (21 (13,12) pairs plus
    # 15 more 13-byte ones) walk rbuf_len to exactly 36 * 71 + 21 * 70
    # = 4026; the 58th (12-byte) packet then writes its 78-byte header
    # from 4026 to 4104, eight bytes past the 4096-byte rbuf. The
    # overrun overwrites rbuf_len, which sits right after rbuf in the
    # same allocation (so ASan/valgrind do not flag it as a bounds
    # violation); the very next step -- the 58th packet's own
    # memcpy(rbuf + rbuf_len, ...) at rtpp_record.c:688 -- then runs out
    # of bounds and aborts on the UBSan array-bounds report. 57 packets
    # alone run clean (rc=0); the 58th aborts. With the fix, the header
    # is reserved at its real 78 bytes and the same walk never overruns.
    rtp = gen_common.rtp
    pkts = []
    i = 0
    for _ in range(21):
        pkts.append(rtp(i, i * 160, 0xABCD0005, payload=b"\x00"))  # 13B
        pkts.append(rtp(i + 1, (i + 1) * 160, 0xABCD0005, payload=b""))  # 12B
        i += 2
    for _ in range(15):
        pkts.append(rtp(i, i * 160, 0xABCD0005, payload=b"\x00"))  # 13B
        i += 1
    pkts.append(rtp(i, i * 160, 0xABCD0005, payload=b""))  # 12B, overruns
    return pkts


def rbuf_would_overflow(packets, reserved_hdr_size: int,
                        written_hdr_size: int) -> bool:
    """
    Mirror of rtpp_record_write_locked() rbuf accounting: True when some
    prepare_pkt_hdr_pcap() write of a written_hdr_size-byte header would
    run past the 4096-byte rbuf given the rbuf was reserved with
    reserved_hdr_size bytes per record. The pre-fix code reserves off
    packet->raddr (v4: 58) while writing the laddr-sized header (v6: 78);
    the fix reserves off the same laddr (78), so written == reserved.
    """
    total = 0
    for pkt in packets:
        reserved = reserved_hdr_size + len(pkt)
        if total + reserved > RBUF_SIZE and total > 0:
            total = 0  # flush_rbuf()
        if total + reserved > RBUF_SIZE:
            continue   # synchronous writev path (stack header, no rbuf)
        if total + written_hdr_size > RBUF_SIZE:
            return True
        total += reserved
    return False


def selftest() -> None:
    with tempfile.TemporaryDirectory(prefix="rtp_record_seeds.") as d:
        seeds = main(d)
    for name, blob in seeds.items():
        assert len(blob) >= 3, f"{name}: too short"
        rname_len = blob[1]
        assert 2 + rname_len + 1 <= len(blob), f"{name}: truncated header"
        rem = blob[2 + rname_len + 1:]
        assert rem, f"{name}: no chunks"
        while rem:
            got, rem = _chunk_decode(rem)
            assert ADDR_LEN + 12 <= len(got) <= ADDR_LEN + MAX_RPKT_LEN, \
                f"{name}: chunk of {len(got) - ADDR_LEN} packet bytes " \
                "out of range"
        # The single-file (BOTH) seeds must set only bit4 (type 2), never
        # both type bits (0x18 would compose the invalid type 3).
        if name in ("name_both", "pcap_nullname", "face_both_rtcp",
                    "face_v6_laddr", "face_v6_laddr_short",
                    "face_v6_laddr_v6src", "face_v4_v6src"):
            assert blob[0] & 0x18 == 0x10, \
                f"{name}: BOTH must be op bit 0x10 only, got {blob[0]:#04x}"
    # The writev seed carries a payload that cannot fit into the 4KB rbuf
    # even before the record header (12-byte RTP header + 4200 > 4096).
    tb = seeds["trav_big"]
    first = _chunk_decode(tb[2 + tb[1] + 1:])[0]
    assert len(first) - ADDR_LEN > 4096 - 12, \
        "trav_big: first packet cannot reach the synchronous writev path"

    # The PR #210 mismatch seed: the pre-fix code reserves the header off
    # the packet's (IPv4) raddr while prepare_pkt_hdr_pcap() writes the
    # 78-byte header for the stream's IPv6 laddr -- prove that the packet
    # sequence drives the rbuf into that overrun, and that sizing the
    # header off the laddr (the fix) does not.
    v6sess_seed = seeds["face_v6_laddr"]
    pkts = []
    rem = v6sess_seed[2 + v6sess_seed[1] + 1:]
    while rem:
        got, rem = _chunk_decode(rem)
        pkts.append(got[ADDR_LEN:])
    # The walk must land the 58th packet's 78-byte header write at rbuf
    # offset 4026 (ending at 4104, eight bytes past the rbuf, over
    # rbuf_len in the same allocation) so that the packet's own memcpy
    # at rtpp_record.c:688 runs out of bounds. Verify the exact pre-fix
    # accounting.
    total = 0
    for i, pkt in enumerate(pkts):
        reserved = HDR_V4 + len(pkt)
        if total + reserved > RBUF_SIZE and total > 0:
            total = 0
        if total + reserved > RBUF_SIZE:
            continue
        if i == 57:
            assert total == 4026, \
                f"face_v6_laddr: packet 58 starts at {total}, expected 4026"
        total += reserved
    assert rbuf_would_overflow(pkts, HDR_V4, HDR_V6), \
        "face_v6_laddr: pre-fix header sizing does not overrun the rbuf"
    assert not rbuf_would_overflow(pkts, HDR_V6, HDR_V6), \
        "face_v6_laddr: fixed header sizing unexpectedly overruns the rbuf"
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
    # Minimal RTP packets (12/13 bytes) that walk the 4KB rbuf up to the
    # pre-fix PR #210 overrun (see tiny_mixed_rtp()); used by the
    # mixed-family single-file seeds.
    tinypkts = tiny_mixed_rtp()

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
    #     face != 0 header path of prepare_pkt_hdr_pcap(), all-IPv4.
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
    # 14. PR #210 mismatch, laddr side: single-file pcap recorded into the
    #     RTCP stream of a session whose local address is IPv6 (setup
    #     bit0) while the chunk-derived raddr is AF_INET. Pre-fix,
    #     rtpp_record_write_locked() reserves the 58-byte IPv4 header size
    #     while prepare_pkt_hdr_pcap() writes the 78-byte IPv6 one; the
    #     crafted packet walk lands the 58th packet's 78-byte header at
    #     rbuf offset 4026, overwriting rbuf_len, so the packet's own
    #     memcpy at rtpp_record.c:688 aborts on the UBSan array-bounds
    #     report (see tiny_mixed_rtp()).
    seeds["face_v6_laddr"] = seed(PCAP | BOTH | FACE, b"", tinypkts,
                                  setup=SETUP_V6SESS)
    # 15. The same mismatch with a short packet list: no abort, but the
    #     recorded single-file pcap is corrupted pre-fix (every record
    #     carries the 20-byte-short v4-sized slot for a v6 header), which
    #     tests/recording/check_pcap.py rejects.
    seeds["face_v6_laddr_short"] = seed(PCAP | BOTH | FACE, b"",
                                        tinypkts[:4], setup=SETUP_V6SESS)
    # 16. The same session with an IPv6 source as well (setup bit0+1):
    #     the consistent all-IPv6 face != 0 path (no mismatch).
    seeds["face_v6_laddr_v6src"] = seed(PCAP | BOTH | FACE, b"", tinypkts[:4],
                                        setup=SETUP_V6SESS | SETUP_V6SRC)
    # 17. PR #210 mismatch, raddr side: the all-IPv4 session with an IPv6
    #     source override (setup bit1). Pre-fix this reserves the larger
    #     v6 header for the smaller v4 one, writing 20 stale rbuf bytes
    #     into the recording.
    seeds["face_v4_v6src"] = seed(PCAP | BOTH | FACE, b"", tinypkts[:4],
                                  setup=SETUP_V6SRC)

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
