#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_rtp_session (seed generator adapted from
OSS-Fuzz PR #202, "OSS-Fuzz: rtp flow").

The session fuzzer takes a leading op byte (bit0: reseed RNGs) followed by
rfz_get_chunk()-delimited chunks. Each chunk carries a type byte: type 0
holds an rtpp control command string executed via ExecuteRTPPCommand(), any
nonzero type holds a 16-byte sockaddr_in source address followed by the raw
RTP packet bytes. libFuzzer mutates from these seeds; without valid ones it
rarely produces packets that pass RTP header validation (version, minimum
length), leaving the relay, analyzer and resizer logic dark.

The generator emits:
  - clean PCMU streams with incrementing seq/ts;
  - a mid-stream source-address change (NAT path);
  - payload-type changes and marker flips;
  - sequence anomalies: dups, reorder, loss, huge jump, seq wrap;
  - timestamp anomalies: rewind, 32-bit wrap, huge forward jump;
  - padding and CSRC variants;
  - truncated and oversized packets;
  - an 80-sample-interval flow matching the 10 -> 40ms repacketization
    resizer session;
  - control-command injection: queries, session teardown/creation (the
    pre-defined setup sessions use 1-character call-ids/from-tags, the
    resizer sessions are ids 7 and 8).
"""
import os
import sys
import tempfile

# gen_common.py sits next to this generator; add the script directory so
# the import also works under `python3 -I` (isolated mode).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gen_common
from gen_common import _chunk_decode

MAX_RPKT_LEN = 8192          # src/rtp_packet.h: the harness drops larger chunks
MIN_CHUNK = 16 + 1           # type byte + 16-byte sockaddr_in


def flow(op, packets):
    """Op byte plus one RTP chunk per packet; packets are (addr, rtp)."""
    data = bytes([op])
    for ap, pkt in packets:
        data += gen_common.session_chunk(gen_common.SESS_RTP, ap + pkt)
    return data


def cmd(text: str) -> bytes:
    """One type-0 command chunk (any length 1..RTPP_CMD_BUFLEN - 1)."""
    return gen_common.session_chunk(gen_common.SESS_CMD, text.encode("ascii"))


def stream(n, port=1234, ip=b"\x01\x02\x03\x04", ssrc=0xDEADBEEF, pt=0,
           start_seq=0, start_ts=0, ts_inc=160, seqs=None, tss=None,
           **kwargs):
    """
    Build a run of n packets with controllable header fields; seqs/tss may
    override the incremental sequence/timestamp values.
    """
    out = []
    for i in range(n):
        seq = (start_seq + i) if seqs is None else seqs[i]
        ts = (start_ts + i * ts_inc) if tss is None else tss[i]
        out.append((gen_common.addr(port, ip),
                    gen_common.rtp(seq, ts, ssrc, pt=pt, **kwargs)))
    return out


def selftest() -> None:
    seeds = main(tempfile.mkdtemp(prefix="rtp_session_seeds."))
    for name, blob in seeds.items():
        assert len(blob) >= 2, f"{name}: too short"
        rem = blob[1:]
        while rem:
            got, rem = _chunk_decode(rem)
            if got[0] == gen_common.SESS_CMD:
                assert len(got) >= 2, f"{name}: empty command chunk"
            else:
                assert MIN_CHUNK <= len(got) - 1 <= MIN_CHUNK + MAX_RPKT_LEN, \
                    f"{name}: chunk of {len(got) - 1} payload bytes out of range"
    print(f"gen_rtp_session_seeds.py self-test: OK ({len(seeds)} seeds)")


def main(outdir: str = "rtp_session_seed_corpus") -> dict:
    os.makedirs(outdir, exist_ok=True)

    seeds = {}

    # 1. Clean 20-packet PCMU stream (20ms ptime).
    seeds["clean_stream"] = flow(0x01, stream(20))

    # 2. Mid-stream source-address change (NAT rebind path).
    seeds["nat_change"] = flow(
        0x01, stream(10) + stream(10, port=4321, ip=b"\x05\x06\x07\x08",
                     start_seq=10, start_ts=10 * 160))

    # 3. Payload-type change and marker flips mid-stream.
    seeds["pt_change"] = flow(
        0x00, stream(8, ssrc=0x11111111) +
        stream(8, ssrc=0x11111111, pt=8, marker=1,
               start_seq=8, start_ts=8 * 160))

    # 4. Sequence anomalies: dup, reorder, huge jump, loss, seq wrap.
    seeds["seq_anomalies"] = flow(0x00, stream(
        24, ssrc=0x22222222,
        seqs=[0, 1, 1, 2, 3, 5, 4, 5, 30000, 30001, 7, 8, 9,
              65534, 65535, 0, 1, 65535, 2, 3, 4, 65533, 65534, 65535]))

    # 5. Timestamp anomalies: rewind, 32-bit wrap, huge forward jump.
    seeds["ts_anomalies"] = flow(0x00, stream(
        16, ssrc=0x44444444,
        tss=[0, 160, 320, 100, 0xFFFFFFF0, 0xFFFFFFF0 + 320, 480, 640,
             0, 160, 0x80000000, 0x80000000 + 160, 0xDEADBEEF,
             0xDEADBEEF + 320, 0xDEADBEEF + 480, 0xDEADBEEF + 640]))

    # 6. Padding and CSRC-bearing packets.
    seeds["pad_csrc"] = flow(0x00, [
        (gen_common.addr(1234), gen_common.rtp(0, 0, 0x33333333, padding=1)),
        (gen_common.addr(1234),
         gen_common.rtp(1, 160, 0x33333333, csrc_count=1)),
        (gen_common.addr(1234),
         gen_common.rtp(2, 320, 0x33333333, csrc_count=4))])

    # 7. Truncated and oversized packets.
    seeds["sizes"] = flow(0x00, [
        (gen_common.addr(1234), gen_common.rtp(0, 0, 0x44444444)[:10]),
        (gen_common.addr(1234), gen_common.rtp(
            1, 160, 0x44444444, payload=b"\x41" * 1100)),
        (gen_common.addr(1234), gen_common.rtp(
            2, 320, 0x44444444, payload=b"\x42" * 800))])

    # 8. 10ms-interval flow into the 5.6.7.8 side (10 -> 40 repacketization).
    seeds["asym_10_40"] = flow(0x01, stream(
        30, port=5678, ip=b"\x05\x06\x07\x08", ssrc=0x55555555, ts_inc=80))

    # 9. Control commands: query, tear down session 1, create and link a
    #    new session 9, feed it media, tear it down again. The setup
    #    re-runs for every input, so per-input command damage is bounded.
    cmds = [cmd("I"), cmd("Q 1 1"), cmd("D 1 1"),
            cmd("U 9 1.2.3.4 1234 9"),
            cmd("L 9 5.6.7.8 5678 9 9")]
    for i in range(5):
        cmds.append(gen_common.session_chunk(
            gen_common.SESS_RTP,
            gen_common.addr(1234) + gen_common.rtp(i, i * 160, 0x66666666)))
    cmds += [cmd("D 9 9"), cmd("I")]
    seeds["cmds"] = bytes([0x00]) + b"".join(cmds)

    # 10. Recreate the resizer session 7 via commands, feed it media, and
    #      tear down the other resizer session 8.
    rc = [cmd("D 7 7"),
          cmd("Uz20 7 1.2.3.4 1234 7"),
          cmd("Lz20 7 5.6.7.8 5678 7 7")]
    for i in range(10):
        rc.append(gen_common.session_chunk(
            gen_common.SESS_RTP,
            gen_common.addr(1234) + gen_common.rtp(i, i * 160, 0x77777777)))
    rc += [cmd("D 8 8")]
    seeds["cmd_resizer"] = bytes([0x01]) + b"".join(rc)

    for name, blob in seeds.items():
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(blob)

    if len(sys.argv) > 1 and sys.argv[1] != "--selftest":
        print(f"wrote {len(seeds)} seeds to {outdir}")
    return seeds


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        selftest()
    else:
        main(sys.argv[1] if len(sys.argv) > 1 else "rtp_session_seed_corpus")
