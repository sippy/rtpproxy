#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_rtp_flow.

Constructs structurally valid inputs for the rtpproxy RTP relay flow fuzzer.
Each input is a concatenation of rfz_get_chunk()-delimited chunks:
  [length byte(s)][16-byte sockaddr_in][RTP packet bytes]
where the length prefix stores (chunk_len - 1) in base-255 continuation
encoding (0xff continuation bytes). libFuzzer mutates these into malformed
variants; without valid seeds the fuzzer rarely produces packets that pass
RTP header validation (version field, minimum length), leaving the relay,
analyzer and resizer logic dark.

The generator emits:
  - clean 20-packet PCMU streams (20ms ptime) with incrementing seq/ts;
  - the same flow with a mid-stream source-address change (NAT path);
  - marker-bit flips, payload-type changes, padding, CSRC variants;
  - sequence-number dup/reorder/huge-jump patterns (analyzer probation);
  - truncated and oversized packets;
  - a multi-flow input mixing all of the above.
"""
import os
import struct
import sys


def chunk(payload: bytes) -> bytes:
    """Encode one rfz_get_chunk() chunk around a length prefix."""
    n = len(payload) - 1
    if n < 255:
        return bytes([n]) + payload
    # base-255 continuation: each 0xff byte adds 255
    parts = []
    while n >= 255:
        parts.append(255)
        n -= 255
    parts.append(n)
    return bytes(parts) + payload


def addr(port: int, ip: bytes = b"\x01\x02\x03\x04") -> bytes:
    # struct sockaddr_in layout as built by the harness; family is reset to
    # AF_INET by the harness itself, port is network byte order.
    return ip + struct.pack(">H", port) + b"\x00" * 10


def rtp_packet(seq: int, ts: int, ssrc: int, pt: int = 0, marker: int = 0,
               payload: bytes = b"\x00" * 160, csrc_count: int = 0,
               padding: int = 0) -> bytes:
    b0 = 0x80 | (padding << 5) | (csrc_count & 0x0F)
    b1 = (marker << 7) | (pt & 0x7F)
    hdr = struct.pack(">BBHII", b0, b1, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc)
    hdr += b"\x00\x00\x00\x00" * csrc_count
    if padding:
        payload = payload + b"\x00" * 4 + bytes([4])
    return hdr + payload


def flow(npackets, out, port=1234, ip=b"\x01\x02\x03\x04", ssrc=0xDEADBEEF,
         pt=0, start_seq=0, start_ts=0, ts_inc=160):
    data = b"\x01"  # op byte: reseed RNGs for determinism
    for i in range(npackets):
        pkt = rtp_packet(start_seq + i, start_ts + i * ts_inc, ssrc, pt=pt,
                         marker=1 if (i + 1) == npackets else 0)
        data += chunk(addr(port, ip) + pkt)
    return data


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "rtp_flow_seed_corpus"
    os.makedirs(outdir, exist_ok=True)

    def put(name, blob):
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(blob)

    # 1. Clean 20-packet PCMU stream.
    put("clean_stream", flow(20, outdir))

    # 2. Mid-stream source address change (NAT rebind path).
    data = b"\x01"
    for i in range(10):
        data += chunk(addr(1234) + rtp_packet(i, i * 160, 0xDEADBEEF))
    for i in range(10, 20):
        data += chunk(addr(4321, ip=b"\x05\x06\x07\x08") + rtp_packet(i, i * 160, 0xDEADBEEF))
    put("nat_change", data)

    # 3. Payload-type change and marker flips mid-stream.
    data = b"\x00"
    for i in range(8):
        data += chunk(addr(1234) + rtp_packet(i, i * 160, 0x11111111, pt=0))
    for i in range(8, 16):
        data += chunk(addr(1234) + rtp_packet(i, i * 160, 0x11111111, pt=8, marker=1))
    put("pt_change", data)

    # 4. Sequence anomalies: dup, reorder, huge jump, loss burst.
    data = b"\x00"
    seqs = [0, 1, 1, 2, 3, 5, 4, 5, 30000, 30001, 7, 8, 9]
    for i, s in enumerate(seqs):
        data += chunk(addr(1234) + rtp_packet(s, i * 160, 0x22222222))
    put("seq_anomalies", data)

    # 5. Padding and CSRC-bearing packets.
    data = b"\x00"
    data += chunk(addr(1234) + rtp_packet(0, 0, 0x33333333, padding=1))
    data += chunk(addr(1234) + rtp_packet(1, 160, 0x33333333, csrc_count=1))
    data += chunk(addr(1234) + rtp_packet(2, 320, 0x33333333, csrc_count=4))
    put("pad_csrc", data)

    # 6. Truncated and oversized packets.
    data = b"\x00"
    data += chunk(addr(1234) + rtp_packet(0, 0, 0x44444444)[:10])
    data += chunk(addr(1234) + rtp_packet(1, 160, 0x44444444, payload=b"\x41" * 1100))
    data += chunk(addr(1234) + rtp_packet(2, 320, 0x44444444, payload=b"\x42" * 800))
    put("sizes", data)

    # 7. Asymmetric flows into both ptime sessions (10 -> 40 repacketization).
    data = b"\x01"
    for i in range(30):
        data += chunk(addr(5678, ip=b"\x05\x06\x07\x08") + rtp_packet(i, i * 80, 0x55555555))
    put("asym_10_40", data)

    print(f"wrote seeds to {outdir}")


if __name__ == "__main__":
    main()
