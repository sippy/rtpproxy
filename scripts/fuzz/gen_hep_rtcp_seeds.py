#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_hep_rtcp.

Layout (see fuzz_hep_rtcp.c): one op byte (bit 0 = reseed) followed by
rfz_get_chunk() chunks of [16-byte sockaddr_in][RTCP bytes]; each RTCP
payload is run through rtcp2json() and the result is encapsulated as a
HEP3 frame and sent to the loopback capture endpoint.

The packet builders below are RTCP-specific; chunk()/addr() come from
gen_common (gen_common.addr() has the correct sockaddr_in layout: family,
port, ip).
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_common import chunk, addr


def rtcp(pt: int, body: bytes, rc: int = 0, ver: int = 2, pad: bool = False) -> bytes:
    b0 = (ver << 6) | ((1 if pad else 0) << 5) | (rc & 0x1F)
    # The RTCP length field is (header words + body words) - 1, i.e. the
    # number of body words: rtcp2json() advances by 4 * (length + 1)
    # bytes per packet, which must cover the 4-byte header and the body.
    words = (len(body) // 4)
    return struct.pack(">BBH", b0, pt, words) + body


def sr(ssrc=0xDEADBEEF, nreports=0):
    body = struct.pack(">IIQII", ssrc, 0, 0, 12345, 6789)
    for i in range(nreports):
        body += struct.pack(">II", 0x11111111 + i, (90 << 24) | 1000)
        body += b"\x00" * 16
    return rtcp(200, body, rc=nreports)


def rr(ssrc=0xCAFEBABE, nreports=1):
    body = struct.pack(">I", ssrc)
    for i in range(nreports):
        body += struct.pack(">II", 0x22222222 + i, (128 << 24) | 2000)
        body += b"\x00" * 16
    return rtcp(201, body, rc=nreports)


def sdes(ssrc=0x33334444, cname=b"rtpproxy-fuzz"):
    item = bytes([1, len(cname)]) + cname
    while len(item) % 4 != 0:
        item += b"\x00"
    chunk_ = struct.pack(">I", ssrc) + item + b"\x00\x00"
    # A SDES chunk (SSRC + items + zero terminator) is zero-padded to a
    # 32-bit boundary; the RTCP length field must cover the padded chunk.
    while len(chunk_) % 4 != 0:
        chunk_ += b"\x00"
    return rtcp(202, chunk_, rc=1)


def bye(ssrc=0xDEADBEEF, reason=b"bye"):
    body = struct.pack(">I", ssrc) + bytes([len(reason)]) + reason
    while len(body) % 4 != 0:
        body += b"\x00"
    return rtcp(203, body, rc=1)


def app(name=b"FUZZ", data=b"\x41" * 32, ssrc=0x55556666):
    return rtcp(204, struct.pack(">I", ssrc) + name[:4].ljust(4, b"\x00") + data)


def pad_packet(inner: bytes) -> bytes:
    # Padding block with a count octet; the octet count is deliberately
    # inconsistent so that both well-formed and malformed padding reach
    # the RTCP -> JSON path.
    pl = len(inner) + ((4 - (len(inner) % 4)) % 4) + 8
    pkt = inner + b"\x00" * 8
    pkt += bytes([pl])
    return pkt


def seed(*packets, reseed=False):
    data = bytes([0x01 if reseed else 0x00])
    for p in packets:
        data += chunk(addr() + p)
    return data


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "hep_rtcp_seed_corpus"
    os.makedirs(outdir, exist_ok=True)

    def put(name, blob):
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(blob)

    put("hep_compound", seed(sr(), sdes(), bye()))
    put("hep_sr_reports", seed(sr(nreports=31), rr(nreports=31)))
    put("hep_rr", seed(rr(nreports=1)))
    put("hep_sdes", seed(sdes()))
    put("hep_bye", seed(bye()))
    put("hep_app", seed(app()))
    put("hep_mixed", seed(rtcp(200, b"\x00" * 8), rtcp(250, b"\x00" * 4),
                          rtcp(201, b"\x00" * 8, rc=2)))
    put("hep_padded", seed(pad_packet(sdes())))
    put("hep_badver", seed(rtcp(200, b"\x00" * 8, ver=1)))
    put("hep_bigcount", seed(rtcp(200, b"\x00" * 120, rc=31)))
    put("hep_truncated", seed(sr()[:9]))
    put("hep_xl_len", seed(struct.pack(">BBH", 0x80, 200, 0xFFFF) + b"\x00" * 16))
    put("hep_addr_only", seed(b""))
    put("hep_reseed_compound", seed(sr(), bye(), reseed=True))
    put("hep_reseed_malformed", seed(rtcp(200, b"\x00" * 8, ver=1), reseed=True))
    put("hep_trailing", seed(sr())[:-1])

    print(f"wrote seeds to {outdir}")


if __name__ == "__main__":
    main()
