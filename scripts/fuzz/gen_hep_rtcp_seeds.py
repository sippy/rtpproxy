#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_hep_rtcp.

Two input families (see fuzz_hep_rtcp.c):
  op bit1 = 0: the remainder is fed straight to rtcp2json() -- seeds here are
  raw RTCP compound packets (SR/RR/SDES/BYE/APP, padding, malformed counts).
  op bit1 = 1: rfz_get_chunk() chunks of [16-byte sockaddr_in][RTCP bytes]
  driven through the module aapi hook (rtcp2json + HEP3 encode + send).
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


def addr(port: int = 1234, ip: bytes = b"\x01\x02\x03\x04") -> bytes:
    return ip + struct.pack(">H", port) + b"\x00" * 10


def rtcp(pt: int, body: bytes, rc: int = 0, ver: int = 2, pad: bool = False) -> bytes:
    b0 = (ver << 6) | ((1 if pad else 0) << 5) | (rc & 0x1F)
    words = (len(body) // 4)
    return struct.pack(">BBH", b0, pt, words - 1) + body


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
    return rtcp(202, chunk_, rc=1)


def bye(ssrc=0xDEADBEEF, reason=b"bye"):
    body = struct.pack(">I", ssrc) + bytes([len(reason)]) + reason
    while len(body) % 4 != 0:
        body += b"\x00"
    return rtcp(203, body, rc=1)


def app(name=b"FUZZ", data=b"\x41" * 32, ssrc=0x55556666):
    return rtcp(204, struct.pack(">I", ssrc) + name[:4].ljust(4, b"\x00") + data)


def pad_packet(inner: bytes) -> bytes:
    pl = len(inner) + ((4 - (len(inner) % 4)) % 4) + 8
    pkt = inner + b"\x00" * 8
    pkt += bytes([pl])
    return pkt


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "hep_rtcp_seed_corpus"
    os.makedirs(outdir, exist_ok=True)

    def put(name, blob):
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(blob)

    # -- rtcp2json direct family (op bit1 = 0)
    put("json_sr", bytes([0x00]) + sr(nreports=0))
    put("json_sr_reports", bytes([0x00]) + sr(nreports=5))
    put("json_rr", bytes([0x00]) + rr(nreports=1))
    put("json_sdes", bytes([0x00]) + sdes())
    put("json_bye", bytes([0x00]) + bye())
    put("json_app", bytes([0x00]) + app())
    put("json_compound", bytes([0x00]) + sr() + sdes() + bye())
    put("json_padded", bytes([0x00]) + pad_packet(sr()))
    put("json_badver", bytes([0x00]) + rtcp(200, b"\x00" * 8, ver=1))
    put("json_bigcount", bytes([0x00]) + rtcp(200, b"\x00" * 120, rc=31))
    put("json_truncated", bytes([0x00]) + sr()[:9])
    put("json_xl_len", bytes([0x00]) + struct.pack(">BBH", 0x80, 200, 0xFFFF) + b"\x00" * 16)

    # -- module aapi family (op bit1 = 1)
    def aapi(*packets):
        data = bytes([0x02])
        for p in packets:
            data += chunk(addr() + p)
        return data

    put("aapi_compound", aapi(sr(), sdes(), bye()))
    put("aapi_reports", aapi(sr(nreports=31), rr(nreports=31)))
    put("aapi_mixed", aapi(rtcp(200, b"\x00" * 8), rtcp(250, b"\x00" * 4),
                           rtcp(201, b"\x00" * 8, rc=2)))
    put("aapi_padded", aapi(pad_packet(sdes())))

    print(f"wrote seeds to {outdir}")


if __name__ == "__main__":
    main()
