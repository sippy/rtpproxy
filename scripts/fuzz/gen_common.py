#!/usr/bin/env python3
"""
Shared helpers for the rtpproxy fuzz seed generators (gen_*_seeds.py).

Format-level primitives only: nothing here is specific to any particular
fuzzer target. Run as a script to self-test:

    python3 gen_common.py
"""
import struct


def chunk(payload: bytes) -> bytes:
    """
    Frame payload as a single rfz_get_chunk() chunk.

    The length prefix stores (len(payload) - 1) in base-255: every 0xff
    byte adds 255 and continues, the final byte is 0..254. Mirrors the
    decoder in scripts/fuzz/rfz_chunk.c.
    """
    n = len(payload) - 1
    parts = []
    while n >= 255:
        parts.append(255)
        n -= 255
    parts.append(n)
    return bytes(parts) + payload


def _chunk_decode(data: bytes) -> tuple:
    """
    Python mirror of rfz_get_chunk() in scripts/fuzz/rfz_chunk.c, used
    only for the self-test below. Returns (payload, remainder).
    """
    size = len(data)
    csize = 0
    i = 0
    while csize < size:
        size -= 1
        csize += data[i]
        i += 1
        if data[i - 1] != 255:
            break
    csize += 1
    if csize > size:
        csize = size
    return (data[i:i + csize], data[i + csize:])


# Chunk types for the rtp_session fuzzer stream (see the chunk loop in
# scripts/fuzz/fuzz_rtp_session.c): type 0 carries an rtpp control command
# string run via ExecuteRTPPCommand(); any nonzero type carries a 16-byte
# sockaddr_in source address followed by raw RTP packet bytes.
SESS_CMD = 0
SESS_RTP = 1


def session_chunk(kind: int, payload: bytes) -> bytes:
    """
    Frame one rtp_session fuzzer chunk: a type byte followed by the
    chunk payload (command string, or sockaddr_in + RTP bytes).
    """
    if not 0 <= kind <= 255:
        raise ValueError(f"chunk type {kind} out of range")
    return chunk(bytes([kind]) + payload)


def addr(port: int = 1234, ip: bytes = b"\x01\x02\x03\x04") -> bytes:
    """
    The 16-byte struct sockaddr_in layout the session harness expects:
    it memcpy()s these 16 bytes into pktp->raddr and resets sa_family
    to AF_INET itself, so the family field is a zero placeholder and
    the port is in network byte order.
    """
    return b"\x00" * 2 + struct.pack(">H", port) + ip + b"\x00" * 8


def rtp(seq: int, ts: int, ssrc: int, pt: int = 0, marker: int = 0,
        csrc_count: int = 0, padding: int = 0,
        payload: bytes = b"\x00" * 160) -> bytes:
    """
    Simple RTP version-2 packet: 12-byte header (plus CSRC list), the
    payload, and a 4-byte padding block when padding=1. The parser reads
    the padding size from the final packet byte (RFC 3550), so the block
    must trail the payload.
    """
    b0 = 0x80 | ((1 if padding else 0) << 5) | (csrc_count & 0x0F)
    b1 = ((1 if marker else 0) << 7) | (pt & 0x7F)
    hdr = struct.pack(">BBHII", b0, b1, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc)
    hdr += b"\x00" * 4 * csrc_count
    if padding:
        payload = payload + b"\x00" * 4 + bytes([4])
    return hdr + payload


def selftest() -> None:
    # Round-trip chunk() against the C decoder logic (single chunk).
    for length in (1, 2, 254, 255, 256, 257, 509, 510, 765, 1239, 1240,
                   2000, 8192):
        payload = (bytes(range(256)) * ((length + 255) // 256))[:length]
        got, rem = _chunk_decode(chunk(payload))
        assert got == payload, f"round-trip mismatch at length {length}"
        assert rem == b"", f"unexpected remainder at length {length}"

    # Several chunks back to back decode in order.
    payloads = [b"a", b"b" * 300, bytes(range(256)), b"c" * 8192]
    blob = b"".join(chunk(p) for p in payloads)
    rem = blob
    for p in payloads:
        got, rem = _chunk_decode(rem)
        assert got == p
    assert rem == b""

    # The address is a 16-byte sockaddr_in with the port at offset 2.
    ap = addr(1234)
    assert len(ap) == 16
    assert struct.unpack(">H", ap[2:4])[0] == 1234
    assert ap[4:8] == b"\x01\x02\x03\x04"

    # The RTP header decodes back to its fields.
    hp = rtp(0x1234, 0xAABBCCDD, 0xDEADBEEF, pt=8, marker=1, csrc_count=2)
    b0, b1, seq, ts, ssrc = struct.unpack(">BBHII", hp[:12])
    assert (b0, b1, seq, ts, ssrc) == (0x82, 0x88, 0x1234, 0xAABBCCDD,
                                       0xDEADBEEF)
    assert len(hp) == 12 + 8 + 160

    # The padding size lives in the final packet byte.
    pp = rtp(0, 0, 0, padding=1, payload=b"x" * 8)
    assert pp[-1] == 4 and pp[-5:-1] == b"\x00" * 4 and pp[-6:-5] == b"x"

    # session_chunk() keeps the type byte in front of the payload.
    sc = session_chunk(SESS_CMD, b"D 1 1")
    got, rem = _chunk_decode(sc)
    assert got == bytes([SESS_CMD]) + b"D 1 1" and rem == b""

    print("gen_common.py self-test: OK")


if __name__ == "__main__":
    selftest()
