#!/usr/bin/env python3
# Validate a single-file rtpproxy pcap recording of a bridged
# (mixed IPv4/IPv6) call:
#
#   check_pcap.py FILE TOTAL RTP_V4 RTP_V6
#
# Verifies the global header (magic, DLT_EN10MB) and that the file
# consists of well-formed records: 16-byte record header, incl_len ==
# orig_len, per-family minimum record size, ethernet type matching the
# IP version, consistent IP total length and UDP length, and a payload
# that is either RTP or RTCP. The total record count is asserted
# exactly, as are the per-family counts of the RTP records.
#
# RTCP records are only validated structurally: their per-family count
# is not asserted because it is affected by a separate known rtpproxy
# issue, not fixed here:
#
# XXX on a port move (U with n + i/e flags) src/commands/rpcpv1_ul.c
# updates only the RTP stream's local address
# (spa->rtp->stream[sidx]->laddr) and leaves the RTCP stream's laddr in
# its old family although both sockets are rebound to the new address,
# so the RTCP records of a moved leg carry the old family's endpoints
# (e.g. a v6 endpoint laid out in a v4 header).
import struct
import sys

ETHERTYPE_V4 = 0x0800
ETHERTYPE_V6 = 0x86DD
IPPROTO_UDP = 17
MIN_RECORD_LEN_V4 = 14 + 20 + 8
MIN_RECORD_LEN_V6 = 14 + 40 + 8


def fail(path, msg):
    sys.exit(f'{path}: {msg}')


def main(argv):
    path, total_exp, rtp_v4_exp, rtp_v6_exp = (
        argv[1], int(argv[2]), int(argv[3]), int(argv[4]))
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) < 24:
        fail(path, 'file too short for a pcap global header')
    magic = struct.unpack('<I', data[0:4])[0]
    if magic == 0xA1B2C3D4:
        end = '<'
    elif magic == 0xD4C3B2A1:
        end = '>'
    else:
        fail(path, f'bad pcap magic {magic:#x}')
    _ver_maj, _ver_min, _zone, _sigfigs, _snaplen, linktype = struct.unpack(
        end + 'HHiIII', data[4:24])
    if linktype != 1:  # DLT_EN10MB
        fail(path, f'unexpected link type {linktype}')

    off, total, n_rtp_v4, n_rtp_v6, n_rtcp = 24, 0, 0, 0, 0
    while off < len(data):
        if off + 16 > len(data):
            fail(path, f'truncated record header at offset {off}')
        _ts_sec, _ts_usec, incl_len, orig_len = struct.unpack(
            end + 'IIII', data[off:off + 16])
        if incl_len != orig_len:
            fail(path, f'record {total}: incl_len {incl_len} != orig_len {orig_len}')
        rec = data[off + 16:off + 16 + incl_len]
        if len(rec) != incl_len:
            fail(path, f'record {total}: truncated ({len(rec)} of {incl_len} bytes)')
        if incl_len < 14:
            fail(path, f'record {total}: too short ({incl_len} bytes)')
        etype = struct.unpack('!H', rec[12:14])[0]
        if etype == ETHERTYPE_V4:
            if incl_len < MIN_RECORD_LEN_V4:
                fail(path, f'record {total}: too short for IPv4 ({incl_len} bytes)')
            ip = rec[14:]
            if len(ip) < 20:
                fail(path, f'record {total}: IPv4 header truncated ({len(ip)} bytes)')
            if ip[0] >> 4 != 4:
                fail(path, f'record {total}: v4 ethertype but IP version {ip[0] >> 4}')
            ihl = (ip[0] & 0x0F) * 4
            if ihl < 20 or len(ip) < ihl + 8:
                fail(path, f'record {total}: bad IHL {ihl} for {len(ip)} IP bytes')
            ip_len = struct.unpack('!H', ip[2:4])[0]
            if ip_len != len(ip):
                fail(path, f'record {total}: IPv4 total length {ip_len} != {len(ip)}')
            if ip[9] != IPPROTO_UDP:
                fail(path, f'record {total}: not UDP (proto {ip[9]})')
            udp_len = struct.unpack('!H', ip[ihl + 4:ihl + 6])[0]
            if udp_len != len(ip) - ihl:
                fail(path, f'record {total}: UDP length {udp_len} != {len(ip) - ihl}')
            payload = ip[ihl + 8:]  # UDP header is 8 bytes
        elif etype == ETHERTYPE_V6:
            if incl_len < MIN_RECORD_LEN_V6:
                fail(path, f'record {total}: too short for IPv6 ({incl_len} bytes)')
            ip = rec[14:]
            if len(ip) < 40:
                fail(path, f'record {total}: IPv6 header truncated ({len(ip)} bytes)')
            if ip[0] >> 4 != 6:
                fail(path, f'record {total}: v6 ethertype but IP version {ip[0] >> 4}')
            ip_len = 40 + struct.unpack('!H', ip[4:6])[0]
            if ip_len != len(ip):
                fail(path, f'record {total}: IPv6 total length {ip_len} != {len(ip)}')
            if ip[6] != IPPROTO_UDP:
                fail(path, f'record {total}: not UDP (next header {ip[6]})')
            udp_len = struct.unpack('!H', ip[44:46])[0]
            if udp_len != len(ip) - 40:
                fail(path, f'record {total}: UDP length {udp_len} != {len(ip) - 40}')
            payload = ip[48:]  # 40-byte IPv6 header + 8-byte UDP header
        else:
            fail(path, f'record {total}: unexpected ethertype {etype:#x}')
        if len(payload) < 2:
            fail(path, f'record {total}: no RTP/RTCP payload ({len(payload)} bytes)')
        if (payload[0] & 0xC0) != 0x80:  # version 2
            fail(path, f'record {total}: not RTP/RTCP version 2 (byte {payload[0]:#x})')
        # Second byte: RTCP packet type (192..223, RFC 3550) or marker bit
        # + payload type for RTP. The sender uses PT 0 and rtpsynth sets
        # the marker bit on the first packet, so for RTP only PT 0 with
        # the marker bit ignored is accepted.
        b = payload[1]
        if 192 <= b <= 223:
            n_rtcp += 1
        elif b & 0x7F == 0:
            if etype == ETHERTYPE_V4:
                n_rtp_v4 += 1
            else:
                n_rtp_v6 += 1
        else:
            fail(path, f'record {total}: unexpected RTP/RTCP type byte {b}')
        off += 16 + incl_len
        total += 1

    if total != total_exp:
        fail(path, f'{total} records, expected {total_exp}')
    if n_rtp_v4 != rtp_v4_exp or n_rtp_v6 != rtp_v6_exp:
        fail(path,
             f'{n_rtp_v4} v4 + {n_rtp_v6} v6 RTP records, expected '
             f'{rtp_v4_exp} + {rtp_v6_exp}')
    print(f'{path}: OK: {total} records ({n_rtp_v4} v4 + {n_rtp_v6} v6 RTP, '
          f'{n_rtcp} RTCP)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
