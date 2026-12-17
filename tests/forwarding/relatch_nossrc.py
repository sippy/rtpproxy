#!/usr/bin/env python3
"""A caller whose first RTP packet is filled in inside the update window
(so no SSRC is latched) must still be re-latched when it moves to a new
source port after the next update command."""

import shlex
import socket
import struct
import subprocess
import sys
import time


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.settimeout(0.5)
    return s


def rtp(seq):
    return struct.pack('!BBHII', 0x80, 0, seq, seq * 160, 0x11223344) + \
      b'\xff' * 160


def main(rtpproxy):
    ctl = udp()
    ctl_port = ctl.getsockname()[1]
    ctl.close()
    ctl = udp()
    ctl_addr = ('127.0.0.1', ctl_port)
    seq = [0]

    def command(c):
        seq[0] += 1
        cookie = 'c%d' % seq[0]
        ctl.sendto(('%s %s' % (cookie, c)).encode(), ctl_addr)
        while True:
            reply = ctl.recv(1024).decode().split(None, 1)
            if reply[0] == cookie:
                return reply[1].strip()

    rtpp = subprocess.Popen(shlex.split(rtpproxy) + ['-f', '-F',
      '-s', 'udp:127.0.0.1:%d' % ctl_port, '-l', '127.0.0.1', '-d', 'info'],
      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                command('V')
                break
            except OSError:
                time.sleep(0.1)
        caller_a, caller_b, callee = udp(), udp(), udp()
        callee_port = callee.getsockname()[1]
        command('U relatch1 127.0.0.1 4090 ftag')
        rtpp_port = int(command('L relatch1 127.0.0.1 %d ftag ttag' %
          callee_port).split()[0])
        # The offer is sent again before any media, opening the window
        command('U relatch1 127.0.0.1 4090 ftag')

        def relayed(sender, first_seq):
            for i in range(10):
                sender.sendto(rtp(first_seq + i), ('127.0.0.1', rtpp_port))
                time.sleep(0.01)
            n = 0
            try:
                while n < 10:
                    callee.recv(2048)
                    n += 1
            except socket.timeout:
                pass
            return n

        before = relayed(caller_a, 100)
        # re-INVITE from the caller, which then sends from another port
        command('U relatch1 127.0.0.1 4090 ftag')
        after = relayed(caller_b, 110)
        command('D relatch1 ftag')
    finally:
        rtpp.terminate()
        rtpp.wait(5)
    print('relayed %d/10 from the first port, %d/10 after the move' %
      (before, after), file=sys.stderr)
    return 0 if before == 10 and after == 10 else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
