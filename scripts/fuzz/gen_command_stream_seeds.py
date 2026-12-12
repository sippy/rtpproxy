#!/usr/bin/env python3
"""
Seed corpus generator for fuzz_command_stream.

Each input is [op byte][raw stream bytes]. The stream bytes are the exact
bytes a control-protocol client would send over a stream (TCP/UNIX)
socket: newline-framed command lines. Seeds provide well-formed commands,
partial framing, lines split across 8KB inbuf reads, oversized lines,
CRLF/NUL variants; libFuzzer mutates the command payloads from there.

The generator only emits plain text lines, so none of the format
primitives from gen_common.py (chunk/addr/rtp) apply to it.
"""
import os
import sys


def seed(name, body, outdir, op=0x01):
    with open(os.path.join(outdir, name), "wb") as f:
        f.write(bytes([op]) + body.encode("latin-1"))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "command_stream_seed_corpus"
    os.makedirs(outdir, exist_ok=True)

    seed("ver", "Vf\n", outdir)
    seed("ul_flow",
         "U callid_1 1.2.3.4 1234 from_tag_1\n"
         "L callid_1 5.6.7.8 5678 from_tag_1 to_tag_1\n"
         "I callid_1 from_tag_1\n"
         "X\n", outdir)
    seed("resizer_flow",
         "Uz20 callid_1 1.2.3.4 1234 from_tag_1\n"
         "Lz40 callid_1 5.6.7.8 5678 from_tag_1 to_tag_1\n"
         "X\n", outdir)
    seed("record_flow",
         "U callid_1 1.2.3.4 1234 from_tag_1\n"
         "R callid_1 from_tag_1\n"
         "S callid_1 from_tag_1\n"
         "X\n", outdir)
    seed("query_flow", "G\nGv\nI\nQ\n", outdir)
    seed("partial_line", "U callid_1 1.2.3.4", outdir)
    seed("split_two_reads",
         "U cal\nlid_1 1.2.3.4 1234 from_tag_1\nX\n", outdir)
    seed("empty_lines", "\n\n\nVf\n\n", outdir)
    seed("crlf", "Vf\r\nU callid_1 1.2.3.4 1234 from_tag_1\r\n", outdir)
    seed("nul_in_line", "U\x00 callid_1 1.2.3.4 1234 from_tag_1\n", outdir)
    seed("long_line", "U " + "c" * 2000 + " 1.2.3.4 1234 t1\n", outdir)
    seed("no_newline_tail", "U callid_1 1.2.3.4 1234 from_tag_1\nU callid_2", outdir)
    # Lines totalling more than the 8KB stream inbuf, so doio() has to
    # read the connection several times and compact the buffer.
    seed("multi_read_compact",
         "U callid_1 1.2.3.4 1234 from_tag_1\n" * 3
         + "I callid_1 from_tag_1\n" * 400, outdir)
    # A single line longer than the 8KB inbuf can never be framed.
    seed("huge_line", "U " + "c" * 9000 + " 1.2.3.4 1234 t1\n", outdir)

    print(f"wrote seeds to {outdir}")


if __name__ == "__main__":
    main()
