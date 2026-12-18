/*
 * Copyright (c) 2026 Sippy Software, Inc., http://www.sippysoft.com
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

/*
 * Check that hep_gen_append() refuses a chunk that does not fit the 16-bit
 * HEP3 chunk and frame length fields, instead of wrapping the length and
 * overrunning the frame buffer.
 *
 * The oversized payload is produced the way the acct_rtcp_hep module
 * produces it: one RTCP datagram of the maximum size rtpproxy accepts,
 * rendered through rtcp2json(). The frame is built up to the payload chunk
 * the same way send_hep() does it, without sending anything.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config_pp.h"

#include "rtpp_types.h"
#include "rtpp_sbuf.h"
#include "rtcp2json.h"
#include "core_hep.h"
#include "hep_api.h"
#include "hepconnector.h"

#define RTCP_DGRAM_LEN 8192     /* MAX_RPKT_LEN */
#define RR_NBLOCKS     31       /* the 5-bit RC maximum */
#define RR_BLOCK_LEN   24

static int nfail;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: " __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        nfail++; \
    } \
} while (0)

/*
 * Pack receiver reports with every field set to 0xff, which gives the
 * widest decimal rendering, until the datagram is full.
 */
static size_t
make_rtcp(unsigned char *buf, size_t lim)
{
    size_t off = 0;

    while (off + 8 + RR_BLOCK_LEN <= lim) {
        size_t nb = (lim - off - 8) / RR_BLOCK_LEN;
        size_t plen;

        if (nb > RR_NBLOCKS)
            nb = RR_NBLOCKS;
        plen = 8 + nb * RR_BLOCK_LEN;
        memset(buf + off, 0xff, plen);
        buf[off] = 0x80 | nb;           /* V=2, P=0, RC */
        buf[off + 1] = 201;             /* RR */
        buf[off + 2] = (plen / 4 - 1) >> 8;
        buf[off + 3] = (plen / 4 - 1) & 0xff;
        off += plen;
    }
    return (off);
}

/* Everything send_hep() appends ahead of the payload chunk. */
static void
frame_start(struct hep_ctx *ctp, rc_info_t *rip)
{

    CHECK(hep_gen_fill(ctp, rip) == 0, "hep_gen_fill()");
    CHECK(hep_gen_append(ctp, HEP_VID_GEN, HEP_TID_CID, "callid_1", 8) == 0,
      "hep_gen_append(callid)");
    CHECK(hep_gen_append(ctp, HEP_VID_GEN, HEP_TID_SA4, rip->src.p4,
      sizeof(*rip->src.p4)) == 0, "hep_gen_append(src)");
    CHECK(hep_gen_append(ctp, HEP_VID_GEN, HEP_TID_DA4, rip->dst.p4,
      sizeof(*rip->dst.p4)) == 0, "hep_gen_append(dst)");
}

int
main(void)
{
    static unsigned char rtcp[RTCP_DGRAM_LEN];
    struct hep_ctx ctx;
    struct in_addr src, dst;
    rc_info_t ri;
    struct rtpp_sbuf *sbp;
    size_t rtcp_len, json_len, room, hlen;
    const hep_chunk_t *chunk;
    char *fill;
    size_t fill_len;

    memset(&ctx, 0, sizeof(ctx));
    memset(&ri, 0, sizeof(ri));
    src.s_addr = htonl(INADDR_LOOPBACK);
    dst.s_addr = htonl(INADDR_LOOPBACK);
    ri.ip_family = AF_INET;
    ri.ip_proto = 17;
    ri.proto_type = 5;
    ri.src.p4 = &src;
    ri.dst.p4 = &dst;

    /* An oversized rtcp2json() body is refused and leaves the frame alone. */
    rtcp_len = make_rtcp(rtcp, sizeof(rtcp));
    sbp = rtpp_sbuf_ctor(512);
    if (sbp == NULL) {
        fprintf(stderr, "rtpp_sbuf_ctor() failed\n");
        exit(1);
    }
    if (rtcp2json(sbp, rtcp, rtcp_len) != 0) {
        fprintf(stderr, "rtcp2json() failed\n");
        exit(1);
    }
    json_len = RS_ULEN(sbp);
    frame_start(&ctx, &ri);
    hlen = ctx.hdr_len;
    room = UINT16_MAX - hlen - sizeof(hep_chunk_t);
    printf("rtcp %zu bytes -> json %zu bytes, payload room %zu bytes\n",
      rtcp_len, json_len, room);
    CHECK(json_len > room, "json body (%zu) fits the frame (%zu), test "
      "does not reach the limit", json_len, room);
    CHECK(hep_gen_append(&ctx, HEP_VID_GEN, HEP_TID_PL_RAW, sbp->bp,
      json_len) != 0, "oversized json payload accepted");
    CHECK(ctx.hdr_len == hlen, "frame length changed: %zu -> %u", hlen,
      (unsigned)ctx.hdr_len);
    rtpp_sbuf_dtor(sbp);

    /* The largest payload that fits is still built, byte for byte. */
    fill_len = UINT16_MAX;
    fill = malloc(fill_len);
    if (fill == NULL) {
        fprintf(stderr, "malloc() failed\n");
        exit(1);
    }
    memset(fill, 'x', fill_len);
    frame_start(&ctx, &ri);
    CHECK(ctx.hdr_len == hlen, "frame start length %u != %zu",
      (unsigned)ctx.hdr_len, hlen);
    CHECK(hep_gen_append(&ctx, HEP_VID_GEN, HEP_TID_PL_RAW, fill,
      room) == 0, "payload of %zu bytes refused", room);
    CHECK(ctx.hdr_len == UINT16_MAX, "frame length %u != %u",
      (unsigned)ctx.hdr_len, (unsigned)UINT16_MAX);
    chunk = (const hep_chunk_t *)((const char *)ctx.hep_hdr + hlen);
    CHECK(ntohs(chunk->length) == room + sizeof(hep_chunk_t),
      "chunk length %u != %zu", (unsigned)ntohs(chunk->length),
      room + sizeof(hep_chunk_t));
    CHECK(memcmp(chunk->data, fill, room) == 0,
      "payload not copied intact");

    /* One byte more is refused. */
    frame_start(&ctx, &ri);
    CHECK(hep_gen_append(&ctx, HEP_VID_GEN, HEP_TID_PL_RAW, fill,
      room + 1) != 0, "payload of %zu bytes accepted", room + 1);
    CHECK(ctx.hdr_len == hlen, "frame length changed: %zu -> %u", hlen,
      (unsigned)ctx.hdr_len);

    /*
     * So is a payload whose chunk length would wrap to a few bytes: a
     * 16-bit length used to size the realloc() to almost nothing here
     * while the copy still wrote the whole payload.
     */
    frame_start(&ctx, &ri);
    CHECK(hep_gen_append(&ctx, HEP_VID_GEN, HEP_TID_PL_RAW, fill,
      UINT16_MAX - 2) != 0, "payload of %u bytes accepted",
      (unsigned)(UINT16_MAX - 2));
    CHECK(ctx.hdr_len == hlen, "frame length changed: %zu -> %u", hlen,
      (unsigned)ctx.hdr_len);

    free(fill);
    free(ctx.hep_hdr);
    if (nfail != 0) {
        fprintf(stderr, "%d check(s) failed\n", nfail);
        exit(1);
    }
    printf("OK\n");
    exit(0);
}
