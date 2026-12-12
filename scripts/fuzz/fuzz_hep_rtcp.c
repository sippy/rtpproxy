/*
 * Fuzzer for rtpproxy's HEP capture path: the RTCP -> JSON converter
 * (modules/acct_rtcp_hep/rtcp2json.c) and the Homer Encapsulation Protocol
 * frame builder/sender (external/hepconnector: hep_gen_fill()/
 * hep_gen_append()/send_hep() over a UDP capture endpoint).
 *
 * Threat model: when the acct_rtcp_hep capture module is configured, every
 * relayed RTCP packet is converted to JSON from attacker-controlled bytes
 * and wrapped into length-driven HEP3 frames (buffer building on the
 * call-id and the payload), then shipped to the capture server. Both the
 * RTCP payload and the encapsulated connection metadata (addresses, ports,
 * timestamps, call-id) are attacker-influenced.
 *
 * No existing fuzz target reaches this combination: fuzz_rtcp_parser
 * drives rtcp2json() alone. This target feeds fuzzed RTCP payloads through
 * rtcp2json() and then through the HEP3 frame building and send_hep()
 * over a loopback UDP capture endpoint (the stock default 10.0.0.1 would
 * exercise unrouteable paths), mirroring rtpp_acct_rtcp_hep_do(). The
 * module glue itself (rtpp_acct_rtcp_hep.c) is a thin adapter around
 * exactly these calls; its lifecycle path is left to a possible follow-up
 * target.
 *
 * Input layout: one op byte (bit 0 = reseed) followed by rfz_get_chunk()
 * chunks of [16-byte sockaddr_in source address][RTCP payload]. Per chunk,
 * the payload is run through rtcp2json(); the resulting JSON, or the raw
 * payload on conversion failure (the module would drop the frame, but the
 * HEP path is still exercised with malformed RTCP), is encapsulated with
 * hep_gen_fill()/hep_gen_append() and shipped with send_hep().
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fuzz_standalone.h"

#define HAVE_CONFIG_H 1
#include "config_pp.h"

#include "rtpp_types.h"
#include "rtpp_sbuf.h"
#include "rtpp_time.h"
#include "rtpp_codeptr.h"
#include "rtp.h"
#include "rtp_packet.h"
#include "rtpp_refcnt.h"

#include "rtcp2json.h"
#include "core_hep.h"
#include "hep_api.h"
#include "hepconnector.h"

#include "rfz_chunk.h"
#include "rfz_utils.h"

static struct hep_ctx hep_ctx;
static struct addrinfo hep_hints;
static struct sockaddr_in hep_laddr;
static unsigned short hep_laddr_port;
static int hep_listen = -1;

static int
hep_fuzz_listener(unsigned short *portp)
{
    int ls, on = 1;
    struct sockaddr_in la;
    socklen_t la_len = sizeof(la);

    ls = socket(AF_INET, SOCK_DGRAM, 0);
    if (ls < 0)
        return (-1);
    if (setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0)
        goto e0;
    if (fcntl(ls, F_SETFL, O_NONBLOCK) < 0)
        goto e0;
    memset(&la, 0, sizeof(la));
    la.sin_family = AF_INET;
    la.sin_port = 0; /* let the kernel pick a free port */
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&la, sizeof(la)) < 0)
        goto e0;
    if (getsockname(ls, (struct sockaddr *)&la, &la_len) < 0)
        goto e0;
    *portp = ntohs(la.sin_port);
    return (ls);
e0:
    close(ls);
    return (-1);
}

/*
 * Discard queued frames so the loopback endpoint never fills its receive
 * buffer; send() in send_hep() then always succeeds.
 */
static void
hep_fuzz_drain(int ls)
{
    char buf[8192];

    for (int i = 0; i < 16; i++) {
        if (recv(ls, buf, sizeof(buf), 0) <= 0)
            return;
    }
}

static void
hep_fuzz_dtor(void)
{
    hep_gen_dtor(&hep_ctx);
    if (hep_ctx.sock > 0) {
        close(hep_ctx.sock);
        hep_ctx.sock = 0;
    }
    if (hep_ctx.ai != NULL) {
        freeaddrinfo(hep_ctx.ai);
        hep_ctx.ai = NULL;
    }
    if (hep_ctx.capt_host != NULL) {
        free(hep_ctx.capt_host);
        hep_ctx.capt_host = NULL;
    }
    if (hep_listen >= 0) {
        close(hep_listen);
        hep_listen = -1;
    }
}

/*
 * The module (and the bundled core_hep.c) is compiled with
 * -Dmalloc=mod_malloc and dispatches allocations through the module's
 * rtpp_minfo_fset, which the core populates at load time; the harness
 * links the module statically without the module lifecycle, so fill
 * the fset in or the first mod_malloc() in hep_gen_fill() SEGVs. Nothing
 * else in the rtcp2json()/HEP path needs the full proxy initialization,
 * so this follows the module-only convention of fuzz_rtcp_parser.c.
 */
__attribute__((constructor)) void
fuzz_hep_rtcp_init()
{
    rfz_init_static_module_fset("acct_rtcp_hep");
}

int
LLVMFuzzerInitialize(int *_argc, char ***_argv)
{
    memset(&hep_ctx, 0, sizeof(hep_ctx));
    memset(&hep_hints, 0, sizeof(hep_hints));
    hep_hints.ai_family = AF_INET;
    hep_hints.ai_socktype = SOCK_DGRAM;
    hep_ctx.hints = &hep_hints;
    hep_ctx.capt_host = strdup("127.0.0.1");
    assert(hep_ctx.capt_host != NULL);

    /* A listener on the capture endpoint keeps send() succeeding, so
     * send_hep()'s 2-second reconnect backoff (errorsCount > 50) never
     * fires in a long run. An ephemeral loopback port is used so the
     * endpoint cannot collide with anything else on the host. */
    hep_listen = hep_fuzz_listener(&hep_laddr_port);
    if (hep_listen < 0)
        return (-1);
    snprintf(hep_ctx.capt_port, sizeof(hep_ctx.capt_port), "%u",
      (unsigned int)hep_laddr_port);
    hep_ctx.capt_id = 101;
    hep_ctx.hep_version = 3;
    hep_ctx.usessl = 0;
    hep_ctx.pl_compress = 0;

    if (init_hepsocket(&hep_ctx) != 0)
        return (-1);
    memset(&hep_laddr, 0, sizeof(hep_laddr));
    hep_laddr.sin_family = AF_INET;
    hep_laddr.sin_port = htons(8000);
    hep_laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    atexit(hep_fuzz_dtor);
    return (0);
}

int
LLVMFuzzerTestOneInput(const char *data, size_t size)
{
    uint8_t op;
    struct rfz_chunk chunk = {.rem_data = data, .rem_size = size};
    int i = 0;

    if (size < 2)
        return (0);

    op = (uint8_t)data[0];
    data += 1;
    chunk.rem_data = data;
    chunk.rem_size = size - 1;

    if (op & 0x01)
        SeedRNGs();

    do {
        struct rtp_packet *pktp;
        struct sockaddr_in *rap;
        const char *payload;
        int psize;
        struct rtpp_sbuf *sbp;
        int rval;
        void *body;
        unsigned int blen;

        chunk = rfz_get_chunk(chunk.rem_data, chunk.rem_size);
        /*
         * The fuzz input buffer carries no alignment guarantees, so the
         * sockaddr_in and RTCP headers are accessed through a copy in a
         * rtp_packet (rfz_rpkt_from_chunk() also re-checks the chunk
         * size bounds and overwrites the untrusted family field with
         * AF_INET). The frame is always encapsulated as IPv4 with a
         * fixed loopback destination.
         */
        pktp = rfz_rpkt_from_chunk(&chunk);
        if (pktp == NULL)
            break;
        rap = (struct sockaddr_in *)&pktp->raddr;
        payload = (const char *)pktp->data.buf;
        psize = (int)pktp->size;

        sbp = rtpp_sbuf_ctor(512);
        assert(sbp != NULL);
        rval = rtcp2json(sbp, payload, psize);
        if (rval < 0) {
            body = (void *)payload;
            blen = (unsigned int)psize;
        } else {
            body = sbp->bp;
            blen = (unsigned int)RS_ULEN(sbp);
        }

        struct rc_info ri;
        memset(&ri, 0, sizeof(ri));
        ri.ip_proto = 17; /* UDP */
        ri.proto_type = 5; /* RTCP */
        ri.ip_family = AF_INET;
        ri.src.p4 = (struct in_addr *)&rap->sin_addr;
        ri.dst.p4 = &hep_laddr.sin_addr;
        ri.src_port = ntohs(rap->sin_port);
        ri.dst_port = ntohs(hep_laddr.sin_port);
        ri.time_sec = 100 + (unsigned int)i;
        ri.time_usec = (unsigned int)i * 137u % 1000000u;

        /*
         * Known upstream issue, deliberately not capped or worked around
         * here: hep_gen_append() in external/hepconnector/core_hep.c
         * wraps the chunk length in a uint16_t, so a JSON body of 65530-65535
         * bytes overflows the HEP frame buffer (longer ones are silently
         * truncated). The harness is left uncapped so an OSS-Fuzz report
         * of it reads as an upstream bug, not a harness bug.
         */
        if (hep_gen_fill(&hep_ctx, &ri) == 0 &&
            hep_gen_append(&hep_ctx, HEP_VID_GEN, HEP_TID_CID,
            "callid_1", strlen("callid_1")) == 0)
            send_hep(&hep_ctx, &ri, body, blen);
        rtpp_sbuf_dtor(sbp);
        RTPP_OBJ_DECREF(pktp);

        hep_fuzz_drain(hep_listen);
        hep_ctx.errorsCount = 0;
        i++;
    } while (chunk.rem_size > 1);
    return (0);
}
