/*
 * Input layout: [1 op byte][chunks...], where each chunk is a
 * length-framed payload (rfz_get_chunk()). The payload's first byte is
 * a type selector:
 *   0      : the rest is an rtpp command, executed via
 *            ExecuteRTPPCommand() (command injection);
 *   nonzero: [16-byte sockaddr_in][RTP packet bytes], injected into
 *            every session's streams.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fuzz_standalone.h"

#define HAVE_CONFIG_H 1
#include "config_pp.h"

#include "rtpp_types.h"
#include "rtpp_cfg.h"
#include "rtp.h"
#include "rtpp_time.h"
#include "rtpp_codeptr.h"
#include "rtp_packet.h"
#include "rtpp_session.h"
#include "rtpp_pipe.h"
#include "rtpp_proc.h"
#include "rtpp_network.h"
#include "rtpp_stream.h"
#include "rtpp_ttl.h"
#include "rtpp_codeptr.h"
#include "rtpp_refcnt.h"
#include "rtpp_command.h"
#include "rtpp_weakref.h"
#include "rtpp_hash_table.h"
#include "advanced/packet_processor.h"
#include "advanced/pproc_manager.h"

#include "rfz_chunk.h"
#include "rfz_utils.h"
#include "rfz_command.h"

static struct {
    sem_t wi_proc_done;
} fuzz_ctx;

static void
fuzz_ctx_dtor(void)
{
    ExecuteRTPPCommand(&gconf, "X", 1, 0);
    sem_destroy(&fuzz_ctx.wi_proc_done);
}

static const char * const setup_script[] = {
    #include "fuzz_rtp_session.setup"
    NULL
};

static int
ExecuteScript(void)
{
    char line[RTPP_CMD_BUFLEN];

    for (int i = 0; setup_script[i] != NULL; i++) {
        const char *cp = setup_script[i];
        int size = strlen(cp);
        memcpy(line, cp, size + 1);
        int r = ExecuteRTPPCommand(&gconf, line, size, 0);
        if (r != 0)
            return (-1);
    }
    return (0);
}

int
LLVMFuzzerInitialize(int *_argc, char ***_argv)
{
    RTPPInitializeParams.ttl = "60";
    int r = RTPPInitialize();

    if (r != 0)
        goto e0;
    if (sem_init(&fuzz_ctx.wi_proc_done, 0, 0) != 0)
        goto e0;
    if (ExecuteScript() != 0)
        goto e1;
    if (ExecuteRTPPCommand(&gconf, "X", 1, 0) != 0)
        goto e1;
    atexit(fuzz_ctx_dtor);
    return (0);
e1:
    sem_destroy(&fuzz_ctx.wi_proc_done);
e0:
    return (-1);
}

struct foreach_args {
    struct rfz_chunk chunk;
    struct rtpp_proc_rstats *rsp;
    int nwait;
};

static void
wi_proc_complete(void *arg)
{
    sem_post(&fuzz_ctx.wi_proc_done);
}

static int
proc_foreach(void *dp, void *ap)
{
    struct foreach_args *fap;
    const struct rtpp_session *sp;
    rtpp_refcnt_dtor_t wpd_f = (rtpp_refcnt_dtor_t)&wi_proc_complete;

    fap = (struct foreach_args *)ap;
    /*
     * This method does not need us to bump ref, since we are in the
     * locked context of the rtpp_hash_table, which holds its own ref.
     */
    sp = (const struct rtpp_session *)dp;

    for (int i=0; i < 2; i++) {
        struct rtp_packet *pktp;
        void *olddata;
        struct rtpp_stream *istp, *ostp;

        pktp = rfz_rpkt_from_chunk(&fap->chunk);
        assert (pktp != NULL);
        olddata = CALL_SMETHOD(pktp->rcnt, getdata);
        RTPP_OBJ_DTOR_ATTACH_s(pktp, wpd_f, olddata);
        istp = sp->rtp->stream[i];
        ostp = sp->rtp->stream[i ^ 1];
        struct pkt_proc_ctx pktx = {.strmp_in = istp,
                                    .strmp_out = ostp,
                                    .rsp = fap->rsp,
                                    .pktp = pktp};
        CALL_SMETHOD(istp->pproc_manager, handleat, &pktx, _PPROC_ORD_EMPTY);
        fap->nwait += 1;
    }
    return (RTPP_HT_MATCH_CONT);
}

int
LLVMFuzzerTestOneInput(const char *data, size_t size)
{
    static struct rtpp_proc_rstats rs = {0};
    sem_t *wpdp = &fuzz_ctx.wi_proc_done;
    struct {
        union {
            struct {
                uint8_t reseed:1;
            };
            uint8_t value;
        };
    } op_flags;

    if (size < 2)
        return (0);

    op_flags.value = data[0];
    data += 1;
    size -= 1;

    if (op_flags.reseed) {
        SeedRNGs();
    }

    assert(ExecuteScript() == 0);

    struct rfz_chunk chunk = {.rem_size = size, .rem_data = data};
    struct foreach_args fa = {.rsp = &rs};

    int minchunk_s = sizeof(struct sockaddr_in) + 1;
    do {
        chunk = rfz_get_chunk(chunk.rem_data, chunk.rem_size);
        if (chunk.size < 2)
            break;
        if (chunk.data[0] == 0) {
            /*
             * Command chunks have their own bounds: anything from a
             * single character ("X") up to RTPP_CMD_BUFLEN - 1 bytes is
             * a meaningful command. The media minimum (17) must not
             * apply here, or every command shorter than 16 characters
             * would truncate the stream.
             */
            if (chunk.size > 1 + RTPP_CMD_BUFLEN)
                break;
            ExecuteRTPPCommand(&gconf, chunk.data + 1, chunk.size - 1, 0);
            continue;
        }
        if (chunk.size < minchunk_s)
            break;
        if (chunk.size > minchunk_s + MAX_RPKT_LEN)
            break;
        fa.chunk.data = chunk.data + 1;
        fa.chunk.size = chunk.size - 1;
        CALL_SMETHOD(gconf.cfsp->sessions_ht, foreach, proc_foreach, (void *)&fa, NULL);
    } while (chunk.rem_size > 1);

    /* Every injected packet's dtor posts wi_proc_done, and "X" destroys
     * all sessions (releasing even resizer-queued packets), so by the
     * time X returns every packet must already be released. A timeout
     * here means a packet was never freed: a leak or a path that
     * consumes packets without releasing them, so this is a fuzzer
     * failure, not a condition to skip. The bound is one deadline for
     * the whole batch: measured post-X release time is 0 ms across the
     * corpus in plain builds (releases happen inside the synchronous X
     * teardown), so 5 s leaves ~500x headroom for sanitizer slowdown,
     * well under the 25 s libFuzzer timeout. */
    assert(ExecuteRTPPCommand(&gconf, "X", 1, 0) == 0);
    if (fa.nwait > 0) {
        struct timespec deadline;
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec += 5;
        for (int i = 0; i < fa.nwait; i++) {
            if (sem_timedwait(wpdp, &deadline) == -1 && errno == ETIMEDOUT) {
                fprintf(stderr,
                  "fuzz_rtp_session: only %d of %d injected packets "
                  "released within 5s after session teardown; packet "
                  "leak or un-freed consumption path\n", i, fa.nwait);
                abort();
            }
        }
    }
    return (0);
}
