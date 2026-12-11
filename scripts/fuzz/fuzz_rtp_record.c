/*
 * Fuzzer for rtpproxy session recording machinery (rtpp_record.c).
 *
 * Threat model: rtpproxy's control protocol lets a client start recording of
 * any relayed session ("R"/COPY commands). The recording channel derives
 * file names from attacker-influenced strings (call-id, from-tag, and for
 * COPY an explicit recording name supplied over the control socket), writes
 * attacker-controlled RTP/RTCP packet bytes into those files, and moves them
 * between the spool and permanent directories on close. All of that is
 * untrusted input: path construction, buffer batching (4KB rbuf with
 * flush/synchronous-writev thresholds), pcap vs ad-hoc header preparation,
 * and the close/rename/unlink lifecycle.
 *
 * This target drives:
 *   - src/rtpp_record.c: ctor (RTP/RTCP/BOTH modes, spool/permanent path
 *     building, PATH_MAX handling, '/' refusal for call-id/tag-derived
 *     names), the write path (rbuf batching, oversized synchronous writev,
 *     ad-hoc and pcap packet headers, epoch handling), and close (flush,
 *     spool rename);
 *   - src/commands/rpcpv1_record.c: "R[s]" command option parsing via the
 *     real control protocol (ExecuteRTPPCommand);
 *   - session/stream plumbing feeding the recorded packets.
 *
 * Input layout: one op byte (bit0 reseed, bit1 pcap mode, bit2 orig suffix,
 * bits3-4 record type 0=RTP/1=RTCP/2=BOTH, bit5 also run the "R" command),
 * one rname-length byte (0 = NULL name, i.e. derive from call-id/from-tag;
 * else up to 63 bytes of fuzzed recording name), then rfz_get_chunk() chunks
 * of [16-byte sockaddr_in][RTP/RTCP packet bytes], each written into the
 * record with fresh arrival timestamps (alternating the session's two
 * streams).
 *
 * The recording names, addresses and packet bytes are fully attacker
 * controlled. Path traversal through the recording name is in scope, but
 * the core only refuses '/' for call-id/from-tag-derived names, not for an
 * explicit recording name: the harness therefore never passes a '/'-
 * containing rname to the core, and points the spool/permanent dirs at a
 * per-process /tmp dir that it empties after every iteration, so a
 * long-running campaign can neither escape the sandbox dirs nor fill the
 * disk with millions of distinct recording names.
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <assert.h>
#include <netdb.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fuzz_standalone.h"

#define HAVE_CONFIG_H 1
#include "config_pp.h"

#include "rtpp_types.h"
#include "rtpp_cfg.h"
#include "rtp.h"
#include "rtpp_time.h"
#include "rtpp_pipe.h"
#include "rtpp_network.h"
#include "rtpp_codeptr.h"
#include "rtp_packet.h"
#include "rtpp_session.h"
#include "rtpp_stream.h"
#include "rtpp_bindaddr.h"
#include "rtpp_refcnt.h"
#include "rtpp_command.h"
#include "rtpp_hash_table.h"
#include "rtpp_record.h"
#include "advanced/packet_processor.h"
#include "advanced/pproc_manager.h"

#include "rfz_chunk.h"
#include "rfz_utils.h"
#include "rfz_command.h"

#define RUN_CMD(s) ExecuteRTPPCommand(&gconf, (s), strlen(s), 0)

static char fz_recdir[64];
static char fz_spool[80];
static char fz_final[80];

static void
clean_dir(const char *dir)
{
    DIR *d;
    struct dirent *dep;
    char path[PATH_MAX + 1];

    d = opendir(dir);
    if (d == NULL)
        return;
    while ((dep = readdir(d)) != NULL) {
        if (strcmp(dep->d_name, ".") == 0 || strcmp(dep->d_name, "..") == 0)
            continue;
        snprintf(path, sizeof(path), "%s/%s", dir, dep->d_name);
        /* Regular files only; the record channels (re)name a handful of
         * files per iteration, so unlinking everything that is left keeps
         * the two dirs empty (and the disk use constant) across runs. */
        if (dep->d_type == DT_REG)
            (void)unlink(path);
    }
    closedir(d);
}

static void
record_dirs_cleanup(void)
{
    clean_dir(fz_spool);
    clean_dir(fz_final);
}

/* Runs before the core's atexit handler (LIFO); the per-iteration cleanup
 * above leaves the dirs empty. */
static void
record_dirs_fini(void)
{
    (void)rmdir(fz_spool);
    (void)rmdir(fz_final);
    (void)rmdir(fz_recdir);
}

struct record_fuzz_args {
    const char *rname;
    int orig;
    int record_type;
    const char *data;
    size_t size;
};

static int
record_foreach(void *dp, void *ap)
{
    struct record_fuzz_args *rfa = (struct record_fuzz_args *)ap;
    struct rtpp_session *sp = (struct rtpp_session *)dp;
    struct rtpp_record *rrp;
    struct rfz_chunk chunk = {.size = 0, .data = NULL,
        .rem_size = rfa->size, .rem_data = rfa->data};
    int i = 0;

    rrp = rtpp_record_ctor(gconf.cfsp, NULL, sp, rfa->rname, rfa->orig,
        rfa->record_type);
    if (rrp == NULL)
        return (RTPP_HT_MATCH_CONT);

    do {
        struct rtp_packet *pktp;
        struct rtpp_stream *stp;
        struct pkt_proc_ctx pktx = {
            .strmp_in = NULL,
            .strmp_out = NULL,
            .pktp = NULL,
            .rsp = NULL,
            .sender = NULL,
            .pproc = NULL,
            .auxp = NULL,
            .flags = 0,
        };

        chunk = rfz_get_chunk(chunk.rem_data, chunk.rem_size);
        if (chunk.size < sizeof(struct sockaddr_in))
            break;
        if (chunk.size > sizeof(struct sockaddr_in) + MAX_RPKT_LEN)
            break;
        pktp = rfz_rpkt_from_chunk(&chunk);
        assert(pktp != NULL);
        stp = sp->rtp->stream[i & 1];
        pktp->rtime.wall = 100.0 + i * 0.02;
        pktp->rtime.mono = 1.0 + i * 0.02;
        /* Production packets carry their local address and port, set by
         * the network layer on receipt; prepare_pkt_hdr_pcap() dereferences
         * packet->laddr unconditionally, so mirror the production
         * initialisation here (borrowed from the stream bindaddr). */
        pktp->laddr = stp->laddr->addr;
        pktp->lport = stp->port;
        pktx.strmp_in = stp;
        pktx.strmp_out = stp;
        pktx.pktp = pktp;
        CALL_SMETHOD(rrp, pktwrite, &pktx);
        RTPP_OBJ_DECREF(pktp);
        i++;
    } while (chunk.rem_size > 1);

    RTPP_OBJ_DECREF(rrp);
    return (RTPP_HT_MATCH_CONT);
}

int
LLVMFuzzerInitialize(int *_argc, char ***_argv)
{
    /* Keep every recording file inside a per-process /tmp dir (the
     * per-iteration record_dirs_cleanup() keeps it from growing). */
    strcpy(fz_recdir, "/tmp/fz_rtp_record_XXXXXX");
    if (mkdtemp(fz_recdir) == NULL)
        return (-1);
    snprintf(fz_spool, sizeof(fz_spool), "%s/spool", fz_recdir);
    snprintf(fz_final, sizeof(fz_final), "%s/final", fz_recdir);
    if (mkdir(fz_spool, 0700) != 0 || mkdir(fz_final, 0700) != 0)
        return (-1);
    RTPPInitializeParams.rec_spool_dir = fz_spool;
    RTPPInitializeParams.rec_final_dir = fz_final;

    RTPPInitializeParams.ttl = "60";
    if (RTPPInitialize() != 0)
        return (-1);
    atexit(record_dirs_fini);
    return (0);
}

int
LLVMFuzzerTestOneInput(const char *data, size_t size)
{
    struct {
        union {
            struct {
                uint8_t reseed:1;
                uint8_t pcap:1;
                uint8_t orig:1;
                uint8_t rtype0:1;
                uint8_t rtype1:1;
                uint8_t run_rcmd:1;
            };
            uint8_t value;
        };
    } op_flags;
    char rnamebuf[64];

    if (size < 2)
        return (0);

    op_flags.value = data[0];
    int rname_len = (unsigned char)data[1];
    if (rname_len > (int)sizeof(rnamebuf) - 1)
        rname_len = sizeof(rnamebuf) - 1;
    if (2 + rname_len > (int)size)
        return (0);
    data += 2;
    size -= 2;

    if (op_flags.reseed)
        SeedRNGs();

    /* Fresh session for this iteration; "X" at the end tears it down
     * (and its record channels with it). */
    if (RUN_CMD("U callid_1 1.2.3.4 1234 from_tag_1") != 0)
        return (0);
    RUN_CMD("L callid_1 5.6.7.8 5678 from_tag_1 to_tag_1");

    gconf.cfsp->record_pcap = op_flags.pcap;

    if (op_flags.run_rcmd) {
        /* Real control-protocol path: record the whole session. */
        RUN_CMD("R callid_1 from_tag_1");
    }

    struct record_fuzz_args rfa = {
        .rname = NULL,
        .orig = 0,
        .record_type = 0,
        .data = NULL,
        .size = 0,
    };
    if (rname_len > 0) {
        memcpy(rnamebuf, data, rname_len);
        rnamebuf[rname_len] = '\0';
        if (strncmp(rnamebuf, "udp:", 4) == 0) {
            /* Remote recording requires a fully provisioned remote_copy_args
             * (an rtpp_socket pair); the production caller always supplies one,
             * so passing NULL here would be an API-contract violation (it
             * caused a NULL-deref SEGV in ropen_remote_ctor_pa). This harness
             * covers the local recording modes: fall back to the session-
             * derived local name for remote-style names. */
            rname_len = 0;
        } else if (memchr(rnamebuf, '/', rname_len) != NULL) {
            /* The core refuses '/' only in call-id/from-tag-derived names;
             * an explicit recording name is used verbatim in the file path.
             * Never hand a path-shaped name to the core: recording files
             * must stay inside the per-process spool/permanent dirs. */
            rname_len = 0;
        }
    }
    if (rname_len > 0)
        rfa.rname = rnamebuf;
    rfa.orig = op_flags.orig;
    rfa.record_type = ((int)op_flags.rtype1 << 1) | op_flags.rtype0;
    rfa.data = data + rname_len;
    rfa.size = size - rname_len;

    CALL_SMETHOD(gconf.cfsp->sessions_ht, foreach, record_foreach, &rfa, NULL);

    /* record_pcap is process-global config: restore it so the flip does
     * not leak into the next iteration's record ctors. */
    gconf.cfsp->record_pcap = 0;

    assert(ExecuteRTPPCommand(&gconf, "X", 1, 0) == 0);
    record_dirs_cleanup();
    return (0);
}
