/*
 * Fuzzer for the rtpproxy control-protocol stream framing
 * (rtpp_command_stream.c).
 *
 * Threat model: when rtpproxy's control socket is a stream socket (UNIX
 * stream, TCP, stdio), client commands arrive as a byte stream framed by
 * newlines: rtpp_command_stream_doio() reads bytes into the 8KB
 * connection buffer and rtpp_command_stream_get() splits complete lines
 * into commands, executes them and delivers replies back over the
 * connection fd. A remote attacker controls every byte: framing, partial
 * lines, buffer compaction across reads, oversized lines, embedded NULs,
 * and arbitrary command payloads. This is the primary attacker-facing
 * interface of rtpproxy, and no other fuzz target exercises the stream
 * framing layer (fuzz_command_parser feeds pre-split command strings
 * straight into the command core). This target drives:
 *   - src/rtpp_command_stream.c: doio reads, buffer compaction, framing;
 *   - src/rtpp_command.c / reply delivery: command execution with
 *     replies written back over a socketpair, drained by the harness;
 *   - the full command surface through the real control path (sessions
 *     created/queried/deleted, records started, stats fetched).
 *
 * Layout: one op byte (bit0 reseed) followed by raw fuzzed bytes that
 * are written into the client end of a socketpair. The harness then
 * mirrors rtpp_command_async.c's process_commands_stream(): poll for
 * readability (rtpp_command_stream_doio() busy-spins when handed an
 * unreadable fd), doio, then get() + ExecuteRTPPCommandFramed() until
 * EAGAIN. Replies are drained after every get() round, since error
 * replies are delivered by the core inside get() itself and an
 * undrained reply buffer blocks the control fd write. The feed fd is
 * non-blocking: in memory-constrained environments the socket buffer is
 * far smaller than the input, so a full buffer ends the feed (with the
 * rest of the stream carried over for the next iteration) instead of
 * deadlocking. A trailing "\nX\n" terminates any partial line and
 * deletes all sessions, so that nothing the fuzzed commands created
 * (plrs sockets and records) accumulates across iterations on the
 * static connection.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "fuzz_standalone.h"

#define HAVE_CONFIG_H 1
#include "config_pp.h"

#include "rtpp_types.h"
#include "rtpp_time.h"
#include "rtpp_network.h"
#include "rtpp_command.h"
#include "rtpp_command_args.h"
#include "rtpp_command_sub.h"
#include "rtpp_command_private.h"
#include "rtpp_command_stats.h"
#include "rtpp_command_stream.h"
#include "rtpp_controlfd.h"

#include "rfz_utils.h"
#include "rfz_command.h"

static int sp_in[2];
static int sp_out[2];
static struct rtpp_ctrl_sock fcsock;
static struct rtpp_command_stats cstat;

int
LLVMFuzzerInitialize(int *_argc, char ***_argv)
{
    struct sockaddr_in *sinp;
    int so_buf = 1024 * 1024;

    RTPPInitializeParams.ttl = "60";
    if (RTPPInitialize() != 0)
        return (-1);

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp_in) != 0)
        return (-1);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp_out) != 0)
        return (-1);
    if (fcntl(sp_out[1], F_SETFL, O_NONBLOCK) != 0)
        return (-1);
    if (fcntl(sp_in[1], F_SETFL, O_NONBLOCK) != 0)
        return (-1);

    /*
     * Best effort: enlarge the socket buffers. The kernel may still cap
     * them well below the requested size in memory-constrained
     * environments; the per-round draining in process_stream() keeps
     * the reply buffer from filling up regardless.
     */
    setsockopt(sp_in[0], SOL_SOCKET, SO_RCVBUF, &so_buf, sizeof(so_buf));
    setsockopt(sp_in[1], SOL_SOCKET, SO_SNDBUF, &so_buf, sizeof(so_buf));
    setsockopt(sp_out[0], SOL_SOCKET, SO_SNDBUF, &so_buf, sizeof(so_buf));
    setsockopt(sp_out[1], SOL_SOCKET, SO_RCVBUF, &so_buf, sizeof(so_buf));

    memset(&fcsock, 0, sizeof(fcsock));
    fcsock.type = RTPC_FD;
    fcsock.controlfd_in = sp_in[0];
    fcsock.controlfd_out = sp_out[0];
    sinp = (struct sockaddr_in *)sstosa(&fcsock.bindaddr);
    sinp->sin_family = AF_INET;
    sinp->sin_port = 0;
    sinp->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return (0);
}

static void
drain_output(void)
{
    char buf[4096];
    ssize_t n;

    do {
        n = read(sp_out[1], buf, sizeof(buf));
    } while (n > 0);
}

static void
process_stream(void)
{
    struct rtpp_cmd_connection rcs;
    struct rtpp_timestamp dtime;
    int rval;

    memset(&rcs, 0, sizeof(rcs));
    rcs.controlfd_in = sp_in[0];
    rcs.controlfd_out = sp_out[0];
    rcs.csock = &fcsock;

    for (int round = 0; round < 32; round++) {
        /*
         * Production polls for readability before calling doio();
         * rtpp_command_stream_doio() busy-spins on EAGAIN when handed
         * an unreadable fd, so mirror the poll-then-read contract with
         * a short timeout and stop when no data is left.
         */
        struct pollfd pfd = {.fd = sp_in[0], .events = POLLIN};
        if (poll(&pfd, 1, 20) <= 0)
            break;
        if (rtpp_command_stream_doio(gconf.cfsp, &rcs) == 0)
            break;
        for (;;) {
            /*
             * Replies (including the error replies delivered by the
             * core inside rtpp_command_stream_get()) go to the control
             * fd; drain them every round so that a full reply buffer
             * cannot block a reply write inside the core.
             */
            drain_output();
            rtpp_timestamp_get(&dtime);
            struct rtpp_command *cmd = rtpp_command_stream_get(gconf.cfsp,
              &rcs, &rval, &dtime, &cstat);
            if (cmd == NULL) {
                if (rval == GET_CMD_EAGAIN)
                    break;
                if (rval == GET_CMD_OK || rval == GET_CMD_INVAL ||
                  rval == GET_CMD_ENOMEM)
                    continue;
                break;
            }
            (void)ExecuteRTPPCommandFramed(&gconf, cmd,
              sstosa(&fcsock.bindaddr));
        }
    }
    drain_output();
}

static void
feed_input(const char *data, size_t size)
{
    ssize_t n;

    while (size > 0) {
        n = write(sp_in[1], data, size);
        if (n > 0) {
            data += n;
            size -= n;
            continue;
        }
        /*
         * EAGAIN: the socket buffer is full; the rest of the stream
         * stays in the socket and is picked up as a continuation of the
         * connection by the next iteration.
         */
        break;
    }
}

int
LLVMFuzzerTestOneInput(const char *data, size_t size)
{
    struct {
        union {
            struct {
                uint8_t reseed:1;
            };
            uint8_t value;
        };
    } op_flags;
    static const char teardown[] = "\nX\n";

    if (size < 2)
        return (0);

    op_flags.value = data[0];
    data += 1;
    size -= 1;

    if (op_flags.reseed) {
        SeedRNGs();
    }

    /* Feed the fuzzed byte stream into the client end of the socket. */
    feed_input(data, size);
    process_stream();

    /*
     * Terminate a possibly partial last line and run delete_all (X) so
     * that sessions, records and their plrs sockets do not accumulate
     * across iterations of the static connection. process_stream() has
     * drained the socket, so X always lands on its own line; if the
     * socket buffer is still full with an unframeable partial line the
     * write fails and the next iteration performs the teardown.
     */
    if (write(sp_in[1], teardown, sizeof(teardown)) == (ssize_t)sizeof(teardown))
        process_stream();
    return (0);
}
