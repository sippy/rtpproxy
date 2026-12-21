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
 * Check that a HEP socket (re-)initialisation that fails does not leave the
 * previous descriptor in ctp->sock, nor the previous address list in ctp->ai,
 * that a send made after such a failure fails cleanly, and that
 * hep_gen_dtor() releases the connection of its own.
 *
 * send_hep() calls init_hepsocket_blocking() every time 51 sends in a row
 * fail and then goes straight on to send_data(ctp, ...), so a descriptor left
 * behind here is written to after it has been closed, and by then the number
 * can belong to one of the media sockets the daemon opens and closes as calls
 * come and go.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "hep_api.h"
#include "hepconnector.h"

static int nfail;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: " __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        nfail++; \
    } \
} while (0)

/* What the module itself asks for. */
static const struct addrinfo udp_hints = { .ai_socktype = SOCK_DGRAM };
static const struct addrinfo tcp_hints = { .ai_socktype = SOCK_STREAM };
/*
 * A family getaddrinfo() does not handle makes the lookup fail at once,
 * without going near the resolver, the way a DNS outage does at run time.
 */
static const struct addrinfo bad_hints = { .ai_family = AF_UNIX,
  .ai_socktype = SOCK_DGRAM };

static int
isopen(int fd)
{

    errno = 0;
    return (fcntl(fd, F_GETFD) != -1 || errno != EBADF);
}

static int
nopenfds(void)
{
    int fd, n;

    for (fd = 0, n = 0; fd < 256; fd++) {
        if (isopen(fd))
            n++;
    }
    return (n);
}

/*
 * Bind a stream socket to a loopback port, note the port and drop it, so
 * that connect() to it is refused instead of timing out.
 */
static int
free_port(char *buf, size_t blen)
{
    struct sockaddr_in la;
    socklen_t llen = sizeof(la);
    int ls, rval = -1;

    ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0)
        return (-1);
    memset(&la, 0, sizeof(la));
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&la, sizeof(la)) == 0 &&
      getsockname(ls, (struct sockaddr *)&la, &llen) == 0) {
        snprintf(buf, blen, "%d", ntohs(la.sin_port));
        rval = 0;
    }
    close(ls);
    return (rval);
}

int
main(void)
{
    static char host[] = "127.0.0.1";
    static struct in_addr src4, dst4;
    struct rc_info ri;
    struct hep_ctx ctx;
    int i, oldfd, newfd, nfds;

    memset(&ctx, 0, sizeof(ctx));
    ctx.capt_host = host;
    ctx.hints = &udp_hints;
    snprintf(ctx.capt_port, sizeof(ctx.capt_port), "%d", 9060);

    memset(&ri, 0, sizeof(ri));
    src4.s_addr = htonl(INADDR_LOOPBACK);
    dst4.s_addr = htonl(INADDR_LOOPBACK);
    ri.ip_family = 4;	/* AF_INET */
    ri.ip_proto = 17;	/* UDP */
    ri.src.p4 = &src4;
    ri.dst.p4 = &dst4;
    ri.src_port = 5000;
    ri.dst_port = 5001;
    ri.time_sec = 1;
    ri.time_usec = 1;

    /* The connection the module makes when it loads. */
    CHECK(init_hepsocket(&ctx) == 0, "init_hepsocket() failed");
    oldfd = ctx.sock;
    CHECK(oldfd > 0, "init_hepsocket() left ctp->sock at %d", oldfd);
    CHECK(ctx.ai != NULL, "init_hepsocket() left no address list");

    /* Re-init with the lookup failing, as send_hep() does after 51 errors. */
    ctx.hints = &bad_hints;
    CHECK(init_hepsocket_blocking(&ctx) != 0,
      "init_hepsocket_blocking() reported success");
    CHECK(!isopen(oldfd), "descriptor %d was not closed", oldfd);
    CHECK(ctx.sock == -1, "closed descriptor %d left in ctp->sock", ctx.sock);
    CHECK(ctx.ai == NULL, "stale address list left in ctp->ai");

    /*
     * A send after such a failure must fail cleanly, not reach a closed
     * (and possibly recycled) descriptor.
     */
    nfds = nopenfds();
    CHECK(send_hep(&ctx, &ri, "payload", 7) == 0, "send_hep() failed");
    CHECK(ctx.sendPacketsCount == 0, "send_hep() sent with no connection");
    CHECK(ctx.errorsCount == 1, "send_hep() did not count the failed send");
    CHECK(nopenfds() == nfds, "send_hep() touched a descriptor");

    /* A connect() that is refused must not leave its descriptor open. */
    ctx.hints = &tcp_hints;
    if (free_port(ctx.capt_port, sizeof(ctx.capt_port)) != 0) {
        fprintf(stderr, "cannot reserve a loopback port: %s\n",
          strerror(errno));
        exit(1);
    }
    nfds = nopenfds();
    CHECK(init_hepsocket_blocking(&ctx) != 0,
      "connecting to port %s reported success", ctx.capt_port);
    CHECK(ctx.sock == -1, "refused connect() left descriptor %d behind",
      ctx.sock);

    /* And neither must a run of them. */
    for (i = 0; i < 64; i++) {
        (void)init_hepsocket_blocking(&ctx);
    }
    CHECK(nopenfds() == nfds, "%d descriptor(s) left over 65 failed re-inits",
      nopenfds() - nfds);

    /* The destructor must release the connection of its own. */
    ctx.hints = &udp_hints;
    snprintf(ctx.capt_port, sizeof(ctx.capt_port), "%d", 9060);
    CHECK(init_hepsocket(&ctx) == 0, "re-init before the dtor check failed");
    newfd = ctx.sock;
    CHECK(newfd > 0, "init_hepsocket() left ctp->sock at %d", newfd);
    hep_gen_dtor(&ctx);
    CHECK(!isopen(newfd), "hep_gen_dtor() left descriptor %d open", newfd);
    CHECK(ctx.ai == NULL, "hep_gen_dtor() left the address list in ctp->ai");

    if (nfail != 0) {
        fprintf(stderr, "%d check(s) failed\n", nfail);
        exit(1);
    }
    printf("OK\n");
    exit(0);
}
