/*
 * Copyright (c) 2004-2006 Maxim Sobolev <sobomax@FreeBSD.org>
 * Copyright (c) 2006-2007 Sippy Software, Inc., http://www.sippysoft.com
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

#ifdef LINUX_XXX
/* Apparently needed for drand48(3) */
#define _SVID_SOURCE	1
/* Needed for the asprintf(3) */
#define _GNU_SOURCE	1
#endif

#include <sys/types.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <assert.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <limits.h>
#include <math.h>
#include <netdb.h>
#include <pthread.h>
#include <pwd.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <elperiodic.h>

#include "config_pp.h"

#include "rtpp_types.h"

#if !defined(NO_ERR_H)
#include <err.h>
#include "rtpp_util.h"
#else
#include "rtpp_util.h"
#endif

#ifdef HAVE_SYSTEMD_DAEMON
#include <systemd/sd-daemon.h>
#endif

#include "rtpp_codeptr.h"
#include "rtpp_refcnt.h"
#include "rtpp_runcreds.h"
#include "rtpp_cfile.h"
#include "rtpp_log.h"
#include "rtpp_log_obj.h"
#include "rtpp_cfg.h"
#include "rtpp_defines.h"
#include "rtpp_command.h"
#include "rtpp_controlfd.h"
#include "rtpp_genuid.h"
#include "rtpp_hash_table.h"
#include "commands/rpcpv1_ver.h"
#include "rtpp_command_async.h"
#include "rtpp_command_ecodes.h"
#include "rtpp_port_table.h"
#include "rtpp_proc_async.h"
#include "rtpp_proc_servers.h"
#include "rtpp_proc_ttl.h"
#include "rtpp_str.h"
#include "rtpp_bindaddr.h"
#include "rtpp_bindargs.h"
#include "rtpp_bindaddrs.h"
#include "rtpp_network.h"
#include "rtpp_notify.h"
#include "rtpp_math.h"
#include "rtpp_mallocs.h"
#include "rtpp_list.h"
#if ENABLE_MODULE_IF
#include "rtpp_module_if.h"
#include "rtpp_modman.h"
#endif
#include "rtpp_stats.h"
#include "rtpp_sessinfo.h"
#include "rtpp_time.h"
#include "rtpp_timed.h"
#include "rtpp_timed_task.h"
#include "rtpp_tnotify_set.h"
#include "rtpp_weakref.h"
#include "rtpp_debug.h"
#include "rtpp_locking.h"
#include "rtpp_nofile.h"
#include "rtpp_record_util.h"
#include "advanced/pproc_manager.h"
#include "ucl.h"
#include "rtpp_ucl.h"
#ifdef RTPP_CHECK_LEAKS
#include "libexecinfo/stacktraverse.h"
#include "libexecinfo/execinfo.h"
#include "rtpp_memdeb_internal.h"
#endif
#include "rtpp_stacktrace.h"
#include "rtpp_module_if_static.h"
#if defined(LIBRTPPROXY)
#include "librtpproxy.h"
#include "librtpp_main.h"
const int rtpp_is_lib __attribute__((weak)) = 1;
#else
const int rtpp_is_lib = 0;
const int rtpp_use_smodules = 0;
#endif

#define PRIO_UNSET (PRIO_MIN - 1)

static void usage(void);

#ifdef RTPP_CHECK_LEAKS
RTPP_MEMDEB_APP_STATIC;
#endif

static void
usage(void)
{

    fprintf(stderr, "usage:\trtpproxy [-2fvFiPaRbD] [-l addr1[/addr2]] "
      "[-6 addr1[/addr2]] [-s path]\n\t  [-t tos] [-r rdir [-S sdir]] [-T ttl] "
      "[-L nfiles] [-m port_min]\n\t  [-M port_max] [-u uname[:gname]] [-w sock_mode] "
      "[-n timeout_socket]\n\t  [-d log_level[:log_facility]] [-p pid_file]\n"
      "\t  [-c fifo|rr] [-A addr1[/addr2] [-W setup_ttl]\n"
      "\t  [--maxpps pps[,rtcp_pps]] [--maxpsize size[,rtcp_size]]\n"
      "\t  [--file_mode mode]\n"
      "\t  [--record_callid_hash %s]\n"
      "\trtpproxy -V\n", rtpp_record_callid_hash_usage);
}

static struct rtpp_cfg *_sig_cf;

static void rtpp_exit(int, int) __attribute__ ((noreturn));

static void
rtpp_exit(int memdeb, int rval)
{
    int ecode;

    ecode = 0;
#ifdef RTPP_CHECK_LEAKS
    if (memdeb) {
        ecode = rtpp_memdeb_dumpstats(MEMDEB_SYM, 0) == 0 ? 0 : 1;
    }
#endif
    exit(rval == 0 ? ecode : rval);
}

#if !defined(LIBRTPPROXY)
static void
rtpp_glog_fin(void)
{
    const int shutdown_signals[] = {SIGHUP, SIGINT, SIGTERM, SIGXCPU,
      SIGXFSZ, SIGVTALRM, SIGPROF, SIGUSR1, SIGUSR2};

    /* Coverage atexit handlers may still run after this cleanup. A late
     * shutdown signal must not dereference the retired configuration/log. */
    if (_sig_cf->ropts.no_sigtrap == 0) {
        for (size_t i = 0; i < sizeof(shutdown_signals) / sizeof(shutdown_signals[0]); i++)
            signal(shutdown_signals[i], SIG_IGN);
    }
    RTPP_OBJ_DECREF(_sig_cf->glog);
#ifdef RTPP_CHECK_LEAKS
    RTPP_MEMDEB_FIN(rtpproxy);
#ifdef RTPP_MEMDEB_STDOUT
    fclose(stdout);
#endif
#endif
    rtpp_sys_free(_sig_cf);
}
#endif

static void
badsignal(int sig)
{
    static volatile sig_atomic_t in_handler = 0;

    signal(sig, SIG_DFL);
    if (!in_handler) {
        in_handler = 1;

        RTPP_LOG(_sig_cf->glog, RTPP_LOG_CRIT, "got BAD signal %d, fastshutdown = %d",
          sig, _sig_cf->fastshutdown);
    }
    raise(sig);
    _exit(128 + sig);
}

static void
fatsignal(int sig)
{

    RTPP_LOG(_sig_cf->glog, RTPP_LOG_INFO, "got signal %d", sig);
    if (_sig_cf->fastshutdown == 0) {
        _sig_cf->fastshutdown = 1;
        return;
    }
    /*
     * Got second signal while already in the fastshutdown mode, something
     * probably jammed, do quick exit right from sighandler, with an error
     * code.
     */
    rtpp_exit(1, 128 + sig);
}

static void
sighup(int sig)
{

    if (_sig_cf->slowshutdown == 0) {
        RTPP_LOG(_sig_cf->glog, RTPP_LOG_INFO,
          "got SIGHUP, initiating deorbiting-burn sequence");
    }
    _sig_cf->slowshutdown = 1;
}

#if !defined(LIBRTPPROXY)
static void
ehandler(void)
{

    RTPP_DBGCODE(catchtrace) {
        rtpp_stacktrace_print("Exiting from: ehandler()");
    }
    if (_sig_cf->ctrl_socks != NULL)
        rtpp_controlfd_cleanup(_sig_cf);
    unlink(_sig_cf->pid_file);
    RTPP_LOG(_sig_cf->glog, RTPP_LOG_INFO, "rtpproxy ended");
}
#endif

#define LOPT_DSO      256
#define LOPT_BRSYM    257
#define LOPT_NICE     258
#define LOPT_OVL_PROT 259
#define LOPT_CONFIG   260
#define LOPT_FORC_ASM 261
#define LOPT_NO_RESOL 262
#define LOPT_NO_REDIR 263
#define LOPT_MAXPPS   264
#define LOPT_MAXPSIZE 265
#define LOPT_FILE_MODE 266
#define LOPT_RCID_HASH 267

const static struct option longopts[] = {
    { "dso", required_argument, NULL, LOPT_DSO },
    { "bridge_symmetric", no_argument, NULL, LOPT_BRSYM },
    { "nice", required_argument, NULL, LOPT_NICE },
    { "overload_prot", optional_argument, NULL, LOPT_OVL_PROT },
    { "config", required_argument, NULL, LOPT_CONFIG },
    { "force_asymmetric", no_argument, NULL, LOPT_FORC_ASM },
    { "no_resolve", no_argument, NULL, LOPT_NO_RESOL },
    { "no_redirect", no_argument, NULL, LOPT_NO_REDIR },
    { "maxpps", required_argument, NULL, LOPT_MAXPPS },
    { "maxpsize", required_argument, NULL, LOPT_MAXPSIZE },
    { "file_mode", required_argument, NULL, LOPT_FILE_MODE },
    { "record_callid_hash", required_argument, NULL, LOPT_RCID_HASH },
    { NULL,  0,                 NULL, 0 }
};

#ifdef LIBRTPPROXY
#define IC_BAIL(c, r, m, mdb) do {  \
    init_config_bail(c, r, m, mdb); \
    return (-1);                    \
} while (0)
#define IC_ERR(code, fmt, ...) do { \
    warn(fmt, ##__VA_ARGS__);       \
    return -code;                   \
} while (0)
#define IC_ERRX(code, fmt, ...) do {\
    warnx(fmt, ##__VA_ARGS__);      \
    return -code;                   \
} while (0)
#else
#define IC_BAIL(c, r, m, mdb) do {  \
    init_config_bail(c, r, m, mdb); \
} while (0)
#define IC_ERR(code, fmt, ...) do { \
    err(code, fmt, ##__VA_ARGS__);  \
} while (0)
#define IC_ERRX(code, fmt, ...) do {\
    errx(code, fmt, ##__VA_ARGS__); \
} while (0)
#endif

static void
init_config_bail(struct rtpp_cfg *cfsp, int rval, const char *msg, int memdeb)
{
    struct rtpp_ctrl_sock *ctrl_sock, *ctrl_sock_next;

    if (msg != NULL) {
        RTPP_LOG(cfsp->glog, RTPP_LOG_ERR, "%s", msg);
    }
    RTPP_OBJ_DECREF(cfsp->bindaddrs_cf);
    free(cfsp->locks);
    CALL_METHOD(cfsp->rtpp_tnset_cf, dtor);
    CALL_METHOD(cfsp->nofile, dtor);
    RTPP_OBJ_DECREF(cfsp->sessions_wrt);

    for (ctrl_sock = RTPP_LIST_HEAD(cfsp->ctrl_socks);
      ctrl_sock != NULL; ctrl_sock = ctrl_sock_next) {
        ctrl_sock_next = RTPP_ITER_NEXT(ctrl_sock);
        free(ctrl_sock);
    }
    free(cfsp->ctrl_socks);
    free(cfsp->runcreds);
#if ENABLE_MODULE_IF
    RTPP_OBJ_DECREF(cfsp->modules_cf);
#else
    assert(cfsp->_pad == (void *)0x12345678);
    cfsp->_pad = (void *)((uintptr_t)cfsp->_pad ^ 0x87654321);
#endif
    RTPP_OBJ_DECREF(cfsp->guid);
#if !defined(LIBRTPPROXY)
    rtpp_exit(memdeb, rval);
#else
    rtpp_sys_free(cfsp);
#endif
}

/* Parse octal permission bits within the caller's allowed range. */
static int
parse_mode(const char *arg, int *mode, int max)
{
    char *end;
    long val;

    val = strtol(arg, &end, 8);
    if (end == arg || *end != '\0' || val < 0 || val > max)
        return (-1);
    *mode = val;
    return (0);
}

static int
init_config(struct rtpp_cfg *cfsp, int argc, const char * const *argv)
{
    int ch, umode, stdio_mode;
    struct bindarg bargs[BINDARG_MAX] = {0};
    int banum = 0;
    char *cp;
    const char *errmsg;
    struct passwd *pp;
    struct group *gp;
    struct rtpp_ctrl_sock *ctrl_sock;
    int option_index, brsym;
    const struct proto_cap *pcp;
#if ENABLE_MODULE_IF
    struct rtpp_module_if *mif;
    char mpath[PATH_MAX + 1];
    struct rtpp_module_conf *mcp;
#endif

    umode = stdio_mode = 0;

    cfsp->pid_file = PID_FILE;

    cfsp->port_min = PORT_MIN;
    cfsp->port_max = PORT_MAX;
    cfsp->port_ctl = 0;

    cfsp->max_ttl = SESSION_TIMEOUT;
    cfsp->maxpps_rtp = 0;
    cfsp->maxpps_rtcp = 0;
    cfsp->maxpsize_rtp = 0;
    cfsp->maxpsize_rtcp = 0;
    cfsp->tos = TOS;
    cfsp->rrtcp = 1;
    cfsp->runcreds->sock_mode = 0;
    /* Creation modes are further restricted by the inherited umask. */
    cfsp->file_mode = 0640;
    cfsp->ttl_mode = TTL_UNIFIED;
    cfsp->log_level = -1;
    cfsp->log_facility = -1;
    cfsp->sched_hz = rtpp_get_sched_hz();
    cfsp->sched_policy = SCHED_OTHER;
    cfsp->sched_nice = PRIO_UNSET;
    cfsp->target_pfreq = MIN(POLL_RATE, cfsp->sched_hz);
    cfsp->slowshutdown = 0;
    cfsp->fastshutdown = 0;
#if defined(RTPP_DEBUG)
    cfsp->no_redirect = 1;
#endif

    cfsp->rtpp_tnset_cf = rtpp_tnotify_set_ctor();
    if (cfsp->rtpp_tnset_cf == NULL) {
        IC_ERR(1, "rtpp_tnotify_set_ctor");
    }

    cfsp->locks = malloc(sizeof(*cfsp->locks));
    if (cfsp->locks == NULL) {
        IC_ERR(1, "malloc(rtpp_cfg->locks)");
    }
    if (pthread_mutex_init(&(cfsp->locks->glob), NULL) != 0) {
        IC_ERRX(1, "pthread_mutex_init(rtpp_cfg->locks->glob)");
    }
    cfsp->bindaddrs_cf = rtpp_bindaddrs_ctor();
    if (cfsp->bindaddrs_cf == NULL) {
        IC_ERR(1, "malloc(rtpp_cfg->bindaddrs_cf)");
    }
    struct rtpp_bindaddr_params iebparams[2] = {0};

    cfsp->nofile = rtpp_nofile_ctor();
    if (cfsp->nofile == NULL)
        IC_ERR(1, "malloc(rtpp_cfg->nofile)");

    cfsp->sessions_wrt = rtpp_weakref_ctor();
    if (cfsp->sessions_wrt == NULL) {
        IC_ERR(1, "can't allocate memory for the sessions weakref table");
         /* NOTREACHED */
    }

    option_index = -1;
    brsym = 0;
    while ((ch = getopt_long(argc, (char *const *)argv, "vf2Rl:6:s:S:t:r:p:T:L:m:M:u:Fin:Pad:"
      "Vc:A:w:bW:DC", longopts, &option_index)) != -1) {
	switch (ch) {
#if ENABLE_MODULE_IF
        case LOPT_DSO:
            cp = NULL;
            if (rtpp_use_smodules) {
                if (rtpp_static_modules_lookup(optarg) != NULL) {
                    cp = optarg;
                } else {
                    IC_ERRX(1, "%s: static module is not compiled in", optarg);
                }
            }
            if (cp == NULL)
                cp = realpath(optarg, mpath);
            if (cp == NULL) {
                 IC_ERR(1, "realpath: %s", optarg);
            }
            mif = rtpp_module_if_ctor(cp);
            if (mif == NULL) {
                IC_ERR(1, "%s: dymanic module constructor has failed", cp);
            }
            if (CALL_METHOD(mif, load, cfsp, cfsp->glog) != 0) {
                IC_ERRX(1, "%p: dymanic module load has failed", mif);
            }
            if (CALL_METHOD(mif, get_mconf, &mcp, 1) != 0) {
                IC_ERRX(1, "%s: dymanic module cannot be loaded via --dso "
                  "option", cp);
            }
            if (mcp != NULL) {
                 RTPP_OBJ_DECREF(mcp);
            }
            CALL_METHOD(cfsp->modules_cf, insert, mif);
#else
            IC_ERRX(1, "%s: dymanic module support is not compiled in", cp);
#endif
            break;

        case LOPT_BRSYM:
            brsym = 1;
            break;

        case LOPT_NICE:
            switch (atoi_saferange(optarg, &cfsp->sched_nice, PRIO_MIN, PRIO_MAX)) {
            case ATOI_OK:
                break;
            case ATOI_OUTRANGE:
                IC_ERRX(1, "%s: nice level is out of range %d..%d", optarg,
                  PRIO_MIN, PRIO_MAX);
            default:
                IC_ERRX(1, "%s: nice level argument is invalid", optarg);
            }
            break;

        case LOPT_OVL_PROT:
            cfsp->overload_prot.low_trs = 0.85;
            cfsp->overload_prot.high_trs = 0.90;
            cfsp->overload_prot.ecode = ECODE_OVERLOAD;
            break;

        case LOPT_CONFIG:
            cfsp->cfile = optarg;
            break;

        case LOPT_FORC_ASM:
            cfsp->aforce = 1;
            break;

        case LOPT_NO_RESOL:
            cfsp->no_resolve = 1;
            break;

        case LOPT_NO_REDIR:
            cfsp->no_redirect = 1;
            break;

        case LOPT_MAXPPS:
            switch (rtpp_parse_rtp_rtcp_val(optarg, &cfsp->maxpps_rtp,
              &cfsp->maxpps_rtcp, 0)) {
            case ATOI_OK:
                break;
            case ATOI_OUTRANGE:
                IC_ERRX(1, "%s: maxpps argument is out of range", optarg);
            default:
                IC_ERRX(1, "%s: maxpps argument is invalid", optarg);
            }
            break;

        case LOPT_MAXPSIZE:
            switch (rtpp_parse_rtp_rtcp_val(optarg, &cfsp->maxpsize_rtp,
              &cfsp->maxpsize_rtcp, 0)) {
            case ATOI_OK:
                break;
            case ATOI_OUTRANGE:
                IC_ERRX(1, "%s: maxpsize argument is out of range", optarg);
            default:
                IC_ERRX(1, "%s: maxpsize argument is invalid", optarg);
            }
            break;

        case LOPT_RCID_HASH:
            if (rtpp_record_callid_hash_parse(optarg,
              &cfsp->record_callid_hash, &errmsg) != 0)
                IC_ERRX(1, "%s: %s", optarg, errmsg);
            break;

        case 'c':
            if (strcmp(optarg, "fifo") == 0) {
                 cfsp->sched_policy = SCHED_FIFO;
                 break;
            }
            if (strcmp(optarg, "rr") == 0) {
                 cfsp->sched_policy = SCHED_RR;
                 break;
            }
            IC_ERRX(1, "%s: unknown scheduling policy", optarg);
            break;

	case 'f':
	    cfsp->ropts.no_daemon = 1;
	    break;

	case 'l':
	    if (banum == BINDARG_MAX)
		IC_ERRX(1, "number of listening addresses exceeds BINDARG_MAX");
	    bindarg_parse(&bargs[banum++], optarg, 0);
	    break;

	case '6':
	    if (banum == BINDARG_MAX)
		IC_ERRX(1, "number of listening addresses exceeds BINDARG_MAX");
	    bindarg_parse(&bargs[banum++], optarg, 1);
	    break;

	case 'A':
	    if (*optarg == '\0') {
		IC_ERRX(1, "first advertised address is invalid");
	    }
	    cp = strchr(optarg, '/');
	    if (cp != NULL) {
		*cp = '\0';
		cp++;
		if (*cp == '\0') {
		    IC_ERRX(1, "second advertised address is invalid");
		}
		iebparams[1].advaddr = rtpp_str_const_i(cp);
	    }
	    iebparams[0].advaddr = rtpp_str_const_i(optarg);
	    break;

	case 's':
            ctrl_sock = rtpp_ctrl_sock_parse(optarg);
            if (ctrl_sock == NULL) {
                IC_ERRX(1, "can't parse control socket argument");
            }
            rtpp_list_append(cfsp->ctrl_socks, ctrl_sock);
            if (RTPP_CTRL_ISDG(ctrl_sock)) {
                umode = 1;
            } else if (ctrl_sock->type == RTPC_STDIO) {
                stdio_mode = 1;
            }
	    break;

	case 't':
            switch (atoi_saferange(optarg, &cfsp->tos, 0, 255)) {
            case ATOI_OK:
                break;
            case ATOI_OUTRANGE:
                IC_ERRX(1, "%s: TOS is too small/large", optarg);
            default:
                IC_ERRX(1, "%s: TOS argument is invalid", optarg);
	    }
            break;

	case '2':
	    cfsp->dmode = 1;
	    break;

	case 'v':
	    printf("Basic version: %d\n", CPROTOVER);
	    for (pcp = iterate_proto_caps(NULL); pcp != NULL; pcp = iterate_proto_caps(pcp)) {
		printf("Extension %s: %s\n", pcp->pc_id, pcp->pc_description);
	    }
	    IC_BAIL(cfsp, 0, NULL, 0);
	    break;

	case 'r':
	    cfsp->rdir = optarg;
	    break;

	case 'S':
	    cfsp->sdir = optarg;
	    break;

	case 'R':
	    cfsp->rrtcp = 0;
	    break;

	case 'p':
	    cfsp->pid_file = optarg;
	    break;

	case 'T':
	    if (atoi_saferange(optarg, &cfsp->max_ttl, 1, -1))
                IC_ERRX(1, "%s: max TTL argument is invalid", optarg);
	    break;

	case 'L': {
            int rlim_max_opt;

            if (atoi_saferange(optarg, &rlim_max_opt, 0, -1))
                IC_ERRX(1, "%s: max file rlimit argument is invalid", optarg);
	    cfsp->nofile->limit->rlim_cur = rlim_max_opt;
	    cfsp->nofile->limit->rlim_max = rlim_max_opt;
	    if (setrlimit(RLIMIT_NOFILE, cfsp->nofile->limit) != 0)
		IC_ERR(1, "setrlimit");
	    if (getrlimit(RLIMIT_NOFILE, cfsp->nofile->limit) != 0)
		IC_ERR(1, "getrlimit");
	    if (cfsp->nofile->limit->rlim_max < rlim_max_opt)
		warnx("limit allocated by setrlimit (%d) is less than "
		  "requested (%d)", (int) cfsp->nofile->limit->rlim_max,
		  rlim_max_opt);
	    break;
            }

	case 'm':
	    switch (atoi_saferange(optarg, &cfsp->port_min, 1, 65535)) {
            case ATOI_OK:
                break;
            case ATOI_OUTRANGE:
                IC_ERRX(1, "invalid value of the port_min argument, "
                  "not in the range 1-65535");
            default:
                IC_ERRX(1, "%s: min port argument is invalid", optarg);
            }
	    break;

	case 'M':
	    switch (atoi_saferange(optarg, &cfsp->port_max, 1, 65535)) {
            case ATOI_OK:
                break;
            case ATOI_OUTRANGE:
                IC_ERRX(1, "invalid value of the port_max argument, "
                  "not in the range 1-65535");
            default:
                IC_ERRX(1, "%s: max port argument is invalid", optarg);
            }
	    break;

	case 'u':
	    cfsp->runcreds->uname = optarg;
	    cp = strchr(optarg, ':');
	    if (cp != NULL) {
		if (cp == optarg)
		    cfsp->runcreds->uname = NULL;
		cp[0] = '\0';
		cp++;
	    }
	    cfsp->runcreds->gname = cp;
	    cfsp->runcreds->uid = -1;
	    cfsp->runcreds->gid = -1;
	    if (cfsp->runcreds->uname != NULL) {
		pp = getpwnam(cfsp->runcreds->uname);
		if (pp == NULL)
		    IC_ERRX(1, "can't find ID for the user: %s", cfsp->runcreds->uname);
		cfsp->runcreds->uid = pp->pw_uid;
		if (cfsp->runcreds->gname == NULL)
		    cfsp->runcreds->gid = pp->pw_gid;
	    }
	    if (cfsp->runcreds->gname != NULL) {
		gp = getgrnam(cfsp->runcreds->gname);
		if (gp == NULL)
		    IC_ERRX(1, "can't find ID for the group: %s", cfsp->runcreds->gname);
		cfsp->runcreds->gid = gp->gr_gid;
                if (cfsp->runcreds->sock_mode == 0) {
                    cfsp->runcreds->sock_mode = 0755;
                }
	    }
	    break;

	case 'w': {
            int sock_mode;

	    if (parse_mode(optarg, &sock_mode, 07777) != 0)
                IC_ERRX(1, "%s: socket mode argument is invalid", optarg);
            cfsp->runcreds->sock_mode = sock_mode;
	    break;
            }

        case LOPT_FILE_MODE:
            if (parse_mode(optarg, &cfsp->file_mode, 0777) != 0)
                IC_ERRX(1, "%s: file mode argument is invalid", optarg);
            break;

	case 'F':
	    cfsp->no_check = 1;
	    break;

	case 'i':
	    cfsp->ttl_mode = TTL_INDEPENDENT;
	    break;

	case 'n':
	    if(strlen(optarg) == 0)
		IC_ERRX(1, "timeout notification socket name too short");
            if (CALL_METHOD(cfsp->rtpp_tnset_cf, append, optarg, &errmsg) != 0) {
                IC_ERRX(1, "error adding timeout notification: %s", errmsg);
            }
	    break;

	case 'P':
	    cfsp->record_pcap = 1;
	    break;

	case 'a':
	    cfsp->record_all = 1;
	    break;

	case 'd':
	    cp = strchr(optarg, ':');
	    if (cp != NULL) {
		cfsp->log_facility = rtpp_log_str2fac(cp + 1);
		if (cfsp->log_facility == -1)
		    IC_ERRX(1, "%s: invalid log facility", cp + 1);
		*cp = '\0';
	    }
	    cfsp->log_level = rtpp_log_str2lvl(optarg);
	    if (cfsp->log_level == -1)
		IC_ERRX(1, "%s: invalid log level", optarg);
            CALL_METHOD(cfsp->glog, setlevel, cfsp->log_level);
	    break;

	case 'V':
	    printf("%s\n", RTPP_SW_VERSION);
	    IC_BAIL(cfsp, 0, NULL, 0);
	    break;

        case 'W':
            if (atoi_saferange(optarg, &cfsp->max_setup_ttl, 1, -1))
                IC_ERRX(1, "%s: max setup TTL argument is invalid", optarg);
            break;

        case 'b':
            cfsp->seq_ports = 1;
            break;

        case 'D':
	    cfsp->ropts.no_chdir = 1;
	    break;

        case 'C':
	    printf("%s\n", get_mclock_name());
	    IC_BAIL(cfsp, 0, NULL, 0);
	    break;

	case '?':
	default:
	    usage();
	    return(-1);
	}
    }

    if (optind != argc) {
       warnx("%d extra unhandled argument%s at the end of the command line",
         argc - optind, (argc - optind) > 1 ? "s" : "");
       usage();
       return(-1);
    }

    if (cfsp->cfile != NULL) {
        if (rtpp_cfile_process(cfsp) < 0) {
            IC_BAIL(cfsp, 1, "rtpp_cfile_process() failed", 1);
        }
    }

    if (cfsp->max_setup_ttl == 0) {
        cfsp->max_setup_ttl = cfsp->max_ttl;
    }

    /* No control socket has been specified, add a default one */
    if (RTPP_LIST_IS_EMPTY(cfsp->ctrl_socks)) {
        ctrl_sock = rtpp_ctrl_sock_parse(CMD_SOCK);
        if (ctrl_sock == NULL) {
            IC_ERRX(1, "can't parse control socket: \"%s\"", CMD_SOCK);
        }
        rtpp_list_append(cfsp->ctrl_socks, ctrl_sock);
    }

    if (cfsp->rdir == NULL && cfsp->sdir != NULL)
	IC_ERRX(1, "-S switch requires -r switch");

    if (cfsp->ropts.no_daemon == 0 && stdio_mode != 0)
        IC_ERRX(1, "stdio command mode requires -f switch");

    if (cfsp->no_check == 0 && getuid() == 0 && cfsp->runcreds->uname == NULL) {
	if (umode != 0) {
	    IC_ERRX(1, "running this program as superuser in a remote control "
	      "mode is strongly not recommended, as it poses serious security "
	      "threat to your system. Use -u option to run as an unprivileged "
	      "user or -F is you want to run as a superuser anyway.");
	} else {
	    warnx("WARNING!!! Running this program as superuser is strongly "
	      "not recommended, as it may pose serious security threat to "
	      "your system. Use -u option to run as an unprivileged user "
	      "or -F to surpress this warning.");
	}
    }

    /* make sure that port_min and port_max are even */
    if ((cfsp->port_min % 2) != 0)
	cfsp->port_min++;
    if ((cfsp->port_max % 2) != 0) {
	cfsp->port_max--;
    } else {
	/*
	 * If port_max is already even then there is no
	 * "room" for the RTCP port, go back by two ports.
	 */
	cfsp->port_max -= 2;
    }

    if (cfsp->port_min > cfsp->port_max)
	IC_ERRX(1, "port_min should be less than port_max");

    if (init_bindaddrs(cfsp, bargs, banum, iebparams) != 0)
	IC_BAIL(cfsp, 1, "init_bindaddrs() failed", 1);

    if (cfsp->bmode != 0 && brsym == 0) {
	/*
	 * Historically, in bridge mode all clients are assumed to
	 * be asymmetric
	 */
	cfsp->aforce = 1;
    }

    return 0;
}

static enum rtpp_timed_cb_rvals
update_derived_stats(double dtime, void *argp)
{
    struct rtpp_stats *rtpp_stats;

    rtpp_stats = (struct rtpp_stats *)argp;
    CALL_SMETHOD(rtpp_stats, update_derived, dtime);
    return (CB_MORE);
}

static void
rtpp_cfg_purge_sessions(struct rtpp_cfg *cfsp)
{

    CALL_SMETHOD(cfsp->sessions_wrt, purge);
    CALL_SMETHOD(cfsp->sessions_ht, purge);

    while ((CALL_SMETHOD(cfsp->rtp_streams_wrt, get_length) > 0) ||
      (CALL_SMETHOD(cfsp->rtcp_streams_wrt, get_length) > 0))
        continue;
}

/*
 * Releases the base configuration built before any worker threads exist.
 * Subsystems constructed later attach their own destructors to cfsp->rcnt,
 * so they are torn down in reverse order before this runs.
 */
static void
rtpp_cfg_dtor(struct rtpp_cfg *cfsp)
{
    struct rtpp_ctrl_sock *ctrl_sock, *ctrl_sock_next;

#if ENABLE_MODULE_IF
    RTPP_OBJ_DECREF(cfsp->modules_cf);
#else
    assert(cfsp->_pad == (void *)0x12345678);
    cfsp->_pad = (void *)((uintptr_t)cfsp->_pad ^ 0x87654321);
#endif
    free(cfsp->runcreds);
    RTPP_OBJ_DECREF(cfsp->bindaddrs_cf);
    free(cfsp->locks);
    CALL_METHOD(cfsp->rtpp_tnset_cf, dtor);
    RTPP_OBJ_DECREF(cfsp->sessinfo);
    RTPP_OBJ_DECREF(cfsp->rtpp_stats);
    for (int i = 0; i <= RTPP_PT_MAX; i++) {
        RTPP_OBJ_DECREF(cfsp->port_table[i]);
    }
    RTPP_OBJ_DECREF(cfsp->sessions_wrt);
    RTPP_OBJ_DECREF(cfsp->sessions_ht);
    RTPP_OBJ_DECREF(cfsp->rtp_streams_wrt);
    RTPP_OBJ_DECREF(cfsp->rtcp_streams_wrt);
    CALL_METHOD(cfsp->nofile, dtor);
    rtpp_controlfd_cleanup(cfsp);
    for (ctrl_sock = RTPP_LIST_HEAD(cfsp->ctrl_socks);
      ctrl_sock != NULL; ctrl_sock = ctrl_sock_next) {
        ctrl_sock_next = RTPP_ITER_NEXT(ctrl_sock);
        free(ctrl_sock);
    }
    free(cfsp->ctrl_socks);
    cfsp->ctrl_socks = NULL;
    RTPP_OBJ_DECREF(cfsp->guid);
#if defined(LIBRTPPROXY)
    RTPP_OBJ_DECREF(cfsp->glog);
#endif
}

#if !defined(LIBRTPPROXY)
static void
#else
void
#endif
rtpp_shutdown(struct rtpp_cfg *cfsp)
{

    RTPP_OBJ_DECREF(cfsp);
}

#ifdef LIBRTPPROXY
#define MAIN_ERR(code, fmt, ...) do { \
    warn(fmt, ##__VA_ARGS__);         \
    return NULL;                      \
} while (0)
#define MAIN_ERRX(code, fmt, ...) do {\
    warnx(fmt, ##__VA_ARGS__);        \
    return NULL;                      \
} while (0)
#define MAIN_EXIT(code)          do { \
    return NULL;                      \
} while (0)
#else
#define MAIN_ERR(code, fmt, ...) do { \
    err(code, fmt, ##__VA_ARGS__);    \
} while (0)
#define MAIN_ERRX(code, fmt, ...) do {\
    errx(code, fmt, ##__VA_ARGS__);   \
} while (0)
#define MAIN_EXIT(code)          do { \
    exit(code);                       \
} while (0)
#endif

/*
 * Hand ownership of a late subsystem over to cfsp. On failure the step is
 * undone right away, since cfsp will not do it on our behalf.
 */
#define CFG_ATTACH(f, p) do { \
    if (RTPP_OBJ_DTOR_ATTACH(cfsp, (f), (p)) != 0) { \
        RTPP_LOG(cfsp->glog, RTPP_LOG_ERR, "can't attach %s()", #f); \
        ((rtpp_refcnt_dtor_t)(f))(p); \
        goto startup_failed; \
    } \
} while (0)
#define CFG_ATTACH_OBJ(obj) do { \
    if (RTPP_OBJ_DTOR_ATTACH_OBJ(cfsp, (obj)) != 0) { \
        RTPP_LOG(cfsp->glog, RTPP_LOG_ERR, "can't attach %s", #obj); \
        RTPP_OBJ_DECREF(obj); \
        goto startup_failed; \
    } \
} while (0)

#if !defined(LIBRTPPROXY)
int
main(int argc, const char * const *argv)
#else
struct rtpp_cfg *
_rtpp_main(int argc, const char * const *argv)
#endif
{
    int i, len, pid_fd;
    struct rtpp_cfg *cfsp;
    char buf[256];
    struct sched_param sparam;
    void *elp = NULL;
    struct rtpp_timed_task *tp;
    struct rtpp_daemon_rope drop;

    cfsp = rtpp_sys_malloc(sizeof(*cfsp));
    if (cfsp == NULL)
        MAIN_ERR(1, "allocating struct rtpp_cfg failed");
    memset(cfsp, '\0', sizeof(*cfsp));

#if defined(LIBRTPPROXY)
    cfsp->ropts = (struct rtpp_run_options){
        .no_pid = 1, .no_chdir = 1, .no_daemon = 1, .no_sigtrap = 1
    };
#endif
    if (cfsp->ropts.no_sigtrap == 0) {
        /* Early exits may still write to a stdio: peer that has gone away. */
        signal(SIGPIPE, SIG_IGN);
    }

#ifdef RTPP_CHECK_LEAKS
    RTPP_MEMDEB_APP_INIT();
#endif
    if (getdtime() == -1) {
        MAIN_ERR(1, "timer self-test has failed: please check your build configuration");
        /* NOTREACHED */
    }

#ifdef RTPP_CHECK_LEAKS
    if (rtpp_memdeb_selftest(MEMDEB_SYM) != 0) {
        MAIN_ERRX(1, "MEMDEB self-test has failed");
        /* NOTREACHED */
    }
#endif

    cfsp->ctrl_socks = rtpp_zmalloc(sizeof(struct rtpp_list));
    if (cfsp->ctrl_socks == NULL) {
         MAIN_ERR(1, "can't allocate memory for the struct ctrl_socks");
         /* NOTREACHED */
    }

#if ENABLE_MODULE_IF
    cfsp->modules_cf = rtpp_modman_ctor();
    if (cfsp->modules_cf == NULL) {
         MAIN_ERR(1, "can't allocate memory for the struct modules_cf");
         /* NOTREACHED */
    }
#else
    cfsp->_pad = (void *)0x12345678;
#endif

    cfsp->runcreds = rtpp_zmalloc(sizeof(struct rtpp_runcreds));
    if (cfsp->runcreds == NULL) {
         MAIN_ERR(1, "can't allocate memory for the struct runcreds");
         /* NOTREACHED */
    }

    seedrandom();
    cfsp->guid = rtpp_genuid_ctor();
    if (cfsp->guid == NULL) {
        MAIN_ERR(1, "rtpp_genuid_ctor() failed");
        /* NOTREACHED */
    }

    cfsp->glog = rtpp_log_ctor("rtpproxy", NULL, LF_REOPEN);
    if (cfsp->glog == NULL) {
        MAIN_ERR(1, "can't initialize logging subsystem");
        /* NOTREACHED */
    }
    CALL_METHOD(cfsp->glog, setlevel, RTPP_LOG_ERR);
 #ifdef RTPP_CHECK_LEAKS
    rtpp_memdeb_setlog(MEMDEB_SYM, cfsp->glog);
    rtpp_memdeb_approve(MEMDEB_SYM, "_rtpp_log_open", 1, "Referenced by memdeb itself");
 #endif

#if !defined(LIBRTPPROXY)
    _sig_cf = cfsp;
    atexit(rtpp_glog_fin);
#endif

    int r = init_config(cfsp, argc, argv);
    if (r < 0) {
        MAIN_EXIT(-r);
    }

    cfsp->sessions_ht = rtpp_hash_table_ctor(rtpp_ht_key_str_t, 0);
    if (cfsp->sessions_ht == NULL) {
        MAIN_ERR(1, "can't allocate memory for the hash table");
         /* NOTREACHED */
    }
    cfsp->rtp_streams_wrt = rtpp_weakref_ctor();
    if (cfsp->rtp_streams_wrt == NULL) {
        MAIN_ERR(1, "can't allocate memory for the RTP streams weakref table");
         /* NOTREACHED */
    }
    cfsp->rtcp_streams_wrt = rtpp_weakref_ctor();
    if (cfsp->rtcp_streams_wrt == NULL) {
        MAIN_ERR(1, "can't allocate memory for the RTCP streams weakref table");
         /* NOTREACHED */
    }
    cfsp->sessinfo = rtpp_sessinfo_ctor(cfsp);
    if (cfsp->sessinfo == NULL) {
        MAIN_ERRX(1, "cannot construct rtpp_sessinfo structure");
    }

    cfsp->rtpp_stats = rtpp_stats_ctor();
    if (cfsp->rtpp_stats == NULL) {
        MAIN_ERR(1, "can't allocate memory for the stats data");
         /* NOTREACHED */
    }

    for (i = 0; i <= RTPP_PT_MAX; i++) {
        cfsp->port_table[i] = rtpp_port_table_ctor(cfsp->port_min,
          cfsp->port_max, cfsp->seq_ports, cfsp->port_ctl);
        if (cfsp->port_table[i] == NULL) {
            MAIN_ERR(1, "can't allocate memory for the ports data");
            /* NOTREACHED */
        }
    }

    if (rtpp_controlfd_init(cfsp) != 0) {
        MAIN_ERR(1, "can't initialize control socket%s",
          cfsp->ctrl_socks->len > 1 ? "s" : "");
    }

    cfsp->rcnt = rtpp_refcnt_ctor(cfsp, (rtpp_refcnt_dtor_t)rtpp_cfg_dtor);
    if (cfsp->rcnt == NULL) {
        MAIN_ERR(1, "can't allocate memory for the struct rtpp_cfg refcnt");
    }

    if (cfsp->ropts.no_daemon == 0) {
        if (cfsp->ropts.no_chdir == 0) {
            cfsp->cwd_orig = getcwd(NULL, 0);
            if (cfsp->cwd_orig == NULL) {
                MAIN_ERR(1, "getcwd");
            }
        }
	drop = rtpp_daemon(cfsp->ropts.no_chdir, 0, cfsp->no_redirect);
	if (drop.result == -1)
	    MAIN_ERR(1, "can't switch into daemon mode");
	    /* NOTREACHED */
    }

    if (CALL_METHOD(cfsp->glog, start, cfsp) != 0) {
        /* We cannot possibly function with broken logs, bail out */
        syslog(LOG_CRIT, "rtpproxy pid %d has failed to initialize logging"
            " facilities: crash", getpid());
        MAIN_ERR(1, "rtpproxy has failed to initialize logging facilities");
    }

#if !defined(LIBRTPPROXY)
    atexit(ehandler);
#endif
    RTPP_LOG(cfsp->glog, RTPP_LOG_INFO, "rtpproxy started, pid %d", getpid());

    if (cfsp->sched_policy != SCHED_OTHER) {
        sparam.sched_priority = sched_get_priority_max(cfsp->sched_policy);
        if (sched_setscheduler(0, cfsp->sched_policy, &sparam) == -1) {
            RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR, "sched_setscheduler(SCHED_%s, %d)",
              (cfsp->sched_policy == SCHED_FIFO) ? "FIFO" : "RR", sparam.sched_priority);
        }
    }
    if (cfsp->sched_nice != PRIO_UNSET) {
        if (setpriority(PRIO_PROCESS, 0, cfsp->sched_nice) == -1) {
            RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR, "can't set scheduling "
              "priority to %d", cfsp->sched_nice);
            goto startup_failed;
        }
    }

    if (cfsp->ropts.no_pid == 0 && strcmp(cfsp->pid_file, "/dev/null") != 0) {
        pid_fd = open(cfsp->pid_file, O_WRONLY | O_CREAT,
          S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        if (pid_fd < 0) {
            RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR, "can't open pidfile for writing");
        }
    } else {
        pid_fd = -1;
    }

    if (cfsp->runcreds->uname != NULL || cfsp->runcreds->gname != NULL) {
	if (drop_privileges(cfsp) != 0) {
	    RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR,
	      "can't switch to requested user/group");
	    goto startup_failed;
	}
    }
    set_rlimits(cfsp);

    cfsp->pproc_manager = pproc_manager_ctor(cfsp->rtpp_stats, 0);
    if (cfsp->pproc_manager == NULL) {
        RTPP_LOG(cfsp->glog, RTPP_LOG_ERR,
          "can't init packet prosessing subsystem");
        goto startup_failed;
    }
    CFG_ATTACH_OBJ(cfsp->pproc_manager);

    cfsp->rtpp_proc_cf = rtpp_proc_async_ctor(cfsp);
    if (cfsp->rtpp_proc_cf == NULL) {
        RTPP_LOG(cfsp->glog, RTPP_LOG_ERR,
          "can't init RTP processing subsystem");
        goto startup_failed;
    }
    CFG_ATTACH_OBJ(cfsp->rtpp_proc_cf);

    cfsp->proc_servers = rtpp_proc_servers_ctor(cfsp, cfsp->rtpp_proc_cf->netio);
    if (cfsp->proc_servers == NULL) {
        RTPP_LOG(cfsp->glog, RTPP_LOG_ERR,
          "can't init RTP playback subsystem");
        goto startup_failed;
    }
    CFG_ATTACH_OBJ(cfsp->proc_servers);

    cfsp->rtpp_timed_cf = rtpp_timed_ctor(0.01);
    if (cfsp->rtpp_timed_cf == NULL) {
        RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR,
          "can't init scheduling subsystem");
        goto startup_failed;
    }
    CFG_ATTACH_OBJ(cfsp->rtpp_timed_cf);
    CFG_ATTACH(GET_SMETHOD(cfsp->rtpp_timed_cf, shutdown), cfsp->rtpp_timed_cf);

    tp = CALL_SMETHOD(cfsp->rtpp_timed_cf, schedule_rc, 1.0,
      cfsp->rtpp_stats->rcnt, update_derived_stats, NULL,
      cfsp->rtpp_stats);
    if (tp == NULL) {
        RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR,
          "can't schedule notification to derive stats");
        goto startup_failed;
    }
    RTPP_OBJ_DECREF(tp);

    cfsp->rtpp_notify_cf = rtpp_notify_ctor(cfsp->glog);
    if (cfsp->rtpp_notify_cf == NULL) {
        RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR,
          "can't init timeout notification subsystem");
        goto startup_failed;
    }
    CFG_ATTACH_OBJ(cfsp->rtpp_notify_cf);

    cfsp->rtpp_proc_ttl_cf = rtpp_proc_ttl_ctor(cfsp);
    if (cfsp->rtpp_proc_ttl_cf == NULL) {
        RTPP_LOG(cfsp->glog, RTPP_LOG_ERR,
          "can't init TTL processing subsystem");
        goto startup_failed;
    }
    CFG_ATTACH(cfsp->rtpp_proc_ttl_cf->dtor, cfsp->rtpp_proc_ttl_cf);

#if ENABLE_MODULE_IF
    const char *failmod;
    CFG_ATTACH(cfsp->modules_cf->stopall, cfsp->modules_cf);
    if (CALL_METHOD(cfsp->modules_cf, startall, cfsp, &failmod) != 0) {
        RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR,
          "%s: dymanic module start has failed", failmod);
        goto startup_failed;
    }
#endif

    CFG_ATTACH(rtpp_cfg_purge_sessions, cfsp);
    cfsp->rtpp_cmd_cf = rtpp_command_async_ctor(cfsp);
    if (cfsp->rtpp_cmd_cf == NULL) {
        RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR,
          "can't init command processing subsystem");
        goto startup_failed;
    }
    CFG_ATTACH(cfsp->rtpp_cmd_cf->dtor, cfsp->rtpp_cmd_cf);

    if (cfsp->ropts.no_sigtrap == 0) {
        signal(SIGHUP, sighup);
        signal(SIGINT, fatsignal);
        signal(SIGKILL, fatsignal);
        signal(SIGTERM, fatsignal);
        signal(SIGXCPU, fatsignal);
        signal(SIGXFSZ, fatsignal);
        signal(SIGVTALRM, fatsignal);
        signal(SIGPROF, fatsignal);
        signal(SIGUSR1, fatsignal);
        signal(SIGUSR2, fatsignal);
        void (*bad_handler)(int) = badsignal;
        RTPP_DBGCODE(catchtrace) {
            bad_handler = rtpp_stacktrace;
        }
        signal(SIGQUIT, bad_handler);
        signal(SIGILL, bad_handler);
        signal(SIGTRAP, bad_handler);
        signal(SIGABRT, bad_handler);
#if defined(SIGEMT)
        signal(SIGEMT, bad_handler);
#endif
        signal(SIGFPE, bad_handler);
        signal(SIGBUS, bad_handler);
        signal(SIGSEGV, bad_handler);
        signal(SIGSYS, bad_handler);
    }

#if !defined(LIBRTPPROXY)
    elp = prdic_init(cfsp->target_pfreq / 10.0, 0.0);
    if (elp == NULL) {
        RTPP_LOG(cfsp->glog, RTPP_LOG_ERR, "prdic_init() failed");
        goto startup_failed;
    }
#endif

    if (pid_fd >= 0) {
        if (ftruncate(pid_fd, 0) != 0) {
            RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR, "can't truncate pidfile");
            goto startup_failed;
        }
        len = sprintf(buf, "%u\n", (unsigned int)getpid());
        if (write(pid_fd, buf, len) != len) {
            RTPP_ELOG(cfsp->glog, RTPP_LOG_ERR, "can't write pidfile");
            goto startup_failed;
        }
        close(pid_fd);
    }

#ifdef HAVE_SYSTEMD_DAEMON
    sd_notify(0, "READY=1");
#endif

    if (cfsp->ropts.no_daemon == 0) {
        if (rtpp_daemon_rel_parent(&drop) != 0) {
            RTPP_LOG(cfsp->glog, RTPP_LOG_ERR, "parent died prematurely #cry #die");
            goto startup_failed;
        }
    }

#if defined(LIBRTPPROXY)
    return (cfsp);
#endif

    for (;;) {
        if (cfsp->fastshutdown != 0) {
            break;
        }
        if (cfsp->slowshutdown != 0 &&
          CALL_SMETHOD(cfsp->sessions_wrt, get_length) == 0) {
            RTPP_LOG(cfsp->glog, RTPP_LOG_INFO,
              "deorbiting-burn sequence completed, exiting");
            break;
        }
        prdic_procrastinate(elp);
    }
    prdic_free(elp);

    rtpp_shutdown(cfsp);

#ifdef HAVE_SYSTEMD_DAEMON
    sd_notify(0, "STATUS=Exited");
#endif

    rtpp_exit(1, 0);

startup_failed:
    /* Worker threads may be live at this stage. Join them before exit
     * handlers free the configuration and logging state they reference. */
#if !defined(LIBRTPPROXY)
    if (elp != NULL)
        prdic_free(elp);
#endif
    rtpp_shutdown(cfsp);
    MAIN_EXIT(1);
}
