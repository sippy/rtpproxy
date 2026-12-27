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
 * $Id$
 *
 */

#include <sys/types.h>
#include <sys/param.h>
#if defined(__FreeBSD__)
#include <sys/rtprio.h>
#else
#include <sys/resource.h>
#endif
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <assert.h>
#include <getopt.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sndfile.h>

#include "config.h"

#if HAVE_ERR_H
# include <err.h>
#endif

#include "rtpp_types.h"
#include "format_au.h"
#include "g711.h"
#include "rtp_info.h"
#include "decoder.h"
#include "session.h"
#include "rtpp_record_adhoc.h"
#include "rtpp_record_private.h"
#include "rtpp_ssrc.h"
#include "rtp_analyze.h"
#include "rtpp_loader.h"
#include "rtp.h"
#include "rtpa_stats.h"
#include "eaud_oformats.h"
#if ENABLE_SRTP || ENABLE_SRTP2
# include "eaud_crypto.h"
#endif
#include "eaud_substreams.h"

/*#define EAUD_DUMPRAW "/tmp/eaud.raw"*/

#if ENABLE_SRTP || ENABLE_SRTP2
#define LOPT_ALICE_CRYPTO 256
#define LOPT_BOB_CRYPTO   257
#endif

const static struct option longopts[] = {
#if ENABLE_SRTP || ENABLE_SRTP2
    { "alice-crypto", required_argument, NULL, LOPT_ALICE_CRYPTO },
    { "bob-crypto",   required_argument, NULL, LOPT_BOB_CRYPTO },
#endif
    { NULL,           0,                 NULL, 0 }
};

#ifdef RTPP_CHECK_LEAKS
#include "libexecinfo/stacktraverse.h"
#include "libexecinfo/execinfo.h"
#include "rtpp_memdeb_internal.h"

RTPP_MEMDEB_APP_STATIC;
#endif

const static char *usage_msg[9] = {
  "%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
  "usage: extractaudio [-idsne] [-F file_fmt] [-D data_fmt] [-r rate]",
  "                    [-b kbps | -C level] rdir outfile [link1] ... [linkN]",
  "       extractaudio [-idsne] [-F file_fmt] [-D data_fmt] [-r rate]",
  "                    [-b kbps | -C level] [-A answer_cap] [-B originate_cap]",
  "                    [--alice-crypto CSPEC] [--bob-crypto CSPEC]",
  "                    outfile [link1] ... [linkN]",
  "       extractaudio -S [-A answer_cap] [-B originate_cap]",
  "       extractaudio -S rdir"
};

static void
usage(void)
{

    fprintf(stderr, usage_msg[0], usage_msg[1], usage_msg[2], usage_msg[3],
      usage_msg[4], usage_msg[5], usage_msg[6], usage_msg[7], usage_msg[8]);
    exit(1);
}

/* Lookup session given ssrc */
struct session *
session_lookup(struct channels *channels, uint32_t ssrc, struct channel **cpp)
{
    struct cnode *cnp;

    MYQ_FOREACH(cnp, channels) {
        if (MYQ_FIRST(&(cnp->cp->session))->rpkt->ssrc == ssrc) {
            *cpp = cnp->cp;
            return &(cnp->cp->session);
        }
    }
    return NULL;
}

/* Insert channel keeping them ordered by time of first packet arrival */
int
channel_insert(struct channels *channels, struct channel *channel)
{
    struct cnode *cnp, *nnp;

    nnp = malloc(sizeof(*nnp));
    if (nnp == NULL)
        return (-1);
    memset(nnp, 0, sizeof(*nnp));
    nnp->cp = channel;

    MYQ_FOREACH_REVERSE(cnp, channels)
        if (MYQ_FIRST(&(cnp->cp->session))->pkt->time <
          MYQ_FIRST(&(channel->session))->pkt->time) {
            MYQ_INSERT_AFTER(channels, cnp, nnp);
            return 0;
        }
    MYQ_INSERT_HEAD(channels, nnp);
    return 0;
}

static void
channel_remove(struct channels *channels, struct cnode *cnp, int dealloc)
{
    if (dealloc != 0) {
        struct session *sp = &(cnp->cp->session);
        while (!MYQ_EMPTY(sp)) {
            struct packet *pkt = MYQ_FIRST(sp);
            MYQ_REMOVE(sp, pkt);
            free(pkt);
        }
        free(cnp->cp->decoder);
        free(cnp->cp);
    }

    MYQ_REMOVE(channels, cnp);
    free(cnp);
}

static int
load_session(const char *path, struct channels *channels, enum origin origin,
  struct eaud_crypto *crypto)
{
    int pcount, jc;
    struct rtpp_session_stat stat;
    struct rtpa_stats_jitter jstat;
    struct rtpp_loader *loader;

    loader = rtpp_load(path);
    if (loader == NULL)
        return -1;

    if (rtpp_stats_init(&stat) < 0)
        goto e0;
    pcount = loader->load(loader, channels, &stat, origin, crypto);

    update_rtpp_totals(&stat, &stat);
    jc = get_jitter_stats(stat.jdata, &jstat, NULL);
    printf("pcount=%u, min_seq=%u, max_seq=%u, seq_offset=%u, ssrc=0x%.8X, duplicates=%u\n",
      (unsigned int)stat.last.pcount, (unsigned int)stat.last.min_seq, (unsigned int)stat.last.max_seq,
      (unsigned int)stat.last.seq_offset, (unsigned int)stat.last.ssrc.val, (unsigned int)stat.last.duplicates);
    printf("ssrc_changes=%u, psent=%u, precvd=%u, plost=%d\n", stat.ssrc_changes, stat.psent, stat.precvd,
      stat.psent - stat.precvd);
    if (jc > 0) {
        printf("last_jitter=%f,average_jitter=%f,max_jitter=%f\n",
          jstat.jlast, jstat.javg, jstat.jmax);
    }

    loader->destroy(loader);
    rtpp_stats_destroy(&stat);

    return pcount;
e0:
    loader->destroy(loader);
    return -1;
}

static int
scan_session(const char *path)
{
    int pcount;
    struct rtpp_loader *loader;

    loader = rtpp_load(path);
    if (loader == NULL)
        goto e0;

    pcount = loader->scan(loader, NULL);
    loader->destroy(loader);

    return pcount;
e0:
    return -1;
}

/* Parse a floating point option value, rejecting empty strings and NaN */
static int
parse_double(const char *s, double *vp)
{
    char *ep;
    double v;

    v = strtod(s, &ep);
    if (ep == s || *ep != '\0' || isnan(v))
        return (-1);
    *vp = v;
    return (0);
}

/* Data formats that only exist as 8 KHz (narrowband) codecs */
static bool
data_fmt_nbonly(uint32_t fmt)
{

    switch (fmt & SF_FORMAT_SUBMASK) {
    case SF_FORMAT_GSM610:
    case SF_FORMAT_G721_32:
    case SF_FORMAT_G723_24:
    case SF_FORMAT_G723_40:
        return (true);

    default:
        return (false);
    }
}

int
main(int argc, char **argv)
{
    int ch, seen_a, seen_b;
    int oblen, delete, stereo, idprio, nch, neof;
    int32_t bsample, asample, csample;
    uint64_t nasamples, nbsamples, nwsamples;
    struct channels channels, act_subset, *ap;
    struct cnode *cnp;
#if defined(__FreeBSD__)
    struct rtprio rt;
#endif
    int16_t obuf[1024];
    char aname_s[MAXPATHLEN], bname_s[MAXPATHLEN];
    const char *aname, *bname;
    double basetime;
    SF_INFO sfinfo;
    SNDFILE *sffile;
    int dflags, nloaded;
    const struct supported_fmt *sf_of;
    uint32_t use_file_fmt, use_data_fmt;
    uint32_t dflt_file_fmt, dflt_data_fmt;
    int option_index;
    struct eaud_crypto *alice_crypto, *bob_crypto;
    int64_t isample, sync_sample;
    int orate;
    double kbps, clevel;
    char *ep;

#ifdef RTPP_CHECK_LEAKS
    RTPP_MEMDEB_APP_INIT();
#endif

    MYQ_INIT(&channels);
    MYQ_INIT(&act_subset);
    memset(&sfinfo, 0, sizeof(sfinfo));
    orate = 8000;
    kbps = clevel = -1;
    sfinfo.channels = 1;
    use_file_fmt = use_data_fmt = 0;
    dflt_file_fmt = SF_FORMAT_WAV;
    dflt_data_fmt = SF_FORMAT_GSM610;

    delete = stereo = idprio = 0;
    dflags = D_FLAG_NONE;
    aname = bname = NULL;
    alice_crypto = bob_crypto = NULL;
    isample = -1;
    sync_sample = 0;
    int scanonly = 0;
    int ecode = 0;

    while ((ch = getopt_long(argc, argv, "dsSineF:D:A:B:U:r:b:C:", longopts,
      &option_index)) != -1)
        switch (ch) {
        case 'd':
            delete = 1;
            break;

        case 's':
            stereo = 1;
            sfinfo.channels = 2;
            /* GSM+WAV doesn't work with more than 1 channels */
            dflt_data_fmt = SF_FORMAT_MS_ADPCM;
            break;

        case 'i':
            idprio = 1;
            break;

        case 'n':
            dflags |= D_FLAG_NOSYNC;
            break;

        case 'F':
            sf_of = pick_format(optarg, eaud_file_fmts);
            if (sf_of == NULL) {
                warnx("unknown output file format: \"%s\"", optarg);
                dump_formats_descr("Supported file formats:\n", eaud_file_fmts);
                ecode = 1;
                goto done;
            }
            use_file_fmt = sf_of->id;
            break;

        case 'D':
            sf_of = pick_format(optarg, eaud_data_fmts);
            if (sf_of == NULL) {
                warnx("unknown output data format: \"%s\"", optarg);
                dump_formats_descr("Supported data formats:\n", eaud_data_fmts);
                ecode = 1;
                goto done;
            }
            use_data_fmt = sf_of->id;
            break;

        case 'A':
            aname = optarg;
            break;

        case 'B':
            bname = optarg;
            break;

#if ENABLE_SRTP || ENABLE_SRTP2
        case LOPT_ALICE_CRYPTO:
            alice_crypto = eaud_crypto_getopt_parse(optarg);
            if (alice_crypto == NULL) {
                ecode = 1;
                goto done;
            }
            break;

        case LOPT_BOB_CRYPTO:
            bob_crypto = eaud_crypto_getopt_parse(optarg);
            if (bob_crypto == NULL) {
                ecode = 1;
                goto done;
            }
            break;
#endif

        case 'S':
            scanonly = 1;
            break;

        case 'r':
            orate = strtol(optarg, &ep, 10);
            if (*ep != '\0' || (orate != 8000 && orate != 16000)) {
                warnx("%s: output rate must be 8000 or 16000", optarg);
                ecode = 1;
                goto done;
            }
            break;

        case 'b':
            if (parse_double(optarg, &kbps) != 0 || kbps <= 0) {
                warnx("%s: invalid bitrate", optarg);
                ecode = 1;
                goto done;
            }
            break;

        case 'C':
            if (parse_double(optarg, &clevel) != 0 || clevel < 0 ||
              clevel > 1) {
                warnx("%s: compression level must be 0.0 to 1.0", optarg);
                ecode = 1;
                goto done;
            }
            break;

        case 'e':
            dflags |= D_FLAG_ERRFAIL;
            break;

        case '?':
        default:
            usage();
        }
    argc -= optind;
    argv += optind;

    if (aname == NULL && bname == NULL) {
        if ((argc < 2 && !scanonly) || (scanonly && argc != 1))
            usage();
    } else if ((argc == 0 && !scanonly) || (scanonly && argc != 0)) {
        usage();
    }

    if (use_file_fmt == 0) {
        use_file_fmt = dflt_file_fmt;
    }
    if (use_data_fmt == 0) {
        use_data_fmt = dflt_data_fmt;
        /* GSM 06.10 is narrowband only, use the stereo default instead */
        if (orate != 8000 && data_fmt_nbonly(use_data_fmt))
            use_data_fmt = SF_FORMAT_MS_ADPCM;
    }
    if (orate != 8000 && data_fmt_nbonly(use_data_fmt)) {
        warnx("-r %d: the data format only supports 8000", orate);
        ecode = 1;
        goto done;
    }
    if (kbps >= 0 && clevel >= 0) {
        warnx("-b and -C are mutually exclusive");
        ecode = 1;
        goto done;
    }
    if (kbps >= 0 && (use_data_fmt & SF_FORMAT_SUBMASK) != SF_FORMAT_OPUS) {
        warnx("-b requires -D opus");
        ecode = 1;
        goto done;
    }
    /* libsndfile supports 6 to 256 kbps per channel for Opus */
    if (kbps >= 0 && (kbps / sfinfo.channels < 6 ||
      kbps / sfinfo.channels > 256)) {
        warnx("%g: bitrate must be %d to %d kbps for %d channel(s)", kbps,
          6 * sfinfo.channels, 256 * sfinfo.channels, sfinfo.channels);
        ecode = 1;
        goto done;
    }

    if (idprio != 0) {
#if defined(__FreeBSD__)
        rt.type = RTP_PRIO_IDLE;
        rt.prio = RTP_PRIO_MAX;
        rtprio(RTP_SET, 0, &rt);
#else
        setpriority(PRIO_PROCESS, 0, 20);
#endif
    }

    if (aname == NULL && bname == NULL) {
        if (snprintf(aname_s, sizeof(aname_s), "%s.a.rtp", argv[0]) >=
          (int)sizeof(aname_s) ||
          snprintf(bname_s, sizeof(bname_s), "%s.o.rtp", argv[0]) >=
          (int)sizeof(bname_s)) {
            warnx("recording name is too long");
            ecode = 1;
            goto done;
        }
        aname = aname_s;
        bname = bname_s;
        argv += 1;
        argc -= 1;
    }

    if (scanonly) {
        if (aname != NULL) {
            printf("%s: %d\n", aname, scan_session(aname));
        }
        if (bname != NULL) {
            printf("%s: %d\n", bname, scan_session(bname));
        }
        goto done;
    }

    nloaded = 0;
    if (aname != NULL) {
        if (load_session(aname, &channels, A_CH, alice_crypto) >= 0) {
            nloaded += 1;
        } else if (dflags & D_FLAG_ERRFAIL) {
            errx(1, "cannot load %s", aname);
        }
    }
    if (bname != NULL) {
        if (load_session(bname, &channels, B_CH, bob_crypto) >= 0) {
            nloaded += 1;
        } else if (dflags & D_FLAG_ERRFAIL) {
            errx(1, "cannot load %s", bname);
        }
    }
    if (nloaded == 0) {
       errx(1, "cannot load neither %s nor %s", aname, bname);
    }

    if (MYQ_EMPTY(&channels))
        goto theend;

    MYQ_FOREACH(cnp, &channels) {
        cnp->cp->btime = MYQ_FIRST(&(cnp->cp->session))->pkt->time;
        cnp->cp->etime = MYQ_LAST(&(cnp->cp->session))->pkt->time;
    }

    nch = 0;
    basetime = MYQ_FIRST(&channels)->cp->btime;
#if 0
    fprintf(stderr, "%f %f\n", MYQ_FIRST(&(MYQ_FIRST(&channels)->session))->pkt->time, MYQ_FIRST(&channels)->btime);
#endif
    MYQ_FOREACH(cnp, &channels) {
        if (basetime > cnp->cp->btime)
            basetime = cnp->cp->btime;
    }
    MYQ_FOREACH(cnp, &channels) {
        cnp->cp->skip = (cnp->cp->btime - basetime) * orate;
        cnp->cp->decoder = decoder_new(&(cnp->cp->session), dflags, orate);
        if (cnp->cp->decoder == NULL)
            err(1, "decoder_new() failed");
        nch++;
    }

    oblen = 0;

    sfinfo.format = use_file_fmt | use_data_fmt;
    sfinfo.samplerate = orate;
    if (kbps >= 0) {
        /*
         * libsndfile maps the compression level q to an Opus bitrate of
         * ((1 - q) * 250000 + 6000) bits per second per channel.
         */
        clevel = 1.0 - (kbps * 1000.0 / sfinfo.channels - 6000.0) / 250000.0;
    }

    sffile = sf_open(argv[0], SFM_WRITE, &sfinfo);
    if (sffile == NULL)
        errx(2, "%s: can't open output file", argv[0]);
    /* Must be set after sf_open() and before the first write */
    if (clevel >= 0 && sf_command(sffile, SFC_SET_COMPRESSION_LEVEL, &clevel,
      sizeof(clevel)) != SF_TRUE) {
        warnx("%s: compression level not supported by the output format",
          argv[0]);
        sf_close(sffile);
        unlink(argv[0]);
        ecode = 1;
        goto done;
    }
#if defined(EAUD_DUMPRAW)
    FILE *raw_file = fopen(EAUD_DUMPRAW, "w");
#endif

    struct cnode *cnp_next;
    nasamples = nbsamples = nwsamples = 0;
    ap = (dflags & D_FLAG_NOSYNC) != 0 ? &channels : &act_subset;
    do {
        neof = 0;
        asample = bsample = 0;
        seen_a = seen_b = 0;
        isample += 1;
        if ((dflags & D_FLAG_NOSYNC) == 0 && sync_sample == isample) {
            if (eaud_ss_syncactive(&channels, &act_subset, isample, &sync_sample) < 0)
                errx(1, "eaud_ss_syncactive() failed");
        }
        MYQ_FOREACH(cnp, ap) {
restart:
            if ((dflags & D_FLAG_NOSYNC) == 0) {
                if (cnp->cp->skip > isample) {
                    continue;
                }
            } else {
                if (cnp->cp->origin == A_CH && seen_a != 0)
                    continue;
                if (cnp->cp->origin == B_CH && seen_b != 0)
                    continue;
            }
            do {
                csample = decoder_get(cnp->cp->decoder);
            } while (csample == DECODER_SKIP);
            if (csample == DECODER_EOF) {
                struct cnode *tnp;

                tnp = eaud_ss_find(&channels, cnp->cp);
                assert(tnp != NULL);
                channel_remove(&channels, tnp, 1);
                cnp_next = MYQ_NEXT(cnp);
                if (ap != &channels) {
                    channel_remove(ap, cnp, 0);
                }
                nch -= 1;
                if (cnp_next == NULL)
                    goto out;
                cnp = cnp_next;
                goto restart;
            }
            if (csample == DECODER_ERROR) {
                neof++;
                continue;
            }
            if (cnp->cp->origin == A_CH) {
                asample += csample;
                nasamples++;
                if (seen_a != 0) {
                    asample /= 2;
                } else {
                    seen_a = 1;
                }
            } else {
                bsample += csample;
                nbsamples++;
                if (seen_b != 0) {
                    bsample /= 2;
                } else {
                    seen_b = 1;
                }
            }
        }
out:
        if (neof < nch) {
            if (stereo == 0) {
                obuf[oblen] = (asample + bsample) / 2;
                oblen += 1;
            } else {
                obuf[oblen] = asample;
                oblen += 1;
                obuf[oblen] = bsample;
                oblen += 1;
            }
        }
        if (neof == nch || oblen == sizeof(obuf) / sizeof(obuf[0])) {
#if defined(EAUD_DUMPRAW)
            fwrite(obuf, sizeof(int16_t), oblen, raw_file);
#endif
            sf_write_short(sffile, obuf, oblen);
            nwsamples += oblen / sfinfo.channels;
            oblen = 0;
        }
    } while (neof < nch);
    fprintf(stderr, "samples decoded: O: %" PRIu64 ", A: %" PRIu64
      ", written: %" PRIu64 "\n", nbsamples, nasamples, nwsamples);

#if defined(EAUD_DUMPRAW)
    fclose(raw_file);
#endif
    sf_close(sffile);

    while (argc > 1) {
        if (link(argv[0], argv[argc - 1]) != 0) {
            warn("%s: can't link to %s", argv[0], argv[argc - 1]);
            ecode = 1;
        }
        argc--;
    }

theend:
    if (delete != 0) {
        if (aname != NULL) {
            unlink(aname);
        }
        if (bname != NULL) {
            unlink(bname);
        }
    }

done:
    if (alice_crypto != NULL)
        free(alice_crypto);
    if (bob_crypto != NULL)
        free(bob_crypto);

#ifdef RTPP_CHECK_LEAKS
    if (MEMDEB_SYM != NULL && ecode == 0) {
        ecode = rtpp_memdeb_dumpstats(MEMDEB_SYM, 0) == 0 ? 0 : 1;
    }
#endif

    return ecode;
}
