#pragma once

struct RTPPInitializeParams {
    const char *ttl;
    const char *setup_ttl;
    const char *socket;
    const char *debug_level;
    const char *notify_socket;
    const char *rec_spool_dir;
    const char *rec_final_dir;
    const char *modules[];
};

struct rtpp_conf {
    struct rtpp_cfg *cfsp;
    int tfd;
};

struct rtp_packet;
struct rfz_chunk;

int RTPPInitialize(void);
void SeedRNGs(void);

/*
 * Fill the allocation function set of a statically linked module whose
 * code dispatches allocations through the module fset (built with
 * -Dmalloc=mod_malloc & co.) but is never loaded through the core's
 * module lifecycle, so the core never filled it in.
 */
void rfz_init_static_module_fset(const char *modname);

/*
 * Build an rtp_packet from an rfz_get_chunk() chunk of [16-byte
 * sockaddr_in][packet bytes], as consumed by the session fuzzers. The
 * source address is force-reset to AF_INET (the harness does not
 * trust the fuzzed family field). Returns NULL when the chunk does not
 * hold a complete address plus a packet within MAX_RPKT_LEN.
 */
struct rtp_packet *rfz_rpkt_from_chunk(const struct rfz_chunk *chunk);

extern struct rtpp_conf gconf;
extern struct RTPPInitializeParams RTPPInitializeParams;
