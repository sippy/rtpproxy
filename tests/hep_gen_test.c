/*
 * Behaviour tests for the HEP3 frame builder: hep_gen_fill() and
 * hep_gen_append(). Build with core_hep.c; no dependencies beyond libc.
 * Exits 0 on success, 1 if any check fails.
 *
 * The total frame length field is maintained by send_hep() after all
 * chunks are in, so these tests check the chunks themselves.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include "hep_api.h"
#include "core_hep.h"
#include "hepconnector.h"

static int failures;

#define CHECK(cond, ...) do { \
	if (!(cond)) { \
		printf("FAIL: %s:%d: ", __func__, __LINE__); \
		printf(__VA_ARGS__); \
		printf("\n"); \
		failures++; \
	} \
} while (0)

static void
die(const char *what)
{
	printf("FAIL: %s: %s\n", __func__, what);
	abort();
}

static rc_info_t
test_rcinfo(void)
{
	rc_info_t ri;

	memset(&ri, 0, sizeof(ri));
	ri.ip_family = 4;	/* AF_INET */
	ri.ip_proto = 17;	/* UDP */
	ri.proto_type = 0;
	ri.src_port = 5060;
	ri.dst_port = 5061;
	ri.time_sec = 1234567890;
	ri.time_usec = 123456;

	return (ri);
}

static struct hep_ctx
test_ctx(uint32_t capt_id)
{
	struct hep_ctx ctp;

	memset(&ctp, 0, sizeof(ctp));
	ctp.capt_id = capt_id;

	return (ctp);
}

/* The capture agent ID must be a big-endian 32-bit on-wire value:
 * a receiver (heplify-server, Homer) reads all four bytes, so a
 * 16-bit-only encoding scrambles IDs above 255. */
static void
test_capt_id_wire(uint32_t capt_id)
{
	struct hep_ctx ctp = test_ctx(capt_id);
	rc_info_t ri = test_rcinfo();
	struct hep_generic *hg;

	CHECK(hep_gen_fill(&ctp, &ri) == 0, "hep_gen_fill() failed");
	hg = ctp.hep_hdr;

	CHECK(hg->capt_id.chunk.vendor_id == htons(HEP_VID_GEN),
	  "capt_id vendor_id 0x%04x", ntohs(hg->capt_id.chunk.vendor_id));
	CHECK(hg->capt_id.chunk.type_id == htons(HEP_TID_CAID),
	  "capt_id type_id 0x%04x", ntohs(hg->capt_id.chunk.type_id));
	CHECK(hg->capt_id.chunk.length == htons(sizeof(hg->capt_id)),
	  "capt_id chunk length %u", ntohs(hg->capt_id.chunk.length));
	CHECK(ntohl(hg->capt_id.data) == capt_id,
	  "capt_id on the wire is %u, want %u",
	  ntohl(hg->capt_id.data), (unsigned)capt_id);

	hep_gen_dtor(&ctp);
}

/* Frame bookkeeping: the HEP3 magic, the chunk length fields and the
 * appended payload must all track the frame that is actually built. */
static void
test_frame_bookkeeping(void)
{
	struct hep_ctx ctp = test_ctx(42);
	rc_info_t ri = test_rcinfo();
	char payload[100];
	size_t i, base_len;

	CHECK(hep_gen_fill(&ctp, &ri) == 0, "hep_gen_fill() failed");
	base_len = ctp.hdr_len;
	CHECK(memcmp(ctp.hep_hdr->header.id, "HEP3", 4) == 0, "frame magic");

	for (i = 0; i < sizeof(payload); i++)
		payload[i] = (char)i;

	CHECK(hep_gen_append(&ctp, HEP_VID_GEN, HEP_TID_PL_RAW,
	    payload, sizeof(payload)) == 0, "append of %zu bytes failed",
	  sizeof(payload));
	{
		struct hep_generic *frame = ctp.hep_hdr;
		hep_chunk_t *chunk;

		CHECK(ctp.hdr_len == base_len + 6 + sizeof(payload),
		  "hdr_len %u after append", ctp.hdr_len);
		chunk = (hep_chunk_t *)((char *)frame + base_len);
		CHECK(ntohs(chunk->length) == 6 + sizeof(payload),
		  "appended chunk length %u", ntohs(chunk->length));
		CHECK(memcmp(chunk->data, payload, sizeof(payload)) == 0,
		  "payload bytes differ in frame");
	}

	hep_gen_dtor(&ctp);
}

/* The 16-bit chunk length field bounds the payload: the largest chunk
 * that fits must succeed and bring the frame to exactly the 16-bit
 * limit, and anything larger must be refused without modifying the
 * frame. */
static void
test_append_boundary(void)
{
	struct hep_ctx ctp = test_ctx(43);
	rc_info_t ri = test_rcinfo();
	char *big, *frame_copy;
	size_t max_dlen;

	CHECK(hep_gen_fill(&ctp, &ri) == 0, "hep_gen_fill() failed");
	max_dlen = UINT16_MAX - ctp.hdr_len - 6;
	big = malloc(max_dlen);
	if (big == NULL)
		die("malloc of the boundary payload failed");
	memset(big, 0x5a, max_dlen);

	CHECK(hep_gen_append(&ctp, HEP_VID_GEN, HEP_TID_PL_RAW,
	    big, max_dlen) == 0, "largest fitting chunk refused");
	{
		struct hep_generic *frame = ctp.hep_hdr;
		hep_chunk_t *chunk;

		CHECK(ctp.hdr_len == UINT16_MAX,
		  "hdr_len %u at the boundary", ctp.hdr_len);
		chunk = (hep_chunk_t *)((char *)frame
		    + ctp.hdr_len - 6 - max_dlen);
		CHECK(ntohs(chunk->length) == 6 + max_dlen,
		  "boundary chunk length %u", ntohs(chunk->length));
		CHECK(memcmp(chunk->data, big, max_dlen) == 0,
		  "boundary payload bytes differ in frame");

		frame_copy = malloc(ctp.hdr_len);
		if (frame_copy == NULL)
			die("malloc of the frame copy failed");
		memcpy(frame_copy, frame, ctp.hdr_len);
	}
	CHECK(hep_gen_append(&ctp, HEP_VID_GEN, HEP_TID_PL_RAW,
	    big, max_dlen + 1) == -1, "over-sized chunk accepted");
	{
		struct hep_generic *frame = ctp.hep_hdr;

		CHECK(ctp.hdr_len == UINT16_MAX,
		  "hdr_len %u changed by a refused append", ctp.hdr_len);
		CHECK(memcmp(frame, frame_copy, ctp.hdr_len) == 0,
		  "refused append modified the frame");
	}
	free(frame_copy);
	free(big);

	hep_gen_dtor(&ctp);
}

/* 65533 is the size that used to wrap the 16-bit chunk length to 3;
 * refused on a fresh frame without depending on any earlier step. */
static void
test_old_wrap_size(void)
{
	struct hep_ctx ctp = test_ctx(44);
	rc_info_t ri = test_rcinfo();
	char *big;
	size_t base_len;

	CHECK(hep_gen_fill(&ctp, &ri) == 0, "hep_gen_fill() failed");
	base_len = ctp.hdr_len;
	big = malloc(65533);
	if (big == NULL)
		die("malloc of the 65533-byte payload failed");
	memset(big, 0x5a, 65533);

	CHECK(hep_gen_append(&ctp, HEP_VID_GEN, HEP_TID_PL_RAW,
	    big, 65533) == -1, "65533-byte chunk accepted on a fresh frame");
	CHECK(ctp.hdr_len == base_len,
	  "hdr_len %u changed by a refused append", ctp.hdr_len);

	free(big);

	hep_gen_dtor(&ctp);
}

int
main(void)
{
	test_capt_id_wire(101);
	test_capt_id_wire(4001);
	test_capt_id_wire(70000);
	test_capt_id_wire(UINT32_MAX);
	test_frame_bookkeeping();
	test_append_boundary();
	test_old_wrap_size();

	if (failures) {
		printf("%d check(s) failed\n", failures);
		return (1);
	}
	printf("hep_gen_test: all checks passed\n");
	return (0);
}
