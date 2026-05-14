/*
 * libdivecomputer
 *
 * Copyright (C) 2026 Subsurface contributors
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 * MA 02110-1301 USA
 */

// AI-generated (Claude)
// Protocol reference: nautic-implementation-docs/BLE_SBEM_PORTING_GUIDE.md
//                     nautic-implementation-docs/SBEM_DECODING_DEEP_DIVE.md

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "array.h"
#include "context-private.h"
#include "parser-private.h"
#include "suunto_nautic.h"

/*
 * Input data layout (produced by suunto_nautic.c nautic_fetch_dive):
 *   [0:4]  start_time     uint32 LE  -- Unix epoch; dive id in URL
 *   [4:8]  end_time       uint32 LE  -- Unix epoch
 *   [8:12] summary_len    uint32 LE
 *   [12 .. 12+summary_len]          -- summary SBEM bytes
 *   [12+summary_len .. +4]          -- data_len uint32 LE
 *   [... data_len bytes]            -- data SBEM bytes
 *
 * SBEM chunk framing (compact/extended encoding):
 *   chunk id:
 *     if first byte < 0xFF => id = that byte
 *     if first byte == 0xFF => id = next uint16 LE
 *   chunk length:
 *     if first byte < 0xFF => len = that byte
 *     if first byte == 0xFF => len = next uint32 LE
 *   then len bytes of payload
 *
 * Chunk kinds:
 *   id == 0: descriptor chunk
 *   id != 0: data chunk
 *
 * Summary SBEM contains chunks 32 and 33 (DiveHeader / DiveFooter).
 * At present we do not know the exact field offsets in those chunks
 * for Nautic firmware (reverse engineering in progress), so we extract
 * datetime from the logbook start_time stored in the data header, and
 * duration from (end_time - start_time).  Max depth is returned as
 * DC_STATUS_UNSUPPORTED until the SBEM field map is confirmed.
 */

#define SBEM_MAGIC "SBEM"
#define SBEM_MAGIC_LEN 4
#define SBEM_HEADER_LEN 8 /* "SBEM" + 4 bytes of version/flags */

/* Packed-data header offsets */
#define NAUTIC_HDR_START_TIME 0
#define NAUTIC_HDR_END_TIME 4
#define NAUTIC_HDR_SUMMARY_LEN 8
#define NAUTIC_HDR_SIZE 12 /* first byte of summary SBEM */

typedef struct suunto_nautic_parser_t {
	dc_parser_t base;

	/* Cached fields (populated lazily in get_field / datetime) */
	int cached;
	dc_datetime_t datetime;
	unsigned int divetime; /* seconds */

	/* Pointers into base.data (no allocation) */
	const unsigned char *summary;
	size_t summary_len;
	const unsigned char *samples;
	size_t samples_len;
} suunto_nautic_parser_t;

static dc_status_t suunto_nautic_parser_get_datetime(dc_parser_t *abstract, dc_datetime_t *datetime);
static dc_status_t suunto_nautic_parser_get_field(dc_parser_t *abstract, dc_field_type_t type, unsigned int flags, void *value);
static dc_status_t suunto_nautic_parser_samples_foreach(dc_parser_t *abstract, dc_sample_callback_t callback, void *userdata);
static dc_status_t suunto_nautic_parser_destroy(dc_parser_t *abstract);

static const dc_parser_vtable_t suunto_nautic_parser_vtable = {
	sizeof(suunto_nautic_parser_t),
	DC_FAMILY_SUUNTO_NAUTIC,
	NULL,				      /* set_clock */
	NULL,				      /* set_atmospheric */
	NULL,				      /* set_density */
	suunto_nautic_parser_get_datetime,    /* datetime */
	suunto_nautic_parser_get_field,	      /* fields */
	suunto_nautic_parser_samples_foreach, /* samples_foreach */
	suunto_nautic_parser_destroy,	      /* destroy */
};

/* -----------------------------------------------------------------------
 * SBEM chunk walker: callback invoked for each data chunk found.
 * Returns 0 to stop walking, non-zero to continue.
 * ----------------------------------------------------------------------- */
typedef int (*sbem_chunk_cb_t)(unsigned int id,
			       const unsigned char *payload, size_t len,
			       void *userdata);

/*
 * Walk SBEM chunks in buf[0..buf_len).
 * Scans for the "SBEM" magic first; if not found, returns immediately.
 */
static void
sbem_walk_chunks(const unsigned char *buf, size_t buf_len,
		 sbem_chunk_cb_t cb, void *userdata)
{
	if (buf == NULL || buf_len < SBEM_HEADER_LEN)
		return;

	/* Find SBEM magic */
	size_t offset = 0;
	int found = 0;
	for (size_t i = 0; i + SBEM_MAGIC_LEN <= buf_len; i++) {
		if (memcmp(buf + i, SBEM_MAGIC, SBEM_MAGIC_LEN) == 0) {
			offset = i + SBEM_HEADER_LEN; /* skip 8-byte SBEM header */
			found = 1;
			break;
		}
	}

	if (!found)
		return;

	while (offset < buf_len) {
		/* Read chunk id (compact/extended) */
		unsigned int id;
		if (buf[offset] != 0xFF) {
			id = buf[offset];
			offset += 1;
		} else {
			if (offset + 3 > buf_len)
				break;
			id = array_uint16_le(buf + offset + 1);
			offset += 3;
		}

		/* Read chunk length (compact/extended) */
		if (offset >= buf_len)
			break;
		unsigned int len;
		if (buf[offset] != 0xFF) {
			len = buf[offset];
			offset += 1;
		} else {
			if (offset + 5 > buf_len)
				break;
			len = array_uint32_le(buf + offset + 1);
			offset += 5;
		}

		if (offset + len > buf_len)
			break;

		/* Invoke callback for data chunks (id != 0) */
		if (id != 0) {
			if (!cb(id, buf + offset, len, userdata))
				return;
		}

		offset += len;
	}
}

/* -----------------------------------------------------------------------
 * Lazy cache population
 * ----------------------------------------------------------------------- */

static dc_status_t
nautic_parser_populate_cache(suunto_nautic_parser_t *parser)
{
	if (parser->cached)
		return DC_STATUS_SUCCESS;

	const unsigned char *data = parser->base.data;
	unsigned int size = parser->base.size;

	if (size < NAUTIC_HDR_SIZE) {
		ERROR(parser->base.context, "Nautic: data too short (%u bytes).", size);
		return DC_STATUS_DATAFORMAT;
	}

	/* Extract start_time / end_time from header */
	unsigned int start_time = array_uint32_le(data + NAUTIC_HDR_START_TIME);
	unsigned int end_time = array_uint32_le(data + NAUTIC_HDR_END_TIME);

	/* Convert Unix epoch start_time to dc_datetime_t */
	time_t t = (time_t)start_time;
#ifdef _WIN32
	struct tm *tm_utc = gmtime(&t);
#else
	struct tm tm_buf;
	struct tm *tm_utc = gmtime_r(&t, &tm_buf);
#endif
	if (tm_utc == NULL) {
		ERROR(parser->base.context, "Nautic: failed to convert timestamp %u.", start_time);
		return DC_STATUS_DATAFORMAT;
	}

	parser->datetime.year = tm_utc->tm_year + 1900;
	parser->datetime.month = tm_utc->tm_mon + 1;
	parser->datetime.day = tm_utc->tm_mday;
	parser->datetime.hour = tm_utc->tm_hour;
	parser->datetime.minute = tm_utc->tm_min;
	parser->datetime.second = tm_utc->tm_sec;
	parser->datetime.timezone = DC_TIMEZONE_NONE;

	/* Dive time from end_time - start_time */
	if (end_time > start_time)
		parser->divetime = end_time - start_time;
	else
		parser->divetime = 0;

	/* Locate summary and data SBEM pointers */
	unsigned int summary_len = array_uint32_le(data + NAUTIC_HDR_SUMMARY_LEN);
	size_t summary_start = NAUTIC_HDR_SIZE;

	if (summary_start + summary_len + 4 > size) {
		/* Truncated data - use what we have */
		summary_len = (size > summary_start) ? (unsigned int)(size - summary_start) : 0;
	}

	parser->summary = data + summary_start;
	parser->summary_len = summary_len;

	if (summary_start + summary_len + 4 <= size) {
		size_t data_len_offset = summary_start + summary_len;
		unsigned int data_len = array_uint32_le(data + data_len_offset);
		size_t data_start = data_len_offset + 4;

		if (data_start + data_len <= size) {
			parser->samples = data + data_start;
			parser->samples_len = data_len;
		}
	}

	parser->cached = 1;
	return DC_STATUS_SUCCESS;
}

/* -----------------------------------------------------------------------
 * Parser vtable implementation
 * ----------------------------------------------------------------------- */

static dc_status_t
suunto_nautic_parser_destroy(dc_parser_t *abstract)
{
	/* No additional allocations beyond base class */
	(void)abstract;
	return DC_STATUS_SUCCESS;
}

static dc_status_t
suunto_nautic_parser_get_datetime(dc_parser_t *abstract, dc_datetime_t *datetime)
{
	suunto_nautic_parser_t *parser = (suunto_nautic_parser_t *)abstract;

	dc_status_t rc = nautic_parser_populate_cache(parser);
	if (rc != DC_STATUS_SUCCESS)
		return rc;

	if (datetime)
		*datetime = parser->datetime;

	return DC_STATUS_SUCCESS;
}

static dc_status_t
suunto_nautic_parser_get_field(dc_parser_t *abstract, dc_field_type_t type, unsigned int flags, void *value)
{
	suunto_nautic_parser_t *parser = (suunto_nautic_parser_t *)abstract;

	dc_status_t rc = nautic_parser_populate_cache(parser);
	if (rc != DC_STATUS_SUCCESS)
		return rc;

	(void)flags;

	switch (type) {
	case DC_FIELD_DIVETIME:
		if (value)
			*(unsigned int *)value = parser->divetime;
		return DC_STATUS_SUCCESS;

	default:
		return DC_STATUS_UNSUPPORTED;
	}
}

/*
 * Sample parsing.
 *
 * The samples SBEM contains heatshrink-compressed chunk payloads.
 * Full semantic decoding of the compressed samples is not yet implemented
 * (the field map from chunk data to depth/temperature/pressure is still
 * being reverse-engineered).
 *
 * We currently emit no samples and return DC_STATUS_SUCCESS so that Subsurface
 * still records the dive with correct header fields (date, duration).
 * Sample support will be added once the heatshrink decompression and field
 * offset mapping are confirmed.
 */
static dc_status_t
suunto_nautic_parser_samples_foreach(dc_parser_t *abstract, dc_sample_callback_t callback, void *userdata)
{
	(void)abstract;
	(void)callback;
	(void)userdata;

	/* TODO: decompress heatshrink chunks and emit depth/temp/pressure samples */
	return DC_STATUS_SUCCESS;
}

/* -----------------------------------------------------------------------
 * Public create function
 * ----------------------------------------------------------------------- */

dc_status_t
suunto_nautic_parser_create(dc_parser_t **out, dc_context_t *context,
			    const unsigned char data[], size_t size, unsigned int model)
{
	(void)model;

	if (out == NULL)
		return DC_STATUS_INVALIDARGS;

	suunto_nautic_parser_t *parser =
		(suunto_nautic_parser_t *)dc_parser_allocate(context, &suunto_nautic_parser_vtable, data, size);
	if (parser == NULL) {
		ERROR(context, "Failed to allocate Nautic parser.");
		return DC_STATUS_NOMEMORY;
	}

	parser->cached = 0;
	parser->summary = NULL;
	parser->summary_len = 0;
	parser->samples = NULL;
	parser->samples_len = 0;
	memset(&parser->datetime, 0, sizeof(parser->datetime));
	parser->divetime = 0;

	*out = (dc_parser_t *)parser;
	return DC_STATUS_SUCCESS;
}
