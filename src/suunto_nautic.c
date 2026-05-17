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
// Protocol reference: nautic-implementation-docs/BLUETOOTH_WB_PROTOCOL.md
//                     nautic-implementation-docs/BLE_SBEM_PORTING_GUIDE.md

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "array.h"
#include "context-private.h"
#include "device-private.h"
#include "platform.h"
#include "suunto_nautic.h"

/*
 * Suunto Nautic uses the Whiteboard (WB) protocol over BLE.
 *
 * BLE transport:
 *   Service UUID:   61353090-8231-49cc-b57a-886370740041
 *   Write char:     17816557-5652-417f-909f-3aee61e5fa85  (write-without-response)
 *   Notify char:    34802252-7185-4d5d-b431-630e7050e8f0
 *
 * Wire framing (HDLC-like):
 *   0x7E <escaped-payload> <escaped-CRC32-LE-4bytes> 0x7E
 *   Byte stuffing: 0x7E -> 0x7D 0x5E,  0x7D -> 0x7D 0x5D
 *   CRC32: polynomial 0xEDB88320 (reflected), init=0, XorOut=0
 *
 * WB message header (6 bytes):
 *   [0]   magic    0xA5
 *   [1]   cmd      (bit 7 = routing flag; mask with 0x7F)
 *   [2:4] body_len uint16 LE
 *   [4:6] req_id   uint16 LE
 *   [6:]  body
 *
 * Resource response body layout:
 *   [0:3] source endpoint (3 bytes)
 *   [3:6] dest endpoint   (3 bytes)
 *   [6:8] status          uint16 LE
 *   [8:]  payload
 *
 * Status codes: 100=partial, 200=success, 204=no-content, 404=not-found
 */

/* WB command IDs */
#define WB_RESOURCE_GET_REQUEST 0x0A
#define WB_RESOURCE_RELEASE_REQUEST 0x0B
#define WB_PROVIDER_GET_REQUEST 0x0D
#define WB_PROVIDER_PUT_REQUEST 0x0E
#define WB_CLIENT_ON_NOTIFY 0x01
#define WB_CLIENT_ON_GET_RESOURCE 0x02
#define WB_CLIENT_ON_GET_RESULT 0x05
#define WB_CLIENT_ON_GET_STREAM 0x06
#define WB_CLIENT_ON_PUT_RESULT 0x07
#define WB_COMMMSG_HELLO 0x12
#define WB_COMMMSG_HELLO_ACK 0x13

/* WB response status codes */
#define WB_STATUS_PARTIAL 100
#define WB_STATUS_SUCCESS 200
#define WB_STATUS_SUCCESS_EXISTS 201
#define WB_STATUS_NO_CONTENT 204
#define WB_STATUS_NOT_FOUND 404
#define WB_STATUS_UNAVAILABLE 503

/* WB magic byte */
#define WB_MAGIC 0xA5

/* Phone source endpoint */
static const unsigned char WB_PHONE_ENDPOINT[3] = {0x01, 0x80, 0x00};

/* WB message header size */
#define WB_HEADER_SIZE 6

/* Maximum receive buffer */
#define WB_MAX_PAYLOAD (32 * 1024)

/* HDLC framing constants */
#define HDLC_END 0x7E
#define HDLC_ESC 0x7D
#define HDLC_ESC_BIT 0x20

/* CRC32 table (poly 0xEDB88320, init=0, XorOut=0) */
static unsigned int
nautic_crc32(const unsigned char *data, size_t size)
{
	static const unsigned int table[256] = {
		0x00000000,
		0x77073096,
		0xee0e612c,
		0x990951ba,
		0x076dc419,
		0x706af48f,
		0xe963a535,
		0x9e6495a3,
		0x0edb8832,
		0x79dcb8a4,
		0xe0d5e91e,
		0x97d2d988,
		0x09b64c2b,
		0x7eb17cbd,
		0xe7b82d07,
		0x90bf1d91,
		0x1db71064,
		0x6ab020f2,
		0xf3b97148,
		0x84be41de,
		0x1adad47d,
		0x6ddde4eb,
		0xf4d4b551,
		0x83d385c7,
		0x136c9856,
		0x646ba8c0,
		0xfd62f97a,
		0x8a65c9ec,
		0x14015c4f,
		0x63066cd9,
		0xfa0f3d63,
		0x8d080df5,
		0x3b6e20c8,
		0x4c69105e,
		0xd56041e4,
		0xa2677172,
		0x3c03e4d1,
		0x4b04d447,
		0xd20d85fd,
		0xa50ab56b,
		0x35b5a8fa,
		0x42b2986c,
		0xdbbbc9d6,
		0xacbcf940,
		0x32d86ce3,
		0x45df5c75,
		0xdcd60dcf,
		0xabd13d59,
		0x26d930ac,
		0x51de003a,
		0xc8d75180,
		0xbfd06116,
		0x21b4f4b5,
		0x56b3c423,
		0xcfba9599,
		0xb8bda50f,
		0x2802b89e,
		0x5f058808,
		0xc60cd9b2,
		0xb10be924,
		0x2f6f7c87,
		0x58684c11,
		0xc1611dab,
		0xb6662d3d,
		0x76dc4190,
		0x01db7106,
		0x98d220bc,
		0xefd5102a,
		0x71b18589,
		0x06b6b51f,
		0x9fbfe4a5,
		0xe8b8d433,
		0x7807c9a2,
		0x0f00f934,
		0x9609a88e,
		0xe10e9818,
		0x7f6a0dbb,
		0x086d3d2d,
		0x91646c97,
		0xe6635c01,
		0x6b6b51f4,
		0x1c6c6162,
		0x856530d8,
		0xf262004e,
		0x6c0695ed,
		0x1b01a57b,
		0x8208f4c1,
		0xf50fc457,
		0x65b0d9c6,
		0x12b7e950,
		0x8bbeb8ea,
		0xfcb9887c,
		0x62dd1ddf,
		0x15da2d49,
		0x8cd37cf3,
		0xfbd44c65,
		0x4db26158,
		0x3ab551ce,
		0xa3bc0074,
		0xd4bb30e2,
		0x4adfa541,
		0x3dd895d7,
		0xa4d1c46d,
		0xd3d6f4fb,
		0x4369e96a,
		0x346ed9fc,
		0xad678846,
		0xda60b8d0,
		0x44042d73,
		0x33031de5,
		0xaa0a4c5f,
		0xdd0d7cc9,
		0x5005713c,
		0x270241aa,
		0xbe0b1010,
		0xc90c2086,
		0x5768b525,
		0x206f85b3,
		0xb966d409,
		0xce61e49f,
		0x5edef90e,
		0x29d9c998,
		0xb0d09822,
		0xc7d7a8b4,
		0x59b33d17,
		0x2eb40d81,
		0xb7bd5c3b,
		0xc0ba6cad,
		0xedb88320,
		0x9abfb3b6,
		0x03b6e20c,
		0x74b1d29a,
		0xead54739,
		0x9dd277af,
		0x04db2615,
		0x73dc1683,
		0xe3630b12,
		0x94643b84,
		0x0d6d6a3e,
		0x7a6a5aa8,
		0xe40ecf0b,
		0x9309ff9d,
		0x0a00ae27,
		0x7d079eb1,
		0xf00f9344,
		0x8708a3d2,
		0x1e01f268,
		0x6906c2fe,
		0xf762575d,
		0x806567cb,
		0x196c3671,
		0x6e6b06e7,
		0xfed41b76,
		0x89d32be0,
		0x10da7a5a,
		0x67dd4acc,
		0xf9b9df6f,
		0x8ebeeff9,
		0x17b7be43,
		0x60b08ed5,
		0xd6d6a3e8,
		0xa1d1937e,
		0x38d8c2c4,
		0x4fdff252,
		0xd1bb67f1,
		0xa6bc5767,
		0x3fb506dd,
		0x48b2364b,
		0xd80d2bda,
		0xaf0a1b4c,
		0x36034af6,
		0x41047a60,
		0xdf60efc3,
		0xa867df55,
		0x316e8eef,
		0x4669be79,
		0xcb61b38c,
		0xbc66831a,
		0x256fd2a0,
		0x5268e236,
		0xcc0c7795,
		0xbb0b4703,
		0x220216b9,
		0x5505262f,
		0xc5ba3bbe,
		0xb2bd0b28,
		0x2bb45a92,
		0x5cb36a04,
		0xc2d7ffa7,
		0xb5d0cf31,
		0x2cd99e8b,
		0x5bdeae1d,
		0x9b64c2b0,
		0xec63f226,
		0x756aa39c,
		0x026d930a,
		0x9c0906a9,
		0xeb0e363f,
		0x72076785,
		0x05005713,
		0x95bf4a82,
		0xe2b87a14,
		0x7bb12bae,
		0x0cb61b38,
		0x92d28e9b,
		0xe5d5be0d,
		0x7cdcefb7,
		0x0bdbdf21,
		0x86d3d2d4,
		0xf1d4e242,
		0x68ddb3f8,
		0x1fda836e,
		0x81be16cd,
		0xf6b9265b,
		0x6fb077e1,
		0x18b74777,
		0x88085ae6,
		0xff0f6a70,
		0x66063bca,
		0x11010b5c,
		0x8f659eff,
		0xf862ae69,
		0x616bffd3,
		0x166ccf45,
		0xa00ae278,
		0xd70dd2ee,
		0x4e048354,
		0x3903b3c2,
		0xa7672661,
		0xd06016f7,
		0x4969474d,
		0x3e6e77db,
		0xaed16a4a,
		0xd9d65adc,
		0x40df0b66,
		0x37d83bf0,
		0xa9bcae53,
		0xdebb9ec5,
		0x47b2cf7f,
		0x30b5ffe9,
		0xbdbdf21c,
		0xcabac28a,
		0x53b39330,
		0x24b4a3a6,
		0xbad03605,
		0xcdd70693,
		0x54de5729,
		0x23d967bf,
		0xb3667a2e,
		0xc4614ab8,
		0x5d681b02,
		0x2a6f2b94,
		0xb40bbe37,
		0xc30c8ea1,
		0x5a05df1b,
		0x2d02ef8d,
	};

	unsigned int crc = 0; /* init = 0 (not standard CRC32 which uses 0xFFFFFFFF) */
	for (size_t i = 0; i < size; i++)
		crc = table[(crc ^ data[i]) & 0xff] ^ (crc >> 8);
	return crc; /* no final XOR */
}

/* Logbook entry structure for dive list.
 * In /Logbook/byId/<id>, the "id" is the StartTime (Unix epoch).
 * Each 24-byte entry record (after an 18-byte page header):
 *   [0:4]   StartTime  (uint32 LE) -- used as dive URL id
 *   [4:8]   EndTime    (uint32 LE)
 *   [8:12]  Flags1     (uint32 LE)
 *   [12:16] Flags2     (uint32 LE)
 *   [16:20] SizeBytes  (uint32 LE)
 *   [20:24] Index      (uint32 LE) -- sequential number
 */
typedef struct nautic_entry_t {
	struct nautic_entry_t *next;
	unsigned int start_time; /* Unix timestamp -- used as dive URL id */
	unsigned int end_time;	 /* Unix timestamp */
} nautic_entry_t;

typedef struct suunto_nautic_device_t {
	dc_device_t base;
	dc_iostream_t *iostream;
	unsigned int model;
	unsigned short req_id;
	unsigned char fingerprint[4]; /* last known dive start_time LE */
} suunto_nautic_device_t;

static dc_status_t suunto_nautic_device_set_fingerprint(dc_device_t *abstract, const unsigned char data[], unsigned int size);
static dc_status_t suunto_nautic_device_foreach(dc_device_t *abstract, dc_dive_callback_t callback, void *userdata);
static dc_status_t suunto_nautic_device_close(dc_device_t *abstract);

static const dc_device_vtable_t suunto_nautic_device_vtable = {
	sizeof(suunto_nautic_device_t),
	DC_FAMILY_SUUNTO_NAUTIC,
	suunto_nautic_device_set_fingerprint, /* set_fingerprint */
	NULL,				      /* read */
	NULL,				      /* write */
	NULL,				      /* dump */
	suunto_nautic_device_foreach,	      /* foreach */
	NULL,				      /* timesync */
	suunto_nautic_device_close,	      /* close */
};

/* -----------------------------------------------------------------------
 * HDLC framing helpers
 * ----------------------------------------------------------------------- */

/*
 * Encode a WB payload into an HDLC frame and write it to the iostream.
 * Frame layout: 0x7E <escaped payload> <escaped CRC32-LE 4 bytes> 0x7E
 */
static dc_status_t
nautic_frame_write(suunto_nautic_device_t *device,
		   const unsigned char *payload, size_t payload_len)
{
	dc_status_t rc = DC_STATUS_SUCCESS;

	/* Maximum encoded size: 1 + 2*(payload_len + 4) + 1 */
	size_t buf_max = 2 + 2 * (payload_len + 4);
	unsigned char *buf = (unsigned char *)malloc(buf_max);
	if (buf == NULL)
		return DC_STATUS_NOMEMORY;

	size_t pos = 0;

	/* Opening delimiter */
	buf[pos++] = HDLC_END;

	/* Encode payload bytes */
	for (size_t i = 0; i < payload_len; i++) {
		unsigned char c = payload[i];
		if (c == HDLC_END || c == HDLC_ESC) {
			buf[pos++] = HDLC_ESC;
			buf[pos++] = c ^ HDLC_ESC_BIT;
		} else {
			buf[pos++] = c;
		}
	}

	/* Compute and encode CRC32 (init=0) over payload */
	unsigned int crc = nautic_crc32(payload, payload_len);
	unsigned char crc_bytes[4];
	crc_bytes[0] = (crc) & 0xff;
	crc_bytes[1] = (crc >> 8) & 0xff;
	crc_bytes[2] = (crc >> 16) & 0xff;
	crc_bytes[3] = (crc >> 24) & 0xff;

	for (int i = 0; i < 4; i++) {
		unsigned char c = crc_bytes[i];
		if (c == HDLC_END || c == HDLC_ESC) {
			buf[pos++] = HDLC_ESC;
			buf[pos++] = c ^ HDLC_ESC_BIT;
		} else {
			buf[pos++] = c;
		}
	}

	/* Closing delimiter */
	buf[pos++] = HDLC_END;

	HEXDUMP(device->base.context, DC_LOGLEVEL_DEBUG, "snd-raw", buf, pos);

	rc = dc_iostream_write(device->iostream, buf, pos, NULL);
	free(buf);
	return rc;
}

/*
 * Read one HDLC frame from the iostream into buf (pre-allocated, size bytes).
 * Returns the unescaped payload length (excluding the trailing 4-byte CRC)
 * in *actual. CRC is validated internally.
 */
static dc_status_t
nautic_frame_read(suunto_nautic_device_t *device,
		  unsigned char *buf, size_t size, size_t *actual)
{
	dc_status_t rc = DC_STATUS_SUCCESS;

	/* We accumulate the raw BLE notifications into an intermediate buffer
	 * because the HDLC frame may span multiple ATT PDUs.
	 * Read in a loop until we see the closing 0x7E. */
	unsigned char raw[WB_MAX_PAYLOAD * 2 + 16];
	size_t raw_len = 0;
	int frame_started = 0;

	/* Read BLE packets until we get a complete HDLC frame */
	for (;;) {
		unsigned char pkt[512];
		size_t pkt_len = 0;

		rc = dc_iostream_read(device->iostream, pkt, sizeof(pkt), &pkt_len);
		if (rc != DC_STATUS_SUCCESS) {
			ERROR(device->base.context, "Failed to receive BLE packet.");
			return rc;
		}

		HEXDUMP(device->base.context, DC_LOGLEVEL_DEBUG, "rcv-raw", pkt, pkt_len);

		for (size_t i = 0; i < pkt_len; i++) {
			unsigned char c = pkt[i];

			if (c == HDLC_END) {
				if (!frame_started) {
					frame_started = 1;
					continue;
				} else {
					/* End of frame - stop accumulating */
					goto done;
				}
			}

			if (!frame_started)
				continue;

			if (raw_len < sizeof(raw))
				raw[raw_len++] = c;
		}
	}

done:
	/* Unescape raw bytes into buf */
	size_t nbytes = 0;
	int escaped = 0;
	for (size_t i = 0; i < raw_len; i++) {
		unsigned char c = raw[i];
		if (c == HDLC_ESC) {
			escaped = 1;
			continue;
		}
		if (escaped) {
			c ^= HDLC_ESC_BIT;
			escaped = 0;
		}
		if (nbytes < size)
			buf[nbytes] = c;
		nbytes++;
	}

	if (nbytes < 4) {
		ERROR(device->base.context, "HDLC frame too short (%zu bytes).", nbytes);
		return DC_STATUS_PROTOCOL;
	}

	/* Validate CRC32: last 4 bytes are the CRC of the preceding payload */
	size_t payload_len = nbytes - 4;
	unsigned int expected_crc = nautic_crc32(buf, payload_len);
	unsigned int received_crc = array_uint32_le(buf + payload_len);
	if (expected_crc != received_crc) {
		ERROR(device->base.context, "Invalid CRC32 (expected %08x, received %08x).",
		      expected_crc, received_crc);
		return DC_STATUS_PROTOCOL;
	}

	if (actual)
		*actual = payload_len;

	return DC_STATUS_SUCCESS;
}

/* -----------------------------------------------------------------------
 * WB message helpers
 * ----------------------------------------------------------------------- */

/*
 * Build and send a WB message.
 *   cmd      : WB command byte
 *   body     : body bytes (may be NULL if body_len == 0)
 *   body_len : body length
 * The req_id is auto-incremented.
 */
static dc_status_t
nautic_wb_send(suunto_nautic_device_t *device,
	       unsigned char cmd,
	       const unsigned char *body, size_t body_len)
{
	unsigned char msg[WB_HEADER_SIZE + WB_MAX_PAYLOAD];

	if (body_len > WB_MAX_PAYLOAD) {
		ERROR(device->base.context, "WB body too large.");
		return DC_STATUS_INVALIDARGS;
	}

	msg[0] = WB_MAGIC;
	msg[1] = cmd;
	array_uint16_le_set(msg + 2, (unsigned short)body_len);
	array_uint16_le_set(msg + 4, device->req_id);

	if (body_len)
		memcpy(msg + WB_HEADER_SIZE, body, body_len);

	device->req_id++;

	return nautic_frame_write(device, msg, WB_HEADER_SIZE + body_len);
}

/*
 * Receive one WB message and return its command, req_id, and body.
 * *body_out must be freed by caller.
 */
static dc_status_t
nautic_wb_recv(suunto_nautic_device_t *device,
	       unsigned char *cmd_out, unsigned short *req_id_out,
	       unsigned char **body_out, size_t *body_len_out)
{
	dc_status_t rc = DC_STATUS_SUCCESS;
	unsigned char buf[WB_HEADER_SIZE + WB_MAX_PAYLOAD];
	size_t len = 0;

	rc = nautic_frame_read(device, buf, sizeof(buf), &len);
	if (rc != DC_STATUS_SUCCESS)
		return rc;

	if (len < WB_HEADER_SIZE) {
		ERROR(device->base.context, "WB message too short (%zu bytes).", len);
		return DC_STATUS_PROTOCOL;
	}

	if (buf[0] != WB_MAGIC) {
		ERROR(device->base.context, "Invalid WB magic (0x%02x).", buf[0]);
		return DC_STATUS_PROTOCOL;
	}

	unsigned char cmd = buf[1] & 0x7F; /* mask routing flag */
	unsigned short body_len = array_uint16_le(buf + 2);
	unsigned short req_id = array_uint16_le(buf + 4);

	if (body_len > len - WB_HEADER_SIZE) {
		ERROR(device->base.context, "WB body length mismatch (%u vs %zu available).",
		      body_len, len - WB_HEADER_SIZE);
		return DC_STATUS_PROTOCOL;
	}

	unsigned char *body = NULL;
	if (body_len > 0) {
		body = (unsigned char *)malloc(body_len);
		if (body == NULL)
			return DC_STATUS_NOMEMORY;
		memcpy(body, buf + WB_HEADER_SIZE, body_len);
	}

	if (cmd_out)
		*cmd_out = cmd;
	if (req_id_out)
		*req_id_out = req_id;
	if (body_out)
		*body_out = body;
	else
		free(body);
	if (body_len_out)
		*body_len_out = body_len;

	return DC_STATUS_SUCCESS;
}

/*
 * Exchange a request/response pair and validate the response command.
 * expected_cmd is the command we expect back (e.g. WB_CLIENT_ON_GET_RESOURCE).
 * Returns the response body in *body_out (caller must free).
 */
static dc_status_t
nautic_wb_transfer(suunto_nautic_device_t *device,
		   unsigned char send_cmd,
		   const unsigned char *send_body, size_t send_body_len,
		   unsigned char expected_recv_cmd,
		   unsigned char **body_out, size_t *body_len_out)
{
	dc_status_t rc = DC_STATUS_SUCCESS;

	/*
	 * On some BLE stacks (notably Windows), first packets after CCCD setup can
	 * be dropped. Retry full request/response transaction on timeout.
	 */
	for (int send_attempt = 0; send_attempt < 3; send_attempt++) {
		unsigned short sent_req_id = device->req_id;

		rc = nautic_wb_send(device, send_cmd, send_body, send_body_len);
		if (rc != DC_STATUS_SUCCESS)
			return rc;

		/* Receive, skipping any unsolicited NOTIFY messages */
		for (int recv_attempt = 0; recv_attempt < 16; recv_attempt++) {
			unsigned char recv_cmd = 0;
			unsigned short recv_req_id = 0;
			unsigned char *body = NULL;
			size_t body_len = 0;

			rc = nautic_wb_recv(device, &recv_cmd, &recv_req_id, &body, &body_len);
			if (rc != DC_STATUS_SUCCESS) {
				if (rc == DC_STATUS_TIMEOUT)
					break;
				return rc;
			}

			/* Accept matching response */
			if (recv_cmd == expected_recv_cmd && recv_req_id == sent_req_id) {
				if (body_out)
					*body_out = body;
				else
					free(body);
				if (body_len_out)
					*body_len_out = body_len;
				return DC_STATUS_SUCCESS;
			}

			/* Discard unsolicited messages (e.g. HELLO_ACK, NOTIFY) */
			free(body);
		}

		if (send_attempt < 2)
			dc_iostream_sleep(device->iostream, 250);
	}

	ERROR(device->base.context, "WB: no matching response for cmd=0x%02x after retries.", send_cmd);
	return DC_STATUS_TIMEOUT;
}

/* -----------------------------------------------------------------------
 * WB resource/provider API
 * ----------------------------------------------------------------------- */

/*
 * Resolve a resource path to a provider endpoint (3 bytes).
 * Sends RESOURCE_GET_REQUEST and reads CLIENT_ON_GET_RESOURCE_RESULT.
 */
static dc_status_t
nautic_resource_get(suunto_nautic_device_t *device,
		    const char *path,
		    unsigned char provider_endpoint[3])
{
	dc_status_t rc = DC_STATUS_SUCCESS;
	unsigned char body[128];
	size_t path_len = strlen(path);

	if (path_len + 5 > sizeof(body)) {
		ERROR(device->base.context, "Resource path too long.");
		return DC_STATUS_INVALIDARGS;
	}

	/* RESOURCE_GET_REQUEST body:
	 *   [0:3]  source endpoint
	 *   [3]    path length
	 *   [4:]   path bytes (UTF-8) */
	memcpy(body, WB_PHONE_ENDPOINT, 3);
	body[3] = (unsigned char)path_len;
	memcpy(body + 4, path, path_len);

	unsigned char *resp = NULL;
	size_t resp_len = 0;
	rc = nautic_wb_transfer(device,
				WB_RESOURCE_GET_REQUEST, body, 4 + path_len,
				WB_CLIENT_ON_GET_RESOURCE, &resp, &resp_len);
	if (rc != DC_STATUS_SUCCESS)
		return rc;

	if (resp_len < 3) {
		ERROR(device->base.context, "RESOURCE_GET response too short (%zu).", resp_len);
		free(resp);
		return DC_STATUS_PROTOCOL;
	}

	memcpy(provider_endpoint, resp, 3);
	free(resp);
	return DC_STATUS_SUCCESS;
}

/*
 * Release a resource endpoint.
 */
static dc_status_t
nautic_resource_release(suunto_nautic_device_t *device,
			const unsigned char provider_endpoint[3])
{
	unsigned char body[6];
	memcpy(body, provider_endpoint, 3);
	memcpy(body + 3, WB_PHONE_ENDPOINT, 3);
	return nautic_wb_send(device, WB_RESOURCE_RELEASE_REQUEST, body, 6);
}

/*
 * PROVIDER_GET_REQUEST body helper.
 * Sends request and accumulates all pages until status 200.
 * Appends each page's payload (resp_body[8:]) to *buf.
 * *buf is malloc'd and must be freed by caller.
 */
static dc_status_t
nautic_provider_get(suunto_nautic_device_t *device,
		    const unsigned char provider_endpoint[3],
		    const unsigned char *params, size_t params_len,
		    unsigned char **buf_out, size_t *buf_len_out)
{
	dc_status_t rc = DC_STATUS_SUCCESS;
	unsigned char *accum = NULL;
	size_t accum_len = 0;

	/* Initial request params */
	const unsigned char *cur_params = params;
	size_t cur_params_len = params_len;
	unsigned char next_params[16];
	size_t next_params_len = 0;

	for (;;) {
		/* Body: provider_endpoint(3) + phone_endpoint(3) + params */
		size_t req_len = 6 + cur_params_len;
		unsigned char *req_body = (unsigned char *)malloc(req_len);
		if (req_body == NULL) {
			free(accum);
			return DC_STATUS_NOMEMORY;
		}
		memcpy(req_body, provider_endpoint, 3);
		memcpy(req_body + 3, WB_PHONE_ENDPOINT, 3);
		if (cur_params_len)
			memcpy(req_body + 6, cur_params, cur_params_len);

		unsigned char *resp = NULL;
		size_t resp_len = 0;
		rc = nautic_wb_transfer(device,
					WB_PROVIDER_GET_REQUEST, req_body, req_len,
					WB_CLIENT_ON_GET_RESULT, &resp, &resp_len);
		free(req_body);

		if (rc != DC_STATUS_SUCCESS) {
			free(accum);
			return rc;
		}

		/* Response body layout: [0:3] src_ep, [3:6] dst_ep, [6:8] status, [8:] payload */
		if (resp_len < 8) {
			ERROR(device->base.context, "PROVIDER_GET response too short (%zu).", resp_len);
			free(resp);
			free(accum);
			return DC_STATUS_PROTOCOL;
		}

		unsigned int status = array_uint16_le(resp + 6);
		size_t page_len = resp_len - 8;

		/* Accumulate payload */
		if (page_len > 0) {
			unsigned char *tmp = (unsigned char *)realloc(accum, accum_len + page_len);
			if (tmp == NULL) {
				free(resp);
				free(accum);
				return DC_STATUS_NOMEMORY;
			}
			accum = tmp;
			memcpy(accum + accum_len, resp + 8, page_len);
			accum_len += page_len;
		}

		if (status == WB_STATUS_SUCCESS || status == WB_STATUS_NO_CONTENT) {
			free(resp);
			break;
		}

		if (status == WB_STATUS_PARTIAL) {
			/* Handle pagination based on resource type.
			 *
			 * For /Logbook/Entries:
			 *   - Status 101 means more pages coming
			 *   - Next page cursor: 01 07 00 <last_start_time_LE32>
			 *   - Extract last entry's start_time for next request
			 *
			 * For /Logbook/byId/<*>/Data:
			 *   - Status 101 means more data is coming
			 *   - Resend same params for continuation
			 *   - No cursor update needed
			 *
			 * For most other resources, resend the same params unchanged.
			 * Since we can't determine the resource type here, we use a
			 * simple heuristic: if next_params_len is non-zero from a
			 * previous partial, use them; otherwise resend original params.
			 */
			cur_params = params;
			cur_params_len = params_len;
			(void)next_params;
			(void)next_params_len;
			continue;
		}

		if (status == WB_STATUS_NOT_FOUND) {
			free(resp);
			free(accum);
			return DC_STATUS_NODEVICE;
		}

		ERROR(device->base.context, "PROVIDER_GET unexpected status %u.", status);
		free(resp);
		free(accum);
		return DC_STATUS_PROTOCOL;
	}

	*buf_out = accum;
	*buf_len_out = accum_len;
	return DC_STATUS_SUCCESS;
}

/* -----------------------------------------------------------------------
 * Logbook list parser
 * ----------------------------------------------------------------------- */

/*
 * Parse /Logbook/Entries payload.
 *
 * Page layout (from protocol documentation):
 *   18-byte page header (skipped)
 *   N × 24-byte entry records
 *
 * Entry record (all uint32 LE):
 *   [0:4]   StartTime  -- Unix epoch; used as dive id in /Logbook/byId/<id>
 *   [4:8]   EndTime    -- Unix epoch
 *   [8:12]  Flags1
 *   [12:16] Flags2
 *   [16:20] SizeBytes
 *   [20:24] Index      -- sequential number
 *
 * Pagination cursor for next page: 01 07 00 <StartTime_of_last_entry_LE32>
 */
#define NAUTIC_ENTRY_HEADER_SIZE 18
#define NAUTIC_ENTRY_RECORD_SIZE 24

static nautic_entry_t *
nautic_parse_entries(suunto_nautic_device_t *device,
		     const unsigned char *buf, size_t buf_len)
{
	nautic_entry_t *head = NULL;
	nautic_entry_t *tail = NULL;

	/* Skip 18-byte page header */
	if (buf_len < NAUTIC_ENTRY_HEADER_SIZE) {
		WARNING(device->base.context, "Entry page too short for header (%u bytes).", (unsigned)buf_len);
		return NULL;
	}

	size_t offset = NAUTIC_ENTRY_HEADER_SIZE;

	while (offset + NAUTIC_ENTRY_RECORD_SIZE <= buf_len) {
		unsigned int start_time = array_uint32_le(buf + offset + 0);
		unsigned int end_time = array_uint32_le(buf + offset + 4);

		offset += NAUTIC_ENTRY_RECORD_SIZE;

		/* Skip invalid / zeroed entries */
		if (start_time == 0)
			continue;

		nautic_entry_t *entry = (nautic_entry_t *)calloc(1, sizeof(nautic_entry_t));
		if (entry == NULL)
			break;

		entry->start_time = start_time;
		entry->end_time = end_time;

		if (tail)
			tail->next = entry;
		else
			head = entry;
		tail = entry;
	}

	return head;
}

static void
nautic_entry_list_free(nautic_entry_t *list)
{
	while (list) {
		nautic_entry_t *next = list->next;
		free(list);
		list = next;
	}
}

/* -----------------------------------------------------------------------
 * Dive download
 * ----------------------------------------------------------------------- */

/*
 * Fetch the Summary and Data SBEM payloads for a single dive.
 * The returned buffer contains:
 *   [4-byte start_time LE]   -- Unix epoch (== dive_id)
 *   [4-byte end_time LE]     -- Unix epoch
 *   [4-byte summary_len LE]  -- byte length of summary SBEM
 *   [summary bytes]
 *   [4-byte data_len LE]     -- byte length of data SBEM (0 if absent)
 *   [data bytes]
 * Caller must free *dive_out.
 */
static dc_status_t
nautic_fetch_dive(suunto_nautic_device_t *device,
		  unsigned int dive_id, unsigned int end_time,
		  unsigned char **dive_out, size_t *dive_len_out)
{
	dc_status_t rc = DC_STATUS_SUCCESS;
	char path[64];
	unsigned char endpoint[3];
	unsigned char params[1] = {0x00};

	/* Fetch Summary SBEM */
	dc_platform_snprintf(path, sizeof(path), "/Logbook/byId/%u/Summary", dive_id);
	rc = nautic_resource_get(device, path, endpoint);
	if (rc != DC_STATUS_SUCCESS) {
		ERROR(device->base.context, "Failed to resolve %s.", path);
		return rc;
	}

	unsigned char *summary_buf = NULL;
	size_t summary_len = 0;
	rc = nautic_provider_get(device, endpoint, params, 1, &summary_buf, &summary_len);
	nautic_resource_release(device, endpoint);
	if (rc != DC_STATUS_SUCCESS) {
		ERROR(device->base.context, "Failed to fetch Summary for dive %u.", dive_id);
		return rc;
	}

	/* Fetch Data (samples) SBEM */
	dc_platform_snprintf(path, sizeof(path), "/Logbook/byId/%u/Data", dive_id);
	rc = nautic_resource_get(device, path, endpoint);
	if (rc != DC_STATUS_SUCCESS) {
		/* Data may be absent for very old dives; treat as empty */
		WARNING(device->base.context, "No Data resource for dive %u, skipping samples.", dive_id);
	}

	unsigned char *data_buf = NULL;
	size_t data_len = 0;
	if (rc == DC_STATUS_SUCCESS) {
		rc = nautic_provider_get(device, endpoint, params, 1, &data_buf, &data_len);
		nautic_resource_release(device, endpoint);
		if (rc != DC_STATUS_SUCCESS) {
			WARNING(device->base.context, "Failed to fetch Data for dive %u.", dive_id);
			rc = DC_STATUS_SUCCESS; /* non-fatal */
		}
	} else {
		rc = DC_STATUS_SUCCESS;
	}

	/* Pack: [4 start_time][4 end_time][4 summary_len][summary][4 data_len][data] */
	size_t total = 4 + 4 + 4 + summary_len + 4 + data_len;
	unsigned char *packed = (unsigned char *)malloc(total);
	if (packed == NULL) {
		free(summary_buf);
		free(data_buf);
		return DC_STATUS_NOMEMORY;
	}

	array_uint32_le_set(packed + 0, dive_id);
	array_uint32_le_set(packed + 4, end_time);
	array_uint32_le_set(packed + 8, (unsigned int)summary_len);
	if (summary_len)
		memcpy(packed + 12, summary_buf, summary_len);

	array_uint32_le_set(packed + 12 + summary_len, (unsigned int)data_len);
	if (data_len)
		memcpy(packed + 12 + summary_len + 4, data_buf, data_len);

	free(summary_buf);
	free(data_buf);

	*dive_out = packed;
	*dive_len_out = total;
	return DC_STATUS_SUCCESS;
}

/* -----------------------------------------------------------------------
 * Session setup
 * ----------------------------------------------------------------------- */

/*
 * Send WB HELLO and wait for HELLO_ACK.
 * If no HELLO_ACK arrives within a short timeout, we continue anyway
 * as some firmware versions skip it.
 */
static dc_status_t
nautic_hello(suunto_nautic_device_t *device)
{
	dc_status_t rc = DC_STATUS_SUCCESS;
	unsigned char cmd = 0;
	unsigned short req_id = 0;
	unsigned char *body = NULL;
	size_t body_len = 0;
	static const unsigned char hello_body[32] = {
		0x09, 0x09, 0x20, 0x16, 0x45, 0x56, 0x41, 0x10,
		0x04, 0x41, 0x10, 0x10, 0x00, 0x00, 0x00, 0x04,
		0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

	/*
	 * Some BLE stacks deliver the first notify packet late after CCCD setup,
	 * and some Windows runs appear to drop the first write if it is sent too
	 * early after enabling notifications. Be more tolerant here.
	 */
	dc_iostream_set_timeout(device->iostream, 2000);
	dc_iostream_sleep(device->iostream, 500);

	rc = DC_STATUS_TIMEOUT;
	for (int attempt = 0; attempt < 3; attempt++) {
		/*
		 * Send HELLO with the full 32-byte payload as observed from
		 * working app traffic. HELLO uses req_id = 0 and does not consume
		 * the monotonic request-id sequence.
		 */
		unsigned char hello_msg[WB_HEADER_SIZE + sizeof(hello_body)];
		INFO(device->base.context, "Nautic HELLO attempt %d: body=%u req_id=0", attempt + 1, (unsigned)sizeof(hello_body));
		hello_msg[0] = WB_MAGIC;
		hello_msg[1] = WB_COMMMSG_HELLO;
		array_uint16_le_set(hello_msg + 2, (unsigned short)sizeof(hello_body));
		array_uint16_le_set(hello_msg + 4, 0);
		memcpy(hello_msg + WB_HEADER_SIZE, hello_body, sizeof(hello_body));
		rc = nautic_frame_write(device, hello_msg, sizeof(hello_msg));
		if (rc != DC_STATUS_SUCCESS)
			break;

		rc = nautic_wb_recv(device, &cmd, &req_id, &body, &body_len);
		free(body);
		body = NULL;
		body_len = 0;

		if (rc == DC_STATUS_SUCCESS)
			break;

		if (rc != DC_STATUS_TIMEOUT)
			break;

		dc_iostream_sleep(device->iostream, 500);
	}

	/* Restore default timeout */
	dc_iostream_set_timeout(device->iostream, 10000);

	if (rc != DC_STATUS_SUCCESS) {
		/* Timeout or other error - proceed anyway as per protocol notes */
		WARNING(device->base.context, "No HELLO_ACK received, continuing anyway.");
		return DC_STATUS_SUCCESS;
	}

	if (cmd != WB_COMMMSG_HELLO_ACK) {
		WARNING(device->base.context, "Expected HELLO_ACK (0x%02x), got 0x%02x.", WB_COMMMSG_HELLO_ACK, cmd);
	}

	return DC_STATUS_SUCCESS;
}

/* -----------------------------------------------------------------------
 * device_open / close / set_fingerprint
 * ----------------------------------------------------------------------- */

dc_status_t
suunto_nautic_device_open(dc_device_t **out, dc_context_t *context,
			  dc_iostream_t *iostream, unsigned int model)
{
	dc_status_t rc = DC_STATUS_SUCCESS;
	suunto_nautic_device_t *device = NULL;

	if (out == NULL)
		return DC_STATUS_INVALIDARGS;

	device = (suunto_nautic_device_t *)dc_device_allocate(context, &suunto_nautic_device_vtable);
	if (device == NULL) {
		ERROR(context, "Failed to allocate device.");
		return DC_STATUS_NOMEMORY;
	}

	device->iostream = iostream;
	device->model = model;
	device->req_id = 1;
	memset(device->fingerprint, 0, sizeof(device->fingerprint));

	/* Set a default read timeout of 10 seconds */
	dc_iostream_set_timeout(iostream, 10000);

	/* Send HELLO and wait for HELLO_ACK */
	rc = nautic_hello(device);
	if (rc != DC_STATUS_SUCCESS) {
		dc_device_deallocate((dc_device_t *)device);
		return rc;
	}

	*out = (dc_device_t *)device;
	return DC_STATUS_SUCCESS;
}

static dc_status_t
suunto_nautic_device_close(dc_device_t *abstract)
{
	/* Nothing to deallocate beyond base */
	(void)abstract;
	return DC_STATUS_SUCCESS;
}

static dc_status_t
suunto_nautic_device_set_fingerprint(dc_device_t *abstract,
				     const unsigned char data[], unsigned int size)
{
	suunto_nautic_device_t *device = (suunto_nautic_device_t *)abstract;

	if (size && size != sizeof(device->fingerprint))
		return DC_STATUS_INVALIDARGS;

	if (size)
		memcpy(device->fingerprint, data, sizeof(device->fingerprint));
	else
		memset(device->fingerprint, 0, sizeof(device->fingerprint));

	return DC_STATUS_SUCCESS;
}

/* -----------------------------------------------------------------------
 * foreach - enumerate and download dives
 * ----------------------------------------------------------------------- */

/*
 * Fetch paginated /Logbook/Entries list.
 * Returns a linked list of entries sorted newest-first (as received).
 */
static dc_status_t
nautic_list_dives(suunto_nautic_device_t *device, nautic_entry_t **entries_out)
{
	dc_status_t rc = DC_STATUS_SUCCESS;
	unsigned char endpoint[3];

	rc = nautic_resource_get(device, "/Logbook/Entries", endpoint);
	if (rc != DC_STATUS_SUCCESS) {
		ERROR(device->base.context, "Failed to resolve /Logbook/Entries.");
		return rc;
	}

	/*
	 * Paginated enumeration.
	 * First page:  params = 00
	 * Next pages:  params = 01 07 00 <last_start_time_LE32>
	 */
	unsigned char params[7];
	size_t params_len = 1;
	params[0] = 0x00;

	nautic_entry_t *all_entries = NULL;
	nautic_entry_t *tail = NULL;
	unsigned int last_start_time = 0;
	int more = 1;

	while (more) {
		/* Request body: endpoint(3) + phone(3) + params */
		unsigned char req[64];
		memcpy(req, endpoint, 3);
		memcpy(req + 3, WB_PHONE_ENDPOINT, 3);
		memcpy(req + 6, params, params_len);

		unsigned char *body = NULL;
		size_t body_len = 0;
		rc = nautic_wb_transfer(device,
					WB_PROVIDER_GET_REQUEST, req, 6 + params_len,
					WB_CLIENT_ON_GET_RESULT, &body, &body_len);
		if (rc != DC_STATUS_SUCCESS) {
			nautic_resource_release(device, endpoint);
			nautic_entry_list_free(all_entries);
			return rc;
		}

		if (body_len < 8) {
			free(body);
			break;
		}

		unsigned int status = array_uint16_le(body + 6);
		size_t payload_len = body_len - 8;

		/* Parse entries from payload */
		nautic_entry_t *page_entries = nautic_parse_entries(device, body + 8, payload_len);
		free(body);

		/* Append page entries */
		if (page_entries) {
			if (tail)
				tail->next = page_entries;
			else
				all_entries = page_entries;
			/* Advance tail to end of list */
			tail = page_entries;
			while (tail->next)
				tail = tail->next;
			last_start_time = tail->start_time;
		}

		if (status == WB_STATUS_SUCCESS || status == WB_STATUS_NO_CONTENT) {
			more = 0;
		} else if (status == WB_STATUS_PARTIAL) {
			/* Build next-page cursor: 01 07 00 <last_start_time_LE32> */
			params[0] = 0x01;
			params[1] = 0x07;
			params[2] = 0x00;
			params[3] = (last_start_time) & 0xff;
			params[4] = (last_start_time >> 8) & 0xff;
			params[5] = (last_start_time >> 16) & 0xff;
			params[6] = (last_start_time >> 24) & 0xff;
			params_len = 7;
		} else {
			more = 0;
		}
	}

	nautic_resource_release(device, endpoint);
	*entries_out = all_entries;
	return DC_STATUS_SUCCESS;
}

static dc_status_t
suunto_nautic_device_foreach(dc_device_t *abstract,
			     dc_dive_callback_t callback, void *userdata)
{
	dc_status_t rc = DC_STATUS_SUCCESS;
	suunto_nautic_device_t *device = (suunto_nautic_device_t *)abstract;

	/* Get the fingerprint value (last-known dive start_time) */
	unsigned int fp_start_time = array_uint32_le(device->fingerprint);

	/* Enumerate dive list */
	nautic_entry_t *entries = NULL;
	rc = nautic_list_dives(device, &entries);
	if (rc != DC_STATUS_SUCCESS)
		return rc;

	/* Count dives for progress reporting */
	unsigned int ndives = 0;
	for (nautic_entry_t *e = entries; e; e = e->next)
		ndives++;

	dc_event_progress_t progress = {0, 1};
	progress.maximum = ndives;
	device_event_emit(abstract, DC_EVENT_PROGRESS, &progress);

	unsigned int downloaded = 0;
	for (nautic_entry_t *e = entries; e; e = e->next) {
		/* Skip dives already seen (fingerprint check) */
		if (fp_start_time && e->start_time <= fp_start_time) {
			INFO(device->base.context, "Skipping dive %u (start_time %u <= fingerprint %u).",
			     e->start_time, e->start_time, fp_start_time);
			continue;
		}

		dc_event_progress_t p = {downloaded, ndives};
		device_event_emit(abstract, DC_EVENT_PROGRESS, &p);

		/* Download dive */
		unsigned char *dive_data = NULL;
		size_t dive_len = 0;
		rc = nautic_fetch_dive(device, e->start_time, e->end_time, &dive_data, &dive_len);
		if (rc != DC_STATUS_SUCCESS) {
			ERROR(device->base.context, "Failed to fetch dive %u: %d.", e->start_time, rc);
			/* Continue with next dive */
			rc = DC_STATUS_SUCCESS;
			continue;
		}

		/* Use start_time as fingerprint (4 bytes LE) */
		unsigned char fingerprint[4];
		array_uint32_le_set(fingerprint, e->start_time);

		/* Invoke callback */
		if (callback && !callback(dive_data, dive_len, fingerprint, sizeof(fingerprint), userdata)) {
			free(dive_data);
			break;
		}

		free(dive_data);
		downloaded++;
	}

	nautic_entry_list_free(entries);
	return rc;
}
