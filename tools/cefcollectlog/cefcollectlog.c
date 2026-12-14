/*
 * cefcollectlog.c
 *
 * Receives the access log reports of the routers by Reflexive Forwarding, shows the
 * merged results, and saves them as CSV.
 * See "doc/Access Log Receiver Design.md" and "doc/Access Log Transfer Design.md" 6.4.
 */

/****************************************************************************************
 Include Files
 ****************************************************************************************/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <limits.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <arpa/inet.h>

#include <cefore/cef_define.h>
#include <cefore/cef_frame.h>
#include <cefore/cef_client.h>
#include <cefore/cef_log.h>

#include "cefcollectlog_report.h"

/****************************************************************************************
 Macros
 ****************************************************************************************/

#define CefC_CollectLog_Conf_File		"cefcollectlog.conf"			/* In the config dir */
#define CefC_CollectLog_Chunk_File		"~/cefcollectlog_chunks.csv"
#define CefC_CollectLog_Csv_Dir			"~/AccessLog"
#define CefC_CollectLog_Rotate_Def		3600	/* Seconds of one CSV file				*/
#define CefC_CollectLog_Rotate_Min		60
#define CefC_CollectLog_Rotate_Max		2592000	/* 30 days								*/
#define CefC_CollectLog_Rsv_Uri			"ccnx:/_system/access-log/report"
#define CefC_CollectLog_Uri_Num			64		/* Max number of report Names			*/
#define CefC_CollectLog_Session_Max		64
#define CefC_CollectLog_Pipeline		8		/* Reflexive Interests in flight		*/
#define CefC_CollectLog_Retry_Max		5		/* Resends of one Reflexive Interest	*/
#define CefC_CollectLog_Resend_Us		1500000ULL
#define CefC_CollectLog_Idle_Us			10000000ULL
#define CefC_CollectLog_Part_Num_Max	65536
#define CefC_CollectLog_Warn_Us			10000000ULL	/* Interval of the session limit warning */
#define CefC_CollectLog_Poll_Ms			100
#define CefC_CollectLog_RxBuf_Size		(CefC_Max_Msg_Size * 16)
#define CefC_CollectLog_Rnp_TlvLen		(CefC_S_TLF + CefC_RNP_Len)

#define printlog(...)			fprintf (stderr, "[cefcollectlog] " __VA_ARGS__)
#define printerr(...)			fprintf (stderr, "[cefcollectlog] ERROR: " __VA_ARGS__)
#define printwarn(...)			fprintf (stderr, "[cefcollectlog] WARNING: " __VA_ARGS__)

/****************************************************************************************
 Structure Declarations
 ****************************************************************************************/

/* One report Name which is received */
typedef struct {
	unsigned char	name[CefC_NAME_MAXLEN];
	uint16_t		name_len;
} CefT_CollectLog_RegName;

/* A Reflexive Interest in flight */
typedef struct {
	int			used;
	uint32_t	chunk;
	uint32_t	retries;
	uint64_t	sent_us;
} CefT_CollectLog_Req;

typedef struct {
	int				used;
	unsigned char	rnp[CefC_CollectLog_Rnp_TlvLen];	/* RNP TLV							*/
	const CefT_CollectLog_RegName*	reg;
	uint32_t		part_num;				/* 0: not known yet							*/
	uint32_t		got_num;
	uint8_t*		got;					/* [part_num]								*/
	uint32_t		next_chunk;
	CefT_CollectLog_Req	req[CefC_CollectLog_Pipeline];
	uint64_t		last_rx_us;
} CefT_CollectLog_Session;

typedef struct {
	CefT_CollectLog_Table*	tbl;
	const char*		chunk_file;
	CefT_CollectLog_RegName	reg[CefC_CollectLog_Uri_Num];
	int				reg_num;
#ifdef REFLEXIVE_FORWARDING
	CefT_Client_Handle		fhdl;
	CefT_CollectLog_Session	session[CefC_CollectLog_Session_Max];
	uint64_t		limit_warn_us;
	/* Messages to send: only the changing fields are set each time */
	CefT_CcnMsg_OptHdr*	poh_ri;
	CefT_CcnMsg_MsgBdy*	pm_ri;
	CefT_CcnMsg_OptHdr*	poh_td;
	CefT_CcnMsg_MsgBdy*	pm_td;
#endif // REFLEXIVE_FORWARDING
} CefT_CollectLog;

/****************************************************************************************
 State Variables
 ****************************************************************************************/

static volatile sig_atomic_t app_running_f = 1;

/****************************************************************************************
 Functions
 ****************************************************************************************/

static void
print_usage (
	FILE* ofp
) {
	fprintf (ofp, "\nUsage: cefcollectlog\n\n");
	fprintf (ofp, "  cefcollectlog uri... [-f [result_dir]] [-m chunk_file] "
				  "[-d config_file_dir] [-p port_num]\n\n");
	fprintf (ofp, "  uri                  Producer namespace, or report Name containing "
				  "/_system/access-log/report.\n");
	fprintf (ofp, "  -f [result_dir]      Saves the results as CSV files named by date and time\n"
				  "                       (default: CSV_DIR of " CefC_CollectLog_Conf_File ", "
				  CefC_CollectLog_Csv_Dir ")\n");
	fprintf (ofp, "  -m chunk_file        File of <URI>,<number of chunks> (default: "
				  CefC_CollectLog_Chunk_File ")\n");
	fprintf (ofp, "  -d config_file_dir   Configure file directory\n");
	fprintf (ofp, "  -p port_num          Port Number\n\n");
}

static void
sigcatch (
	int sig
) {
	(void) sig;
	app_running_f = 0;
}

static uint64_t
now_us (
	void
) {
	struct timeval tv;

	gettimeofday (&tv, NULL);
	return ((uint64_t) tv.tv_sec * 1000000ULL + (uint64_t) tv.tv_usec);
}

/*--------------------------------------------------------------------------------------
	Converts a URI of the command line into the report Name
----------------------------------------------------------------------------------------*/
static int
reg_name_set (
	const char* uri,
	CefT_CollectLog_RegName* reg
) {
	unsigned char* name;
	unsigned char suffix[64];
	int len, sl, x;
	int found = 0;

	/* The conversion would overflow the stack, maybe with the set-user-ID rights */
	if (!cef_collectlog_uri_fits (uri)) {
		return (-1);
	}
	name = (unsigned char*) malloc (CefC_Max_Length);
	if (name == NULL) {
		return (-1);
	}
	sl = cef_frame_conversion_uri_to_name (CefC_CollectLog_Rsv_Uri, name);
	if (sl <= 0 || sl > (int) sizeof (suffix)) {
		free (name);
		return (-1);
	}
	memcpy (suffix, name, sl);

	len = cef_frame_conversion_uri_to_name (uri, name);
	if (len <= CefC_S_TLF || len + sl > CefC_NAME_MAXLEN - CefC_CollectLog_Rnp_TlvLen) {
		free (name);
		return (-1);
	}
	/* Looks for the reserved components on a component boundary */
	for (x = 0 ; x + sl <= len && !found ;
		x += CefC_S_TLF + ((name[x + 2] << 8) | name[x + 3])) {
		found = (memcmp (&name[x], suffix, sl) == 0);
	}
	memcpy (reg->name, name, len);
	if (!found) {
		memcpy (&reg->name[len], suffix, sl);
		len += sl;
	}
	reg->name_len = (uint16_t) len;
	free (name);

	return (0);
}

/* Replaces a leading "~/" with $HOME */
static int
path_expand (
	const char* in,
	char* out							/* [PATH_MAX]								*/
) {
	const char* home = "";

	if (in[0] == '~' && (in[1] == '/' || in[1] == '\0')) {
		home = getenv ("HOME");
		if (home == NULL || home[0] == '\0') {
			printerr ("HOME is not set, specify the full path instead of %s\n", in);
			return (-1);
		}
		in++;
	}
	if (snprintf (out, PATH_MAX, "%s%s", home, in) >= PATH_MAX) {
		printerr ("too long path (%s)\n", in);
		return (-1);
	}
	return (0);
}

static char*
trim (
	char* s
) {
	char* end;

	s += strspn (s, " \t\r\n");
	end = s + strlen (s);
	while (end > s && strchr (" \t\r\n", end[-1]) != NULL) {
		*--end = '\0';
	}
	return (s);
}

/*--------------------------------------------------------------------------------------
	Reads cefcollectlog.conf.  Without the file the defaults are used
----------------------------------------------------------------------------------------*/
static int
config_read (
	const char* dir,
	char* chunk_file,					/* [PATH_MAX]								*/
	char* csv_dir,						/* [PATH_MAX]								*/
	uint32_t* rotate_sec
) {
	char path[PATH_MAX];
	char line[PATH_MAX + 64];
	FILE* fp;
	int res = 0;

	if (snprintf (path, sizeof (path), "%s/%s", dir, CefC_CollectLog_Conf_File)
			>= (int) sizeof (path)) {
		return (-1);
	}
	fp = fopen (path, "r");
	if (fp == NULL) {
		if (errno == ENOENT) {
			return (0);
		}
		printerr ("cannot read %s (%s)\n", path, strerror (errno));
		return (-1);
	}
	while (res == 0 && fgets (line, sizeof (line), fp) != NULL) {
		char* key = trim (line);
		char* val;

		if (key[0] == '\0' || key[0] == '#') {
			continue;
		}
		val = strchr (key, '=');
		if (val == NULL) {
			printwarn ("a line of %s without '=' is ignored\n", path);
			continue;
		}
		*val++ = '\0';
		key = trim (key);
		val = trim (val);

		if (val[0] == '\0' || strlen (val) >= PATH_MAX) {
			printerr ("%s of %s has an invalid value\n", key, path);
			res = -1;
		} else if (strcmp (key, "CHUNK_FILE") == 0) {
			strcpy (chunk_file, val);
		} else if (strcmp (key, "CSV_DIR") == 0) {
			strcpy (csv_dir, val);
		} else if (strcmp (key, "CSV_ROTATE_INTERVAL") == 0) {
			char* endp;
			long sec = strtol (val, &endp, 10);

			if (*endp != '\0' ||
				sec < CefC_CollectLog_Rotate_Min || sec > CefC_CollectLog_Rotate_Max) {
				printerr ("CSV_ROTATE_INTERVAL of %s must be from %d to %d\n",
					path, CefC_CollectLog_Rotate_Min, CefC_CollectLog_Rotate_Max);
				res = -1;
			} else {
				*rotate_sec = (uint32_t) sec;
			}
		} else {
			printwarn ("unknown parameter %s of %s is ignored\n", key, path);
		}
	}
	fclose (fp);

	return (res);
}

#ifdef REFLEXIVE_FORWARDING
/*--------------------------------------------------------------------------------------
	Sessions
----------------------------------------------------------------------------------------*/
static void
session_close (
	CefT_CollectLog_Session* s
) {
	free (s->got);
	memset (s, 0, sizeof (CefT_CollectLog_Session));
}

/* Shows and saves what was received.  Returns a negative value if it cannot be saved */
static int
results_update (
	CefT_CollectLog* cl
) {
	int res;

	res = cef_collectlog_table_csv_write (cl->tbl, cl->chunk_file);
	cef_collectlog_table_print_changed (cl->tbl, cl->chunk_file);
	cef_collectlog_table_prune (cl->tbl, now_us ());

	return (res);
}

/* Drops an incomplete session.  The parts which were received are kept */
static void
session_drop (
	CefT_CollectLog* cl,
	CefT_CollectLog_Session* s,
	const char* reason
) {
	printwarn ("a session is dropped (%s), %u of %u parts were received\n",
		reason, s->got_num, s->part_num);
	session_close (s);
	results_update (cl);
}

static void
send_reflexive_interest (
	CefT_CollectLog* cl,
	const CefT_CollectLog_Session* s,
	uint32_t chunk
) {
	memcpy (cl->pm_ri->name, s->rnp, sizeof (s->rnp));
	cl->pm_ri->name_len = sizeof (s->rnp);
	cl->pm_ri->chunk_num_f = 1;
	cl->pm_ri->chunk_num = chunk;
	cef_client_interest_input (cl->fhdl, cl->poh_ri, cl->pm_ri);
}

/* Sends Reflexive Interests for the next parts while the pipeline has room */
static void
session_fill (
	CefT_CollectLog* cl,
	CefT_CollectLog_Session* s,
	uint64_t now
) {
	/* Until the number of parts is known, only the first window is requested */
	uint32_t limit = (s->part_num > 0) ? s->part_num : CefC_CollectLog_Pipeline;
	int i;

	for (i = 0 ; i < CefC_CollectLog_Pipeline && s->next_chunk < limit ; i++) {
		CefT_CollectLog_Req* r = &s->req[i];

		if (r->used) {
			continue;
		}
		r->used = 1;
		r->chunk = s->next_chunk++;
		r->retries = 0;
		r->sent_us = now;
		send_reflexive_interest (cl, s, r->chunk);
	}
}

/* Sends Trigger Data: without a chunk number it ends the session at the sender */
static void
send_trigger_data (
	CefT_CollectLog* cl,
	const CefT_CollectLog_Session* s,
	int chunk_f,
	uint32_t chunk
) {
	CefT_CcnMsg_MsgBdy* pm = cl->pm_td;

	memcpy (pm->name, s->reg->name, s->reg->name_len);
	memcpy (&pm->name[s->reg->name_len], s->rnp, sizeof (s->rnp));
	pm->name_len = (uint16_t) (s->reg->name_len + sizeof (s->rnp));
	pm->chunk_num_f = chunk_f;
	pm->chunk_num = chunk;
	cef_client_object_input (cl->fhdl, cl->poh_td, pm);
}

static void
trigger_interest_process (
	CefT_CollectLog* cl,
	const CefT_CcnMsg_MsgBdy* pm,
	uint64_t now
) {
	const CefT_CollectLog_RegName* reg = NULL;
	CefT_CollectLog_Session* s = NULL;
	CefT_CollectLog_Session* vacant = NULL;
	const unsigned char* rnp;
	int i;

	if ((uint32_t) pm->rnp_pos + CefC_CollectLog_Rnp_TlvLen > pm->name_len) {
		return;
	}
	rnp = &pm->name[pm->rnp_pos];
	if (((rnp[2] << 8) | rnp[3]) != CefC_RNP_Len) {
		return;
	}
	for (i = 0 ; i < cl->reg_num ; i++) {
		if (cl->reg[i].name_len == pm->rnp_pos &&
			memcmp (cl->reg[i].name, pm->name, pm->rnp_pos) == 0) {
			reg = &cl->reg[i];
			break;
		}
	}
	if (reg == NULL) {
		return;
	}
	for (i = 0 ; i < CefC_CollectLog_Session_Max ; i++) {
		if (!cl->session[i].used) {
			if (vacant == NULL) {
				vacant = &cl->session[i];
			}
		} else if (memcmp (cl->session[i].rnp, rnp, CefC_CollectLog_Rnp_TlvLen) == 0) {
			s = &cl->session[i];
			break;
		}
	}

	if (s != NULL) {
		s->last_rx_us = now;
		/* Answers the keepalive of the sender */
		if (pm->chunk_num_f) {
			send_trigger_data (cl, s, 1, pm->chunk_num);
		}
		return;
	}
	/* Only a Trigger Interest without a chunk number starts a session */
	if (pm->chunk_num_f) {
		return;
	}
	if (vacant == NULL) {
		if (now - cl->limit_warn_us >= CefC_CollectLog_Warn_Us) {
			printwarn ("%d sessions are in progress, a new one is ignored\n",
				CefC_CollectLog_Session_Max);
			cl->limit_warn_us = now;
		}
		return;
	}
	vacant->used = 1;
	vacant->reg = reg;
	vacant->last_rx_us = now;
	memcpy (vacant->rnp, rnp, CefC_CollectLog_Rnp_TlvLen);
	session_fill (cl, vacant, now);
}

/* Merges one part.  Returns a negative value if it cannot be kept */
static int
part_accept (
	CefT_CollectLog* cl,
	const unsigned char* payload,
	size_t len,
	uint64_t now
) {
	int res;

	if (len > CefC_CollectLog_Part_Max ||
		memchr (payload, '\n', len) != NULL || memchr (payload, '\r', len) != NULL) {
		printwarn ("an invalid part is discarded\n");
		return (0);
	}
	res = cef_collectlog_table_merge_part (cl->tbl, (const char*) payload, len, now);
	if (res == -1) {
		printwarn ("an invalid part is discarded\n");
		return (0);
	}
	if (res < 0) {
		printerr ("no memory to merge a part\n");
		return (-1);
	}

	return (0);
}

static void
reflexive_data_process (
	CefT_CollectLog* cl,
	const CefT_CcnMsg_MsgBdy* pm,
	uint64_t now
) {
	CefT_CollectLog_Session* s = NULL;
	uint32_t chunk;
	int i;

	if (pm->name_len < CefC_CollectLog_Rnp_TlvLen || !pm->chunk_num_f) {
		return;
	}
	for (i = 0 ; i < CefC_CollectLog_Session_Max ; i++) {
		if (cl->session[i].used &&
			memcmp (cl->session[i].rnp, pm->name, CefC_CollectLog_Rnp_TlvLen) == 0) {
			s = &cl->session[i];
			break;
		}
	}
	if (s == NULL) {
		return;
	}
	s->last_rx_us = now;

	/* The first Reflexive Data tells the number of parts */
	if (s->part_num == 0) {
		uint64_t num;

		if (!pm->end_chunk_num_f) {
			return;
		}
		num = (uint64_t) pm->end_chunk_num + 1;
		if (num > CefC_CollectLog_Part_Num_Max) {
			session_drop (cl, s, "too many parts");
			return;
		}
		s->got = (uint8_t*) calloc ((size_t) num, 1);
		if (s->got == NULL) {
			session_drop (cl, s, "no memory");
			return;
		}
		s->part_num = (uint32_t) num;
		for (i = 0 ; i < CefC_CollectLog_Pipeline ; i++) {
			if (s->req[i].used && s->req[i].chunk >= s->part_num) {
				s->req[i].used = 0;
			}
		}
	}
	chunk = (uint32_t) pm->chunk_num;
	if (chunk >= s->part_num || s->got[chunk]) {
		return;
	}
	if (part_accept (cl, pm->payload, pm->payload_len, now) < 0) {
		/* No Trigger Data: the sender must not take this report as received */
		session_drop (cl, s, "a part could not be stored");
		return;
	}
	s->got[chunk] = 1;
	s->got_num++;
	for (i = 0 ; i < CefC_CollectLog_Pipeline ; i++) {
		if (s->req[i].used && s->req[i].chunk == chunk) {
			s->req[i].used = 0;
		}
	}

	if (s->got_num < s->part_num) {
		session_fill (cl, s, now);
		return;
	}
	/* With -f the results are on the disk before the sender is told that they were received */
	if (results_update (cl) == 0) {
		send_trigger_data (cl, s, 0, 0);
	}
	session_close (s);
}

/* Resends the Reflexive Interests and drops the sessions which stopped */
static void
sessions_tick (
	CefT_CollectLog* cl,
	uint64_t now
) {
	int i, j;

	for (i = 0 ; i < CefC_CollectLog_Session_Max ; i++) {
		CefT_CollectLog_Session* s = &cl->session[i];

		if (!s->used) {
			continue;
		}
		if (now - s->last_rx_us >= CefC_CollectLog_Idle_Us && now > s->last_rx_us) {
			session_drop (cl, s, "nothing was received");
			continue;
		}
		for (j = 0 ; j < CefC_CollectLog_Pipeline ; j++) {
			CefT_CollectLog_Req* r = &s->req[j];

			if (!r->used || now < r->sent_us + CefC_CollectLog_Resend_Us) {
				continue;
			}
			if (r->retries >= CefC_CollectLog_Retry_Max) {
				session_drop (cl, s, "a Reflexive Interest was not answered");
				break;
			}
			r->retries++;
			r->sent_us = now;
			send_reflexive_interest (cl, s, r->chunk);
		}
	}
}

static void
messages_init (
	CefT_CollectLog* cl
) {
	cl->pm_ri->hoplimit = 32;
	Cef_Int_Regular (*cl->pm_ri);
	cl->poh_ri->lifetime_f = 1;
	cl->poh_ri->lifetime = CefC_Default_LifetimeSec * 1000;

	cl->pm_td->hoplimit = 32;
	cl->pm_td->expiry_f = 1;
	cl->pm_td->expiry = 0;
	cl->poh_td->lifetime_f = 1;
	cl->poh_td->lifetime = 0;
	cl->poh_td->cachetime_f = 1;
	cl->poh_td->cachetime = 0;
}

/*--------------------------------------------------------------------------------------
	Main loop of receiving
----------------------------------------------------------------------------------------*/
static int
receive_loop (
	CefT_CollectLog* cl
) {
	CefT_CcnMsg_OptHdr* poh;
	CefT_CcnMsg_MsgBdy* pm;
	unsigned char* rxbuf;
	unsigned char* frame;
	size_t rxlen = 0;
	int res = -1;
	int i;

	poh = (CefT_CcnMsg_OptHdr*) malloc (sizeof (CefT_CcnMsg_OptHdr));
	pm = (CefT_CcnMsg_MsgBdy*) malloc (sizeof (CefT_CcnMsg_MsgBdy));
	rxbuf = (unsigned char*) malloc (CefC_CollectLog_RxBuf_Size);
	frame = (unsigned char*) malloc (CefC_Max_Msg_Size);
	cl->poh_ri = (CefT_CcnMsg_OptHdr*) calloc (1, sizeof (CefT_CcnMsg_OptHdr));
	cl->pm_ri = (CefT_CcnMsg_MsgBdy*) calloc (1, sizeof (CefT_CcnMsg_MsgBdy));
	cl->poh_td = (CefT_CcnMsg_OptHdr*) calloc (1, sizeof (CefT_CcnMsg_OptHdr));
	cl->pm_td = (CefT_CcnMsg_MsgBdy*) calloc (1, sizeof (CefT_CcnMsg_MsgBdy));
	if (!poh || !pm || !rxbuf || !frame || !cl->poh_ri || !cl->pm_ri || !cl->poh_td || !cl->pm_td) {
		printerr ("no memory\n");
		goto end;
	}
	messages_init (cl);

	for (i = 0 ; i < cl->reg_num ; i++) {
		cef_client_name_reg (cl->fhdl, CefC_T_OPT_APP_REG, cl->reg[i].name, cl->reg[i].name_len);
	}
	printlog ("Waiting for reports\n");

	while (app_running_f) {
		uint64_t now;
		size_t pos = 0;
		int n;

		errno = 0;
		n = cef_client_read_core (cl->fhdl, &rxbuf[rxlen],
				(int) (CefC_CollectLog_RxBuf_Size - rxlen), CefC_CollectLog_Poll_Ms);
		if (n < 0 && n != -EAGAIN && n != -EINTR && errno != EAGAIN && errno != EINTR) {
			printerr ("the connection to cefnetd was closed\n");
			goto end;
		}
		if (n > 0) {
			rxlen += (size_t) n;
		}
		now = now_us ();

		/* Processes the frames in the buffer */
		while (rxlen - pos >= sizeof (struct fixed_hdr)) {
			struct fixed_hdr* fh = (struct fixed_hdr*) &rxbuf[pos];
			size_t pkt_len;
			int hdr_len;
			int type;

			if (fh->ccn_ver != CefC_Version || fh->type > CefC_PT_MAX) {
				pos++;
				continue;
			}
			pkt_len = ntohs (fh->pkt_len);
			if (pkt_len < sizeof (struct fixed_hdr) || pkt_len > CefC_Max_Msg_Size) {
				pos++;
				continue;
			}
			if (pkt_len > rxlen - pos) {
				break;
			}
			hdr_len = fh->hdr_len;
			type = fh->type;
			memcpy (frame, &rxbuf[pos], pkt_len);
			pos += pkt_len;

			if (hdr_len > (int) pkt_len) {
				continue;
			}
			memset (poh, 0, sizeof (CefT_CcnMsg_OptHdr));
			memset (pm, 0, sizeof (CefT_CcnMsg_MsgBdy));
			if (cef_frame_message_parse (frame, (uint16_t) (pkt_len - hdr_len),
					(uint16_t) hdr_len, poh, pm, type) < 0) {
				continue;
			}
			if (type == CefC_PT_INTEREST && pm->rnp_pos > 0) {
				trigger_interest_process (cl, pm, now);
			} else if (type == CefC_PT_OBJECT && pm->rnp_pos == 0) {
				reflexive_data_process (cl, pm, now);
			}
		}
		rxlen -= pos;
		memmove (rxbuf, rxbuf + pos, rxlen);

		sessions_tick (cl, now);
	}
	res = 0;

	for (i = 0 ; i < cl->reg_num ; i++) {
		cef_client_name_reg (cl->fhdl, CefC_T_OPT_APP_DEREG, cl->reg[i].name, cl->reg[i].name_len);
	}
	usleep (100000);

end:
	for (i = 0 ; i < CefC_CollectLog_Session_Max ; i++) {
		session_close (&cl->session[i]);
	}
	free (poh);
	free (pm);
	free (rxbuf);
	free (frame);
	free (cl->poh_ri);
	free (cl->pm_ri);
	free (cl->poh_td);
	free (cl->pm_td);

	return (res);
}
#endif // REFLEXIVE_FORWARDING

/****************************************************************************************
 ****************************************************************************************/
int main (
	int argc,
	char** argv
) {
	static CefT_CollectLog cl;
	const char* uris[CefC_CollectLog_Uri_Num];
	const char* chunk_arg = NULL;
	const char* csv_arg = NULL;
	const char* conf_dir = NULL;
	char chunk_conf[PATH_MAX] = CefC_CollectLog_Chunk_File;
	char csv_conf[PATH_MAX] = CefC_CollectLog_Csv_Dir;
	char chunk_file[PATH_MAX];
	char csv_dir[PATH_MAX];
	char conf_path[PATH_MAX] = {0};
	uint32_t rotate_sec = CefC_CollectLog_Rotate_Def;
	int port_num = CefC_Unset_Port;
	int uri_num = 0;
	int save_f = 0;
	int ret = 1;
	int i;

	/*------------------------------------------
		Options
	--------------------------------------------*/
	for (i = 1 ; i < argc ; i++) {
		const char* arg = argv[i];
		const char** val = NULL;

		if (strcmp (arg, "-h") == 0) {
			print_usage (stdout);
			return (0);
		} else if (strcmp (arg, "-f") == 0) {
			save_f = 1;
			/* The directory is optional: an option or a URI does not belong to -f */
			if (i + 1 < argc && argv[i + 1][0] != '-' && strstr (argv[i + 1], ":/") == NULL) {
				csv_arg = argv[++i];
			}
			continue;
		} else if (strcmp (arg, "-m") == 0) {
			val = &chunk_arg;
		} else if (strcmp (arg, "-d") == 0) {
			val = &conf_dir;
		} else if (strcmp (arg, "-p") == 0) {
			if (i + 1 == argc) {
				printerr ("[-p] has no parameter.\n");
				print_usage (stderr);
				return (1);
			}
			port_num = atoi (argv[++i]);
			continue;
		} else if (arg[0] == '-') {
			printerr ("unknown option (%s) is specified.\n", arg);
			print_usage (stderr);
			return (1);
		} else {
			if (uri_num >= CefC_CollectLog_Uri_Num) {
				printerr ("too many URIs.\n");
				return (1);
			}
			uris[uri_num++] = arg;
			continue;
		}
		if (*val != NULL || i + 1 == argc || strlen (argv[i + 1]) >= PATH_MAX) {
			printerr ("[%s] is duplicated or has an invalid parameter.\n", arg);
			print_usage (stderr);
			return (1);
		}
		*val = argv[++i];
	}
	if (uri_num == 0) {
		printerr ("uri is not specified.\n");
		print_usage (stderr);
		return (1);
	}
	if (conf_dir != NULL) {
		strcpy (conf_path, conf_dir);
	}

	/*------------------------------------------
		Cefore
	--------------------------------------------*/
	cef_log_init ("cefcollectlog", 1);
	cef_log_init2 (conf_path, 1/* for CEFNETD */);
	cef_frame_init ();
	for (i = 0 ; i < uri_num ; i++) {
		size_t uri_len = strlen (uris[i]);

		/* It would add an empty component, so no report would match */
		if (uri_len > 0 && uris[i][uri_len - 1] == '/') {
			printerr ("Invalid URI is specified (%s). It is illegal for a URI to end with /.\n",
				uris[i]);
			return (1);
		}
		if (reg_name_set (uris[i], &cl.reg[cl.reg_num]) < 0) {
			printerr ("Invalid URI is specified (%s).\n", uris[i]);
			return (1);
		}
		cl.reg_num++;
	}

#ifndef REFLEXIVE_FORWARDING
	(void) port_num;
	printerr ("Reflexive Forwarding is disabled in this build.\n");
	return (1);
#else // REFLEXIVE_FORWARDING
	if (cef_client_init (port_num, conf_path) < 0) {
		printerr ("Failed to init the client package.\n");
		return (1);
	}
	cl.fhdl = cef_client_connect ();
	if (cl.fhdl < 1) {
		printerr ("cefnetd is not running.\n");
		return (1);
	}

	/*
	 * Like the other tools, this one may be installed set-user-ID to connect to cefnetd.
	 * Files are read and written only with the rights of the user who started it.
	 */
	if (setgid (getgid ()) != 0 || setuid (getuid ()) != 0) {
		printerr ("cannot drop the privileges (%s)\n", strerror (errno));
		return (1);
	}

	/*------------------------------------------
		Settings: the command line overrides cefcollectlog.conf
	--------------------------------------------*/
	cef_client_config_dir_get (conf_path);
	if (config_read (conf_path, chunk_conf, csv_conf, &rotate_sec) < 0 ||
		path_expand ((chunk_arg != NULL) ? chunk_arg : chunk_conf, chunk_file) < 0) {
		goto end;
	}
	if (save_f) {
		if (path_expand ((csv_arg != NULL) ? csv_arg : csv_conf, csv_dir) < 0) {
			goto end;
		}
		if (mkdir (csv_dir, 0755) != 0 && errno != EEXIST) {
			printerr ("cannot create %s (%s)\n", csv_dir, strerror (errno));
			goto end;
		}
		if (access (csv_dir, W_OK | X_OK) != 0) {
			printerr ("cannot write in %s (%s)\n", csv_dir, strerror (errno));
			goto end;
		}
		printlog ("Results are saved in %s\n", csv_dir);
	}
	cl.chunk_file = chunk_file;
	cl.tbl = cef_collectlog_table_create (save_f ? csv_dir : NULL, rotate_sec);
	if (cl.tbl == NULL) {
		printerr ("no memory\n");
		goto end;
	}
	if (cef_collectlog_table_csv_load (cl.tbl, now_us ()) < 0) {
		printerr ("cannot read the files of %s (%s)\n", csv_dir, strerror (errno));
		goto end;
	}

	signal (SIGINT, sigcatch);
	signal (SIGTERM, sigcatch);
	signal (SIGPIPE, SIG_IGN);

	if (receive_loop (&cl) == 0) {
		ret = 0;
	}
	/* The parts of the sessions which did not complete */
	if (results_update (&cl) < 0) {
		ret = 1;
	}
	printlog ("Terminate\n");

end:
	cef_client_close (cl.fhdl);
	cef_collectlog_table_destroy (cl.tbl);

	return (ret);
#endif // REFLEXIVE_FORWARDING
}
