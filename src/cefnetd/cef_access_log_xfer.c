/*
 * cef_access_log_xfer.c
 *
 * Transfer of the access log snapshots.  See cef_access_log_xfer.h for the overview and
 * "doc/Access Log Transfer Design.md" for the design.
 */

/****************************************************************************************
 Include Files
 ****************************************************************************************/
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cefore/cef_define.h>
#include <cefore/cef_frame.h>
#include <cefore/cef_client.h>
#include <cefore/cef_face.h>
#include <cefore/cef_log.h>
#include <cefore/cef_pthread.h>

#include "cef_access_log_xfer.h"

/****************************************************************************************
 Macros
 ****************************************************************************************/

#define CefC_AccessLog_Part_Max			4096	/* Max bytes of one JSON part				*/
#define CefC_AccessLog_Part_HdrMax		512		/* Budget of the fixed fields of a part		*/
#define CefC_AccessLog_Part_Budget		(CefC_AccessLog_Part_Max - CefC_AccessLog_Part_HdrMax - 2)
#define CefC_AccessLog_Schema_Version	1

#define CefC_AccessLog_TI_Lifetime_Ms	2000	/* Lifetime of the Trigger Interest			*/
#define CefC_AccessLog_TI_Resend_Us		1000000	/* Lifetime - 1 second (t-PIT margin)		*/
#define CefC_AccessLog_Poll_Ms			100		/* Granularity of waits (stop check)		*/
#define CefC_AccessLog_Tcp_Timeout_Ms	3000	/* Timeout of connect						*/
#define CefC_AccessLog_Tcp_Send_Ms		10000	/* Time limit to send all parts				*/
#define CefC_AccessLog_Warn_Interval_Us	60000000ULL	/* Warning interval per destination	*/
#define CefC_AccessLog_Warn_Slots		16
#define CefC_AccessLog_RxBuf_Size		(CefC_Max_Msg_Size * 2)
#define CefC_AccessLog_Dequeue_Ms		500

/****************************************************************************************
 Structure Declarations
 ****************************************************************************************/

/* Rate limit of the warnings of one destination */
typedef struct {
	char		key[CefC_AccessLog_Uri_Max];
	uint64_t	last_us;
	uint32_t	suppressed;
} CefT_AccessLog_WarnSlot;

struct CefT_AccessLog_Xfer {
	CefT_AccessLog*	al;
	char			router_id_json[CefC_Max_Log_Tag_Size * 6 + 1];	/* JSON-escaped LOG_TAG_NAME	*/
	uint32_t		dest_depth;
	uint32_t		retry_max;
	CefT_AccessLog_DestRule	rules[CefC_AccessLog_Max_DestRules];
	uint32_t		rule_num;
	pthread_t		thread;
	int				started;
	volatile int	stop;
	CefT_AccessLog_WarnSlot	warn[CefC_AccessLog_Warn_Slots];
	uint32_t		warn_next;
};

/* A snapshot entry with its destination (used for sorting) */
typedef struct {
	const CefT_AccessLog_SnapEntry*	e;
	const unsigned char*			name;
	const CefT_AccessLog_DestRule*	tcp;			/* TCP destination, NULL: ICN				*/
	const unsigned char*			dest;			/* ICN: report Name, or Producer namespace	*/
	uint16_t						dest_len;
	int								derived;		/* 1: dest is the Producer namespace		*/
} CefT_AccessLog_Item;

/* JSON parts of one report (one window, destination and revision) */
typedef struct {
	char*		buf;			/* "contents" arrays of all parts							*/
	size_t		len;
	size_t		cap;
	uint32_t*	part_off;		/* [part_num]												*/
	uint32_t*	part_len;
	uint32_t	part_num;
	uint32_t	part_cap;
} CefT_AccessLog_Report;

/****************************************************************************************
 Static Function Declarations
 ****************************************************************************************/

static void* cef_access_log_xfer_thread (void* arg);
static void cef_access_log_xfer_process (CefT_AccessLog_Xfer* x, const CefT_AccessLog_Snapshot* snap);
static int cef_access_log_item_cmp (const void* a, const void* b);
static void cef_access_log_resolve_dest (const CefT_AccessLog_Xfer* x, CefT_AccessLog_Item* item);
static int cef_access_log_dest_cmp (const CefT_AccessLog_Item* a, const CefT_AccessLog_Item* b);
static int cef_access_log_same_name (const CefT_AccessLog_Item* a, const CefT_AccessLog_Item* b);
static int cef_access_log_rule_match (const CefT_AccessLog_Xfer* x, const unsigned char* name, uint16_t name_len);
static uint16_t cef_access_log_prefix_len (const unsigned char* name, uint16_t name_len, uint32_t depth);
static int cef_access_log_derived_dest (const unsigned char* prefix, uint16_t prefix_len, unsigned char* out);
static int cef_access_log_report_build (CefT_AccessLog_Report* rep, const CefT_AccessLog_Item* items, size_t n);
static int cef_access_log_report_add (CefT_AccessLog_Report* rep, const char* text, size_t len);
static void cef_access_log_report_free (CefT_AccessLog_Report* rep);
static int cef_access_log_part_render (const CefT_AccessLog_Xfer* x, const CefT_AccessLog_Snapshot* snap, const CefT_AccessLog_Report* rep, uint32_t idx, char* out);
static int cef_access_log_send_tcp (CefT_AccessLog_Xfer* x, const CefT_AccessLog_DestRule* rule, const CefT_AccessLog_Snapshot* snap, const CefT_AccessLog_Report* rep, char* err, size_t err_size);
static int cef_access_log_send_icn (CefT_AccessLog_Xfer* x, const unsigned char* dest, uint16_t dest_len, const CefT_AccessLog_Snapshot* snap, const CefT_AccessLog_Report* rep, char* err, size_t err_size);
static void cef_access_log_warn (CefT_AccessLog_Xfer* x, const char* dest, const CefT_AccessLog_Snapshot* snap, const char* reason);
static uint64_t cef_access_log_now_us (void);
static void cef_access_log_json_escape (const char* in, char* out, size_t out_size);
static int cef_access_log_put_segment (unsigned char* out, const char* seg);

/****************************************************************************************
 Functions
 ****************************************************************************************/

/*--------------------------------------------------------------------------------------
	Parses the value of ACCESS_LOG_DEST: <prefix>,<destination>
----------------------------------------------------------------------------------------*/
int
cef_access_log_dest_parse (
	const char* value,
	CefT_AccessLog_DestRule* rule
) {
	const char* comma;
	char prefix_uri[CefC_NAME_BUFSIZ];
	char dest[CefC_NAME_BUFSIZ];
	unsigned char* work;
	size_t plen;
	int res;

	memset (rule, 0, sizeof (CefT_AccessLog_DestRule));
	comma = strchr (value, ',');
	if (comma == NULL || comma == value || comma[1] == '\0' || strchr (comma + 1, ',') != NULL) {
		return (-1);
	}
	plen = (size_t) (comma - value);
	if (plen >= sizeof (prefix_uri) || strlen (comma + 1) >= sizeof (dest)) {
		return (-1);
	}
	memcpy (prefix_uri, value, plen);
	prefix_uri[plen] = '\0';
	strcpy (dest, comma + 1);

	work = (unsigned char*) malloc (CefC_Max_Length);
	if (work == NULL) {
		return (-1);
	}

	/* Prefix */
	if (strncmp (prefix_uri, "ccnx:/", 6) != 0) {
		free (work);
		return (-1);
	}
	if (strcmp (prefix_uri, "ccnx:/") == 0) {
		rule->prefix_len = 0;
	} else {
		res = cef_frame_conversion_uri_to_name (prefix_uri, work);
		if (res <= 0 || res > CefC_NAME_MAXLEN) {
			free (work);
			return (-1);
		}
		memcpy (rule->prefix, work, res);
		rule->prefix_len = (uint16_t) res;
	}

	/* Destination */
	if (strncmp (dest, "tcp://", 6) == 0) {
		const char* hp = dest + 6;
		const char* colon;
		size_t hlen;
		char* endp;
		long port;

		if (hp[0] == '[') {
			const char* rb = strchr (hp, ']');
			if (rb == NULL || rb[1] != ':') {
				free (work);
				return (-1);
			}
			hp++;
			hlen = (size_t) (rb - hp);
			colon = rb + 1;
		} else {
			colon = strrchr (hp, ':');
			if (colon == NULL) {
				free (work);
				return (-1);
			}
			hlen = (size_t) (colon - hp);
		}
		port = strtol (colon + 1, &endp, 10);
		if (hlen == 0 || hlen >= sizeof (rule->tcp_host) || *endp != '\0' ||
			colon[1] == '\0' || port < 1 || port > 65535) {
			free (work);
			return (-1);
		}
		memcpy (rule->tcp_host, hp, hlen);
		rule->tcp_host[hlen] = '\0';
		snprintf (rule->tcp_port, sizeof (rule->tcp_port), "%ld", port);
		rule->is_tcp = 1;

		/*
		 * Only a numeric address: a name lookup has no time limit, and it would delay
		 * the following reports and the stop of cefnetd.
		 */
		{
			struct addrinfo hints;
			struct addrinfo* ai = NULL;

			memset (&hints, 0, sizeof (hints));
			hints.ai_flags = AI_NUMERICHOST;
			hints.ai_socktype = SOCK_STREAM;
			if (getaddrinfo (rule->tcp_host, rule->tcp_port, &hints, &ai) != 0) {
				free (work);
				return (-1);
			}
			freeaddrinfo (ai);
		}
	} else if (strncmp (dest, "ccnx:/", 6) == 0) {
		res = cef_frame_conversion_uri_to_name (dest, work);
		if (res <= 0 || res > CefC_NAME_MAXLEN - CefC_S_TLF - CefC_RNP_Len) {
			free (work);
			return (-1);
		}
		/* Otherwise the report session would be tagged and recorded */
		if (!cef_access_log_is_reserved_name (work, (uint16_t) res)) {
			free (work);
			return (-1);
		}
		memcpy (rule->report_name, work, res);
		rule->report_name_len = (uint16_t) res;
	} else {
		free (work);
		return (-1);
	}
	free (work);

	return (0);
}

/*--------------------------------------------------------------------------------------
	Creates the transfer handle
----------------------------------------------------------------------------------------*/
CefT_AccessLog_Xfer*
cef_access_log_xfer_create (
	CefT_AccessLog* al,
	const char* router_id,
	uint32_t dest_depth,
	uint32_t retry_max,
	uint32_t jitter_sec,
	const CefT_AccessLog_DestRule* rules,
	uint32_t rule_num
) {
	CefT_AccessLog_Xfer* x;

	if (al == NULL || router_id == NULL || rule_num > CefC_AccessLog_Max_DestRules) {
		return (NULL);
	}
	x = (CefT_AccessLog_Xfer*) calloc (1, sizeof (CefT_AccessLog_Xfer));
	if (x == NULL) {
		return (NULL);
	}
	x->al = al;
	cef_access_log_json_escape (router_id, x->router_id_json, sizeof (x->router_id_json));
	x->dest_depth = dest_depth;
	x->retry_max = retry_max;
	cef_access_log_set_final_delay (al, jitter_sec);
	if (rule_num > 0) {
		memcpy (x->rules, rules, sizeof (CefT_AccessLog_DestRule) * rule_num);
	}
	x->rule_num = rule_num;

	return (x);
}

/*--------------------------------------------------------------------------------------
	Starts the transfer thread
----------------------------------------------------------------------------------------*/
int
cef_access_log_xfer_start (
	CefT_AccessLog_Xfer* x
) {
	if (x == NULL || x->started) {
		return (-1);
	}
	x->stop = 0;
	if (cef_pthread_create (&x->thread, NULL, cef_access_log_xfer_thread, x) != 0) {
		cef_log_write (CefC_Log_Error, "Access log: failed to create the transfer thread\n");
		return (-1);
	}
	x->started = 1;

	return (0);
}

/*--------------------------------------------------------------------------------------
	Stops and joins the transfer thread
----------------------------------------------------------------------------------------*/
void
cef_access_log_xfer_stop (
	CefT_AccessLog_Xfer* x
) {
	if (x == NULL || !x->started) {
		return;
	}
	x->stop = 1;
	cef_access_log_stop (x->al);
	pthread_join (x->thread, NULL);
	x->started = 0;
}

/*--------------------------------------------------------------------------------------
	Destroys the transfer handle
----------------------------------------------------------------------------------------*/
void
cef_access_log_xfer_destroy (
	CefT_AccessLog_Xfer* x
) {
	if (x == NULL) {
		return;
	}
	cef_access_log_xfer_stop (x);
	free (x);
}

/*--------------------------------------------------------------------------------------
	Transfer thread: takes the snapshots out of the queue one by one
----------------------------------------------------------------------------------------*/
static void*
cef_access_log_xfer_thread (
	void* arg
) {
	CefT_AccessLog_Xfer* x = (CefT_AccessLog_Xfer*) arg;
	CefT_AccessLog_Snapshot* snap;

	while (!x->stop) {
		snap = cef_access_log_dequeue (x->al, CefC_AccessLog_Dequeue_Ms);
		if (snap == NULL) {
			continue;
		}
		cef_access_log_xfer_process (x, snap);
		cef_access_log_snapshot_free (snap);
	}

	return (NULL);
}

/*--------------------------------------------------------------------------------------
	Groups a snapshot by Contents Name and destination, and sends the reports
----------------------------------------------------------------------------------------*/
static void
cef_access_log_xfer_process (
	CefT_AccessLog_Xfer* x,
	const CefT_AccessLog_Snapshot* snap
) {
	CefT_AccessLog_Item* items;
	size_t n = snap->entry_num;
	size_t i, j;
	unsigned char* dest;
	char uri[CefC_AccessLog_Uri_Max];

	items = (CefT_AccessLog_Item*) malloc (sizeof (CefT_AccessLog_Item) * n);
	dest = (unsigned char*) malloc (CefC_NAME_MAXLEN);
	if (items == NULL || dest == NULL) {
		cef_log_write (CefC_Log_Warn,
			"Access log: no memory to send the snapshot of window_id=%llu\n",
			(unsigned long long) (snap->window_start / 1000000ULL));
		free (items);
		free (dest);
		return;
	}

	/* Resolves the destination of each entry */
	for (i = 0; i < n; i++) {
		const CefT_AccessLog_SnapEntry* e = &snap->entries[i];
		items[i].e = e;
		items[i].name = &snap->names[e->name_off];
		cef_access_log_resolve_dest (x, &items[i]);
	}
	qsort (items, n, sizeof (CefT_AccessLog_Item), cef_access_log_item_cmp);

	/* One report per destination (the items of a destination are adjacent) */
	for (i = 0; i < n && !x->stop; i = j) {
		CefT_AccessLog_Report rep;
		char dest_desc[CefC_AccessLog_Uri_Max];
		int res;
		char err[128];

		for (j = i + 1; j < n && cef_access_log_dest_cmp (&items[i], &items[j]) == 0; j++) {
			;
		}

		memset (&rep, 0, sizeof (rep));
		err[0] = '\0';
		if (cef_access_log_report_build (&rep, &items[i], j - i) < 0) {
			cef_log_write (CefC_Log_Warn,
				"Access log: no memory to build the report of window_id=%llu\n",
				(unsigned long long) (snap->window_start / 1000000ULL));
			cef_access_log_report_free (&rep);
			continue;
		}

		if (items[i].tcp != NULL) {
			const CefT_AccessLog_DestRule* rule = items[i].tcp;
			snprintf (dest_desc, sizeof (dest_desc), "tcp://%s:%s", rule->tcp_host, rule->tcp_port);
			res = cef_access_log_send_tcp (x, rule, snap, &rep, err, sizeof (err));
		} else {
			int dest_len;
			if (items[i].derived) {
				dest_len = cef_access_log_derived_dest (items[i].dest, items[i].dest_len, dest);
			} else {
				dest_len = items[i].dest_len;
				memcpy (dest, items[i].dest, dest_len);
			}
			if (dest_len <= 0) {
				cef_log_write (CefC_Log_Warn,
					"Access log: the report Name of window_id=%llu is too long, the report is discarded\n",
					(unsigned long long) (snap->window_start / 1000000ULL));
				cef_access_log_report_free (&rep);
				continue;
			}
			uri[0] = '\0';
			cef_frame_conversion_name_to_uri (dest, (unsigned int) dest_len, uri);
			snprintf (dest_desc, sizeof (dest_desc), "%s", uri);
			res = cef_access_log_send_icn (x, dest, (uint16_t) dest_len, snap, &rep, err, sizeof (err));
		}

		if (res < 0) {
			cef_access_log_warn (x, dest_desc, snap, err);
		} else {
			cef_log_write (CefC_Log_Info,
				"Access log: sent window_id=%llu revision=%u final=%d parts=%u to %s\n",
				(unsigned long long) (snap->window_start / 1000000ULL), snap->revision,
				snap->final, rep.part_num, dest_desc);
		}
		cef_access_log_report_free (&rep);
	}

	free (items);
	free (dest);
}

/*--------------------------------------------------------------------------------------
	Sort order: destination, Contents Name, Face-ID
----------------------------------------------------------------------------------------*/
static int
cef_access_log_item_cmp (
	const void* a,
	const void* b
) {
	const CefT_AccessLog_Item* ia = (const CefT_AccessLog_Item*) a;
	const CefT_AccessLog_Item* ib = (const CefT_AccessLog_Item*) b;
	int r;

	r = cef_access_log_dest_cmp (ia, ib);
	if (r != 0) {
		return (r);
	}
	if (ia->e->name_len != ib->e->name_len) {
		return (ia->e->name_len < ib->e->name_len) ? -1 : 1;
	}
	r = memcmp (ia->name, ib->name, ia->e->name_len);
	if (r != 0) {
		return (r);
	}
	if (ia->e->faceid != ib->e->faceid) {
		return (ia->e->faceid < ib->e->faceid) ? -1 : 1;
	}
	return (0);
}

/*--------------------------------------------------------------------------------------
	Resolves the destination of an item.  A derived report Name is represented by the
	Producer namespace; a manual report Name which has the same form is converted to it,
	so that equal destinations are always equal here.
----------------------------------------------------------------------------------------*/
static void
cef_access_log_resolve_dest (
	const CefT_AccessLog_Xfer* x,
	CefT_AccessLog_Item* item
) {
	int rule = cef_access_log_rule_match (x, item->name, item->e->name_len);
	const CefT_AccessLog_DestRule* r;
	unsigned char suffix[64];
	int sl;

	item->tcp = NULL;
	if (rule < 0) {
		item->derived = 1;
		item->dest = item->name;
		item->dest_len = cef_access_log_prefix_len (item->name, item->e->name_len, x->dest_depth);
		return;
	}
	r = &x->rules[rule];
	item->derived = 0;
	if (r->is_tcp) {
		item->tcp = r;
		item->dest = NULL;
		item->dest_len = 0;
		return;
	}
	item->dest = r->report_name;
	item->dest_len = r->report_name_len;
	/* An empty namespace gives the reserved components only */
	sl = cef_access_log_derived_dest (r->report_name, 0, suffix);
	if (sl > 0 && r->report_name_len >= sl &&
		memcmp (&r->report_name[r->report_name_len - sl], suffix, sl) == 0) {
		item->derived = 1;
		item->dest_len = (uint16_t) (r->report_name_len - sl);
	}
}

/* Order of the destinations, 0 if they are the same */
static int
cef_access_log_dest_cmp (
	const CefT_AccessLog_Item* a,
	const CefT_AccessLog_Item* b
) {
	int r;

	if ((a->tcp != NULL) != (b->tcp != NULL)) {
		return (a->tcp != NULL) ? -1 : 1;
	}
	if (a->tcp != NULL) {
		r = strcmp (a->tcp->tcp_host, b->tcp->tcp_host);
		return (r != 0) ? r : strcmp (a->tcp->tcp_port, b->tcp->tcp_port);
	}
	if (a->derived != b->derived) {
		return (a->derived < b->derived) ? -1 : 1;
	}
	if (a->dest_len != b->dest_len) {
		return (a->dest_len < b->dest_len) ? -1 : 1;
	}
	return memcmp (a->dest, b->dest, a->dest_len);
}

static int
cef_access_log_same_name (
	const CefT_AccessLog_Item* a,
	const CefT_AccessLog_Item* b
) {
	return (a->e->name_len == b->e->name_len &&
		memcmp (a->name, b->name, a->e->name_len) == 0);
}

/*--------------------------------------------------------------------------------------
	Finds the manual rule with the longest matching prefix (-1: none).
	The Name TLVs are compared, so the match is on a component boundary.
----------------------------------------------------------------------------------------*/
static int
cef_access_log_rule_match (
	const CefT_AccessLog_Xfer* x,
	const unsigned char* name,
	uint16_t name_len
) {
	int best = -1;
	uint32_t i;

	for (i = 0; i < x->rule_num; i++) {
		const CefT_AccessLog_DestRule* r = &x->rules[i];
		if (r->prefix_len <= name_len && memcmp (name, r->prefix, r->prefix_len) == 0 &&
			(best < 0 || r->prefix_len > x->rules[best].prefix_len)) {
			best = (int) i;
		}
	}

	return (best);
}

/*--------------------------------------------------------------------------------------
	Length of the first "depth" components of the Name (the whole Name if shorter)
----------------------------------------------------------------------------------------*/
static uint16_t
cef_access_log_prefix_len (
	const unsigned char* name,
	uint16_t name_len,
	uint32_t depth
) {
	uint32_t x = 0;
	uint32_t c = 0;

	while (c < depth && x + CefC_S_TLF <= name_len) {
		uint16_t len = (uint16_t) ((name[x + 2] << 8) | name[x + 3]);
		if (x + CefC_S_TLF + len > name_len) {
			break;
		}
		x += CefC_S_TLF + len;
		c++;
	}

	return ((uint16_t) x);
}

/* Appends a Name segment TLV, returns its length */
static int
cef_access_log_put_segment (
	unsigned char* out,
	const char* seg
) {
	uint16_t len = (uint16_t) strlen (seg);

	out[0] = (unsigned char) (CefC_T_NAMESEGMENT >> 8);
	out[1] = (unsigned char) (CefC_T_NAMESEGMENT & 0xff);
	out[2] = (unsigned char) (len >> 8);
	out[3] = (unsigned char) (len & 0xff);
	memcpy (&out[CefC_S_TLF], seg, len);

	return (CefC_S_TLF + len);
}

/*--------------------------------------------------------------------------------------
	Builds <Producer namespace>/_system/access-log/report
----------------------------------------------------------------------------------------*/
static int									/* Returns the length, or -1 if it is too long */
cef_access_log_derived_dest (
	const unsigned char* prefix,
	uint16_t prefix_len,
	unsigned char* out
) {
	int x = prefix_len;

	/* Leaves room for the RNP TLV of the Trigger Interest */
	if (x + 3 * CefC_S_TLF + (int) (strlen (CefC_AccessLog_Rsv_Comp1) + strlen (CefC_AccessLog_Rsv_Comp2)
			+ strlen (CefC_AccessLog_Rsv_Comp3)) > CefC_NAME_MAXLEN - CefC_S_TLF - CefC_RNP_Len) {
		return (-1);
	}
	memcpy (out, prefix, prefix_len);
	x += cef_access_log_put_segment (&out[x], CefC_AccessLog_Rsv_Comp1);
	x += cef_access_log_put_segment (&out[x], CefC_AccessLog_Rsv_Comp2);
	x += cef_access_log_put_segment (&out[x], CefC_AccessLog_Rsv_Comp3);

	return (x);
}

/*--------------------------------------------------------------------------------------
	Builds the "contents" arrays of the parts from the sorted items of one destination
----------------------------------------------------------------------------------------*/
static int
cef_access_log_report_build (
	CefT_AccessLog_Report* rep,
	const CefT_AccessLog_Item* items,
	size_t n
) {
	size_t i = 0;
	size_t j;
	char text[CefC_AccessLog_Part_Budget];
	unsigned char b64[CefC_NAME_MAXLEN * 2 + 8];

	while (i < n) {
		uint32_t unique = 0;
		uint64_t count = 0;
		uint64_t first = UINT64_MAX;
		uint64_t last = 0;
		int tl;
		int bl;

		for (j = i; j < n && cef_access_log_same_name (&items[i], &items[j]); j++) {
			const CefT_AccessLog_SnapEntry* e = items[j].e;
			if (j == i || e->faceid != items[j - 1].e->faceid) {
				unique++;
			}
			count += e->data_return_count;
			if (e->first_ts < first) {
				first = e->first_ts;
			}
			if (e->last_ts > last) {
				last = e->last_ts;
			}
		}

		bl = EVP_EncodeBlock (b64, items[i].name, items[i].e->name_len);
		tl = snprintf (text, sizeof (text),
			"{\"name\":\"%.*s\",\"unique_face_count\":%u,\"data_return_count\":%llu,"
			"\"first_event_ts\":%llu,\"last_event_ts\":%llu}",
			bl, (const char*) b64, unique, (unsigned long long) count,
			(unsigned long long) first, (unsigned long long) last);
		if (tl > 0 && (size_t) tl < sizeof (text)) {
			if (cef_access_log_report_add (rep, text, (size_t) tl) < 0) {
				return (-1);
			}
		}
		i = j;
	}

	return (0);
}

/* Appends one content object to the last part, or to a new part if it does not fit */
static int
cef_access_log_report_add (
	CefT_AccessLog_Report* rep,
	const char* text,
	size_t len
) {
	int new_part = 0;

	if (rep->part_num == 0 ||
		rep->part_len[rep->part_num - 1] + 1 + len > CefC_AccessLog_Part_Budget) {
		new_part = 1;
	}

	if (rep->len + len + 2 > rep->cap) {
		size_t cap = (rep->cap == 0) ? 8192 : rep->cap * 2;
		char* p;
		while (cap < rep->len + len + 2) {
			cap *= 2;
		}
		p = (char*) realloc (rep->buf, cap);
		if (p == NULL) {
			return (-1);
		}
		rep->buf = p;
		rep->cap = cap;
	}
	if (new_part) {
		if (rep->part_num >= rep->part_cap) {
			uint32_t cap = (rep->part_cap == 0) ? 16 : rep->part_cap * 2;
			uint32_t* po = (uint32_t*) realloc (rep->part_off, sizeof (uint32_t) * cap);
			uint32_t* pl;
			if (po == NULL) {
				return (-1);
			}
			rep->part_off = po;
			pl = (uint32_t*) realloc (rep->part_len, sizeof (uint32_t) * cap);
			if (pl == NULL) {
				return (-1);
			}
			rep->part_len = pl;
			rep->part_cap = cap;
		}
		rep->part_off[rep->part_num] = (uint32_t) rep->len;
		rep->part_len[rep->part_num] = 0;
		rep->part_num++;
	} else {
		rep->buf[rep->len++] = ',';
		rep->part_len[rep->part_num - 1]++;
	}
	memcpy (&rep->buf[rep->len], text, len);
	rep->len += len;
	rep->part_len[rep->part_num - 1] += (uint32_t) len;

	return (0);
}

static void
cef_access_log_report_free (
	CefT_AccessLog_Report* rep
) {
	free (rep->buf);
	free (rep->part_off);
	free (rep->part_len);
	memset (rep, 0, sizeof (CefT_AccessLog_Report));
}

/*--------------------------------------------------------------------------------------
	Renders one part as a self-contained JSON document (at most 4096 bytes)
----------------------------------------------------------------------------------------*/
static int									/* Returns the length						*/
cef_access_log_part_render (
	const CefT_AccessLog_Xfer* x,
	const CefT_AccessLog_Snapshot* snap,
	const CefT_AccessLog_Report* rep,
	uint32_t idx,
	char* out									/* CefC_AccessLog_Part_Max bytes			*/
) {
	int n;

	n = snprintf (out, CefC_AccessLog_Part_HdrMax,
		"{\"schema_version\":%d,\"router_id\":\"%s\","
		"\"window_id\":%llu,\"window_start\":%llu,\"window_end\":%llu,"
		"\"revision\":%u,\"final\":%s,\"part_index\":%u,\"part_count\":%u,\"contents\":[",
		CefC_AccessLog_Schema_Version, x->router_id_json,
		(unsigned long long) (snap->window_start / 1000000ULL),
		(unsigned long long) snap->window_start, (unsigned long long) snap->window_end,
		snap->revision, snap->final ? "true" : "false", idx, rep->part_num);
	if (n < 0 || n >= CefC_AccessLog_Part_HdrMax) {
		return (-1);
	}
	memcpy (&out[n], &rep->buf[rep->part_off[idx]], rep->part_len[idx]);
	n += (int) rep->part_len[idx];
	out[n++] = ']';
	out[n++] = '}';

	return (n);
}

/*--------------------------------------------------------------------------------------
	TCP: one connection per window, destination and revision.
	Each part is prefixed with its length (4 bytes, network byte order).
	No response is awaited and no retry is done.
----------------------------------------------------------------------------------------*/
static int
cef_access_log_send_tcp (
	CefT_AccessLog_Xfer* x,
	const CefT_AccessLog_DestRule* rule,
	const CefT_AccessLog_Snapshot* snap,
	const CefT_AccessLog_Report* rep,
	char* err,
	size_t err_size
) {
	struct addrinfo hints;
	struct addrinfo* res = NULL;
	struct addrinfo* ai;
	int sock = -1;
	uint32_t i;
	char* part;
	int ret = -1;
	uint64_t deadline_us;

	memset (&hints, 0, sizeof (hints));
	hints.ai_flags = AI_NUMERICHOST;
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo (rule->tcp_host, rule->tcp_port, &hints, &res) != 0 || res == NULL) {
		snprintf (err, err_size, "invalid address");
		return (-1);
	}

	for (ai = res; ai != NULL && sock < 0 && !x->stop; ai = ai->ai_next) {
		int s = socket (ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		int flag;
		int waited = 0;
		int ok = 0;

		if (s < 0) {
			continue;
		}
		flag = fcntl (s, F_GETFL, 0);
		if (flag < 0 || fcntl (s, F_SETFL, flag | O_NONBLOCK) < 0) {
			close (s);
			continue;
		}
		if (connect (s, ai->ai_addr, ai->ai_addrlen) == 0) {
			ok = 1;
		} else if (errno == EINPROGRESS) {
			struct pollfd pfd;
			pfd.fd = s;
			pfd.events = POLLOUT;
			while (waited < CefC_AccessLog_Tcp_Timeout_Ms && !x->stop) {
				int pr = poll (&pfd, 1, CefC_AccessLog_Poll_Ms);
				waited += CefC_AccessLog_Poll_Ms;
				if (pr > 0) {
					int soerr = 0;
					socklen_t sl = sizeof (soerr);
					if (getsockopt (s, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) {
						ok = 1;
					}
					break;
				}
			}
		}
		if (!ok) {
			close (s);
			continue;
		}
		sock = s;		/* Stays non-blocking */
	}
	freeaddrinfo (res);
	if (sock < 0) {
		snprintf (err, err_size, "cannot connect");
		return (-1);
	}

	part = (char*) malloc (CefC_AccessLog_Part_Max + 4);
	if (part == NULL) {
		close (sock);
		snprintf (err, err_size, "no memory");
		return (-1);
	}
	ret = 0;
	deadline_us = cef_access_log_now_us () + CefC_AccessLog_Tcp_Send_Ms * 1000ULL;
	for (i = 0; i < rep->part_num && ret == 0; i++) {
		int len = cef_access_log_part_render (x, snap, rep, i, part + 4);
		uint32_t nlen;
		int sent = 0;

		if (len < 0) {
			snprintf (err, err_size, "cannot build the report");
			ret = -1;
			break;
		}
		nlen = htonl ((uint32_t) len);
		memcpy (part, &nlen, 4);
		/* A slow receiver must not block the following reports or the stop of cefnetd */
		while (sent < len + 4) {
			ssize_t w;

			if (x->stop || cef_access_log_now_us () >= deadline_us) {
				snprintf (err, err_size, x->stop ? "stopped" : "send timed out");
				ret = -1;
				break;
			}
			w = send (sock, part + sent, (size_t) (len + 4 - sent), 0);
			if (w > 0) {
				sent += (int) w;
			} else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				struct pollfd pfd;
				pfd.fd = sock;
				pfd.events = POLLOUT;
				poll (&pfd, 1, CefC_AccessLog_Poll_Ms);
			} else {
				snprintf (err, err_size, "send failed (%s)", strerror (errno));
				ret = -1;
				break;
			}
		}
	}
	free (part);
	close (sock);

	return (ret);
}

#ifdef REFLEXIVE_FORWARDING
/*--------------------------------------------------------------------------------------
	Reflexive Forwarding: one session per window, destination and revision.
	Chunk i is part i.
----------------------------------------------------------------------------------------*/
static int
cef_access_log_send_icn (
	CefT_AccessLog_Xfer* x,
	const unsigned char* dest,
	uint16_t dest_len,
	const CefT_AccessLog_Snapshot* snap,
	const CefT_AccessLog_Report* rep,
	char* err,
	size_t err_size
) {
	CefT_Client_Handle fhdl;
	CefT_CcnMsg_OptHdr* poh_TI;
	CefT_CcnMsg_MsgBdy* pm_TI;
	CefT_CcnMsg_OptHdr* poh_RD;
	CefT_CcnMsg_MsgBdy* pm_RD;
	CefT_CcnMsg_OptHdr* poh;
	CefT_CcnMsg_MsgBdy* pm;
	unsigned char* rxbuf;
	unsigned char* frame;
	unsigned char* cob;
	char* part;
	unsigned char rnp[CefC_RNP_Len];
	unsigned char rnp_tmp[CefC_S_TLF + CefC_RNP_Len];
	size_t rxlen = 0;
	uint32_t resends = 0;
	uint64_t next_us;			/* Time of the next resend, or of giving up	*/
	int ret = -1;
	int done = 0;
	CefT_Connect* conn;

	/* The structures are large: they are allocated on the heap */
	poh_TI = (CefT_CcnMsg_OptHdr*) calloc (1, sizeof (CefT_CcnMsg_OptHdr));
	pm_TI = (CefT_CcnMsg_MsgBdy*) calloc (1, sizeof (CefT_CcnMsg_MsgBdy));
	poh_RD = (CefT_CcnMsg_OptHdr*) calloc (1, sizeof (CefT_CcnMsg_OptHdr));
	pm_RD = (CefT_CcnMsg_MsgBdy*) calloc (1, sizeof (CefT_CcnMsg_MsgBdy));
	poh = (CefT_CcnMsg_OptHdr*) calloc (1, sizeof (CefT_CcnMsg_OptHdr));
	pm = (CefT_CcnMsg_MsgBdy*) calloc (1, sizeof (CefT_CcnMsg_MsgBdy));
	rxbuf = (unsigned char*) malloc (CefC_AccessLog_RxBuf_Size);
	frame = (unsigned char*) malloc (CefC_Max_Msg_Size);
	cob = (unsigned char*) malloc (CefC_Max_Length * 2);
	part = (char*) malloc (CefC_AccessLog_Part_Max);
	if (!poh_TI || !pm_TI || !poh_RD || !pm_RD || !poh || !pm || !rxbuf || !frame || !cob || !part) {
		snprintf (err, err_size, "no memory");
		goto end;
	}

	if (RAND_bytes (rnp, sizeof (rnp)) != 1) {
		snprintf (err, err_size, "cannot generate the RNP");
		goto end;
	}

	/* Trigger Interest: <report Name> + RNP (no Log Tag: the Name is reserved) */
	memcpy (pm_TI->name, dest, dest_len);
	pm_TI->name[dest_len + 0] = (unsigned char) (CefC_T_REFLEXIVE_NAME >> 8);
	pm_TI->name[dest_len + 1] = (unsigned char) (CefC_T_REFLEXIVE_NAME & 0xff);
	pm_TI->name[dest_len + 2] = 0;
	pm_TI->name[dest_len + 3] = CefC_RNP_Len;
	memcpy (&pm_TI->name[dest_len + CefC_S_TLF], rnp, CefC_RNP_Len);
	pm_TI->name_len = (uint16_t) (dest_len + CefC_S_TLF + CefC_RNP_Len);
	pm_TI->hoplimit = 32;
	pm_TI->chunk_num_f = 0;
	Cef_Int_Regular (*pm_TI);
	poh_TI->lifetime_f = 1;
	poh_TI->lifetime = CefC_AccessLog_TI_Lifetime_Ms;

	/* Reflexive Data: the Name is the RNP only.  It is not cached (no expiry, no cache time) */
	if (cef_frame_conversion_name_to_reflexivename (
			pm_TI->name, pm_TI->name_len, pm_RD->name, 0, -1) <= 0) {
		snprintf (err, err_size, "cannot build the Reflexive Name");
		goto end;
	}
	pm_RD->name_len = CefC_S_TLF + CefC_RNP_Len;
	memcpy (rnp_tmp, pm_RD->name, sizeof (rnp_tmp));
	pm_RD->chunk_num_f = 1;
	pm_RD->end_chunk_num_f = 1;
	pm_RD->end_chunk_num = rep->part_num - 1;
	pm_RD->expiry = 0;
	poh_RD->cachetime_f = 1;
	poh_RD->cachetime = 0;

	fhdl = cef_client_connect ();
	if (fhdl < 1) {
		snprintf (err, err_size, "cannot connect to cefnetd");
		goto end;
	}
	conn = (CefT_Connect*) fhdl;

	if (cef_client_interest_input (fhdl, poh_TI, pm_TI) <= 0) {
		snprintf (err, err_size, "cannot send the Trigger Interest");
		goto close_conn;
	}
	/* The last Trigger Interest is waited for until its lifetime ends */
	next_us = cef_access_log_now_us () +
		((x->retry_max > 0) ? CefC_AccessLog_TI_Resend_Us : CefC_AccessLog_TI_Lifetime_Ms * 1000ULL);

	while (!x->stop && !done) {
		int n;

		if (cef_access_log_now_us () >= next_us) {
			if (resends >= x->retry_max) {
				snprintf (err, err_size, "no Trigger Data (resend limit %u reached)", x->retry_max);
				goto close_conn;
			}
			resends++;
			cef_client_interest_input (fhdl, poh_TI, pm_TI);
			next_us = cef_access_log_now_us () + ((resends < x->retry_max) ?
				CefC_AccessLog_TI_Resend_Us : CefC_AccessLog_TI_Lifetime_Ms * 1000ULL);
		}

		n = cef_client_read_core (fhdl, &rxbuf[rxlen], (int) (CefC_AccessLog_RxBuf_Size - rxlen),
				CefC_AccessLog_Poll_Ms);
		if (n < 0 && n != -EAGAIN && n != -EINTR) {
			snprintf (err, err_size, "the connection to cefnetd was closed");
			goto close_conn;
		}
		if (n > 0) {
			rxlen += (size_t) n;
		}

		/* Processes the frames in the buffer */
		while (rxlen >= sizeof (struct fixed_hdr) && !done) {
			struct fixed_hdr* fh = (struct fixed_hdr*) rxbuf;
			size_t pkt_len;
			int hdr_len;
			int type;

			if (fh->ccn_ver != CefC_Version || fh->type > CefC_PT_MAX) {
				memmove (rxbuf, rxbuf + 1, --rxlen);
				continue;
			}
			pkt_len = ntohs (fh->pkt_len);
			if (pkt_len < sizeof (struct fixed_hdr) || pkt_len > CefC_Max_Msg_Size) {
				memmove (rxbuf, rxbuf + 1, --rxlen);
				continue;
			}
			if (pkt_len > rxlen) {
				break;
			}
			hdr_len = fh->hdr_len;
			type = fh->type;
			memcpy (frame, rxbuf, pkt_len);
			rxlen -= pkt_len;
			memmove (rxbuf, rxbuf + pkt_len, rxlen);

			if (hdr_len > (int) pkt_len) {
				continue;
			}
			memset (poh, 0, sizeof (CefT_CcnMsg_OptHdr));
			memset (pm, 0, sizeof (CefT_CcnMsg_MsgBdy));
			if (cef_frame_message_parse (frame, (uint16_t) (pkt_len - hdr_len),
					(uint16_t) hdr_len, poh, pm, type) < 0) {
				continue;
			}

			if (type == CefC_PT_INTEREST && pm->rnp_pos == 0) {
				/* Reflexive Interest: answers the requested chunk */
				unsigned char rn[CefC_S_TLF + CefC_RNP_Len + CefC_S_TLF];
				int pn;
				int cob_len;

				if (cef_frame_conversion_name_to_reflexivename (
						pm->name, pm->name_len, rn, 0, pm->rnp_pos) != (int) sizeof (rnp_tmp) ||
					memcmp (rn, rnp_tmp, sizeof (rnp_tmp)) != 0) {
					continue;
				}
				/*
				 * The receiver has the session: from now on the Trigger Interests carry
				 * a chunk number, which only refreshes the t-PIT.  Until then they are
				 * resent without it, because only such an Interest creates the t-PIT and
				 * the session of the receiver (the first one may have been lost).
				 */
				pm_TI->chunk_num_f = 1;
				pm_TI->chunk_num = 0;
				if (!pm->chunk_num_f || pm->chunk_num >= rep->part_num) {
					continue;
				}
				pn = cef_access_log_part_render (x, snap, rep, pm->chunk_num, part);
				if (pn < 0) {
					continue;
				}
				memcpy (pm_RD->payload, part, pn);
				pm_RD->payload_len = (uint16_t) pn;
				pm_RD->chunk_num = pm->chunk_num;
				cob_len = cef_frame_object_create (cob, poh_RD, pm_RD);
				if (cob_len > 0) {
					cef_client_message_input (fhdl, cob, (size_t) cob_len);
				}
			} else if (type == CefC_PT_OBJECT && pm->rnp_pos > 0) {
				/* Trigger Data: the end of the session (not a storage confirmation) */
				unsigned char rn[CefC_S_TLF + CefC_RNP_Len + CefC_S_TLF];

				if (cef_frame_conversion_name_to_reflexivename (
						pm->name, pm->name_len, rn, 0, pm->rnp_pos) != (int) sizeof (rnp_tmp) ||
					memcmp (rn, rnp_tmp, sizeof (rnp_tmp)) != 0) {
					continue;
				}
				if (!pm->chunk_num_f) {
					done = 1;
				}
			}
		}
	}
	if (done) {
		ret = 0;
	} else if (err[0] == '\0') {
		snprintf (err, err_size, "stopped");
	}

close_conn:
	/* cef_client_close() is not used: it frees a buffer shared with cefnetd */
	send (conn->sock, CefC_Face_Close, strlen (CefC_Face_Close), 0);
	close (conn->sock);
	free (conn);

end:
	free (poh_TI);
	free (pm_TI);
	free (poh_RD);
	free (pm_RD);
	free (poh);
	free (pm);
	free (rxbuf);
	free (frame);
	free (cob);
	free (part);

	return (ret);
}
#else // REFLEXIVE_FORWARDING
static int
cef_access_log_send_icn (
	CefT_AccessLog_Xfer* x,
	const unsigned char* dest,
	uint16_t dest_len,
	const CefT_AccessLog_Snapshot* snap,
	const CefT_AccessLog_Report* rep,
	char* err,
	size_t err_size
) {
	(void) x; (void) dest; (void) dest_len; (void) snap; (void) rep;
	snprintf (err, err_size, "Reflexive Forwarding is disabled in this build");
	return (-1);
}
#endif // REFLEXIVE_FORWARDING

/*--------------------------------------------------------------------------------------
	Writes a warning, at most once per minute for each destination
----------------------------------------------------------------------------------------*/
static void
cef_access_log_warn (
	CefT_AccessLog_Xfer* x,
	const char* dest,
	const CefT_AccessLog_Snapshot* snap,
	const char* reason
) {
	CefT_AccessLog_WarnSlot* slot = NULL;
	uint64_t now = cef_access_log_now_us ();
	uint32_t i;

	for (i = 0; i < CefC_AccessLog_Warn_Slots; i++) {
		if (strcmp (x->warn[i].key, dest) == 0) {
			slot = &x->warn[i];
			break;
		}
	}
	if (slot == NULL) {
		slot = &x->warn[x->warn_next++ % CefC_AccessLog_Warn_Slots];
		memset (slot, 0, sizeof (*slot));
		snprintf (slot->key, sizeof (slot->key), "%s", dest);
	}
	if (slot->last_us != 0 && now - slot->last_us < CefC_AccessLog_Warn_Interval_Us) {
		slot->suppressed++;
		return;
	}
	cef_log_write (CefC_Log_Warn,
		"Access log: failed to send the report of window_id=%llu (revision %u) to %s: %s "
		"(%u similar warnings suppressed)\n",
		(unsigned long long) (snap->window_start / 1000000ULL), snap->revision, dest, reason,
		slot->suppressed);
	slot->last_us = now;
	slot->suppressed = 0;
}

static uint64_t
cef_access_log_now_us (
	void
) {
	struct timeval tv;

	gettimeofday (&tv, NULL);
	return ((uint64_t) tv.tv_sec * 1000000ULL + (uint64_t) tv.tv_usec);
}

static void
cef_access_log_json_escape (
	const char* in,
	char* out,
	size_t out_size
) {
	size_t o = 0;

	for (; *in != '\0' && o + 7 < out_size; in++) {
		unsigned char c = (unsigned char) *in;
		if (c == '"' || c == '\\') {
			out[o++] = '\\';
			out[o++] = (char) c;
		} else if (c < 0x20 || c == 0x7f) {
			o += (size_t) snprintf (&out[o], out_size - o, "\\u%04x", c);
		} else {
			out[o++] = (char) c;
		}
	}
	out[o] = '\0';
}
