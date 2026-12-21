/*
 * cefcollectlog_report.c
 *
 * Parses the access log report parts, merges them and shows the results.
 * See "doc/Access Log Receiver Design.md" and, for the report format,
 * "doc/Access Log Transfer Design.md" 6.1.
 */

/****************************************************************************************
 Include Files
 ****************************************************************************************/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <openssl/evp.h>

#include <cefore/cef_define.h>
#include <cefore/cef_frame.h>

#include "cefcollectlog_report.h"

/****************************************************************************************
 Macros
 ****************************************************************************************/

/* A router ID after router_defuse: a replaced byte takes 3 bytes in UTF-8			*/
#define CefC_CollectLog_Router_Max		(CefC_Max_Log_Tag_Size * 3)
/* Base64 of the longest router ID, and the buffer which decoding it needs			*/
#define CefC_CollectLog_RouterB64_Max	((CefC_Max_Log_Tag_Size + 2) / 3 * 4)
#define CefC_CollectLog_RouterDec_Max	(CefC_CollectLog_RouterB64_Max / 4 * 3)
#define CefC_CollectLog_Entry_Max		64		/* Max "contents" elements of one part		*/
#define CefC_CollectLog_NamePool		4096	/* Decoded Names of one part				*/
#define CefC_CollectLog_Bucket_Init		1024	/* Power of 2								*/
#define CefC_CollectLog_Uri_Max			(CefC_NAME_MAXLEN * 4)
/* cef_frame_conversion_uri_to_name copies a hex segment into a buffer of this size	*/
#define CefC_CollectLog_Seg_Max			1024
/* Base64 of the longest Name, and the buffer which decoding it needs				*/
#define CefC_CollectLog_B64_Max			((CefC_NAME_MAXLEN + 2) / 3 * 4)
#define CefC_CollectLog_Dec_Max			(CefC_CollectLog_B64_Max / 4 * 3)
#define CefC_CollectLog_Ts_Max			253402300800000000ULL	/* Year 10000 (us)			*/
#define CefC_CollectLog_Time_Len		32
/* A file is closed this long after the window end and the last update of its rows		*/
#define CefC_CollectLog_Grace_Us		600000000ULL
/* Limits of the window times of a part, against the clock of this machine			*/
#define CefC_CollectLog_Skew_Us			300000000ULL	/* Start in the future		*/
#define CefC_CollectLog_Age_Us			86400000000ULL	/* End in the past			*/
#define CefC_CollectLog_Window_Us		86400000000ULL	/* Max ACCESS_LOG_WINDOW	*/
/* The first line of a CSV file, shared by the writer and the reader					*/
#define CefC_CollectLog_Csv_Header		\
	"window_start,window_end,router,name,data,faces,first,last,final,estimate,name_tlv,router_b64"

/****************************************************************************************
 Structure Declarations
 ****************************************************************************************/

typedef struct _CefT_CollectLog_Name {
	struct _CefT_CollectLog_Name*	next;
	uint32_t		hashv;
	uint16_t		name_len;
	unsigned char*	name;				/* Name TLVs									*/
	char*			uri;
	uint64_t		chunks;				/* Number of chunks (0: unknown)				*/
	size_t			row_num;			/* Rows of this Name							*/
} CefT_CollectLog_Name;

typedef struct _CefT_CollectLog_Row {
	struct _CefT_CollectLog_Row*	next;
	uint32_t		hashv;
	CefT_CollectLog_Name*	name;
	char			router[CefC_Max_Log_Tag_Size + 1];	/* As the router sent it		*/
	uint64_t		window_start;
	uint64_t		window_end;
	uint64_t		data;
	uint64_t		faces;
	uint64_t		first_ts;
	uint64_t		last_ts;
	uint64_t		updated_us;
	int				final;				/* A final report contained this row			*/
	struct _CefT_CollectLog_Period*	period;
	int				changed;
} CefT_CollectLog_Row;

typedef struct {
	CefT_CollectLog_Row**	list;
	size_t					num;
	size_t					cap;
} CefT_CollectLog_List;

/* The rows which were received first in one rotation interval: they make one CSV file */
typedef struct _CefT_CollectLog_Period {
	struct _CefT_CollectLog_Period*	next;		/* Older one							*/
	char*					path;				/* NULL: not saved						*/
	uint64_t				start_us;
	CefT_CollectLog_List	rows;
	int						dirty;				/* Changed after the file was written	*/
	uint64_t				waiters;			/* Merged rows which are not written yet */
} CefT_CollectLog_Period;

struct CefT_CollectLog_Table {
	CefT_CollectLog_Name**	names;		/* Hash buckets									*/
	size_t					name_bucket_num;
	size_t					name_num;
	CefT_CollectLog_Row**	rows;		/* Hash buckets									*/
	size_t					row_bucket_num;
	size_t					row_num;
	CefT_CollectLog_Period*	periods;	/* The newest one first							*/
	char*					csv_dir;	/* NULL: not saved								*/
	uint64_t				interval_us;
	CefT_CollectLog_List	changed;
	time_t					chunk_mtime;/* Chunk file whose bad lines were reported		*/
};

/* One element of "contents" of the part which is being parsed */
typedef struct {
	uint64_t	data;
	uint64_t	faces;
	uint64_t	first_ts;
	uint64_t	last_ts;
	uint32_t	name_off;
	uint16_t	name_len;
} CefT_CollectLog_Entry;

typedef struct {
	char					router[CefC_Max_Log_Tag_Size + 1];	/* As the router sent it	*/
	uint64_t				window_start;
	uint64_t				window_end;
	int						final;
	CefT_CollectLog_Entry	entries[CefC_CollectLog_Entry_Max];
	int						entry_num;
	unsigned char			names[CefC_CollectLog_NamePool];
	uint32_t				name_used;
} CefT_CollectLog_Part;

typedef struct {
	const char*	p;
	const char*	end;
} CefT_CollectLog_Json;

/****************************************************************************************
 JSON (only what the fixed report format needs)
 ****************************************************************************************/

static void
js_space (
	CefT_CollectLog_Json* js
) {
	while (js->p < js->end && (*js->p == ' ' || *js->p == '\t')) {
		js->p++;
	}
}

static int									/* 1: the character was there and is consumed */
js_char (
	CefT_CollectLog_Json* js,
	char c
) {
	js_space (js);
	if (js->p < js->end && *js->p == c) {
		js->p++;
		return (1);
	}
	return (0);
}

static int
js_uint (
	CefT_CollectLog_Json* js,
	uint64_t* val
) {
	int digits = 0;

	js_space (js);
	*val = 0;
	while (js->p < js->end && *js->p >= '0' && *js->p <= '9') {
		uint64_t d = (uint64_t) (*js->p - '0');
		if (*val > (UINT64_MAX - d) / 10) {
			return (-1);
		}
		*val = *val * 10 + d;
		js->p++;
		digits++;
	}
	return (digits > 0 ? 0 : -1);
}

static int
js_bool (
	CefT_CollectLog_Json* js,
	int* val
) {
	js_space (js);
	if (js->end - js->p >= 4 && memcmp (js->p, "true", 4) == 0) {
		js->p += 4;
		*val = 1;
		return (0);
	}
	if (js->end - js->p >= 5 && memcmp (js->p, "false", 5) == 0) {
		js->p += 5;
		*val = 0;
		return (0);
	}
	return (-1);
}

/* The escapes which the sender writes: \" \\ and \u00XX (ASCII only) */
static int									/* Returns the length, or -1				*/
js_string (
	CefT_CollectLog_Json* js,
	char* out,
	size_t out_size
) {
	size_t n = 0;

	if (!js_char (js, '"')) {
		return (-1);
	}
	while (js->p < js->end && *js->p != '"') {
		unsigned char c = (unsigned char) *js->p++;

		if (c < 0x20) {
			return (-1);
		}
		if (c == '\\') {
			if (js->p >= js->end) {
				return (-1);
			}
			c = (unsigned char) *js->p++;
			if (c == 'u') {
				unsigned int v;
				char hex[5];
				char* endp;

				if (js->end - js->p < 4) {
					return (-1);
				}
				memcpy (hex, js->p, 4);
				hex[4] = '\0';
				v = (unsigned int) strtoul (hex, &endp, 16);
				if (*endp != '\0' || v == 0 || v > 0x7f) {
					return (-1);
				}
				js->p += 4;
				c = (unsigned char) v;
			} else if (c != '"' && c != '\\') {
				return (-1);
			}
		}
		if (n + 1 >= out_size) {
			return (-1);
		}
		out[n++] = (char) c;
	}
	if (js->p >= js->end) {
		return (-1);
	}
	js->p++;
	out[n] = '\0';

	return ((int) n);
}

/* Reads "key": and returns the index of the key in the list, or -1 */
static int
js_key (
	CefT_CollectLog_Json* js,
	const char* const* keys,
	int key_num
) {
	char key[32];
	int i;

	if (js_string (js, key, sizeof (key)) < 0 || !js_char (js, ':')) {
		return (-1);
	}
	for (i = 0 ; i < key_num ; i++) {
		if (strcmp (key, keys[i]) == 0) {
			return (i);
		}
	}
	return (-1);
}

/* Every TLV must fit in the Name exactly */
static int
name_is_valid (
	const unsigned char* name,
	size_t name_len
) {
	size_t x = 0;

	if (name_len < CefC_S_TLF || name_len > CefC_NAME_MAXLEN) {
		return (0);
	}
	while (x + CefC_S_TLF <= name_len) {
		x += CefC_S_TLF + (size_t) ((name[x + 2] << 8) | name[x + 3]);
	}
	return (x == name_len);
}

/* Decodes a Base64 Name.  Returns the length of the Name TLVs, or -1 */
static int
name_decode (
	const char* b64,
	size_t b64_len,
	unsigned char* out,
	size_t out_size
) {
	int n;

	if (b64_len == 0 || b64_len % 4 != 0 || b64_len / 4 * 3 > out_size) {
		return (-1);
	}
	n = EVP_DecodeBlock (out, (const unsigned char*) b64, (int) b64_len);
	if (n < 0) {
		return (-1);
	}
	/* EVP_DecodeBlock counts the padding as data */
	if (b64[b64_len - 1] == '=') {
		n--;
	}
	if (b64[b64_len - 2] == '=') {
		n--;
	}
	return (name_is_valid (out, (size_t) n) ? n : -1);
}

static int
parse_entry (
	CefT_CollectLog_Json* js,
	CefT_CollectLog_Part* part
) {
	static const char* const keys[] = {
		"name", "unique_face_count", "data_return_count", "first_event_ts", "last_event_ts"
	};
	CefT_CollectLog_Entry* e;
	char b64[CefC_CollectLog_Part_Max];
	unsigned int seen = 0;
	int res;

	if (part->entry_num >= CefC_CollectLog_Entry_Max || !js_char (js, '{')) {
		return (-1);
	}
	e = &part->entries[part->entry_num];
	do {
		int k = js_key (js, keys, 5);

		if (k < 0 || (seen & (1u << k))) {
			return (-1);
		}
		seen |= 1u << k;
		switch (k) {
		case 0:
			res = js_string (js, b64, sizeof (b64));
			if (res >= 0) {
				res = name_decode (b64, (size_t) res,
					&part->names[part->name_used], sizeof (part->names) - part->name_used);
			}
			if (res >= 0) {
				e->name_off = part->name_used;
				e->name_len = (uint16_t) res;
				part->name_used += (uint32_t) res;
			}
			break;
		case 1:
			res = js_uint (js, &e->faces);
			break;
		case 2:
			res = js_uint (js, &e->data);
			break;
		case 3:
			res = js_uint (js, &e->first_ts);
			break;
		default:
			res = js_uint (js, &e->last_ts);
			break;
		}
		if (res < 0) {
			return (-1);
		}
	} while (js_char (js, ','));

	if (seen != 0x1f || !js_char (js, '}') ||
		e->first_ts >= CefC_CollectLog_Ts_Max || e->last_ts >= CefC_CollectLog_Ts_Max) {
		return (-1);
	}
	part->entry_num++;

	return (0);
}

/* Returns the length of the UTF-8 character at s, or 0 if it is not valid */
static int
utf8_len (
	const unsigned char* s
) {
	unsigned char lo = 0x80;
	unsigned char hi = 0xbf;
	int len, i;

	if (s[0] < 0x80) {
		return (1);
	} else if (s[0] >= 0xc2 && s[0] <= 0xdf) {
		len = 2;
	} else if (s[0] >= 0xe0 && s[0] <= 0xef) {
		len = 3;
		/* Overlong forms and surrogates */
		lo = (s[0] == 0xe0) ? 0xa0 : 0x80;
		hi = (s[0] == 0xed) ? 0x9f : 0xbf;
	} else if (s[0] >= 0xf0 && s[0] <= 0xf4) {
		len = 4;
		lo = (s[0] == 0xf0) ? 0x90 : 0x80;
		hi = (s[0] == 0xf4) ? 0x8f : 0xbf;
	} else {
		return (0);
	}
	if (s[1] < lo || s[1] > hi) {
		return (0);
	}
	for (i = 2 ; i < len ; i++) {
		if ((s[i] & 0xc0) != 0x80) {
			return (0);
		}
	}
	return (len);
}

/* Returns the index in "=+-@" of the formula head at s, ASCII or full width, or -1 */
static int
formula_head (
	const char* s,
	int len
) {
	static const char heads[] = "=+-@";
	static const char* const wides[] = {	/* U+FF1D, U+FF0B, U+FF0D, U+FF20 */
		"\xef\xbc\x9d", "\xef\xbc\x8b", "\xef\xbc\x8d", "\xef\xbc\xa0"
	};
	int i;

	for (i = 0 ; heads[i] != '\0' ; i++) {
		if ((len == 1 && s[0] == heads[i]) || (len == 3 && memcmp (s, wides[i], 3) == 0)) {
			return (i);
		}
	}
	return (-1);
}

/* Decodes a Base64 router ID.  Returns 0, or -1 */
static int
router_decode (
	const char* b64,
	size_t b64_len,
	char* out								/* [CefC_Max_Log_Tag_Size + 1]				*/
) {
	unsigned char dec[CefC_CollectLog_RouterDec_Max];
	int n = 0;

	if (b64_len != 0) {
		if (b64_len % 4 != 0 || b64_len / 4 * 3 > sizeof (dec)) {
			return (-1);
		}
		n = EVP_DecodeBlock (dec, (const unsigned char*) b64, (int) b64_len);
		if (n < 0) {
			return (-1);
		}
		/* EVP_DecodeBlock counts the padding as data */
		if (b64[b64_len - 1] == '=') {
			n--;
		}
		if (b64[b64_len - 2] == '=') {
			n--;
		}
		if (n < 0 || n > CefC_Max_Log_Tag_Size || memchr (dec, 0, (size_t) n) != NULL) {
			return (-1);
		}
		memcpy (out, dec, (size_t) n);
	}
	out[n] = '\0';

	return (0);
}

/* The router ID comes from the network and is the key of a row as it is.  For showing it,
   an ASCII control character is replaced with its Unicode control picture, a C1 control
   character or a byte which is not UTF-8 with U+FFFD, and a first character which starts a
   formula in a spreadsheet with a look-alike which has no full-width or compatibility
   mapping back to it.  This is done on output only, to a copy */
static void
router_defuse (
	const char* router,
	char* out								/* [CefC_CollectLog_Router_Max + 1]			*/
) {
	static const char* const alikes[] = {	/* U+A78A, U+2795, U+2010, U+24D0 */
		"\xea\x9e\x8a", "\xe2\x9e\x95", "\xe2\x80\x90", "\xe2\x93\x90"
	};
	size_t n = 0;
	const char* s;
	int len;

	for (s = router ; *s != '\0' ; s += len) {
		unsigned char c = (unsigned char) *s;
		int head;

		len = utf8_len ((const unsigned char*) s);
		if (len == 0 || (c == 0xc2 && (unsigned char) s[1] <= 0x9f)) {
			memcpy (&out[n], "\xef\xbf\xbd", 3);
			n += 3;
			len = (len == 0) ? 1 : len;
		} else if (c < 0x20 || c == 0x7f) {
			/* U+2400 - U+241F, and U+2421 for DEL */
			out[n++] = (char) 0xe2;
			out[n++] = (char) 0x90;
			out[n++] = (char) ((c == 0x7f) ? 0xa1 : 0x80 + c);
		} else if (s == router && (head = formula_head (s, len)) >= 0) {
			memcpy (&out[n], alikes[head], 3);
			n += 3;
		} else {
			memcpy (&out[n], s, (size_t) len);
			n += (size_t) len;
		}
	}
	out[n] = '\0';
}

static int
parse_part (
	const char* text,
	size_t len,
	CefT_CollectLog_Part* part
) {
	static const char* const keys[] = {
		"schema_version", "router_id", "window_id", "window_start", "window_end",
		"revision", "final", "part_index", "part_count", "contents"
	};
	CefT_CollectLog_Json js;
	unsigned int seen = 0;
	uint64_t val;
	int res;

	js.p = text;
	js.end = text + len;
	part->entry_num = 0;
	part->name_used = 0;

	if (!js_char (&js, '{')) {
		return (-1);
	}
	do {
		int k = js_key (&js, keys, 10);

		if (k < 0 || (seen & (1u << k))) {
			return (-1);
		}
		seen |= 1u << k;
		res = 0;
		switch (k) {
		case 0:
			res = js_uint (&js, &val);
			if (res == 0 && val != 1) {
				res = -1;
			}
			break;
		case 1:
			/* The limit of the sender, not the size of the buffer */
			res = js_string (&js, part->router, sizeof (part->router));
			break;
		case 3:
			res = js_uint (&js, &part->window_start);
			break;
		case 4:
			res = js_uint (&js, &part->window_end);
			break;
		case 6:
			res = js_bool (&js, &part->final);
			break;
		case 9:
			if (!js_char (&js, '[')) {
				return (-1);
			}
			if (js_char (&js, ']')) {
				break;
			}
			do {
				if (parse_entry (&js, part) < 0) {
					return (-1);
				}
			} while (js_char (&js, ','));
			if (!js_char (&js, ']')) {
				return (-1);
			}
			break;
		default:
			res = js_uint (&js, &val);
			break;
		}
		if (res < 0) {
			return (-1);
		}
	} while (js_char (&js, ','));

	if (seen != 0x3ff || !js_char (&js, '}')) {
		return (-1);
	}
	js_space (&js);
	if (js.p != js.end || part->window_start >= part->window_end ||
		part->window_end >= CefC_CollectLog_Ts_Max) {
		return (-1);
	}

	return (0);
}

/****************************************************************************************
 Table
 ****************************************************************************************/

static uint32_t
hash_add (
	uint32_t h,
	const void* data,
	size_t len
) {
	const unsigned char* p = (const unsigned char*) data;

	while (len--) {
		h = (h ^ *p++) * 16777619u;		/* FNV-1a */
	}
	return (h);
}

static int
list_add (
	CefT_CollectLog_List* l,
	CefT_CollectLog_Row* row
) {
	if (l->num >= l->cap) {
		size_t cap = (l->cap == 0) ? 256 : l->cap * 2;
		CefT_CollectLog_Row** p =
			(CefT_CollectLog_Row**) realloc (l->list, sizeof (*p) * cap);
		if (p == NULL) {
			return (-1);
		}
		l->list = p;
		l->cap = cap;
	}
	l->list[l->num++] = row;

	return (0);
}

CefT_CollectLog_Table*
cef_collectlog_table_create (
	const char* csv_dir,
	uint32_t rotate_sec
) {
	CefT_CollectLog_Table* tbl;

	tbl = (CefT_CollectLog_Table*) calloc (1, sizeof (CefT_CollectLog_Table));
	if (tbl == NULL) {
		return (NULL);
	}
	tbl->interval_us = (uint64_t) rotate_sec * 1000000ULL;
	tbl->name_bucket_num = CefC_CollectLog_Bucket_Init;
	tbl->row_bucket_num = CefC_CollectLog_Bucket_Init;
	tbl->names = (CefT_CollectLog_Name**) calloc (tbl->name_bucket_num, sizeof (*tbl->names));
	tbl->rows = (CefT_CollectLog_Row**) calloc (tbl->row_bucket_num, sizeof (*tbl->rows));
	if (csv_dir != NULL) {
		tbl->csv_dir = strdup (csv_dir);
	}
	if (tbl->names == NULL || tbl->rows == NULL || (csv_dir != NULL && tbl->csv_dir == NULL)) {
		cef_collectlog_table_destroy (tbl);
		return (NULL);
	}

	return (tbl);
}

static void
period_destroy (
	CefT_CollectLog_Period* p
) {
	size_t i;

	for (i = 0 ; i < p->rows.num ; i++) {
		free (p->rows.list[i]);
	}
	free (p->rows.list);
	free (p->path);
	free (p);
}

void
cef_collectlog_table_destroy (
	CefT_CollectLog_Table* tbl
) {
	size_t i;

	if (tbl == NULL) {
		return;
	}
	while (tbl->periods != NULL) {
		CefT_CollectLog_Period* next = tbl->periods->next;
		period_destroy (tbl->periods);
		tbl->periods = next;
	}
	for (i = 0 ; tbl->names != NULL && i < tbl->name_bucket_num ; i++) {
		CefT_CollectLog_Name* n = tbl->names[i];
		while (n != NULL) {
			CefT_CollectLog_Name* next = n->next;
			free (n->name);
			free (n->uri);
			free (n);
			n = next;
		}
	}
	free (tbl->csv_dir);
	free (tbl->changed.list);
	free (tbl->names);
	free (tbl->rows);
	free (tbl);
}

/* <csv_dir>/YYYY-MM-DD_hh-mm.csv in UTC.  An existing file is never overwritten:
   if the name is taken, *start_us moves on to the next free minute */
static char*
period_path (
	const char* dir,
	uint64_t* start_us
) {
	char stamp[CefC_CollectLog_Time_Len];
	char path[PATH_MAX];

	for ( ; ; *start_us += 60000000ULL) {
		time_t t = (time_t) (*start_us / 1000000ULL);
		struct tm tm;

		if (gmtime_r (&t, &tm) == NULL ||
			strftime (stamp, sizeof (stamp), "%Y-%m-%d_%H-%M", &tm) == 0 ||
			snprintf (path, sizeof (path), "%s/%s.csv", dir, stamp) >= (int) sizeof (path)) {
			return (NULL);
		}
		if (access (path, F_OK) != 0) {
			return (strdup (path));
		}
	}
}

/* Returns the period for a new row: a new one when the interval has passed */
static CefT_CollectLog_Period*
period_current (
	CefT_CollectLog_Table* tbl,
	uint64_t now_us
) {
	CefT_CollectLog_Period* p = tbl->periods;

	if (p != NULL && now_us < p->start_us + tbl->interval_us) {
		return (p);
	}
	p = (CefT_CollectLog_Period*) calloc (1, sizeof (*p));
	if (p == NULL) {
		return (NULL);
	}
	/* The file name has minutes: the interval is counted from the time in the name */
	p->start_us = now_us - now_us % 60000000ULL;
	if (tbl->csv_dir != NULL) {
		p->path = period_path (tbl->csv_dir, &p->start_us);
		if (p->path == NULL) {
			free (p);
			return (NULL);
		}
	}
	p->next = tbl->periods;
	tbl->periods = p;

	return (p);
}

static CefT_CollectLog_Name*
name_find (
	const CefT_CollectLog_Table* tbl,
	const unsigned char* name,
	uint16_t name_len,
	uint32_t h
) {
	CefT_CollectLog_Name* n;

	for (n = tbl->names[h & (tbl->name_bucket_num - 1)] ; n != NULL ; n = n->next) {
		if (n->hashv == h && n->name_len == name_len &&
			memcmp (n->name, name, name_len) == 0) {
			return (n);
		}
	}
	return (NULL);
}

static void
name_grow (
	CefT_CollectLog_Table* tbl
) {
	size_t num = tbl->name_bucket_num * 2;
	CefT_CollectLog_Name** b = (CefT_CollectLog_Name**) calloc (num, sizeof (*b));
	size_t i;

	if (b == NULL) {
		return;		/* The chains only get longer */
	}
	for (i = 0 ; i < tbl->name_bucket_num ; i++) {
		CefT_CollectLog_Name* n = tbl->names[i];
		while (n != NULL) {
			CefT_CollectLog_Name* next = n->next;
			n->next = b[n->hashv & (num - 1)];
			b[n->hashv & (num - 1)] = n;
			n = next;
		}
	}
	free (tbl->names);
	tbl->names = b;
	tbl->name_bucket_num = num;
}

static void
row_grow (
	CefT_CollectLog_Table* tbl
) {
	size_t num = tbl->row_bucket_num * 2;
	CefT_CollectLog_Row** b = (CefT_CollectLog_Row**) calloc (num, sizeof (*b));
	size_t i;

	if (b == NULL) {
		return;
	}
	for (i = 0 ; i < tbl->row_bucket_num ; i++) {
		CefT_CollectLog_Row* r = tbl->rows[i];
		while (r != NULL) {
			CefT_CollectLog_Row* next = r->next;
			r->next = b[r->hashv & (num - 1)];
			b[r->hashv & (num - 1)] = r;
			r = next;
		}
	}
	free (tbl->rows);
	tbl->rows = b;
	tbl->row_bucket_num = num;
}

static CefT_CollectLog_Name*
name_get (
	CefT_CollectLog_Table* tbl,
	const unsigned char* name,
	uint16_t name_len
) {
	uint32_t h = hash_add (2166136261u, name, name_len);
	CefT_CollectLog_Name* n = name_find (tbl, name, name_len, h);
	char uri[CefC_CollectLog_Uri_Max];

	if (n != NULL) {
		return (n);
	}
	n = (CefT_CollectLog_Name*) calloc (1, sizeof (*n));
	if (n == NULL) {
		return (NULL);
	}
	n->hashv = h;
	n->name_len = name_len;
	n->name = (unsigned char*) malloc (name_len);
	if (n->name == NULL) {
		free (n);
		return (NULL);
	}
	memcpy (n->name, name, name_len);
	memset (uri, 0, sizeof (uri));
	cef_frame_conversion_name_to_uri (n->name, name_len, uri);
	n->uri = strdup (uri);
	if (n->uri == NULL) {
		free (n->name);
		free (n);
		return (NULL);
	}
	if (tbl->name_num >= tbl->name_bucket_num) {
		name_grow (tbl);
	}
	n->next = tbl->names[h & (tbl->name_bucket_num - 1)];
	tbl->names[h & (tbl->name_bucket_num - 1)] = n;
	tbl->name_num++;

	return (n);
}

/* Frees a Name which has no row any more */
static void
name_remove (
	CefT_CollectLog_Table* tbl,
	CefT_CollectLog_Name* n
) {
	CefT_CollectLog_Name** np = &tbl->names[n->hashv & (tbl->name_bucket_num - 1)];

	while (*np != n) {
		np = &(*np)->next;
	}
	*np = n->next;
	tbl->name_num--;
	free (n->name);
	free (n->uri);
	free (n);
}

/* Finds a row, or makes an empty one in the period (NULL: the current period) */
static CefT_CollectLog_Row*
row_get (
	CefT_CollectLog_Table* tbl,
	CefT_CollectLog_Name* name,
	const char* router,
	uint64_t window_start,
	uint64_t window_end,
	CefT_CollectLog_Period* period,
	uint64_t now_us,
	int* created
) {
	CefT_CollectLog_Row* r;
	uint32_t h;

	*created = 0;
	h = hash_add (name->hashv, router, strlen (router));
	h = hash_add (h, &window_start, sizeof (window_start));
	h = hash_add (h, &window_end, sizeof (window_end));

	for (r = tbl->rows[h & (tbl->row_bucket_num - 1)] ; r != NULL ; r = r->next) {
		if (r->hashv == h && r->name == name &&
			r->window_start == window_start && r->window_end == window_end &&
			strcmp (r->router, router) == 0) {
			return (r);
		}
	}
	r = (CefT_CollectLog_Row*) calloc (1, sizeof (*r));
	if (r == NULL) {
		return (NULL);
	}
	r->hashv = h;
	r->name = name;
	strcpy (r->router, router);
	r->window_start = window_start;
	r->window_end = window_end;
	r->first_ts = UINT64_MAX;
	r->period = (period != NULL) ? period : period_current (tbl, now_us);
	if (tbl->row_num >= tbl->row_bucket_num) {
		row_grow (tbl);
	}
	if (r->period == NULL || list_add (&r->period->rows, r) < 0) {
		free (r);
		return (NULL);
	}
	tbl->row_num++;
	name->row_num++;
	r->next = tbl->rows[h & (tbl->row_bucket_num - 1)];
	tbl->rows[h & (tbl->row_bucket_num - 1)] = r;
	*created = 1;

	return (r);
}

/* Moves a row to another period, so that it is written to that file only */
static int
row_move (
	CefT_CollectLog_Row* r,
	CefT_CollectLog_Period* period
) {
	CefT_CollectLog_List* old = &r->period->rows;
	size_t i = 0;

	if (list_add (&period->rows, r) < 0) {
		return (-1);
	}
	while (old->list[i] != r) {
		i++;
	}
	/* The old file is written again without the row */
	r->period->dirty = 1;
	/* The rest keeps its order, which is the order of the lines in the file */
	old->num--;
	memmove (&old->list[i], &old->list[i + 1], sizeof (old->list[0]) * (old->num - i));
	r->period = period;

	return (0);
}

/* Merges one element: maximum of the counts, minimum and maximum of the times */
static int
row_merge (
	CefT_CollectLog_Table* tbl,
	const CefT_CollectLog_Part* part,
	const CefT_CollectLog_Entry* e,
	uint64_t now_us,
	uint64_t waiter
) {
	CefT_CollectLog_Name* name;
	CefT_CollectLog_Row* r;
	int changed = 0;

	name = name_get (tbl, &part->names[e->name_off], e->name_len);
	if (name == NULL) {
		return (-1);
	}
	r = row_get (tbl, name, part->router,
		part->window_start, part->window_end, NULL, now_us, &changed);
	if (r == NULL) {
		return (-1);
	}

	if (e->data > r->data) {
		r->data = e->data;
		changed = 1;
	}
	if (e->faces > r->faces) {
		r->faces = e->faces;
		changed = 1;
	}
	/* The times are shown and saved in seconds: a change within a second is none, or a row
	   which was read back would look changed */
	if (e->first_ts < r->first_ts) {
		changed |= (e->first_ts / 1000000ULL != r->first_ts / 1000000ULL);
		r->first_ts = e->first_ts;
	}
	if (e->last_ts > r->last_ts) {
		changed |= (e->last_ts / 1000000ULL != r->last_ts / 1000000ULL);
		r->last_ts = e->last_ts;
	}
	/* A capacity report which arrives later does not clear it */
	if (part->final && !r->final) {
		r->final = 1;
		changed = 1;
	}
	r->updated_us = now_us;
	if (changed) {
		r->period->dirty = 1;
	}
	/* Also for an unchanged row: an earlier write of its file may have failed */
	r->period->waiters |= waiter;
	if (changed && !r->changed) {
		if (list_add (&tbl->changed, r) < 0) {
			return (-1);
		}
		r->changed = 1;
	}

	return (0);
}

int
cef_collectlog_table_merge_part (
	CefT_CollectLog_Table* tbl,
	const char* part_text,
	size_t len,
	uint64_t now_us,
	uint64_t waiter
) {
	CefT_CollectLog_Part* part;
	int i;
	int res = 0;

	if (len > CefC_CollectLog_Part_Max) {
		return (-1);
	}
	part = (CefT_CollectLog_Part*) malloc (sizeof (*part));
	if (part == NULL) {
		return (-2);
	}
	if (parse_part (part_text, len, part) < 0) {
		free (part);
		return (-1);
	}
	/* A capacity report ends in the future, so the future is checked with the start */
	if (part->window_start > now_us + CefC_CollectLog_Skew_Us ||
		part->window_end + CefC_CollectLog_Age_Us < now_us ||
		part->window_end - part->window_start > CefC_CollectLog_Window_Us) {
		free (part);
		return (-3);
	}
	for (i = 0 ; i < part->entry_num && res == 0; i++) {
		if (row_merge (tbl, part, &part->entries[i], now_us, waiter) < 0) {
			res = -2;
		}
	}
	free (part);

	return (res);
}

void
cef_collectlog_table_waiter_reset (
	CefT_CollectLog_Table* tbl,
	uint64_t waiter
) {
	CefT_CollectLog_Period* p;

	for (p = tbl->periods ; p != NULL ; p = p->next) {
		p->waiters &= ~waiter;
	}
}

int
cef_collectlog_table_is_saved (
	const CefT_CollectLog_Table* tbl,
	uint64_t waiter
) {
	const CefT_CollectLog_Period* p;

	for (p = tbl->periods ; p != NULL ; p = p->next) {
		if (p->path != NULL && p->dirty && (p->waiters & waiter)) {
			return (0);
		}
	}
	return (1);
}

/****************************************************************************************
 Reading back the CSV files of an earlier run
 ****************************************************************************************/

/* One line of a CSV file */
typedef struct {
	uint64_t	window_start;
	uint64_t	window_end;
	char		router[CefC_Max_Log_Tag_Size + 1];	/* As the router sent it			*/
	unsigned char	name[CefC_CollectLog_Dec_Max];
	int			name_len;
	uint64_t	data;
	uint64_t	faces;
	uint64_t	first_ts;
	uint64_t	last_ts;
	int			final;
} CefT_CollectLog_Line;

/* The reverse of csv_field, followed by a comma.  With out == NULL the field is skipped */
static int
csv_read_text (
	const char** p,
	char* out,
	size_t out_size
) {
	const char* s = *p;
	size_t n = 0;

	if (*s++ != '"') {
		return (-1);
	}
	for ( ; ; s++) {
		if (*s == '"') {
			if (s[1] != '"') {
				break;
			}
			s++;
		}
		if (*s == '\0' || (out != NULL && n + 1 >= out_size)) {
			return (-1);
		}
		if (out != NULL) {
			out[n++] = *s;
		}
	}
	if (s[1] != ',') {
		return (-1);
	}
	if (out != NULL) {
		out[n] = '\0';
	}
	*p = s + 2;

	return (0);
}

/* The reverse of format_time, followed by a comma */
static int
csv_read_time (
	const char** p,
	uint64_t* us
) {
	struct tm tm;
	time_t t;
	int len = 0;

	memset (&tm, 0, sizeof (tm));
	if (sscanf (*p, "%4d-%2d-%2dT%2d:%2d:%2dZ,%n", &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
			&tm.tm_hour, &tm.tm_min, &tm.tm_sec, &len) != 6 || len == 0) {
		return (-1);
	}
	tm.tm_year -= 1900;
	tm.tm_mon -= 1;
	t = timegm (&tm);
	if (t < 0) {
		return (-1);
	}
	*us = (uint64_t) t * 1000000ULL;
	*p += len;

	return (0);
}

static int
csv_read_line (
	const char* s,
	CefT_CollectLog_Line* l
) {
	unsigned long long data, faces;
	const char* b64_end;
	int len = 0;

	if (csv_read_time (&s, &l->window_start) < 0 ||
		csv_read_time (&s, &l->window_end) < 0 ||
		csv_read_text (&s, NULL, 0) < 0 ||		/* The router is only for the reader */
		csv_read_text (&s, NULL, 0) < 0 ||		/* The URI is only for the reader */
		sscanf (s, "%llu,%llu,%n", &data, &faces, &len) != 2 || len == 0) {
		return (-1);
	}
	s += len;
	l->data = data;
	l->faces = faces;
	if (csv_read_time (&s, &l->first_ts) < 0 || csv_read_time (&s, &l->last_ts) < 0 ||
		(s[0] != '0' && s[0] != '1') || s[1] != ',') {
		return (-1);
	}
	l->final = (s[0] == '1');

	/* The Name is made from its TLVs, which follow the estimate, and the router ID from the
	   Base64 after them.  The router column is only for the reader */
	s = strchr (s + 2, ',');
	if (s == NULL) {
		return (-1);
	}
	s++;
	b64_end = strchr (s, ',');
	if (b64_end == NULL) {
		return (-1);
	}
	l->name_len = name_decode (s, (size_t) (b64_end - s), l->name, sizeof (l->name));
	if (l->name_len < 0) {
		return (-1);
	}

	return (router_decode (b64_end + 1, strlen (b64_end + 1), l->router));
}

/* Checks the first line of a file: it has to be the header which rows_write makes.  A BOM,
   the case, spaces and quotes (an editor may change them) are ignored */
static int
csv_header_match (
	const char* s
) {
	const char* h = CefC_CollectLog_Csv_Header;

	if (strncmp (s, "\xef\xbb\xbf", 3) == 0) {
		s += 3;
	}
	for ( ; ; s++) {
		if (*s == ' ' || *s == '\t' || *s == '"') {
			continue;
		}
		if (tolower ((unsigned char) *s) != *h) {
			return (0);
		}
		if (*h == '\0') {
			return (1);
		}
		h++;
	}
}

/* Reads the rows of one file.  With period == NULL the file is only checked */
static int								/* 0: success, -1: not readable, -2: no memory	*/
csv_read_file (
	CefT_CollectLog_Table* tbl,
	FILE* fp,
	CefT_CollectLog_Period* period,
	uint64_t now_us,
	uint64_t* last_end						/* Latest window_end of the rows, or NULL	*/
) {
	CefT_CollectLog_Line* l;
	char* line = NULL;
	size_t cap = 0;
	int header = 1;
	int res = 0;

	l = (CefT_CollectLog_Line*) malloc (sizeof (*l));
	if (l == NULL) {
		res = -2;
	}
	while (res == 0 && getline (&line, &cap, fp) > 0) {
		CefT_CollectLog_Name* n;
		CefT_CollectLog_Row* r;
		int created;

		line[strcspn (line, "\r\n")] = '\0';
		/* A file without the header is not one which this tool wrote.  The header itself is
		   made again when the file is written */
		if (header) {
			if (!csv_header_match (line)) {
				res = -1;
				break;
			}
			header = 0;
			continue;
		}
		if (csv_read_line (line, l) < 0) {
			res = -1;
			break;
		}
		if (last_end != NULL && l->window_end > *last_end) {
			*last_end = l->window_end;
		}
		if (period == NULL) {
			continue;
		}
		n = name_get (tbl, l->name, (uint16_t) l->name_len);
		r = (n == NULL) ? NULL : row_get (tbl, n, l->router,
			l->window_start, l->window_end, period, now_us, &created);
		/* Also in an older file: the newer file takes the row over */
		if (r == NULL || (r->period != period && row_move (r, period) < 0)) {
			res = -2;
			break;
		}
		if (l->data > r->data) {
			r->data = l->data;
		}
		if (l->faces > r->faces) {
			r->faces = l->faces;
		}
		if (l->first_ts < r->first_ts) {
			r->first_ts = l->first_ts;
		}
		if (l->last_ts > r->last_ts) {
			r->last_ts = l->last_ts;
		}
		r->final |= l->final;
		r->updated_us = now_us;
		/* The older file had larger values: this file has to be written again */
		if (r->data > l->data || r->faces > l->faces || r->first_ts < l->first_ts ||
			r->last_ts > l->last_ts || r->final > l->final) {
			period->dirty = 1;
		}
	}
	/* An empty file has no header either */
	if (res == 0 && (header || ferror (fp))) {
		res = -1;
	}
	free (line);
	free (l);

	return (res);
}

/* Returns the time in a file name which period_path made, or 0 */
static uint64_t
csv_name_time (
	const char* file
) {
	struct tm tm;
	time_t t;
	int len = 0;

	memset (&tm, 0, sizeof (tm));
	if (sscanf (file, "%4d-%2d-%2d_%2d-%2d%n", &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
			&tm.tm_hour, &tm.tm_min, &len) != 5 || len == 0) {
		return (0);
	}
	if (strcmp (file + len, ".csv") != 0) {
		return (0);
	}
	tm.tm_year -= 1900;
	tm.tm_mon -= 1;
	t = timegm (&tm);

	return ((t < 0) ? 0 : (uint64_t) t * 1000000ULL);
}

int
cef_collectlog_table_csv_load (
	CefT_CollectLog_Table* tbl,
	uint64_t now_us
) {
	struct dirent** list = NULL;
	int num, i;
	int res = 0;

	if (tbl->csv_dir == NULL) {
		return (0);
	}
	/* In the order of the names, so that the newest file becomes the first period */
	num = scandir (tbl->csv_dir, &list, NULL, alphasort);
	if (num < 0) {
		return (-1);
	}
	for (i = 0 ; i < num ; i++) {
		uint64_t start_us = csv_name_time (list[i]->d_name);
		CefT_CollectLog_Period* p;
		char path[PATH_MAX];
		struct stat st;
		uint64_t last_end = 0;
		int current;
		FILE* fp;
		int r;

		if (res < 0 || start_us == 0 ||
			snprintf (path, sizeof (path), "%s/%s", tbl->csv_dir, list[i]->d_name)
				>= (int) sizeof (path)) {
			continue;
		}
		/* Files which new rows still go to, or whose rows may still be updated.  A window
		   ends at most one window length after its row was written, so an older file is
		   not opened */
		current = (now_us < start_us + tbl->interval_us + CefC_CollectLog_Grace_Us);
		if (!current && (stat (path, &st) != 0 || now_us >= (uint64_t) st.st_mtime *
				1000000ULL + CefC_CollectLog_Window_Us + CefC_CollectLog_Grace_Us)) {
			continue;
		}
		fp = fopen (path, "r");
		r = (fp == NULL) ? -1 : csv_read_file (tbl, fp, NULL, now_us, &last_end);
		if (r == -1) {
			/* It is left as it is: rewriting it would lose what cannot be read */
			fprintf (stderr, "[cefcollectlog] WARNING: cannot read %s, it is not continued\n",
				path);
		} else if (r == 0 && (current || now_us < last_end + CefC_CollectLog_Grace_Us)) {
			p = (CefT_CollectLog_Period*) calloc (1, sizeof (*p));
			if (p == NULL || (p->path = strdup (path)) == NULL) {
				free (p);
				r = -2;
			} else {
				p->start_us = start_us;
				p->next = tbl->periods;
				tbl->periods = p;
				rewind (fp);
				r = csv_read_file (tbl, fp, p, now_us, NULL);
			}
		}
		if (fp != NULL) {
			fclose (fp);
		}
		if (r == -2) {
			res = -1;
		}
	}
	for (i = 0 ; i < num ; i++) {
		free (list[i]);
	}
	free (list);

	return (res);
}

/****************************************************************************************
 Output
 ****************************************************************************************/

/* cef_frame_conversion_uri_to_name does not check these lengths itself */
int
cef_collectlog_uri_fits (
	const char* uri
) {
	if (strlen (uri) >= CefC_NAME_BUFSIZ) {
		return (0);
	}
	while (*uri != '\0') {
		size_t seg = strcspn (uri, "/");

		if (seg >= CefC_CollectLog_Seg_Max) {
			return (0);
		}
		uri += seg + (uri[seg] == '/');
	}
	return (1);
}

/* Reads <URI>,<number of chunks> lines and sets the number of chunks of the Names */
static void
chunk_file_load (
	CefT_CollectLog_Table* tbl,
	const char* path
) {
	FILE* fp;
	char line[CefC_CollectLog_Uri_Max + 64];
	unsigned char* name;
	struct stat st;
	unsigned long line_num = 0;
	int warn;
	size_t i;

	for (i = 0 ; i < tbl->name_bucket_num ; i++) {
		CefT_CollectLog_Name* n;
		for (n = tbl->names[i] ; n != NULL ; n = n->next) {
			n->chunks = 0;
		}
	}

	fp = fopen (path, "r");
	if (fp == NULL) {
		if (errno != ENOENT) {
			fprintf (stderr, "[cefcollectlog] WARNING: cannot read %s (%s)\n",
				path, strerror (errno));
		}
		return;
	}
	/* Read at every output: the bad lines are reported once per change of the file */
	warn = (fstat (fileno (fp), &st) == 0 && st.st_mtime != tbl->chunk_mtime);
	if (warn) {
		tbl->chunk_mtime = st.st_mtime;
	}
	name = (unsigned char*) malloc (CefC_Max_Length);
	while (name != NULL && fgets (line, sizeof (line), fp) != NULL) {
		CefT_CollectLog_Name* n;
		char* comma;
		char* endp;
		unsigned long long chunks;
		char* uri = line;
		int len;

		line_num++;
		line[strcspn (line, "\r\n")] = '\0';
		/* An editor may add a BOM */
		if (line_num == 1 && strncmp (uri, "\xef\xbb\xbf", 3) == 0) {
			uri += 3;
		}
		if (uri[0] == '\0' || uri[0] == '#') {
			continue;
		}
		comma = strrchr (uri, ',');
		if (comma == NULL) {
			goto ignored;
		}
		*comma = '\0';
		/* A trailing '/' would add an empty component, which no Contents Name has.
		   Blanks before the comma are dropped as well */
		for (i = strlen (uri) ; i > 0 && strchr ("/ \t", uri[i - 1]) != NULL ; i--) {
			uri[i - 1] = '\0';
		}
		/* strtoull would take "-5" as a huge number */
		if (comma[1] < '0' || comma[1] > '9') {
			goto ignored;
		}
		errno = 0;
		chunks = strtoull (comma + 1, &endp, 10);
		if (*endp != '\0' || errno == ERANGE || chunks == 0 ||
			!cef_collectlog_uri_fits (uri)) {
			goto ignored;
		}
		len = cef_frame_conversion_uri_to_name (uri, name);
		if (len <= 0 || len > CefC_NAME_MAXLEN) {
			goto ignored;
		}
		n = name_find (tbl, name, (uint16_t) len, hash_add (2166136261u, name, (size_t) len));
		if (n != NULL) {
			n->chunks = chunks;		/* The last line wins */
		}
		continue;
ignored:
		if (warn) {
			fprintf (stderr, "[cefcollectlog] WARNING: line %lu of %s is ignored\n",
				line_num, path);
		}
	}
	free (name);
	fclose (fp);
}

static void
format_time (
	uint64_t us,
	char* out
) {
	time_t t = (time_t) (us / 1000000ULL);
	struct tm tm;

	if (gmtime_r (&t, &tm) == NULL ||
		strftime (out, CefC_CollectLog_Time_Len, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) {
		strcpy (out, "-");
	}
}

static void
format_estimate (
	uint64_t data,
	uint64_t chunks,
	char* out,
	size_t out_size
) {
	if (chunks == 0) {
		out[0] = '\0';
	} else {
		snprintf (out, out_size, "%.3f", (double) data / (double) chunks);
	}
}

static void
csv_field (
	FILE* fp,
	const char* s
) {
	fputc ('"', fp);
	for ( ; *s != '\0' ; s++) {
		if (*s == '"') {
			fputc ('"', fp);
		}
		fputc (*s, fp);
	}
	fputc ('"', fp);
}

/* Writes the rows in the order of the list, as a table or as CSV */
static void
rows_write (
	FILE* fp,
	CefT_CollectLog_List* l,
	int csv
) {
	size_t i;

	if (csv) {
		fprintf (fp, CefC_CollectLog_Csv_Header "\n");
	} else {
		fprintf (fp, "%-20s %-20s %-20s %10s %6s %-20s %-20s %5s %10s %s\n",
			"window_start", "window_end", "router", "data", "faces",
			"first", "last", "final", "estimate", "name");
	}
	for (i = 0 ; i < l->num ; i++) {
		const CefT_CollectLog_Row* r = l->list[i];
		const CefT_CollectLog_Name* n = r->name;
		char start[CefC_CollectLog_Time_Len];
		char end[CefC_CollectLog_Time_Len];
		char first[CefC_CollectLog_Time_Len];
		char last[CefC_CollectLog_Time_Len];
		char est[64];
		char b64[CefC_CollectLog_B64_Max + 1];
		char router[CefC_CollectLog_Router_Max + 1];
		char router_b64[CefC_CollectLog_RouterB64_Max + 1];

		router_defuse (r->router, router);
		format_time (r->window_start, start);
		format_time (r->window_end, end);
		format_time (r->first_ts, first);
		format_time (r->last_ts, last);
		format_estimate (r->data, n->chunks, est, sizeof (est));

		if (csv) {
			fprintf (fp, "%s,%s,", start, end);
			csv_field (fp, router);
			fputc (',', fp);
			csv_field (fp, n->uri);
			EVP_EncodeBlock ((unsigned char*) b64, n->name, n->name_len);
			EVP_EncodeBlock ((unsigned char*) router_b64,
				(const unsigned char*) r->router, (int) strlen (r->router));
			fprintf (fp, ",%llu,%llu,%s,%s,%d,%s,%s,%s\n",
				(unsigned long long) r->data, (unsigned long long) r->faces,
				first, last, r->final, est, b64, router_b64);
		} else {
			fprintf (fp, "%-20s %-20s %-20s %10llu %6llu %-20s %-20s %5d %10s %s\n",
				start, end, router,
				(unsigned long long) r->data, (unsigned long long) r->faces,
				first, last, r->final, est, n->uri);
		}
	}
}

void
cef_collectlog_table_print_changed (
	CefT_CollectLog_Table* tbl,
	const char* chunk_file
) {
	size_t i;

	if (tbl->changed.num == 0) {
		return;
	}
	chunk_file_load (tbl, chunk_file);
	rows_write (stdout, &tbl->changed, 0);
	fflush (stdout);
	for (i = 0 ; i < tbl->changed.num ; i++) {
		tbl->changed.list[i]->changed = 0;
	}
	tbl->changed.num = 0;
}

/* Replaces one CSV file.  It is on the disk when this returns 0 */
static int
period_write (
	CefT_CollectLog_Period* p,
	const char* dir
) {
	char tmp[PATH_MAX];
	FILE* fp;
	int err, fd;

	if (snprintf (tmp, sizeof (tmp), "%s.tmp", p->path) >= (int) sizeof (tmp)) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	fp = fopen (tmp, "w");
	if (fp == NULL) {
		return (-1);
	}
	/* BOM: without it Excel does not read the file as UTF-8 */
	fputs ("\xef\xbb\xbf", fp);
	rows_write (fp, &p->rows, 1);
	err = (ferror (fp) || fflush (fp) != 0 || fsync (fileno (fp)) != 0);
	if (fclose (fp) != 0 || err) {
		return (-1);
	}

	/* A reader never sees a partly written file */
	if (rename (tmp, p->path) != 0) {
		return (-1);
	}
	fd = open (dir, O_RDONLY);
	if (fd < 0) {
		return (-1);
	}
	err = fsync (fd);
	close (fd);

	return (err);
}

int
cef_collectlog_table_csv_write (
	CefT_CollectLog_Table* tbl,
	const char* chunk_file
) {
	CefT_CollectLog_Period* p;
	int loaded = 0;
	int res = 0;

	for (p = tbl->periods ; p != NULL ; p = p->next) {
		if (p->path == NULL || !p->dirty) {
			continue;
		}
		if (!loaded) {
			chunk_file_load (tbl, chunk_file);
			loaded = 1;
		}
		if (period_write (p, tbl->csv_dir) < 0) {
			fprintf (stderr, "[cefcollectlog] WARNING: cannot write %s (%s)\n",
				p->path, strerror (errno));
			res = -1;		/* It stays dirty and is written again next time */
		} else {
			p->dirty = 0;
			p->waiters = 0;
		}
	}

	return (res);
}

/* A period is closed when no more reports for its rows are expected */
static int
period_is_closed (
	const CefT_CollectLog_Table* tbl,
	const CefT_CollectLog_Period* p,
	uint64_t now_us
) {
	size_t i;

	if (now_us < p->start_us + tbl->interval_us || (p->path != NULL && p->dirty)) {
		return (0);
	}
	for (i = 0 ; i < p->rows.num ; i++) {
		const CefT_CollectLog_Row* r = p->rows.list[i];

		if (r->changed ||
			now_us < r->window_end + CefC_CollectLog_Grace_Us ||
			now_us < r->updated_us + CefC_CollectLog_Grace_Us) {
			return (0);
		}
	}
	return (1);
}

void
cef_collectlog_table_prune (
	CefT_CollectLog_Table* tbl,
	uint64_t now_us
) {
	CefT_CollectLog_Period** pp = &tbl->periods;

	while (*pp != NULL) {
		CefT_CollectLog_Period* p = *pp;
		size_t i;

		if (!period_is_closed (tbl, p, now_us)) {
			pp = &p->next;
			continue;
		}
		for (i = 0 ; i < p->rows.num ; i++) {
			CefT_CollectLog_Row* r = p->rows.list[i];
			CefT_CollectLog_Row** rp = &tbl->rows[r->hashv & (tbl->row_bucket_num - 1)];

			while (*rp != r) {
				rp = &(*rp)->next;
			}
			*rp = r->next;
			tbl->row_num--;
			if (--r->name->row_num == 0) {
				name_remove (tbl, r->name);
			}
		}
		*pp = p->next;
		period_destroy (p);
	}
}
