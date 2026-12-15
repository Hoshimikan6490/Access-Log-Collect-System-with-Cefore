/*
 * cefcollectlog.c
 *
 * Receives the access log reports of the routers by Reflexive Forwarding and TCP,
 * shows the merged results, and saves them as CSV.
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
#include <ctype.h>
#include <fcntl.h>
#include <poll.h>
#include <netdb.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <netinet/in.h>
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
#define CefC_CollectLog_Session_Max		64		/* Each has a bit of a waiter mask		*/
#define CefC_CollectLog_Pipeline		8		/* Reflexive Interests in flight		*/
#define CefC_CollectLog_Retry_Max		5		/* Resends of one Reflexive Interest	*/
#define CefC_CollectLog_Resend_Us		1500000ULL
#define CefC_CollectLog_Idle_Us			10000000ULL
#define CefC_CollectLog_Part_Num_Max	65536
#define CefC_CollectLog_Warn_Us			10000000ULL	/* Interval of the session limit warning */
#define CefC_CollectLog_Poll_Ms			100
#define CefC_CollectLog_RxBuf_Size		(CefC_Max_Msg_Size * 16)
#define CefC_CollectLog_Rnp_TlvLen		(CefC_S_TLF + CefC_RNP_Len)
#define CefC_CollectLog_Conn_Def		64		/* TCP_MAX_CONNECTIONS					*/
#define CefC_CollectLog_Conn_Limit		1000	/* Below the usual limit of open files	*/
/* Open files other than the TCP connections: standard streams, sockets, CSV files	*/
#define CefC_CollectLog_Fd_Reserve		32
/* A connection is closed after this time even if data arrives: a router sends one
   report within 10 seconds															*/
#define CefC_CollectLog_Conn_Life_Us	60000000ULL
#define CefC_CollectLog_Len_Size		4		/* Length field before a part on TCP	*/
#define CefC_CollectLog_Port_Min		1024	/* Lower ports need root				*/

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

#ifdef REFLEXIVE_FORWARDING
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
#endif // REFLEXIVE_FORWARDING

/* A TCP connection of a router */
typedef struct {
	int				used;
	int				sock;
	uint32_t		part_num;				/* Parts which were received				*/
	uint64_t		start_us;				/* When it was accepted						*/
	uint64_t		last_rx_us;
	size_t			len;					/* Bytes in buf								*/
	unsigned char	buf[CefC_CollectLog_Len_Size + CefC_CollectLog_Part_Max];
} CefT_CollectLog_Conn;

typedef struct {
	CefT_CollectLog_Table*	tbl;
	const char*		chunk_file;
	CefT_CollectLog_RegName	reg[CefC_CollectLog_Uri_Num];
	int				reg_num;				/* 0: nothing is received by ICN			*/
	CefT_Client_Handle		fhdl;			/* 0: not connected to cefnetd				*/
	int				tcp_sock;				/* Listening socket, -1: TCP is off			*/
	CefT_CollectLog_Conn*	conn;			/* [conn_max]								*/
	int				conn_max;				/* TCP_MAX_CONNECTIONS						*/
	struct pollfd*	pfd;					/* [2 + conn_max]							*/
	CefT_CollectLog_Conn**	polled;			/* [conn_max]								*/
	uint64_t		conn_warn_us;
#ifdef REFLEXIVE_FORWARDING
	/* Frames from cefnetd */
	CefT_CcnMsg_OptHdr*	poh_rx;
	CefT_CcnMsg_MsgBdy*	pm_rx;
	unsigned char*	rxbuf;
	unsigned char*	frame;
	size_t			rxlen;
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
	fprintf (ofp, "  cefcollectlog [uri...] [-f [result_dir]] [-m chunk_file] "
				  "[-d config_file_dir] [-p port_num]\n\n");
	fprintf (ofp, "  uri                  Producer namespace, or report Name containing "
				  "/_system/access-log/report.\n"
				  "                       Received by ICN. Can be omitted when TCP_LISTEN of\n"
				  "                       " CefC_CollectLog_Conf_File " is set.\n");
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

#ifdef REFLEXIVE_FORWARDING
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
#endif // REFLEXIVE_FORWARDING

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
	uint32_t* rotate_sec,
	char* tcp_listen,					/* [PATH_MAX], empty: TCP is off			*/
	int* conn_max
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
		} else if (strcmp (key, "TCP_LISTEN") == 0) {
			if (tcp_listen[0] != '\0') {
				printerr ("TCP_LISTEN of %s can be specified only once\n", path);
				res = -1;
			} else {
				strcpy (tcp_listen, val);
			}
		} else if (strcmp (key, "TCP_MAX_CONNECTIONS") == 0) {
			char* endp;
			long num = strtol (val, &endp, 10);

			if (*endp != '\0' || num < 1 || num > CefC_CollectLog_Conn_Limit) {
				printerr ("TCP_MAX_CONNECTIONS of %s must be from 1 to %d\n",
					path, CefC_CollectLog_Conn_Limit);
				res = -1;
			} else {
				*conn_max = (int) num;
			}
		} else {
			printwarn ("unknown parameter %s of %s is ignored\n", key, path);
		}
	}
	fclose (fp);

	return (res);
}

/* Shows the changed rows and frees the old ones.  Called after the rows are saved */
static void
results_show (
	CefT_CollectLog* cl
) {
	cef_collectlog_table_print_changed (cl->tbl, cl->chunk_file);
	cef_collectlog_table_prune (cl->tbl, now_us ());
}

/* Saves and shows what was received.  Returns a negative value if it cannot be saved */
static int
results_update (
	CefT_CollectLog* cl
) {
	int res;

	res = cef_collectlog_table_csv_write (cl->tbl, cl->chunk_file);
	results_show (cl);

	return (res);
}

/* Merges one part.  Returns a negative value if it cannot be kept */
static int
part_accept (
	CefT_CollectLog* cl,
	const unsigned char* payload,
	size_t len,
	uint64_t now,
	uint64_t waiter							/* Bit of the session, 0: no one waits		*/
) {
	int res;

	if (len > CefC_CollectLog_Part_Max ||
		memchr (payload, '\n', len) != NULL || memchr (payload, '\r', len) != NULL) {
		printwarn ("an invalid part is discarded\n");
		return (0);
	}
	res = cef_collectlog_table_merge_part (cl->tbl, (const char*) payload, len, now,
		waiter);
	if (res == -3) {
		printwarn ("a part with an implausible window time is discarded, "
			"check the clocks of the router and of this machine\n");
		return (0);
	}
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

/*--------------------------------------------------------------------------------------
	TCP: parts which are prefixed with their length, until the router closes
----------------------------------------------------------------------------------------*/
/* Returns a listening socket, or -1 with errno set */
static int
tcp_bind (
	const char* host,
	const char* port
) {
	struct addrinfo hints;
	struct addrinfo* ai = NULL;
	int sock;
	int err;
	int on = 1;
	int off = 0;

	memset (&hints, 0, sizeof (hints));
	hints.ai_flags = AI_NUMERICHOST | AI_PASSIVE;
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo (host, port, &hints, &ai) != 0 || ai == NULL) {
		errno = EINVAL;
		return (-1);
	}
	sock = socket (ai->ai_family, ai->ai_socktype, ai->ai_protocol);
	err = errno;
	if (sock >= 0) {
		setsockopt (sock, SOL_SOCKET, SO_REUSEADDR, &on, sizeof (on));
		/* "::" also accepts IPv4 */
		if (ai->ai_family == AF_INET6) {
			setsockopt (sock, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof (off));
		}
		if (bind (sock, ai->ai_addr, ai->ai_addrlen) != 0 ||
			listen (sock, SOMAXCONN) != 0 ||
			fcntl (sock, F_SETFL, O_NONBLOCK) != 0) {
			err = errno;
			close (sock);
			sock = -1;
		}
	}
	freeaddrinfo (ai);
	errno = err;

	return (sock);
}

/* Opens TCP_LISTEN: <port>, <IPv4 address>:<port> or [<IPv6 address>]:<port> */
static int
tcp_listen_open (
	const char* value,
	char* desc,							/* What is listened on, for the message		*/
	size_t desc_size
) {
	char host[128] = {0};
	const char* hp = value;
	const char* pp;
	const char* sep;
	size_t hlen = 0;
	char* endp;
	long port;
	int sock;

	if (value[0] == '[') {
		sep = strchr (value, ']');
		if (sep == NULL || sep[1] != ':') {
			goto invalid;
		}
		hp = value + 1;
		hlen = (size_t) (sep - hp);
		pp = sep + 2;
		if (hlen == 0) {
			goto invalid;
		}
	} else if ((sep = strrchr (value, ':')) != NULL) {
		hlen = (size_t) (sep - value);
		pp = sep + 1;
		/* An IPv6 address needs the brackets */
		if (hlen == 0 || memchr (value, ':', hlen) != NULL) {
			goto invalid;
		}
	} else {
		pp = value;
	}
	if (hlen >= sizeof (host) || !isdigit ((unsigned char) pp[0])) {
		goto invalid;
	}
	port = strtol (pp, &endp, 10);
	if (*endp != '\0' || port < CefC_CollectLog_Port_Min || port > 65535) {
		goto invalid;
	}

	if (hlen > 0) {
		memcpy (host, hp, hlen);
		sock = tcp_bind (host, pp);
		snprintf (desc, desc_size, "%s", value);
	} else {
		/* All interfaces, IPv4 only on a machine without IPv6 */
		sock = tcp_bind ("::", pp);
		if (sock < 0 && (errno == EAFNOSUPPORT || errno == EADDRNOTAVAIL)) {
			sock = tcp_bind ("0.0.0.0", pp);
		}
		snprintf (desc, desc_size, "port %ld (all interfaces)", port);
	}
	if (sock < 0) {
		printerr ("cannot listen on TCP_LISTEN=%s (%s)\n", value, strerror (errno));
	}

	return (sock);

invalid:
	printerr ("TCP_LISTEN must be <port>, <IPv4 address>:<port> or [<IPv6 address>]:<port> "
		"with a port from %d to 65535 (%s)\n", CefC_CollectLog_Port_Min, value);
	return (-1);
}

/* Closes a connection.  The parts which were received are kept and saved */
static void
tcp_conn_close (
	CefT_CollectLog* cl,
	CefT_CollectLog_Conn* c,
	const char* reason					/* NULL: the router closed it normally		*/
) {
	if (reason != NULL) {
		printwarn ("a TCP connection is closed (%s), %u parts were received\n",
			reason, c->part_num);
	}
	close (c->sock);
	c->used = 0;
	if (c->part_num > 0) {
		results_update (cl);
	}
}

static void
tcp_accept (
	CefT_CollectLog* cl,
	uint64_t now
) {
	CefT_CollectLog_Conn* c = NULL;
	int sock;
	int i;

	sock = accept (cl->tcp_sock, NULL, NULL);
	if (sock < 0) {
		return;
	}
	for (i = 0 ; i < cl->conn_max && c == NULL ; i++) {
		if (!cl->conn[i].used) {
			c = &cl->conn[i];
		}
	}
	if (c == NULL || fcntl (sock, F_SETFL, O_NONBLOCK) != 0) {
		if (now - cl->conn_warn_us >= CefC_CollectLog_Warn_Us) {
			printwarn ("a TCP connection is refused (at most %d at once)\n",
				cl->conn_max);
			cl->conn_warn_us = now;
		}
		close (sock);
		return;
	}
	c->used = 1;
	c->sock = sock;
	c->part_num = 0;
	c->len = 0;
	c->start_us = now;
	c->last_rx_us = now;
}

static void
tcp_conn_read (
	CefT_CollectLog* cl,
	CefT_CollectLog_Conn* c,
	uint64_t now
) {
	ssize_t n;

	/* buf holds one whole frame, so there is always room here */
	n = recv (c->sock, &c->buf[c->len], sizeof (c->buf) - c->len, 0);
	if (n == 0) {
		tcp_conn_close (cl, c, (c->len > 0) ? "it ended within a part" : NULL);
		return;
	}
	if (n < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			tcp_conn_close (cl, c, strerror (errno));
		}
		return;
	}
	c->len += (size_t) n;
	c->last_rx_us = now;

	while (c->len >= CefC_CollectLog_Len_Size) {
		uint32_t nlen;
		size_t part_len;
		size_t frame_len;

		memcpy (&nlen, c->buf, CefC_CollectLog_Len_Size);
		part_len = ntohl (nlen);
		if (part_len > CefC_CollectLog_Part_Max) {
			tcp_conn_close (cl, c, "a part is too long");
			return;
		}
		frame_len = CefC_CollectLog_Len_Size + part_len;
		if (c->len < frame_len) {
			break;
		}
		if (part_accept (cl, &c->buf[CefC_CollectLog_Len_Size], part_len, now, 0) < 0) {
			tcp_conn_close (cl, c, "a part could not be stored");
			return;
		}
		c->part_num++;
		c->len -= frame_len;
		memmove (c->buf, &c->buf[frame_len], c->len);
	}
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
	/* The slot may have been used by an earlier session */
	cef_collectlog_table_waiter_reset (cl->tbl, 1ULL << (vacant - cl->session));
	vacant->used = 1;
	vacant->reg = reg;
	vacant->last_rx_us = now;
	memcpy (vacant->rnp, rnp, CefC_CollectLog_Rnp_TlvLen);
	session_fill (cl, vacant, now);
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
	if (part_accept (cl, pm->payload, pm->payload_len, now,
			1ULL << (s - cl->session)) < 0) {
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
	/* With -f the rows of this session are on the disk before the sender is told that they
	   were received.  Another file which cannot be written does not matter here */
	cef_collectlog_table_csv_write (cl->tbl, cl->chunk_file);
	if (cef_collectlog_table_is_saved (cl->tbl, 1ULL << (s - cl->session))) {
		send_trigger_data (cl, s, 0, 0);
	}
	session_close (s);
	/* After the Trigger Data: a terminal which does not take the output must not delay it */
	results_show (cl);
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
	Reception by ICN
----------------------------------------------------------------------------------------*/
static int
icn_start (
	CefT_CollectLog* cl
) {
	int i;

	cl->poh_rx = (CefT_CcnMsg_OptHdr*) malloc (sizeof (CefT_CcnMsg_OptHdr));
	cl->pm_rx = (CefT_CcnMsg_MsgBdy*) malloc (sizeof (CefT_CcnMsg_MsgBdy));
	cl->rxbuf = (unsigned char*) malloc (CefC_CollectLog_RxBuf_Size);
	cl->frame = (unsigned char*) malloc (CefC_Max_Msg_Size);
	cl->poh_ri = (CefT_CcnMsg_OptHdr*) calloc (1, sizeof (CefT_CcnMsg_OptHdr));
	cl->pm_ri = (CefT_CcnMsg_MsgBdy*) calloc (1, sizeof (CefT_CcnMsg_MsgBdy));
	cl->poh_td = (CefT_CcnMsg_OptHdr*) calloc (1, sizeof (CefT_CcnMsg_OptHdr));
	cl->pm_td = (CefT_CcnMsg_MsgBdy*) calloc (1, sizeof (CefT_CcnMsg_MsgBdy));
	if (!cl->poh_rx || !cl->pm_rx || !cl->rxbuf || !cl->frame ||
		!cl->poh_ri || !cl->pm_ri || !cl->poh_td || !cl->pm_td) {
		printerr ("no memory\n");
		return (-1);
	}
	messages_init (cl);

	for (i = 0 ; i < cl->reg_num ; i++) {
		cef_client_name_reg (cl->fhdl, CefC_T_OPT_APP_REG, cl->reg[i].name, cl->reg[i].name_len);
	}

	return (0);
}

/* Reads from cefnetd without waiting.  Returns a negative value if it is disconnected */
static int
icn_receive (
	CefT_CollectLog* cl
) {
	CefT_CcnMsg_OptHdr* poh = cl->poh_rx;
	CefT_CcnMsg_MsgBdy* pm = cl->pm_rx;
	uint64_t now;
	size_t pos = 0;
	int n;

	errno = 0;
	n = cef_client_read_core (cl->fhdl, &cl->rxbuf[cl->rxlen],
			(int) (CefC_CollectLog_RxBuf_Size - cl->rxlen), 0);
	if (n < 0 && n != -EAGAIN && n != -EINTR && errno != EAGAIN && errno != EINTR) {
		printerr ("the connection to cefnetd was closed\n");
		return (-1);
	}
	if (n > 0) {
		cl->rxlen += (size_t) n;
	}
	now = now_us ();

	/* Processes the frames in the buffer */
	while (cl->rxlen - pos >= sizeof (struct fixed_hdr)) {
		struct fixed_hdr* fh = (struct fixed_hdr*) &cl->rxbuf[pos];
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
		if (pkt_len > cl->rxlen - pos) {
			break;
		}
		hdr_len = fh->hdr_len;
		type = fh->type;
		memcpy (cl->frame, &cl->rxbuf[pos], pkt_len);
		pos += pkt_len;

		if (hdr_len > (int) pkt_len) {
			continue;
		}
		memset (poh, 0, sizeof (CefT_CcnMsg_OptHdr));
		memset (pm, 0, sizeof (CefT_CcnMsg_MsgBdy));
		if (cef_frame_message_parse (cl->frame, (uint16_t) (pkt_len - hdr_len),
				(uint16_t) hdr_len, poh, pm, type) < 0) {
			continue;
		}
		if (type == CefC_PT_INTEREST && pm->rnp_pos > 0) {
			trigger_interest_process (cl, pm, now);
		} else if (type == CefC_PT_OBJECT && pm->rnp_pos == 0) {
			reflexive_data_process (cl, pm, now);
		}
	}
	cl->rxlen -= pos;
	memmove (cl->rxbuf, cl->rxbuf + pos, cl->rxlen);

	sessions_tick (cl, now);

	return (0);
}

static void
icn_end (
	CefT_CollectLog* cl
) {
	int i;

	for (i = 0 ; i < CefC_CollectLog_Session_Max ; i++) {
		session_close (&cl->session[i]);
	}
	free (cl->poh_rx);
	free (cl->pm_rx);
	free (cl->rxbuf);
	free (cl->frame);
	free (cl->poh_ri);
	free (cl->pm_ri);
	free (cl->poh_td);
	free (cl->pm_td);
}
#endif // REFLEXIVE_FORWARDING

/*--------------------------------------------------------------------------------------
	Main loop of receiving, by ICN and/or TCP
----------------------------------------------------------------------------------------*/
static int
receive_loop (
	CefT_CollectLog* cl
) {
	int res = -1;
	int i;

#ifdef REFLEXIVE_FORWARDING
	if (cl->reg_num > 0 && icn_start (cl) < 0) {
		goto end;
	}
#endif // REFLEXIVE_FORWARDING

	while (app_running_f) {
		/* cefnetd, the listening socket and the TCP connections */
		struct pollfd* pfd = cl->pfd;
		CefT_CollectLog_Conn** polled = cl->polled;
		int nfds = 0;
		int listen_idx = -1;
		int conn_idx;
		int conn_num = 0;
		uint64_t now;

		memset (pfd, 0, sizeof (*pfd) * (size_t) (2 + cl->conn_max));
		if (cl->reg_num > 0) {
			pfd[nfds].fd = ((CefT_Connect*) cl->fhdl)->sock;
			pfd[nfds++].events = POLLIN;
		}
		if (cl->tcp_sock >= 0) {
			listen_idx = nfds;
			pfd[nfds].fd = cl->tcp_sock;
			pfd[nfds++].events = POLLIN;
		}
		conn_idx = nfds;
		for (i = 0 ; i < cl->conn_max ; i++) {
			if (cl->conn[i].used) {
				polled[conn_num++] = &cl->conn[i];
				pfd[nfds].fd = cl->conn[i].sock;
				pfd[nfds++].events = POLLIN;
			}
		}
		if (poll (pfd, (nfds_t) nfds, CefC_CollectLog_Poll_Ms) < 0 && errno != EINTR) {
			printerr ("poll failed (%s)\n", strerror (errno));
			goto end;
		}

#ifdef REFLEXIVE_FORWARDING
		if (cl->reg_num > 0 && icn_receive (cl) < 0) {
			goto end;
		}
#endif // REFLEXIVE_FORWARDING

		now = now_us ();
		for (i = 0 ; i < conn_num ; i++) {
			CefT_CollectLog_Conn* c = polled[i];

			/* Also read before an idle connection is closed: data may have arrived after
			   poll, while this loop was busy saving the results */
			if (pfd[conn_idx + i].revents != 0 ||
				now >= c->last_rx_us + CefC_CollectLog_Idle_Us) {
				tcp_conn_read (cl, c, now);
			}
			if (!c->used) {
				continue;
			}
			if (now >= c->last_rx_us + CefC_CollectLog_Idle_Us) {
				tcp_conn_close (cl, c, "nothing was received");
			} else if (now >= c->start_us + CefC_CollectLog_Conn_Life_Us) {
				tcp_conn_close (cl, c, "it was open too long");
			}
		}
		if (listen_idx >= 0 && pfd[listen_idx].revents != 0) {
			tcp_accept (cl, now);
		}
	}
	res = 0;

#ifdef REFLEXIVE_FORWARDING
	if (cl->reg_num > 0) {
		for (i = 0 ; i < cl->reg_num ; i++) {
			cef_client_name_reg (cl->fhdl, CefC_T_OPT_APP_DEREG,
				cl->reg[i].name, cl->reg[i].name_len);
		}
		usleep (100000);
	}
#endif // REFLEXIVE_FORWARDING

end:
	/* The parts of the open connections are saved by the caller */
	for (i = 0 ; i < cl->conn_max ; i++) {
		if (cl->conn[i].used) {
			close (cl->conn[i].sock);
			cl->conn[i].used = 0;
		}
	}
#ifdef REFLEXIVE_FORWARDING
	icn_end (cl);
#endif // REFLEXIVE_FORWARDING

	return (res);
}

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
	char tcp_listen[PATH_MAX] = {0};
	char tcp_desc[256] = {0};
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
	cl.tcp_sock = -1;
	cl.conn_max = CefC_CollectLog_Conn_Def;
	if (conf_dir != NULL) {
		strcpy (conf_path, conf_dir);
	}

	/*------------------------------------------
		Cefore
	--------------------------------------------*/
	cef_log_init ("cefcollectlog", 1);
	cef_log_init2 (conf_path, 1/* for CEFNETD */);
	cef_frame_init ();
#ifdef REFLEXIVE_FORWARDING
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
#else // REFLEXIVE_FORWARDING
	if (uri_num > 0) {
		printerr ("Reflexive Forwarding is disabled in this build, a uri cannot be received.\n");
		return (1);
	}
#endif // REFLEXIVE_FORWARDING
	/* Also needed without a uri: it finds the configuration directory */
	if (cef_client_init (port_num, conf_path) < 0) {
		printerr ("Failed to init the client package.\n");
		return (1);
	}
	if (cl.reg_num > 0) {
		cl.fhdl = cef_client_connect ();
		if (cl.fhdl < 1) {
			printerr ("cefnetd is not running.\n");
			return (1);
		}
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
	if (config_read (conf_path, chunk_conf, csv_conf, &rotate_sec, tcp_listen,
			&cl.conn_max) < 0) {
		goto end;
	}
	{
		const char* home = getenv ("HOME");
		const char* chunk_in = (chunk_arg != NULL) ? chunk_arg : chunk_conf;

		/* Without HOME the default file is placed directly under the root directory */
		if (strcmp (chunk_in, CefC_CollectLog_Chunk_File) == 0 &&
			(home == NULL || home[0] == '\0')) {
			chunk_in = "/cefcollectlog_chunks.csv";
		}
		if (path_expand (chunk_in, chunk_file) < 0) {
			goto end;
		}
	}
	if (cl.reg_num == 0 && tcp_listen[0] == '\0') {
		printerr ("neither a uri nor TCP_LISTEN of " CefC_CollectLog_Conf_File
			" is specified.\n");
		print_usage (stderr);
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

	cl.conn = (CefT_CollectLog_Conn*) calloc ((size_t) cl.conn_max, sizeof (*cl.conn));
	cl.pfd = (struct pollfd*) calloc ((size_t) (2 + cl.conn_max), sizeof (*cl.pfd));
	cl.polled = (CefT_CollectLog_Conn**) calloc ((size_t) cl.conn_max, sizeof (*cl.polled));
	if (cl.conn == NULL || cl.pfd == NULL || cl.polled == NULL) {
		printerr ("no memory\n");
		goto end;
	}
	if (tcp_listen[0] != '\0') {
		struct rlimit lim;

		/* Without a descriptor accept fails again and again, and no file can be saved */
		if (getrlimit (RLIMIT_NOFILE, &lim) == 0 && lim.rlim_cur != RLIM_INFINITY &&
			lim.rlim_cur < (rlim_t) (cl.conn_max + CefC_CollectLog_Fd_Reserve)) {
			printerr ("TCP_MAX_CONNECTIONS=%d needs %d open files, the limit is %llu "
				"(see ulimit -n)\n", cl.conn_max,
				cl.conn_max + CefC_CollectLog_Fd_Reserve,
				(unsigned long long) lim.rlim_cur);
			goto end;
		}
		cl.tcp_sock = tcp_listen_open (tcp_listen, tcp_desc, sizeof (tcp_desc));
		if (cl.tcp_sock < 0) {
			goto end;
		}
	}

	signal (SIGINT, sigcatch);
	signal (SIGTERM, sigcatch);
	signal (SIGPIPE, SIG_IGN);

	/* Shows what is received, so that a forgotten uri is noticed */
	if (cl.reg_num > 0) {
		printlog ("ICN: waiting for reports\n");
	} else {
		printwarn ("No uri is specified, reports are not received by ICN\n");
	}
	if (cl.tcp_sock >= 0) {
		printlog ("TCP: listening on %s\n", tcp_desc);
	} else {
		printlog ("TCP: off (TCP_LISTEN is not set)\n");
	}

	if (receive_loop (&cl) == 0) {
		ret = 0;
	}
	/* The parts of the sessions which did not complete */
	if (results_update (&cl) < 0) {
		ret = 1;
	}
	printlog ("Terminate\n");

end:
	if (cl.tcp_sock >= 0) {
		close (cl.tcp_sock);
	}
	if (cl.fhdl > 0) {
		cef_client_close (cl.fhdl);
	}
	cef_collectlog_table_destroy (cl.tbl);
	free (cl.conn);
	free (cl.pfd);
	free (cl.polled);

	return (ret);
}
