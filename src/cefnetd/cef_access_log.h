/*
 * cef_access_log.h
 *
 * Access log aggregation of cefnetd.
 *
 * A router which is the closest to the Consumer records, for each downstream Face and
 * each Contents Name, how many Data were returned.  The records are aggregated in one
 * fixed-size state (hash table + LRU list).  When the state is full, the entry which
 * was accessed least recently is overwritten.
 *
 * Time is divided into fixed UTC windows aligned to the Unix epoch:
 * [window_start, window_end).  Only one window is open at a time.
 *
 *   - Capacity trigger: when the number of entries created since the last snapshot
 *     reaches the threshold, a cumulative snapshot is created and the window stays open.
 *   - Time trigger: when a window ends, the final snapshot (final = 1) is created if
 *     the window is not empty, and the state is reset for the next window.
 *
 * A snapshot is a compact copy of the used entries.  It is put into a bounded queue
 * and is taken out by the transfer thread (cef_access_log_xfer.c).
 *
 * Thread safety:
 *   - Every function takes the mutex of the CefT_AccessLog by itself.
 *   - The window is rotated by the cefnetd main thread only (cef_access_log_tick and
 *     cef_access_log_record).
 *   - A snapshot which is returned by cef_access_log_dequeue() is owned by the caller.
 *
 * See "doc/Access Log Transfer Design.md" for the design.
 */

#ifndef __CEF_ACCESS_LOG_HEADER__
#define __CEF_ACCESS_LOG_HEADER__

/****************************************************************************************
 Include Files
 ****************************************************************************************/
#include <stdint.h>
#include <pthread.h>

/****************************************************************************************
 Macros
 ****************************************************************************************/

#define CefC_AccessLog_Default_BufSize		4096	/* Entries of the aggregation state	*/
#define CefC_AccessLog_Max_BufSize			1048576
#define CefC_AccessLog_Default_NameMax		256		/* Max bytes of a stored Name		*/
#define CefC_AccessLog_Max_NameMem			(64U * 1024U * 1024U)	/* Max bytes of Names (BUFFER_SIZE * NAME_MAX) */
#define CefC_AccessLog_Default_SnapPct		80		/* Created entries (%) which trigger a snapshot	*/
#define CefC_AccessLog_Default_Window		600		/* Window length (sec)				*/
#define CefC_AccessLog_Min_Window			10
#define CefC_AccessLog_Max_Window			86400
#define CefC_AccessLog_Default_QueueLen		4		/* Snapshots in the transfer queue	*/
#define CefC_AccessLog_Max_QueueLen			64

#define CefC_AccessLog_Idx_None				(-1)

/* Buffer for the URI of a Name: the URI is up to about 2.8 times as long as the Name TLVs */
#define CefC_AccessLog_Uri_Max				(CefC_NAME_MAXLEN * 3)

/* The reserved Name components of the access-log report: /_system/access-log/report */
#define CefC_AccessLog_Rsv_Comp1			"_system"
#define CefC_AccessLog_Rsv_Comp2			"access-log"
#define CefC_AccessLog_Rsv_Comp3			"report"

/****************************************************************************************
 Structure Declarations
 ****************************************************************************************/

/* One aggregated record */
typedef struct {
	uint64_t	first_ts;			/* Time of the first record (us)					*/
	uint64_t	last_ts;			/* Time of the last record (us)						*/
	uint64_t	data_return_count;	/* Number of Data (all chunks) returned				*/
	uint32_t	hashv;
	int32_t		hash_next;			/* Next entry in the same hash bucket / free list	*/
	int32_t		lru_prev;			/* Older entry										*/
	int32_t		lru_next;			/* Newer entry										*/
	uint16_t	faceid;				/* Downstream Face-ID								*/
	uint16_t	name_len;			/* Length of the Name (without the chunk number)	*/
} CefT_AccessLog_Entry;

/* Fixed-size aggregation state */
typedef struct {
	CefT_AccessLog_Entry*	entries;	/* [capacity]									*/
	unsigned char*			names;		/* [capacity * name_max]						*/
	int32_t*				buckets;	/* [bucket_num]									*/
	uint32_t	capacity;
	uint32_t	name_max;
	uint32_t	bucket_num;				/* Power of 2									*/
	uint32_t	used;
	uint64_t	name_bytes;				/* Total bytes of the Names of the used entries	*/
	int32_t		lru_head;				/* Oldest entry									*/
	int32_t		lru_tail;				/* Newest entry									*/
	int32_t		free_head;
	uint64_t	evicted;				/* Entries overwritten in this window			*/
	uint64_t	skipped_long_name;		/* Records skipped because the Name was too long (this window) */
} CefT_AccessLog_Buf;

/* One entry of a snapshot (the Name is at names[name_off]) */
typedef struct {
	uint64_t	first_ts;
	uint64_t	last_ts;
	uint64_t	data_return_count;
	uint32_t	name_off;
	uint16_t	faceid;
	uint16_t	name_len;
} CefT_AccessLog_SnapEntry;

/* Compact copy of the used entries of the open window (cumulative) */
typedef struct CefT_AccessLog_Snapshot {
	uint64_t	window_start;			/* Window start (us, UTC)						*/
	uint64_t	window_end;				/* Window end (us, UTC)							*/
	uint32_t	revision;				/* 1, 2, ... in each window						*/
	int			final;					/* 1: created when the window closed			*/
	uint64_t	send_after;				/* Earliest send time (us, UTC)					*/
	uint64_t	evicted;				/* Value of the eviction counter of the window	*/
	uint32_t	entry_num;
	CefT_AccessLog_SnapEntry*	entries;	/* [entry_num]								*/
	unsigned char*				names;		/* Names of the entries, back to back		*/
	struct CefT_AccessLog_Snapshot*	next;	/* Queue link									*/
} CefT_AccessLog_Snapshot;

typedef struct {
	CefT_AccessLog_Buf	buf;
	uint64_t			window_us;			/* Window length (us)							*/
	uint64_t			window_start;		/* Open window [window_start, window_end)		*/
	uint64_t			window_end;
	uint32_t			revision;			/* Revision of the last snapshot of the window	*/
	uint32_t			snap_threshold;		/* Created entries which trigger a snapshot		*/
	uint32_t			created_since_snap;	/* Entries created since the last snapshot		*/
	uint64_t			old_ts_discard;		/* Events older than the window (this window)	*/
	uint64_t			queue_discard;		/* Queued snapshots discarded (this window)		*/
	CefT_AccessLog_Snapshot*	q_head;		/* Oldest queued snapshot						*/
	CefT_AccessLog_Snapshot*	q_tail;
	uint32_t			q_len;
	uint32_t			q_max;
	uint32_t			final_delay_sec;	/* Max random delay of the final snapshots		*/
	int					stop;				/* 1: wake up and stop the dequeue				*/
	pthread_mutex_t		mutex;
	pthread_cond_t		cond;
} CefT_AccessLog;

/****************************************************************************************
 Function Declarations
 ****************************************************************************************/

/*--------------------------------------------------------------------------------------
	Creates the access log state
----------------------------------------------------------------------------------------*/
CefT_AccessLog*								/* Returns NULL if it fails					*/
cef_access_log_create (
	uint32_t buf_size,						/* Number of entries						*/
	uint32_t name_max,						/* Max bytes of a stored Name				*/
	uint32_t snap_pct,						/* Created entries (%) which trigger a snapshot	*/
	uint32_t window_sec,					/* Window length (sec)						*/
	uint32_t queue_len,						/* Max snapshots in the queue				*/
	uint64_t now							/* Present time (us)						*/
);

/*--------------------------------------------------------------------------------------
	Destroys the access log state (the transfer thread must have been joined)
----------------------------------------------------------------------------------------*/
void
cef_access_log_destroy (
	CefT_AccessLog* al
);

/*--------------------------------------------------------------------------------------
	Closes the open window if it has ended (called once per event-loop iteration)
----------------------------------------------------------------------------------------*/
void
cef_access_log_tick (
	CefT_AccessLog* al,
	uint64_t now							/* Present time (us)						*/
);

/*--------------------------------------------------------------------------------------
	Records one returned Data
----------------------------------------------------------------------------------------*/
void
cef_access_log_record (
	CefT_AccessLog* al,
	uint16_t faceid,						/* Downstream Face-ID						*/
	const unsigned char* name,				/* Name without the chunk number			*/
	uint16_t name_len,
	uint64_t now							/* Event time (us)							*/
);

/*--------------------------------------------------------------------------------------
	Takes the oldest snapshot whose send time (send_after) has come out of the queue
----------------------------------------------------------------------------------------*/
CefT_AccessLog_Snapshot*					/* Returns NULL on timeout or stop			*/
cef_access_log_dequeue (
	CefT_AccessLog* al,
	int wait_ms
);

/*--------------------------------------------------------------------------------------
	Sets the max random delay (sec) of the send time of the final snapshots.
	It is limited to the window length.
	It spreads the reports of all routers which close the same window at the same time.
----------------------------------------------------------------------------------------*/
void
cef_access_log_set_final_delay (
	CefT_AccessLog* al,
	uint32_t delay_sec
);

/*--------------------------------------------------------------------------------------
	Frees a snapshot
----------------------------------------------------------------------------------------*/
void
cef_access_log_snapshot_free (
	CefT_AccessLog_Snapshot* snap
);

/*--------------------------------------------------------------------------------------
	Makes cef_access_log_dequeue() return NULL immediately and always
----------------------------------------------------------------------------------------*/
void
cef_access_log_stop (
	CefT_AccessLog* al
);

/*--------------------------------------------------------------------------------------
	Checks whether the Name contains the reserved components
	_system, access-log, report (consecutive, in this order).
	Such a Name is the report of the access log: it is never tagged or recorded.
----------------------------------------------------------------------------------------*/
int											/* 1: reserved Name							*/
cef_access_log_is_reserved_name (
	const unsigned char* name,				/* Name TLVs								*/
	uint16_t name_len
);

/*--------------------------------------------------------------------------------------
	Passes the open window to the callback while the mutex is held.
	The state is not changed.  The callback returns 0 to continue.
----------------------------------------------------------------------------------------*/
typedef int (*cef_access_log_peek_cb)(
	void* arg,
	const CefT_AccessLog_Buf* buf,
	uint64_t window_start,					/* us										*/
	uint32_t revision,						/* Revision of the last snapshot (0: none)	*/
	uint32_t queue_len						/* Snapshots waiting for transfer			*/
);

void
cef_access_log_peek (
	CefT_AccessLog* al,
	cef_access_log_peek_cb cb,
	void* arg
);

/*
 * Iterates the entries of a buffer from the oldest to the newest:
 *   for (i = buf->lru_head; i != CefC_AccessLog_Idx_None; i = buf->entries[i].lru_next)
 * The Name of entry i is at &buf->names[(size_t) i * buf->name_max] (entries[i].name_len bytes).
 */

#endif // __CEF_ACCESS_LOG_HEADER__
