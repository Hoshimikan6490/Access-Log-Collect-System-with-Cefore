/*
 * cef_access_log.c
 *
 * Access log aggregation of cefnetd.  See cef_access_log.h for the design.
 */

/****************************************************************************************
 Include Files
 ****************************************************************************************/
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sys/time.h>
#include <openssl/rand.h>

#include <cefore/cef_frame.h>
#include <cefore/cef_log.h>

#include "cef_access_log.h"

/****************************************************************************************
 Static Function Declarations
 ****************************************************************************************/

static int
cef_access_log_buf_init (
	CefT_AccessLog_Buf* buf,
	uint32_t capacity,
	uint32_t name_max
);

static void
cef_access_log_buf_free (
	CefT_AccessLog_Buf* buf
);

static void
cef_access_log_buf_clear (
	CefT_AccessLog_Buf* buf
);

static uint32_t
cef_access_log_hash (
	uint16_t faceid,
	const unsigned char* name,
	uint16_t name_len
);

static int32_t
cef_access_log_buf_find (
	const CefT_AccessLog_Buf* buf,
	uint32_t hashv,
	uint16_t faceid,
	const unsigned char* name,
	uint16_t name_len
);

static void
cef_access_log_lru_unlink (
	CefT_AccessLog_Buf* buf,
	int32_t idx
);

static void
cef_access_log_lru_push_tail (
	CefT_AccessLog_Buf* buf,
	int32_t idx
);

static void
cef_access_log_hash_unlink (
	CefT_AccessLog_Buf* buf,
	int32_t idx
);

static int32_t
cef_access_log_buf_alloc (
	CefT_AccessLog_Buf* buf
);

static void
cef_access_log_rotate_locked (
	CefT_AccessLog* al,
	uint64_t now
);

static CefT_AccessLog_Snapshot*
cef_access_log_copy_locked (
	const CefT_AccessLog* al
);

static void
cef_access_log_snapshot_locked (
	CefT_AccessLog* al,
	int final
);

static void
cef_access_log_enqueue_locked (
	CefT_AccessLog* al,
	CefT_AccessLog_Snapshot* snap
);

static uint64_t
cef_access_log_now_us (
	void
);

/****************************************************************************************
 Functions
 ****************************************************************************************/

/*--------------------------------------------------------------------------------------
	Creates the access log state
----------------------------------------------------------------------------------------*/
CefT_AccessLog*
cef_access_log_create (
	uint32_t buf_size,
	uint32_t name_max,
	uint32_t snap_pct,
	uint32_t window_sec,
	uint32_t queue_len,
	uint64_t now
) {
	CefT_AccessLog* al;
	uint64_t th;

	if (buf_size < 1 || buf_size > CefC_AccessLog_Max_BufSize || name_max < 1) {
		return (NULL);
	}
	if ((uint64_t) buf_size * name_max > CefC_AccessLog_Max_NameMem) {
		return (NULL);
	}
	if (window_sec < CefC_AccessLog_Min_Window || window_sec > CefC_AccessLog_Max_Window) {
		return (NULL);
	}
	if (queue_len < 1 || queue_len > CefC_AccessLog_Max_QueueLen) {
		return (NULL);
	}
	if (snap_pct < 1) {
		snap_pct = 1;
	} else if (snap_pct > 100) {
		snap_pct = 100;
	}

	al = (CefT_AccessLog*) calloc (1, sizeof (CefT_AccessLog));
	if (al == NULL) {
		return (NULL);
	}
	if (cef_access_log_buf_init (&al->buf, buf_size, name_max) < 0) {
		free (al);
		return (NULL);
	}

	th = ((uint64_t) buf_size * snap_pct) / 100;
	if (th < 1) {
		th = 1;
	}
	al->snap_threshold = (uint32_t) th;
	al->q_max = queue_len;
	al->window_us = (uint64_t) window_sec * 1000000ULL;
	al->window_start = now - (now % al->window_us);
	al->window_end = al->window_start + al->window_us;
	pthread_mutex_init (&al->mutex, NULL);
	pthread_cond_init (&al->cond, NULL);

	return (al);
}

/*--------------------------------------------------------------------------------------
	Destroys the access log state
----------------------------------------------------------------------------------------*/
void
cef_access_log_destroy (
	CefT_AccessLog* al
) {
	CefT_AccessLog_Snapshot* snap;
	CefT_AccessLog_Snapshot* next;

	if (al == NULL) {
		return;
	}
	for (snap = al->q_head; snap != NULL; snap = next) {
		next = snap->next;
		cef_access_log_snapshot_free (snap);
	}
	pthread_cond_destroy (&al->cond);
	pthread_mutex_destroy (&al->mutex);
	cef_access_log_buf_free (&al->buf);
	free (al);
}

/*--------------------------------------------------------------------------------------
	Closes the open window if it has ended
----------------------------------------------------------------------------------------*/
void
cef_access_log_tick (
	CefT_AccessLog* al,
	uint64_t now
) {
	if (al == NULL) {
		return;
	}
	pthread_mutex_lock (&al->mutex);
	cef_access_log_rotate_locked (al, now);
	pthread_mutex_unlock (&al->mutex);
}

/*--------------------------------------------------------------------------------------
	Records one returned Data
----------------------------------------------------------------------------------------*/
void
cef_access_log_record (
	CefT_AccessLog* al,
	uint16_t faceid,
	const unsigned char* name,
	uint16_t name_len,
	uint64_t now
) {
	CefT_AccessLog_Buf* buf;
	CefT_AccessLog_Entry* ent;
	uint32_t hashv;
	int32_t idx;
	uint64_t evicted_before;

	if (al == NULL || name == NULL) {
		return;
	}

	pthread_mutex_lock (&al->mutex);

	/* Safeguard: the main loop also calls cef_access_log_tick() once per iteration */
	cef_access_log_rotate_locked (al, now);
	buf = &al->buf;

	if (now < al->window_start) {
		/* The clock stepped backward: the event does not belong to the open window */
		if (al->old_ts_discard++ == 0) {
			cef_log_write (CefC_Log_Warn,
				"Access log: an event older than the open window (window_id=%llu) is discarded "
				"(the clock may have stepped backward)\n",
				(unsigned long long) (al->window_start / 1000000ULL));
		}
		pthread_mutex_unlock (&al->mutex);
		return;
	}

	if (name_len == 0 || name_len > buf->name_max) {
		/* Never truncate the Name: it would be aggregated with another content */
		if (buf->skipped_long_name++ == 0) {
			cef_log_write (CefC_Log_Warn,
				"Access log: a Name longer than %u bytes is not recorded (window_id=%llu)\n",
				buf->name_max, (unsigned long long) (al->window_start / 1000000ULL));
		}
		pthread_mutex_unlock (&al->mutex);
		return;
	}

	hashv = cef_access_log_hash (faceid, name, name_len);
	idx = cef_access_log_buf_find (buf, hashv, faceid, name, name_len);

	if (idx != CefC_AccessLog_Idx_None) {
		/* Aggregates into the existing entry */
		ent = &buf->entries[idx];
		ent->last_ts = now;
		ent->data_return_count++;
		cef_access_log_lru_unlink (buf, idx);
		cef_access_log_lru_push_tail (buf, idx);
	} else {
		/* Creates a new entry (overwrites the least recently accessed one if full) */
		evicted_before = buf->evicted;
		idx = cef_access_log_buf_alloc (buf);
		if (buf->evicted != evicted_before && evicted_before == 0) {
			cef_log_write (CefC_Log_Warn,
				"Access log: the aggregation state is full, the least recently accessed "
				"entries are overwritten (window_id=%llu)\n",
				(unsigned long long) (al->window_start / 1000000ULL));
		}
		ent = &buf->entries[idx];
		ent->first_ts = now;
		ent->last_ts = now;
		ent->data_return_count = 1;
		ent->hashv = hashv;
		ent->faceid = faceid;
		ent->name_len = name_len;
		buf->name_bytes += name_len;
		memcpy (&buf->names[(size_t) idx * buf->name_max], name, name_len);

		ent->hash_next = buf->buckets[hashv & (buf->bucket_num - 1)];
		buf->buckets[hashv & (buf->bucket_num - 1)] = idx;
		cef_access_log_lru_push_tail (buf, idx);

		/* Entries which replace an evicted entry count as created */
		al->created_since_snap++;
		if (al->created_since_snap >= al->snap_threshold) {
			cef_access_log_snapshot_locked (al, 0);
		}
	}
	pthread_mutex_unlock (&al->mutex);
}

/*--------------------------------------------------------------------------------------
	Takes the oldest snapshot whose send time has come out of the queue
----------------------------------------------------------------------------------------*/
CefT_AccessLog_Snapshot*
cef_access_log_dequeue (
	CefT_AccessLog* al,
	int wait_ms
) {
	CefT_AccessLog_Snapshot* snap = NULL;
	CefT_AccessLog_Snapshot* p;
	CefT_AccessLog_Snapshot* prev;
	CefT_AccessLog_Snapshot* due_prev = NULL;
	struct timespec ts;
	uint64_t now, wake, earliest;
	uint64_t deadline;

	if (al == NULL) {
		return (NULL);
	}

	pthread_mutex_lock (&al->mutex);
	deadline = cef_access_log_now_us () + (uint64_t) ((wait_ms > 0) ? wait_ms : 0) * 1000ULL;
	for (;;) {
		if (al->stop) {
			break;
		}

		/* The oldest snapshot whose send time has come */
		now = cef_access_log_now_us ();
		earliest = UINT64_MAX;
		prev = NULL;
		for (p = al->q_head; p != NULL; prev = p, p = p->next) {
			if (p->send_after <= now) {
				snap = p;
				due_prev = prev;
				break;
			}
			if (p->send_after < earliest) {
				earliest = p->send_after;
			}
		}
		if (snap != NULL || now >= deadline) {
			break;
		}

		/* Waits for a new snapshot or until the earliest send time (at most wait_ms) */
		wake = (earliest < deadline) ? earliest : deadline;
		ts.tv_sec = (time_t) (wake / 1000000ULL);
		ts.tv_nsec = (long) (wake % 1000000ULL) * 1000L;
		pthread_cond_timedwait (&al->cond, &al->mutex, &ts);
	}
	if (snap != NULL && !al->stop) {
		if (due_prev != NULL) {
			due_prev->next = snap->next;
		} else {
			al->q_head = snap->next;
		}
		if (al->q_tail == snap) {
			al->q_tail = due_prev;
		}
		snap->next = NULL;
		al->q_len--;
	} else {
		snap = NULL;
	}
	pthread_mutex_unlock (&al->mutex);

	return (snap);
}

/*--------------------------------------------------------------------------------------
	Frees a snapshot
----------------------------------------------------------------------------------------*/
void
cef_access_log_snapshot_free (
	CefT_AccessLog_Snapshot* snap
) {
	/* The snapshot is one block of memory (see cef_access_log_snapshot_locked) */
	free (snap);
}

/*--------------------------------------------------------------------------------------
	Makes cef_access_log_dequeue() return NULL immediately and always
----------------------------------------------------------------------------------------*/
void
cef_access_log_stop (
	CefT_AccessLog* al
) {
	if (al == NULL) {
		return;
	}
	pthread_mutex_lock (&al->mutex);
	al->stop = 1;
	pthread_cond_broadcast (&al->cond);
	pthread_mutex_unlock (&al->mutex);
}

/*--------------------------------------------------------------------------------------
	Checks whether the Name contains /_system/access-log/report
----------------------------------------------------------------------------------------*/
int
cef_access_log_is_reserved_name (
	const unsigned char* name,
	uint16_t name_len
) {
	static const char* const rsv[3] = {
		CefC_AccessLog_Rsv_Comp1, CefC_AccessLog_Rsv_Comp2, CefC_AccessLog_Rsv_Comp3
	};
	uint32_t x = 0;
	int m = 0;

	if (name == NULL) {
		return (0);
	}
	while (x + CefC_S_TLF <= name_len) {
		uint16_t type = (uint16_t) ((name[x] << 8) | name[x + 1]);
		uint16_t len = (uint16_t) ((name[x + 2] << 8) | name[x + 3]);
		int hit = 0;

		if (x + CefC_S_TLF + len > name_len) {
			break;
		}
		if (type == CefC_T_NAMESEGMENT) {
			if (len == strlen (rsv[m]) && memcmp (&name[x + CefC_S_TLF], rsv[m], len) == 0) {
				hit = 1;
			}
		}
		if (hit) {
			if (++m == 3) {
				return (1);
			}
		} else if (type == CefC_T_NAMESEGMENT &&
				len == strlen (rsv[0]) && memcmp (&name[x + CefC_S_TLF], rsv[0], len) == 0) {
			m = 1;
		} else {
			m = 0;
		}
		x += CefC_S_TLF + len;
	}

	return (0);
}

/*--------------------------------------------------------------------------------------
	Copies the open window without changing it (for cefstatus).  The mutex is held only
	while copying, so that formatting the entries does not stop the forwarding.
----------------------------------------------------------------------------------------*/
CefT_AccessLog_Snapshot*
cef_access_log_peek (
	CefT_AccessLog* al,
	uint32_t* capacity,
	uint32_t* queue_len,
	uint64_t* skipped_long_name
) {
	CefT_AccessLog_Snapshot* snap;

	if (al == NULL) {
		return (NULL);
	}

	pthread_mutex_lock (&al->mutex);
	snap = cef_access_log_copy_locked (al);
	*capacity = al->buf.capacity;
	*queue_len = al->q_len;
	*skipped_long_name = al->buf.skipped_long_name;
	pthread_mutex_unlock (&al->mutex);

	return (snap);
}

/*--------------------------------------------------------------------------------------
	Closes the open window if it has ended (the mutex must be held).
	The final snapshot of the old window is created before the new window is opened.
	An empty window is closed but not transferred.  If the clock jumped forward over
	several windows, the skipped windows are empty and are not reported.
----------------------------------------------------------------------------------------*/
static void
cef_access_log_rotate_locked (
	CefT_AccessLog* al,
	uint64_t now
) {
	unsigned long long wid;

	if (now < al->window_end) {
		return;
	}

	wid = (unsigned long long) (al->window_start / 1000000ULL);

	/* The time trigger takes precedence over the capacity trigger of the same moment */
	if (al->buf.used > 0) {
		cef_access_log_snapshot_locked (al, 1);
	}

	/* Summary of the warnings of the closed window */
	if (al->buf.evicted > 1) {
		cef_log_write (CefC_Log_Warn,
			"Access log: %llu entries were overwritten in window_id=%llu\n",
			(unsigned long long) al->buf.evicted, wid);
	}
	if (al->buf.skipped_long_name > 1) {
		cef_log_write (CefC_Log_Warn,
			"Access log: %llu records with a too long Name were not recorded in window_id=%llu\n",
			(unsigned long long) al->buf.skipped_long_name, wid);
	}
	if (al->old_ts_discard > 1) {
		cef_log_write (CefC_Log_Warn,
			"Access log: %llu events older than the window were discarded in window_id=%llu\n",
			(unsigned long long) al->old_ts_discard, wid);
	}
	if (al->queue_discard > 1) {
		cef_log_write (CefC_Log_Warn,
			"Access log: %llu queued snapshots were discarded in window_id=%llu\n",
			(unsigned long long) al->queue_discard, wid);
	}

	/* Opens the window which contains the present time */
	cef_access_log_buf_clear (&al->buf);
	al->revision = 0;
	al->created_since_snap = 0;
	al->old_ts_discard = 0;
	al->queue_discard = 0;
	al->window_start = now - (now % al->window_us);
	al->window_end = al->window_start + al->window_us;
}

/*--------------------------------------------------------------------------------------
	Makes a compact copy of the used entries of the open window, from the oldest to the
	newest (the mutex must be held).  The state of the window is not changed.
----------------------------------------------------------------------------------------*/
static CefT_AccessLog_Snapshot*				/* Returns NULL if the allocation fails		*/
cef_access_log_copy_locked (
	const CefT_AccessLog* al
) {
	const CefT_AccessLog_Buf* buf = &al->buf;
	CefT_AccessLog_Snapshot* snap;
	size_t total;
	unsigned char* p;
	uint32_t n = 0;
	uint32_t off = 0;
	int32_t i;

	total = sizeof (CefT_AccessLog_Snapshot)
		+ (size_t) buf->used * sizeof (CefT_AccessLog_SnapEntry)
		+ (size_t) buf->name_bytes;
	snap = (CefT_AccessLog_Snapshot*) malloc (total);
	if (snap == NULL) {
		return (NULL);
	}
	p = (unsigned char*) snap;
	snap->entries = (CefT_AccessLog_SnapEntry*) (p + sizeof (CefT_AccessLog_Snapshot));
	snap->names = p + sizeof (CefT_AccessLog_Snapshot)
		+ (size_t) buf->used * sizeof (CefT_AccessLog_SnapEntry);

	for (i = buf->lru_head; i != CefC_AccessLog_Idx_None; i = buf->entries[i].lru_next) {
		const CefT_AccessLog_Entry* ent = &buf->entries[i];
		CefT_AccessLog_SnapEntry* se = &snap->entries[n++];

		se->first_ts = ent->first_ts;
		se->last_ts = ent->last_ts;
		se->data_return_count = ent->data_return_count;
		se->faceid = ent->faceid;
		se->name_len = ent->name_len;
		se->name_off = off;
		memcpy (&snap->names[off], &buf->names[(size_t) i * buf->name_max], ent->name_len);
		off += ent->name_len;
	}

	snap->window_start = al->window_start;
	snap->window_end = al->window_end;
	snap->revision = al->revision;
	snap->final = 0;
	snap->send_after = 0;
	snap->evicted = buf->evicted;
	snap->entry_num = n;
	snap->next = NULL;

	return (snap);
}

/*--------------------------------------------------------------------------------------
	Creates a cumulative snapshot of the open window and puts it into the queue
	(the mutex must be held).  The state of the window is not changed.
----------------------------------------------------------------------------------------*/
static void
cef_access_log_snapshot_locked (
	CefT_AccessLog* al,
	int final
) {
	CefT_AccessLog_Snapshot* snap;

	/* The creation of this snapshot resets the capacity counter in any case */
	al->created_since_snap = 0;
	if (al->buf.used == 0) {
		return;
	}

	snap = cef_access_log_copy_locked (al);
	if (snap == NULL) {
		cef_log_write (CefC_Log_Warn,
			"Access log: failed to allocate a snapshot of window_id=%llu (%s)\n",
			(unsigned long long) (al->window_start / 1000000ULL), strerror (errno));
		return;
	}
	snap->revision = ++al->revision;
	snap->final = final;

	/* The final snapshots of all routers would otherwise be sent at the same time */
	snap->send_after = cef_access_log_now_us ();
	if (final && al->final_delay_sec > 0) {
		uint32_t r = 0;
		if (RAND_bytes ((unsigned char*) &r, sizeof (r)) == 1) {
			snap->send_after += ((uint64_t) r * 1000000ULL * al->final_delay_sec) / 0x100000000ULL;
		}
	}

	cef_access_log_enqueue_locked (al, snap);
}

/*--------------------------------------------------------------------------------------
	Sets the max random delay of the final snapshots
----------------------------------------------------------------------------------------*/
void
cef_access_log_set_final_delay (
	CefT_AccessLog* al,
	uint32_t delay_sec
) {
	uint32_t window_sec;

	if (al == NULL) {
		return;
	}
	pthread_mutex_lock (&al->mutex);
	/*
	 * A longer delay would pile up delayed final snapshots in the queue, which then
	 * discards them before their send time.
	 */
	window_sec = (uint32_t) (al->window_us / 1000000ULL);
	if (delay_sec > window_sec) {
		cef_log_write (CefC_Log_Warn,
			"Access log: the send delay (%u sec) is limited to the window length (%u sec)\n",
			delay_sec, window_sec);
		delay_sec = window_sec;
	}
	al->final_delay_sec = delay_sec;
	pthread_mutex_unlock (&al->mutex);
}

static uint64_t
cef_access_log_now_us (
	void
) {
	struct timeval tv;

	gettimeofday (&tv, NULL);
	return ((uint64_t) tv.tv_sec * 1000000ULL + (uint64_t) tv.tv_usec);
}

/*--------------------------------------------------------------------------------------
	Puts a snapshot into the queue (the mutex must be held)
----------------------------------------------------------------------------------------*/
static void
cef_access_log_enqueue_locked (
	CefT_AccessLog* al,
	CefT_AccessLog_Snapshot* snap
) {
	CefT_AccessLog_Snapshot* p;
	CefT_AccessLog_Snapshot* prev = NULL;
	CefT_AccessLog_Snapshot* same = NULL;
	CefT_AccessLog_Snapshot* same_prev = NULL;
	int drop_new;

	/* The newest queued snapshot of the same window */
	for (p = al->q_head; p != NULL; prev = p, p = p->next) {
		if (p->window_start == snap->window_start) {
			same = p;
			same_prev = prev;
		}
	}

	if (same != NULL && same->evicted == snap->evicted) {
		/* No entry was evicted in between: the new one contains everything of the old one */
		snap->next = same->next;
		if (same_prev != NULL) {
			same_prev->next = snap;
		} else {
			al->q_head = snap;
		}
		if (al->q_tail == same) {
			al->q_tail = snap;
		}
		cef_access_log_snapshot_free (same);
		pthread_cond_signal (&al->cond);
		return;
	}

	if (al->q_len >= al->q_max) {
		/*
		 * Discards the oldest capacity snapshot, which may be the new one.  A final
		 * snapshot holds the last counts of its window and may still be waiting for
		 * its send time, so it is discarded only for another final snapshot.
		 */
		prev = NULL;
		for (p = al->q_head; p != NULL && p->final; prev = p, p = p->next) {
			;
		}
		drop_new = (p == NULL && !snap->final);
		if (drop_new) {
			p = snap;
		} else {
			if (p == NULL) {
				/* Only final snapshots: the oldest one */
				prev = NULL;
				p = al->q_head;
			}
			if (prev != NULL) {
				prev->next = p->next;
			} else {
				al->q_head = p->next;
			}
			if (al->q_tail == p) {
				al->q_tail = prev;
			}
			al->q_len--;
		}
		if (al->queue_discard++ == 0) {
			cef_log_write (CefC_Log_Warn,
				"Access log: the transfer queue is full, the unsent snapshot of window_id=%llu "
				"(revision %u) is discarded\n",
				(unsigned long long) (p->window_start / 1000000ULL), p->revision);
		}
		cef_access_log_snapshot_free (p);
		if (drop_new) {
			return;
		}
	}

	if (al->q_tail != NULL) {
		al->q_tail->next = snap;
	} else {
		al->q_head = snap;
	}
	al->q_tail = snap;
	al->q_len++;
	pthread_cond_signal (&al->cond);
}

/*--------------------------------------------------------------------------------------
	Initializes a buffer
----------------------------------------------------------------------------------------*/
static int
cef_access_log_buf_init (
	CefT_AccessLog_Buf* buf,
	uint32_t capacity,
	uint32_t name_max
) {
	uint32_t bn = 1;

	memset (buf, 0, sizeof (CefT_AccessLog_Buf));
	while (bn < capacity * 2) {
		bn <<= 1;
	}

	buf->entries = (CefT_AccessLog_Entry*) calloc (capacity, sizeof (CefT_AccessLog_Entry));
	buf->names = (unsigned char*) calloc (capacity, name_max);
	buf->buckets = (int32_t*) calloc (bn, sizeof (int32_t));
	if (buf->entries == NULL || buf->names == NULL || buf->buckets == NULL) {
		cef_access_log_buf_free (buf);
		return (-1);
	}
	buf->capacity = capacity;
	buf->name_max = name_max;
	buf->bucket_num = bn;
	cef_access_log_buf_clear (buf);

	return (0);
}

static void
cef_access_log_buf_free (
	CefT_AccessLog_Buf* buf
) {
	free (buf->entries);
	free (buf->names);
	free (buf->buckets);
	memset (buf, 0, sizeof (CefT_AccessLog_Buf));
}

/*--------------------------------------------------------------------------------------
	Removes all entries and statistics of a buffer
----------------------------------------------------------------------------------------*/
static void
cef_access_log_buf_clear (
	CefT_AccessLog_Buf* buf
) {
	uint32_t i;

	for (i = 0; i < buf->bucket_num; i++) {
		buf->buckets[i] = CefC_AccessLog_Idx_None;
	}
	/* All entries are chained as the free list */
	for (i = 0; i < buf->capacity; i++) {
		buf->entries[i].hash_next =
			(i + 1 < buf->capacity) ? (int32_t) (i + 1) : CefC_AccessLog_Idx_None;
	}
	buf->free_head = (buf->capacity > 0) ? 0 : CefC_AccessLog_Idx_None;
	buf->lru_head = CefC_AccessLog_Idx_None;
	buf->lru_tail = CefC_AccessLog_Idx_None;
	buf->used = 0;
	buf->name_bytes = 0;
	buf->evicted = 0;
	buf->skipped_long_name = 0;
}

/*--------------------------------------------------------------------------------------
	FNV-1a hash of (Face-ID, Name)
----------------------------------------------------------------------------------------*/
static uint32_t
cef_access_log_hash (
	uint16_t faceid,
	const unsigned char* name,
	uint16_t name_len
) {
	uint32_t h = 2166136261u;
	uint16_t i;

	h = (h ^ (uint32_t) (faceid & 0xff)) * 16777619u;
	h = (h ^ (uint32_t) (faceid >> 8)) * 16777619u;
	for (i = 0; i < name_len; i++) {
		h = (h ^ name[i]) * 16777619u;
	}

	return (h);
}

static int32_t
cef_access_log_buf_find (
	const CefT_AccessLog_Buf* buf,
	uint32_t hashv,
	uint16_t faceid,
	const unsigned char* name,
	uint16_t name_len
) {
	int32_t idx = buf->buckets[hashv & (buf->bucket_num - 1)];

	while (idx != CefC_AccessLog_Idx_None) {
		const CefT_AccessLog_Entry* ent = &buf->entries[idx];
		if (ent->hashv == hashv && ent->faceid == faceid && ent->name_len == name_len &&
			memcmp (&buf->names[(size_t) idx * buf->name_max], name, name_len) == 0) {
			return (idx);
		}
		idx = ent->hash_next;
	}

	return (CefC_AccessLog_Idx_None);
}

static void
cef_access_log_lru_unlink (
	CefT_AccessLog_Buf* buf,
	int32_t idx
) {
	CefT_AccessLog_Entry* ent = &buf->entries[idx];

	if (ent->lru_prev != CefC_AccessLog_Idx_None) {
		buf->entries[ent->lru_prev].lru_next = ent->lru_next;
	} else {
		buf->lru_head = ent->lru_next;
	}
	if (ent->lru_next != CefC_AccessLog_Idx_None) {
		buf->entries[ent->lru_next].lru_prev = ent->lru_prev;
	} else {
		buf->lru_tail = ent->lru_prev;
	}
	ent->lru_prev = CefC_AccessLog_Idx_None;
	ent->lru_next = CefC_AccessLog_Idx_None;
}

static void
cef_access_log_lru_push_tail (
	CefT_AccessLog_Buf* buf,
	int32_t idx
) {
	CefT_AccessLog_Entry* ent = &buf->entries[idx];

	ent->lru_prev = buf->lru_tail;
	ent->lru_next = CefC_AccessLog_Idx_None;
	if (buf->lru_tail != CefC_AccessLog_Idx_None) {
		buf->entries[buf->lru_tail].lru_next = idx;
	} else {
		buf->lru_head = idx;
	}
	buf->lru_tail = idx;
}

static void
cef_access_log_hash_unlink (
	CefT_AccessLog_Buf* buf,
	int32_t idx
) {
	uint32_t b = buf->entries[idx].hashv & (buf->bucket_num - 1);
	int32_t* pp = &buf->buckets[b];

	while (*pp != CefC_AccessLog_Idx_None) {
		if (*pp == idx) {
			*pp = buf->entries[idx].hash_next;
			return;
		}
		pp = &buf->entries[*pp].hash_next;
	}
}

/*--------------------------------------------------------------------------------------
	Gets a free slot.  If the buffer is full, the least recently accessed entry
	(the head of the LRU list) is removed and reused.
	The returned slot is not linked to the hash table and the LRU list.
----------------------------------------------------------------------------------------*/
static int32_t
cef_access_log_buf_alloc (
	CefT_AccessLog_Buf* buf
) {
	int32_t idx;

	if (buf->free_head != CefC_AccessLog_Idx_None) {
		idx = buf->free_head;
		buf->free_head = buf->entries[idx].hash_next;
		buf->used++;
	} else {
		idx = buf->lru_head;
		cef_access_log_hash_unlink (buf, idx);
		cef_access_log_lru_unlink (buf, idx);
		buf->name_bytes -= buf->entries[idx].name_len;
		buf->evicted++;
	}
	buf->entries[idx].hash_next = CefC_AccessLog_Idx_None;
	buf->entries[idx].lru_prev = CefC_AccessLog_Idx_None;
	buf->entries[idx].lru_next = CefC_AccessLog_Idx_None;

	return (idx);
}
