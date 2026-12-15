/*
 * cefcollectlog_report.h
 *
 * Parses the access log report parts, merges them and shows the results.
 * See "doc/Access Log Receiver Design.md".
 */

#ifndef __CEF_COLLECTLOG_REPORT_HEADER__
#define __CEF_COLLECTLOG_REPORT_HEADER__

#include <stddef.h>
#include <stdint.h>

#define CefC_CollectLog_Part_Max		4096	/* Max bytes of one JSON part				*/

typedef struct CefT_CollectLog_Table CefT_CollectLog_Table;

/*--------------------------------------------------------------------------------------
	Checks a URI before cef_frame_conversion_uri_to_name
----------------------------------------------------------------------------------------*/
int											/* 1: the URI can be converted				*/
cef_collectlog_uri_fits (
	const char* uri
);

CefT_CollectLog_Table*						/* Returns NULL if it fails					*/
cef_collectlog_table_create (
	const char* csv_dir,					/* NULL: the results are not saved			*/
	uint32_t rotate_sec						/* Interval of starting a new CSV file		*/
);

void
cef_collectlog_table_destroy (
	CefT_CollectLog_Table* tbl
);

/*--------------------------------------------------------------------------------------
	Reads back the CSV files which are still in use, so that they are continued
----------------------------------------------------------------------------------------*/
int											/* Returns a negative value if it fails		*/
cef_collectlog_table_csv_load (
	CefT_CollectLog_Table* tbl,
	uint64_t now_us
);

/*--------------------------------------------------------------------------------------
	Checks one JSON part and merges it.  Nothing is merged from an invalid part.
----------------------------------------------------------------------------------------*/
/* 0: merged, -1: invalid part, -2: no memory, -3: implausible window time */
int
cef_collectlog_table_merge_part (
	CefT_CollectLog_Table* tbl,
	const char* part,
	size_t len,
	uint64_t now_us,
	uint64_t waiter							/* Bit of who waits for the save, or 0		*/
);

/*--------------------------------------------------------------------------------------
	Forgets what an earlier owner of the waiter bit merged
----------------------------------------------------------------------------------------*/
void
cef_collectlog_table_waiter_reset (
	CefT_CollectLog_Table* tbl,
	uint64_t waiter
);

/*--------------------------------------------------------------------------------------
	Checks after csv_write whether the files of the rows of a waiter were written
----------------------------------------------------------------------------------------*/
int											/* 1: all on the disk, or nothing is saved	*/
cef_collectlog_table_is_saved (
	const CefT_CollectLog_Table* tbl,
	uint64_t waiter
);

/*--------------------------------------------------------------------------------------
	Prints the rows which changed since the last call
----------------------------------------------------------------------------------------*/
void
cef_collectlog_table_print_changed (
	CefT_CollectLog_Table* tbl,
	const char* chunk_file
);

/*--------------------------------------------------------------------------------------
	Writes the CSV files whose rows changed
----------------------------------------------------------------------------------------*/
int											/* Returns a negative value if it fails		*/
cef_collectlog_table_csv_write (
	CefT_CollectLog_Table* tbl,
	const char* chunk_file
);

/*--------------------------------------------------------------------------------------
	Frees the rows for which no more reports are expected
----------------------------------------------------------------------------------------*/
void
cef_collectlog_table_prune (
	CefT_CollectLog_Table* tbl,
	uint64_t now_us
);

#endif // __CEF_COLLECTLOG_REPORT_HEADER__
