/*
 * cef_access_log_xfer.h
 *
 * Transfer of the access log snapshots (see cef_access_log.h) to the destination
 * (normally the Producer).
 *
 * One transfer thread takes the snapshots out of the queue, groups the entries by
 * Contents Name, resolves the destination of each Name, converts the groups into JSON
 * parts and sends them by Reflexive Forwarding or TCP.  Transfer is best effort.
 *
 * The transfer thread never reads the aggregation state or the FIB.
 * See "doc/Access Log Transfer Design.md" for the design.
 */

#ifndef __CEF_ACCESS_LOG_XFER_HEADER__
#define __CEF_ACCESS_LOG_XFER_HEADER__

/****************************************************************************************
 Include Files
 ****************************************************************************************/
#include <stdint.h>
#include <cefore/cef_define.h>

#include "cef_access_log.h"

/****************************************************************************************
 Macros
 ****************************************************************************************/

#define CefC_AccessLog_Default_DestDepth	1		/* Components of the Producer namespace	*/
#define CefC_AccessLog_Max_DestDepth		32
#define CefC_AccessLog_Default_RetryMax		8		/* Resends of the Trigger Interest		*/
#define CefC_AccessLog_Max_RetryMax			64
#define CefC_AccessLog_Default_Jitter		30		/* Max random delay (sec)				*/
#define CefC_AccessLog_Max_Jitter			600
#define CefC_AccessLog_Max_DestRules		16		/* Max number of ACCESS_LOG_DEST lines	*/

/****************************************************************************************
 Structure Declarations
 ****************************************************************************************/

/* A manual destination rule (ACCESS_LOG_DEST=<prefix>,<destination>) */
typedef struct {
	unsigned char	prefix[CefC_NAME_MAXLEN];		/* Name TLVs of the prefix				*/
	uint16_t		prefix_len;						/* 0: matches every Name				*/
	int				is_tcp;							/* 1: tcp://address:port				*/
	unsigned char	report_name[CefC_NAME_MAXLEN];	/* Name TLVs of the report Name			*/
	uint16_t		report_name_len;
	char			tcp_host[256];					/* Numeric IPv4 / IPv6 address			*/
	char			tcp_port[16];
} CefT_AccessLog_DestRule;

typedef struct CefT_AccessLog_Xfer CefT_AccessLog_Xfer;

/****************************************************************************************
 Function Declarations
 ****************************************************************************************/

/*--------------------------------------------------------------------------------------
	Parses the value of ACCESS_LOG_DEST: <prefix>,<destination>
----------------------------------------------------------------------------------------*/
int											/* Returns a negative value if it is malformed	*/
cef_access_log_dest_parse (
	const char* value,
	CefT_AccessLog_DestRule* rule
);

/*--------------------------------------------------------------------------------------
	Creates the transfer handle (the thread is not started)
----------------------------------------------------------------------------------------*/
CefT_AccessLog_Xfer*						/* Returns NULL if it fails					*/
cef_access_log_xfer_create (
	CefT_AccessLog* al,
	const char* router_id,					/* LOG_TAG_NAME								*/
	uint32_t dest_depth,
	uint32_t retry_max,
	uint32_t jitter_sec,
	const CefT_AccessLog_DestRule* rules,
	uint32_t rule_num
);

/*--------------------------------------------------------------------------------------
	Starts the transfer thread (call it after the event loop is running)
----------------------------------------------------------------------------------------*/
int											/* Returns a negative value if it fails		*/
cef_access_log_xfer_start (
	CefT_AccessLog_Xfer* x
);

/*--------------------------------------------------------------------------------------
	Stops and joins the transfer thread.  Unsent data is discarded.
	It must be called before cef_access_log_destroy().
----------------------------------------------------------------------------------------*/
void
cef_access_log_xfer_stop (
	CefT_AccessLog_Xfer* x
);

/*--------------------------------------------------------------------------------------
	Destroys the transfer handle (stops the thread if it is running)
----------------------------------------------------------------------------------------*/
void
cef_access_log_xfer_destroy (
	CefT_AccessLog_Xfer* x
);

#endif // __CEF_ACCESS_LOG_XFER_HEADER__
