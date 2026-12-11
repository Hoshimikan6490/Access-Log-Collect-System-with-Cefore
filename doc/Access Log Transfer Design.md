# Access Log Transfer Design

## 1. Purpose and Scope

This design covers collecting access-log aggregates at a router, selecting them for transfer by time or capacity, converting them to a report, and sending the report to a configured destination (normally the Producer). For the receiver, this design specifies only what it must do to accept reports (6.4), the merge rule it must follow for the numbers to be meaningful, and the estimated retrieval count derived from the merged values (both 2.3). How the receiver stores and presents the results is in [Access Log Receiver Design.md](<Access Log Receiver Design.md>).

Transfer is best effort. The router attempts to send the report; it does not require an application-level receipt or storage confirmation. The only repetition is the bounded resend of the Trigger Interest in 6.2; a report is never sent again after its session has ended.

Known limitations that are accepted for now are listed in section 9.

## 2. Aggregation

### 2.1 Windows

- The window length is `ACCESS_LOG_WINDOW` seconds (default 600).
- Windows are fixed UTC intervals aligned to the Unix epoch (the start is a multiple of the window length), inclusive at the start and exclusive at the end: `[window_start, window_end)`. An event exactly at a boundary belongs to the new window.
- The event timestamp is `hdl->nowtus` (UTC Unix time in integer microseconds from `gettimeofday`), which is read once at the start of each event-loop iteration.
- Windows are rotated by the cefnetd main thread, under the aggregation mutex, once per event-loop iteration before packets are processed, and again inside `record` as a safeguard. There is no separate time thread, so an event is never recorded into a window that was already closed in the same iteration.
- To close a window the main thread creates the final snapshot (`final = 1`) if the window is not empty, resets the aggregation state, and opens the window that contains the present time. An empty window is closed but not transferred. If the clock jumps forward over several windows, the skipped windows are empty and are not reported.
- When the time trigger and the capacity trigger coincide, the time trigger takes precedence; no separate capacity snapshot is created for the same closing operation.
- If an event carries a timestamp earlier than the open window's start (the clock stepped backward), discard it. Write one warning with the window on the first discard and a summary count at the end of the window.
- All aggregation state is lost when cefnetd restarts. The window that spans a restart is reported partially; the merge rule in 2.3 keeps this harmless, so no boot identifier is sent.
- `window_id` is `window_start` in UTC seconds. A report also carries `window_start` and `window_end` in microseconds.

### 2.2 Keys and Counters

Only one window is open at a time, so the window is held once in the aggregation state and is not part of the entry key. The entry key is:

`(Face-ID, Contents Name)`

- Contents Name is the complete Name with the chunk-number component removed.
- Increment the Data-return counter when the router invokes the forwarding operation for a downstream Face. Count every chunk; do not filter by chunk number. The current `access_count` (chunk 0 only) is removed.
- Do not retain an individual record for each Data packet. Keep the counter and the first and last event timestamps per entry.
- Record a Face only when the Data forwarded to it carries this router's own Log Tag. A Data carrying another router's tag is recorded by that router.
- A Name longer than `ACCESS_LOG_NAME_MAX` is not recorded; it is counted and reported in the per-window warning summary (4.2).
- Names of access-log reports are never recorded (2.4).
- A snapshot groups the entries by Contents Name. For each Name:
  - `unique_face_count` is the number of distinct Face-IDs in the entries of that Name.
  - `data_return_count` is the sum of the entry counters.
  - `first_event_ts` and `last_event_ts` are the minimum and maximum timestamps of those entries.
- Face-IDs are local anonymous handles and are never sent. Face-ID reuse within a window may merge two peers, and a changed Face-ID may split one peer; this is accepted. Do not add Face generations or peer addresses to the key.

### 2.3 Cumulative Values and the Merge Rule

A capacity-triggered snapshot contains cumulative values from the beginning of its window and does not close the window. The final snapshot created when a window closes is also cumulative.

Entries can be evicted when the buffer is full, and an evicted key restarts from zero, so a later snapshot may hold a smaller value than an earlier one or lack a Name entirely. Therefore a receiver must **merge** reports and must not replace one with another:

- Merge key: `(router_id, window_id, window_end, Contents Name)`. `window_end` keeps windows of different lengths (a changed `ACCESS_LOG_WINDOW`) apart.
- `data_return_count` and `unique_face_count` are the maximum over all received parts and revisions; `first_event_ts` is the minimum and `last_event_ts` is the maximum.
- A Name that is missing from later revisions keeps its earlier values.
- Never add values from different revisions together.
- Never discard a report because its `revision` is lower than one already seen. After a restart the revisions start again from 1.
- `router_id` must be unique among all routers which report to the same receiver. Two routers with the same `LOG_TAG_NAME`, even on different paths, are merged by maximum and one of the counts is lost.
- `unique_face_count` is the approximate number of terminals below one router in one window. It must not be added across windows, routers or Names.

The result may undercount after an eviction or a restart, but never double counts.

`revision` starts at 1 in each window and increases by one for every snapshot of that window; it is shared by all destinations of the snapshot. `final` is 1 only on the snapshot created when the window closes.

**Estimated retrieval count.** `data_return_count` counts Data, so it cannot compare contents of different sizes. The receiver (the Producer) estimates the number of retrievals of a content as follows. Routers and the report format do not change.

1. Merge the reports with the rule above.
2. Add up the merged `data_return_count` of the Contents Name over the windows (and routers) of interest.
3. Divide the sum by the number of chunks of that content (end chunk number + 1), which the Producer knows from what it published.

For a value over several windows or routers, divide only after adding up, because one retrieval may span two windows; do not round. The result is an estimate: retransmitted Data raise it, an abandoned retrieval counts as a fraction, lost records (eviction, restart, unsent reports) lower it, and it is wrong if the content under the same Name is replaced by one of a different size.

### 2.4 Reserved Report Name

The Name components `_system`, `access-log`, `report` in this order are reserved for access-log reports. A Name that contains them is treated as `collect: false` regardless of `log_tag.yaml`: no Log Tag is added to its Interests, any Log Tag on its Data is removed, and it is never recorded. Otherwise the router that sends a report would record the Trigger Data it receives as an access, and its windows would never be empty.

The Reflexive Data of a report has only the RNP and a chunk number as its Name, so the reserved components cannot identify it. Every Reflexive Data (Name starting with the RNP), including that of other applications, is therefore treated the same way: it is never tagged or recorded. The same applies to every Trigger Data (Name containing the RNP): the RNP is random for each session, so recording it would create a new entry per session and push other entries out of the aggregation state.

## 3. Triggers

- **Time:** close the window at its end. Do not send an empty window.
- **Capacity:** when the number of entries created since the last snapshot of the window (or since the window start) reaches the threshold, create a cumulative snapshot and keep the window open. Entries that replace an evicted entry count as created. The threshold is `ACCESS_LOG_BUFFER_SIZE * ACCESS_LOG_SNAPSHOT_THRESHOLD / 100` entries, so the trigger cannot fire again on every record after the first snapshot.
- If a time boundary and the capacity threshold coincide, close the window using the time trigger.

## 4. State, Locking, and Transfer Queue

### 4.1 Aggregation and Snapshots

There is one aggregation state (a fixed-size hash table with LRU order). A mutex protects log recording, window rotation, snapshot creation, and the read-only `cefstatus --accesslog` view.

- To create a snapshot, the main thread copies the used entries and their Names into a compact block of memory owned by the snapshot, while holding the mutex, and then releases the mutex. Creating a snapshot never clears the cumulative state of an open window.
- Grouping by Name, destination resolution, JSON generation, and transmission are done by the transfer thread, outside the mutex. The transfer thread never reads the aggregation state or the FIB.
- The old window's final snapshot is finalized before aggregation switches to the new window.
- Memory: the aggregation state, plus up to `ACCESS_LOG_QUEUE_LEN` queued snapshots, plus the snapshot being sent.

### 4.2 Transfer Queue and Discard Policy

- Use a bounded queue (`ACCESS_LOG_QUEUE_LEN`, default 4) so new snapshots can be created while the transfer thread is busy.
- When the queue is full, discard the oldest unsent capacity snapshot; if the queue holds only final snapshots and the new one is a capacity snapshot, discard the new one. A final snapshot is discarded (the oldest first) only to accept another final snapshot. A final snapshot holds the last counts of its window and may still be waiting for its random send delay (6.2); because that delay is shorter than a window, its send time has passed before the next final snapshot arrives.
- If the queue holds an older snapshot of the same window and no entries were evicted between that snapshot and the new one, replace the older item with the newer one and keep the newest `final` flag. If entries were evicted in between, keep both, because the newer snapshot no longer contains everything in the older one.
- Write a console warning with the affected window when queued data is discarded. When aggregation entries are evicted to stay within the configured size, the least recently accessed entry is evicted first, and a warning names the window.
- Avoid flooding the console: write the first warning of each kind in a window and a summary count at the end of the window.
- Do not send discard statistics to the Producer.
- When cefnetd stops, unsent data is discarded. The transfer thread is stopped and joined before the aggregation memory is freed.

## 5. Destination

Resolution uses only the Contents Names of the snapshot; it does not read the FIB. For each Name:

1. If a manually configured prefix matches, use the destination of the longest matching prefix. Prefixes match on Name-component boundaries.
2. Otherwise take the first `ACCESS_LOG_DEST_DEPTH` components of the Name (default 1; the whole Name if it has fewer components) as the Producer namespace, and append `/_system/access-log/report`.

Example: with depth 1, `/ProducerA/video/videoA` is reported to `/ProducerA/_system/access-log/report`.

A destination is either an ICN report Name, used as it is, or a numeric TCP address. TCP is used only through a manual rule, because it cannot be derived from a Name. Each manual rule is one line in `cefnetd.conf`:

```
ACCESS_LOG_DEST=<prefix>,<destination>
```

- `<prefix>` is a URI starting with `ccnx:/` and containing no comma. `ccnx:/` matches every Name; because manual rules win, such a rule makes step 2 unused.
- `<destination>` is a full report Name (`ccnx:/ProducerA/_system/access-log/report`) or `tcp://address:port`. The address is a numeric IPv4 address or `[IPv6 address]`. Host names are not accepted: a name lookup has no time limit, so it would delay the following reports and the stop of cefnetd.
- The line may be repeated. A malformed or too long line is a start-up error. The value may contain `=` (a Name in URI form).

Conditions for delivery, which the design does not check:

- The Producer side must accept reports at the resolved Name (receive Trigger Interests for it by registration of that exact Name) or at the TCP address.
- A FIB route that covers the report Name must exist on the router. The default route is enough.
- If the depth does not match the Producer's namespace, nobody receives the report. The failure is silent apart from the warning below, so the warning names the destination.

If sending fails (no connection, no response before the resend limit), discard the report for that destination and write a warning, rate-limited per destination.

## 6. Report Format and Transport

### 6.1 JSON

A report is split into parts. Every part is a self-contained JSON document of at most 4096 bytes, so the loss of one part never invalidates the others. Parts of the same window, destination, and revision are sent together.

```json
{"schema_version":1,"router_id":"routerA",
 "window_id":1780000200,"window_start":1780000200000000,"window_end":1780000800000000,
 "revision":2,"final":true,"part_index":0,"part_count":3,
 "contents":[{"name":"<Base64>","unique_face_count":3,"data_return_count":120,
              "first_event_ts":1780000201000000,"last_event_ts":1780000790000000}]}
```

- `router_id` is `LOG_TAG_NAME`, JSON-escaped.
- `name` is the Base64 encoding of the Name TLV bytes of the Contents Name after the chunk-number component is removed, so the Name is represented without loss.
- Window boundaries and timestamps are integer UTC Unix microseconds. `window_id` is in seconds.

### 6.2 Reflexive Forwarding

Use Cefore Reflexive Forwarding for ICN transport. The router acts as a local application: a transfer thread connects to its own cefnetd through the local socket after the event loop is running, and sends reports one session at a time. One session carries one window, destination, and revision; chunk *i* is part *i*.

1. The thread sends a regular Trigger Interest for `<report Name>` plus a 16-byte random RNP (from `RAND_bytes`, not `rand()`). The Name carries no Log Tag (2.4).
2. The Producer sends Reflexive Interests (regular, with chunk numbers). The thread answers each one with Reflexive Data: chunk number *i*, `end_chunk_num = part_count - 1`, no expiry and no cache time, so it is not cached. Interests for chunks outside the range are ignored. A repeated Interest is answered again.
3. The session ends when Trigger Data arrives or when the resend limit is exhausted. The Trigger Data is only the end of the session, not a storage confirmation.

Routers cap Interest lifetimes (`REGULAR_INTEREST_MAX_LIFETIME`, default 2 seconds), and the state that routes Reflexive Interests back disappears one second after the Trigger Interest expires. The thread therefore resends the Trigger Interest every lifetime minus one second until the session ends. Until the first Reflexive Interest arrives, it is resent without a chunk number, because only such an Interest creates the t-PIT and the receiver's session; after that it carries a chunk number, which refreshes the t-PIT, as `cefpubfile` does. It is resent at most `ACCESS_LOG_TRIGGER_RETRY_MAX` times (default 8). After the last one it waits for the whole lifetime before giving up. This is the only retry; the data is never sent again after the session.

To avoid every router sending at the same moment, the first Trigger Interest of a final snapshot is delayed by a random time between 0 and `ACCESS_LOG_SEND_JITTER` seconds (default 30). Capacity snapshots are not delayed. The maximum delay is limited to the window length (with a warning at start-up), so that delayed snapshots do not pile up in the queue.

### 6.3 TCP

Use the same JSON format and parts. Open a connection for each window, destination, and revision, send each part prefixed with its length as a 4-byte network-byte-order integer, and close the connection. Connecting has a timeout of 3 seconds, and sending all parts of the connection has a time limit of 10 seconds. Do not wait for a response and do not retry.

### 6.4 Receiver Requirements

These follow from what the sender does. The receiver is `cefcollectlog` (TCP is not received yet); its design is [Access Log Receiver Design.md](<Access Log Receiver Design.md>).

**Reflexive Forwarding**

1. Register the exact report Name (`<namespace>/_system/access-log/report`) with the local cefnetd (`CefC_T_OPT_APP_REG`), one registration per namespace to serve.
2. A Trigger Interest without a chunk number and with a new RNP starts a session. Send Reflexive Interests (RNP plus chunk number) from chunk 0. The number of parts is known only from `end_chunk_num` of the first Reflexive Data; Interests for chunks beyond it are not answered.
3. Merge each part as it arrives (2.3). A part is valid on its own, so the parts of a session which does not complete are kept.
4. Answer a Trigger Interest which has a chunk number, for an open session, with Trigger Data of the same chunk number, as `cefsubfile` does. It does not end the session.
5. When all parts have arrived, send Trigger Data without a chunk number. Only this ends the session at the sender.
6. Finish within the sender's resend limit. The limit is counted from the first Trigger Interest and progress does not reset it: with `ACCESS_LOG_TRIGGER_RETRY_MAX=8` the sender gives up about 10 seconds after the first one. Do not delay the Trigger Data by slow processing.
7. Many routers close the same window at the same time, so serve many sessions concurrently and drop sessions which stay incomplete.
8. A Trigger Data which is lost, or a Trigger Interest resent after the session ended, can make the sender log a failure or the receiver open the same session twice. Merging makes a repeated reception harmless.

**TCP**

1. Accept one connection per window and revision of a router. Read repeated frames of a 4-byte network-byte-order length followed by that many bytes of JSON, until the sender closes. No response is sent.
2. The length is at most 4096. A connection may end in the middle of a frame; keep the complete parts received before it.

**Both:** reports are not authenticated (section 9), so check the length, the JSON types and the Base64 Name before use. `final` may never arrive (best effort), so the receiver must not wait for it to make a window's values available.

## 7. Changes from the Earlier Implementation

The implementation before this design also aggregated by Face-ID and Contents Name without the chunk number, but kept two buffers that were swapped when a threshold was reached, and had no windows and no transfer. It was replaced by one aggregation state plus snapshots and a queue: `access_count` was removed, the `chunk_count` counter became `data_return_count`, `cefstatus --accesslog` shows the open window, and the memory use of the aggregation state was halved.

## 8. Parameters

| Parameter | Default | Range | Note |
| --- | --- | --- | --- |
| `ACCESS_LOG_WINDOW` | 600 | 10-86400 (seconds) | new |
| `ACCESS_LOG_BUFFER_SIZE` | 4096 | 1-1048576 | existing; entries of the one aggregation state |
| `ACCESS_LOG_NAME_MAX` | 256 | 1-1024 | existing |
| `ACCESS_LOG_SNAPSHOT_THRESHOLD` | 80 | 1-100 (%) | replaces `ACCESS_LOG_SWAP_THRESHOLD` |
| `ACCESS_LOG_QUEUE_LEN` | 4 | 1-64 | new |
| `ACCESS_LOG_DEST_DEPTH` | 1 | 1-32 | new |
| `ACCESS_LOG_DEST` | none | repeatable | new |
| `ACCESS_LOG_TRIGGER_RETRY_MAX` | 8 | 0-64 | new |
| `ACCESS_LOG_SEND_JITTER` | 30 | 0-600 (seconds) | new |

Fixed in the code: part size (4096 bytes), TCP timeouts, Trigger Interest lifetime (2 seconds), and the maximum number of manual rules.

## 9. Known Limitations

- **Scale of aggregation.** The state holds one entry per (Face, Name). Many Consumers or many Names exceed the buffer, entries are evicted, and the result is undercounted (2.3). `unique_face_count` is the number of Face entries still present.
- **Capacity snapshots can fire often** on a busy router, since there is no minimum interval between them. The queue then discards capacity snapshots (4.2). With a short queue, a final snapshot that is waiting for its send delay can block the capacity snapshots of the next window.
- **Receiver concurrency.** Many routers sending at once need a receiver that handles many sessions (`cefsubfile` handles 8). The random delay only spreads the load.
- **Replicated receivers.** When several receivers register the same report Name, each gets only the reports which its routes bring to it, and the sender ends at the first Trigger Data. Their results are not combined.
- **Report size.** At most about 2 MB (several hundred parts) per snapshot with the defaults; a slow path may not finish within the resend limit.
- **A slow or unreachable destination** delays the following items of the queue by up to the resend limit each.
- **Clock.** Windows follow the UTC wall clock; routers need synchronized clocks. A clock step discards or skips events.
- **Wrong depth** (or a missing manual rule) sends reports to a name nobody accepts.
- **Restart** loses the state; the window that spans it is reported partially.
- **No authentication or encryption.** Anyone can forge a report; TCP is plain text.
- **Face-ID reuse and change** can merge or split peers (2.2).
