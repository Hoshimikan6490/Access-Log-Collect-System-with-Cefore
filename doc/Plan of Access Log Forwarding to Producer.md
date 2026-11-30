# Access Log Transfer Design

## 1. Purpose and Scope

This design covers collecting access-log aggregates at a router, selecting them for transfer by time or capacity, converting them to a report, and sending the report to a configured Producer. Processing after the Producer receives a report is out of scope.

Transfer is best effort. The router attempts to send the report; it does not require an application-level receipt or storage confirmation and does not retry.

## 2. Aggregation

### 2.1 Windows

- The default aggregation window is 10 minutes and must be configurable in `cefnetd.conf`.
- Windows are fixed UTC intervals, inclusive at the start and exclusive at the end: `[window_start, window_end)`. For example, `[00:00:00, 00:10:00)` includes events at or after 00:00:00 and before 00:10:00.
- An event belongs to the window determined by its event timestamp. An event exactly at a boundary belongs to the new window.
- A time worker closes a window at its end time. An empty window is closed but is not transferred.
- When time and capacity triggers coincide, the time trigger takes precedence; do not create a separate capacity-triggered snapshot for the same closing operation.
- If an event arrives for a window that has already closed, discard it and write a warning to the router console.
- Send both window boundaries and the first and last event timestamps observed in the window. Timestamps are UTC Unix time in integer microseconds.

### 2.2 Keys and Counters

The router's aggregation key is:

`(window_id, Face-ID, Contents Name)`

- Contents Name is the complete Name with the chunk-number component removed.
- Increment the Data-return counter when the router invokes the forwarding operation for a downstream Face. Count every chunk; do not filter by chunk number.
- Do not retain an individual log record for each Data packet. Keep counters and the first and last event timestamps in the aggregation state.
- Record a Face only when the Data forwarded to it carries this router's own Log Tag. A Data carrying another router's tag is recorded by that router.
- `unique_face_count` is the number of distinct Face-IDs that received Data for a given window and Contents Name. Face-IDs are local anonymous handles and are not sent to the Producer. Face-ID reuse within a window may merge two peers, and a changed Face-ID may split one peer; this limitation is accepted for this design. Do not add Face generations or peer addresses to the aggregation key.
- `data_return_count` is the sum of the per-Face counters for a Contents Name.

### 2.3 Cumulative Values

A capacity-triggered snapshot contains cumulative values from the beginning of its window; it does not close the window. When the time trigger closes a window, create its final snapshot, then reset the aggregation state for the next window.

Snapshots for the same window contain cumulative values. Include identifying information so a consumer can replace an earlier value with a later revision instead of adding the values together.

## 3. Triggers

- **Time:** Close the window at its end. Do not send an empty window.
- **Capacity:** When the configured accumulation threshold is reached, create a cumulative snapshot for the current window. Keep the window open.
- If a time boundary and capacity threshold coincide, close the window using the time trigger.

The exact capacity setting name, unit, and default will be determined during implementation, taking compatibility with `ACCESS_LOG_BUFFER_SIZE` and `ACCESS_LOG_SWAP_THRESHOLD` into account.

## 4. Buffers, Locking, and Transfer Queue

### 4.1 Aggregation and Snapshots

Keep the window's aggregation state separate from the snapshot read by the transfer worker. Creating a capacity-triggered snapshot must not clear the window's cumulative aggregation state.

Protect log recording, window rotation, and snapshot creation with a shared mutex. To create a snapshot while recording may be active, copy the aggregation state into transfer-owned memory while holding the mutex, then release the lock. Perform conversion, JSON generation, Producer resolution, and network transmission outside the lock. The transfer worker must not read memory that the recording side can modify.

Rotate windows under the same mutex. Finalize the old window's snapshot before switching aggregation to the new window.

### 4.2 Transfer Queue and Discard Policy

- Use a transfer queue so new snapshots can be created while the transfer worker is busy.
- Bound the queue. When it is full, discard the oldest unsent queue item and accept the new snapshot.
- If the queue contains multiple cumulative snapshots for the same router, window, and destination, replace the older queued snapshot with the newer revision. Preserve whether the newest snapshot is the final snapshot for that window.
- Write a console warning with the affected window when queued data is discarded. If aggregation entries must be evicted to stay within the configured memory limit, discard the oldest accumulated entry first (by its oldest event time / current LRU order) and warn with its window.
- Avoid flooding the console when repeated discards occur in one window: log the first warning and summarize later occurrences by count.
- Do not send discard statistics to the Producer.

## 5. Producer Destination

Resolve a destination for each Contents Name using this precedence:

1. If a manually configured Contents Name prefix matches, use the destination from the longest matching prefix rule.
2. Otherwise, use the longest-prefix match for the Contents Name in the router's FIB as the Producer namespace, and append `/_system/access-log/report`.
3. If the Producer namespace or report destination cannot be resolved, discard the report and write a warning or error to the router console. Rate-limit repeated errors for the same destination.

Example: if the Contents Name is `/ProducerA/video/videoA` and the FIB's longest matching prefix is `/ProducerA`, the report Name is `/ProducerA/_system/access-log/report`.

Reserve `/_system/access-log/report` for access-log reports. The Producer must accept reports at this Name using Reflexive Forwarding. If the FIB match is a common ancestor shared by multiple Producers and does not identify the Producer, use a manual mapping. If neither the Name convention nor a manual rule resolves the destination, do not guess further; use the failure behavior above.

## 6. Report Format and Transport

### 6.1 JSON

Use JSON as the report format. Include at least:

- `schema_version`
- `router_id`
- `window_id`, `window_start`, and `window_end`
- `revision` to identify cumulative snapshots for the same window
- `final` to indicate the final snapshot created when a window closes
- `first_event_ts` and `last_event_ts`
- For each Contents Name, `unique_face_count` and `data_return_count`

Encode the normalized Contents Name's Cefore Name TLV bytes (after removing the chunk-number component) as Base64 in JSON so the Name can be represented without loss. Encode window boundaries and event timestamps as integer UTC Unix microseconds.

### 6.2 Reflexive Forwarding

Use Cefore Reflexive Forwarding for ICN transport. Group a report by window and destination. If a report exceeds the ICN Data size limit, split it and include `part_index` and `part_count` in each part.

### 6.3 TCP

Use the same JSON format and grouping (one window and destination) for TCP. Since TCP does not preserve message boundaries, prefix each JSON body with its length as a 4-byte network-byte-order integer. If size limits require splitting, include the same part identifiers used for ICN.

Do not wait for Producer-side receipt or storage confirmation and do not retry after attempting transmission.

## 7. Relationship to the Existing Implementation

The current implementation aggregates by Face-ID and Contents Name without the chunk number. Each entry holds `first_ts`, `last_ts`, `access_count` (accesses counted at chunk 0, or for every Data when there is no chunk number), and `chunk_count` (returned Data packets). When the fixed-size buffer fills, it overwrites the least recently used entry. Time windows, cumulative snapshots across capacity triggers, a transfer queue, and actual Producer transmission remain to be implemented.

The new `data_return_count` is closest in meaning to the current `chunk_count`, but must be aggregated by window. Include the window ID in the aggregation key to keep windows separate.

## 8. Values to Set During Implementation

The following values do not change the design and will be set during implementation after checking memory limits and compatibility with existing configuration:

- Window-length parameter name and allowed range (10-minute default)
- Aggregation-entry and memory limits, and transfer-queue length
- Maximum report and report-part sizes
- Revision numbering and window ID representation
- YAML schema for manual destination rules
- Producer-side configuration for accepting `/_system/access-log/report`

