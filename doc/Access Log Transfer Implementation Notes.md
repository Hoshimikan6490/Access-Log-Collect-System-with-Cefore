# Access Log Transfer: Implementation Notes

Companion to [Access Log Transfer Design.md](<Access Log Transfer Design.md>) ("the plan"). The plan holds the design; this file holds the decisions that led to it, the code facts behind them, the hazards to watch when changing the code, the checks to run, and the choices open to review. The design is implemented, including the receiver (`cefcollectlog`). Code facts come from reading the source; nothing here has been built or run.

## 1. Decisions

| # | Decision | Plan section |
| --- | --- | --- |
| D1 | Cumulative snapshots stay, the receiver merges per Name by maximum, a capacity snapshot fires on "new entries since the last snapshot" | 2.3, 3 |
| D2 | A restart clears all state; no boot identifier | 2.1 |
| D3 | The report Name (`_system/access-log/report`) is excluded from tagging and recording | 2.4 |
| D4 | Reflexive Forwarding session with a bounded Trigger Interest resend; scale problems are recorded as known limitations | 6.2, 8 |
| D5 | TCP and other manual destinations are set in `cefnetd.conf` (`ACCESS_LOG_DEST`) | 5, 6.3 |
| D6 | The destination is derived from the Contents Name (manual rules, then the first K components); the FIB is not used | 5 |
| D7 | Windows are rotated in the main loop; no time thread; one transfer thread | 2.1, 4.1 |

Why these, in short:

- **D1.** After an eviction a later snapshot can hold a smaller value or lack a Name, so "replace by the latest revision" loses data. Merging by maximum never double counts and may undercount. Clearing after each snapshot would give exact sums but breaks `unique_face_count` (not additive), so it was not chosen.
- **D3.** The reporting router would otherwise record its own Trigger Data: a Producer with a wildcard `collect: true` tags it, and the local application Face carries no tag of its own, so the router's tag is used and recorded.
- **D4.** Routers cap Interest lifetimes at 2 seconds by default (`REGULAR_INTEREST_MAX_LIFETIME`, `SYMBOLIC_INTEREST_MAX_LIFETIME=4`), so without keepalive resends a session expires after about 3 seconds (the lifetime plus the 1 second t-PIT margin `CefC_TPIT_LIFETIME_BUFF`).
- **D6.** Using the FIB had many failure modes: only a default route (typical for edge routers), a shared ancestor prefix, local applications and `csmgrd` content with no FIB entry, routes disappearing when a Face closes, routes changing between snapshots, and FIB reads from a second thread (the FIB is changed without locks by Face cleanup, `cefroute` and `cefbabeld`). A Name-based rule has none of these; the price is that the depth is configured, not discovered.
- **D7.** A time thread closing windows on its own clock races with events stamped earlier by the main loop.

## 2. Code facts the design relies on

- `hdl->nowtus` is set from `gettimeofday` at the top of each iteration of `cefnetd_event_dispatch`; `poll` waits at most 1 ms per iteration.
- `cefnetd_access_log_record` (cef_netd.c) is called from the ContentObject path after `cefnetd_object_forward_with_log_tag`; `tagged_ok[]` tells which Faces really carry this router's tag.
- `cefnetd_interest_forward` (cef_sched.c) adds this router's Log Tag to every forwarded Interest when `ENABLE_ACCESS_LOG=1`. Reflexive Interests routed by the t-PIT go through `cefnetd_frame_send_core` and are not tagged.
- Reflexive Forwarding (`REFLEXIVE_FORWARDING` is defined in cef_define.h):
  - The Trigger Interest name is the target Name plus an RNP TLV (`CefC_T_REFLEXIVE_NAME`, 16 bytes, `CefC_RNP_Len`). Each router that forwards it creates a t-PIT keyed by the RNP only (`cefnetd_make_template_pit`), valid for the Trigger Interest lifetime plus `CefC_TPIT_LIFETIME_BUFF` (1000 ms).
  - The receiver's Reflexive Interest has only the RNP (plus chunk number); it follows the t-PIT back to the application Face that sent the Trigger Interest.
  - A Trigger Interest with a chunk number refreshes the t-PIT lifetime (`cefnetd_pit_lifetime_update_for_reflexive`); `cefpubfile` resends one every lifetime minus 1 second and cycles the chunk number up to the end chunk number.
  - `cefsubfile` (the receiver) registers the target Name with `CefC_T_OPT_APP_REG` (exact match), accepts at most 8 sessions (`CefC_Session_Limit`), sends 8 Reflexive Interests at once (`pipeline`), retries each up to 5 times about every 1.5 seconds, and sends Trigger Data when all chunks have arrived. It ignores a repeated Trigger Interest without a chunk number for a session that already exists.
  - Reflexive Data is stored by the Content Store only if `expiry > 0`.
  - `cefpubfile` needs the Content Store only because it serves regular Reflexive Interests from the cache; reading the code, an application that answers them itself should not need it. This has not been tested.
- The URI form of a Name can be about 2.8 times as long as its TLVs (hexadecimal values, `APP:n=` types), and the conversion functions do not check the buffer size; the access log code uses `CefC_AccessLog_Uri_Max`. `cefnetd_pit_lifetime_update_for_reflexive` finds the TI-PIT by cutting the Name TLVs before the chunk number, without a URI conversion.
- A Trigger Interest is forwarded to **all** upstream Faces of the matching FIB entry (`cef_fib_forward_faceid_select`).
- `cef_access_log_*`: one aggregation state, snapshot copies in a bounded queue taken out by `cef_access_log_dequeue`, and `cef_access_log_peek` used by `cefstatus`.
- `cefnetd_handle_destroy` stops and joins the transfer thread (`cef_access_log_xfer_destroy`) before `cef_access_log_destroy`.
- `getaddrinfo` has no time limit and cannot be interrupted by the stop flag, so TCP destinations accept numeric addresses only (`AI_NUMERICHOST`).
- `cefnetd_config_read`: `cefnetd_trim_line_string` removes all blanks and splits at the first `=` (a line with a second `=` is skipped, except `ACCESS_LOG_DEST`); individual parameters strip quotes themselves (see `LOG_TAG_NAME`). A repeated key is processed on each line, so `ACCESS_LOG_DEST` can be repeated.
- `SIGPIPE` is ignored in cef_main.c.
- `cef_client_present_timeus_calc` writes a global; the transfer thread must use `gettimeofday` directly. `CefT_CcnMsg_MsgBdy` is large; allocate it on the heap in the thread. `cef_frame_*_create` functions use no static buffers.

## 3. Hazards when changing the code

- **Mutex hold time.** The snapshot copy runs in the main thread; copy only used entries (the Name area can reach 64 MiB), and do nothing else under the mutex.
- **Window rotation in two places** (the loop and `record`): keep the check in one function and call it from both.
- **Rotation order.** Finalize the old window's snapshot before opening the new window; a final snapshot of an empty window is not created.
- **Capacity counter.** Count entries created, including those that replaced an evicted entry, since the last snapshot; reset it at each snapshot and at rotation.
- **Queue replacement** compares an eviction counter stored in each snapshot; do not compare window ids alone.
- **Queue discard** must not simply drop the head: it may be a final snapshot waiting for its send delay while the transfer thread is idle (plan 4.2).
- **Reserved Name check.** Apply it in three places: Interest tagging in `cefnetd_interest_forward`, the Data role selection in `cefnetd_incoming_object_process_core` (treat as strip), and `cefnetd_access_log_record`.
- **Name components.** The first K components are the first K TLVs of the stored Name; do not count a chunk or RNP TLV as a component. Compare manual prefixes as Name TLV bytes on TLV boundaries, not as URI strings (URI conversion expands non-printable bytes to hexadecimal).
- **Local socket.** The transfer thread connects after `cefnetd_running_f` is set, as the other threads wait for it. If cefnetd cannot be reached, report the failure and retry at the next transfer; do not spin.
- **Join on shutdown.** Stop and join the transfer thread before `cef_access_log_destroy`.
- **Build files.** A new source file must be added to `src/cefnetd/Makefile.am` and the checked-in `Makefile.in` must be updated.
- **JSON.** Escape `router_id`; use OpenSSL (already linked) for Base64; keep each part under 4096 bytes including the header fields, which are repeated in every part.

## 4. Checks for the user to run

- With a small window (`ACCESS_LOG_WINDOW=10`), confirm that windows close at multiples of the length and that an empty window sends nothing.
- Make the buffer small and confirm the capacity snapshot, eviction warnings, and that the snapshot does not repeat on every record.
- Confirm that a router never records its own report session (D3).
- TCP with `cefcollectlog`: `TCP_LISTEN` as a port only (IPv4 and IPv6 routers), as an address, and malformed (expect a start-up error). Without a `uri` and with cefnetd stopped on the Producer, confirm the start-up warning and that rows are printed and saved. With a `uri` and `TCP_LISTEN` together, confirm both arrive. Without either, expect an error.
- Reflexive Forwarding with the default 2-second lifetime, over one and over several routers; `cefsubfile` registered on the report Name can act as the receiver (it writes the parts to `RNP0x....out`). Check specifically that an application can answer regular Reflexive Interests without the Content Store.
- A manual rule (ICN and TCP), a catch-all rule, and a wrong depth (expect the warning that names the destination).
- A TCP rule with a host name (expect a start-up error).
- `ACCESS_LOG_QUEUE_LEN=1`, a small buffer, and the default send delay: the final report of a window must still be sent when capacity snapshots of the next window fire during the delay.

## 5. Choices open to review (implemented as written in the plan)

1. Parameter names and defaults (plan section 7).
2. The window is not part of the entry key (2.2).
3. `first_event_ts` and `last_event_ts` per Name, not per window.
4. Queue replacement only when no entry was evicted between two snapshots (4.2).
5. The random start delay applies only to final snapshots, not to capacity snapshots (6.2).
6. The report Name is treated as `collect: false` even on a Producer that lists it in `log_tag.yaml` (2.4).
7. `ACCESS_LOG_DEST` syntax (comma separator, malformed line stops start-up).
8. No separate on/off switch for the transfer: `ENABLE_ACCESS_LOG=1` starts it.

## 6. Receiver (Producer): code facts and open choices

The requirements are in design 6.4. Facts behind them:

- No other tool in this repository could be used as the receiver. `cefsubfile` accepts 8 sessions, writes the parts of a session back to back into one file without a separator, and writes a part only after all earlier parts have arrived. It is still the reference for the Reflexive Forwarding steps.
- The sender sends the Trigger Interest with chunk number 0 every time after the first Reflexive Interest, and ignores Trigger Data which has a chunk number (`cef_access_log_send_icn`).
- The repository links no JSON library (OpenSSL, already linked, can decode Base64).

The receiver design is [Access Log Receiver Design.md](<Access Log Receiver Design.md>). Why some of its choices were made:

- **Report address.** Announcing it to the routers (fetched by them, or embedded in Data) needs router changes and could be forged, so the existing `ACCESS_LOG_DEST` is used.
- **Chunk counts.** Reporting them from the routers needs router and format changes, and `cefputfile` puts the End Chunk Number only on the last chunk. Fetching the content to find it would be costly and could be recorded as an access.
- **TCP address.** `TCP_LISTEN` is in `cefcollectlog.conf`, not `cefnetd.conf`, which configures the sending router. Its address is optional: it is only needed to restrict the interface.
- **`uri` optional.** It has no effect on TCP, so requiring it would force a meaningless Name and a running cefnetd on a TCP-only Producer.
- **One thread.** cefnetd, the listening socket and the connections are polled together, so the result table needs no lock.
- **Dropping a session by silence.** The sender's resend limit is configurable per router, while a live sender is heard from every second.
