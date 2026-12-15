# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this repository is

A fork of NICT's [Cefore](https://github.com/cefore/cefore) 0.12.x (CCNx-1.0 ICN platform, C) with an **access-log tagging** feature: routers stamp forwarded Interests with a router identifier ("log tag"), the tag is carried back on the returning Data, and the router next to the Consumer records the access. Upstream docs: [doc/](doc/). Commit messages are written in Japanese.

## Rules

- Do not build or test; the user does that.
- You may read and edit text files in this workspace via the shell without asking. Ask before any other shell use (running applications, etc.).
- Never delete files; ask the user.
- Code and documents in English; talk to the user in Japanese.
  - Exception: `build.sh` and `cleanup.sh` print their messages in Japanese (comments stay in English).
- Keep changes in scope: do not add fields, params or APIs unrelated to the task. Do not keep unused code.
- Explain clearly what you changed.

## Layout

- `src/lib/`: `libcefore` (`cef_frame.c` TLV parse/build, `cef_pit.c`, `cef_fib.c`, `cef_face.c`, `cef_client.c`).
- `src/cefnetd/`: forwarding daemon. `cef_netd.c` (handle, `cefnetd_config_read`, event loop, `cefnetd_incoming_*_process`), `cef_sched.c` (forwarding helpers, tag add/remove), `cef_netd.h` (`CefT_Netd_Handle`), `cef_access_log.c/.h`, `cef_access_log_xfer.c/.h`.
- `src/csmgrd/`, `src/conpubd/`, `src/plugin/`, `src/dlplugin/`, `tools/`, `utils/`: other daemons, plugins, CLI tools.
- `tools/cefcollectlog/`: receiver of the access-log reports (`cefcollectlog.c`: `cefcollectlog.conf`, Reflexive sessions and TCP connections (`TCP_LISTEN`, off by default); `cefcollectlog_report.c`: report parser, merge, output and the rotating CSV files). Design: `doc/Access Log Receiver Design.md`. `cefputfile -m` writes the chunk counts it uses.
- `config/*.def`: config templates. `CefC_ParamName_*` macros are in `src/include/cefore/cef_define.h`.
- `cefnetd_config_read` trims all whitespace and does **not** strip quotes. A line with a second `=` is skipped, except `ACCESS_LOG_DEST`.

## Access-log tagging

1. **Config.** `cefnetd.conf`: `ENABLE_ACCESS_LOG`, `LOG_TAG_NAME` (empty → `My_Node_Name`, i.e. `NODE_NAME` or the node IP; max `CefC_Max_Log_Tag_Size` = 20 bytes). `config/log_tag.yaml` (`name:` / `collect:`) is read at start-up into `hdl->log_tag_contents`. A `name` must start with `ccnx:/` and fit in the buffer, otherwise the entry is ignored with a warning; a trailing `/*` is a prefix wildcard.
2. **Interest.** `cefnetd_interest_forward` calls `cefnetd_packet_add_log_tag` (`cef_sched.c`): a `CefC_T_LOG_TAG` TLV inside the NICT `CefC_T_OPT_ORG` header (PEN `CefC_NICT_PEN`). An existing tag is never overwritten (`overwrite = 0`).
3. **Parse & PIT.** `cef_frame_opheader_user_tlv_parse` fills `CefT_CcnMsg_OptHdr.log_tag`; a tag longer than 20 bytes is treated as no tag (`log_tag_len = 0`, never truncated; the TLV itself stays in the packet). `cef_pit_entry_down_face_update` keeps the first tag per downstream Face (`CefT_Down_Faces.log_tag`).
4. **Data.** The ContentObject path in `cef_netd.c` uses `cefnetd_log_tag_lookup` (exact name beats wildcard; `collect: true` beats `false` on a tie; results are cached per Name) to pick the role. Only the Producer is assumed to have `log_tag.yaml`:
   - `collect: true` → tag per Face, replacing any tag (`cefnetd_object_forward_with_log_tag`, `overwrite = 1`).
   - `collect: false` → strip any LOG_TAG TLV, including an empty one (`cefnetd_object_forward_without_log_tag`).
   - no match (router / network cache) → re-tag per Face only if the Data has a usable tag (`log_tag_len > 0`); otherwise take the strip path, so an empty or oversized (misconfigured) tag is removed and the Data is forwarded as plain ICN without an access record. A Data with no TLV is forwarded as it is. An oversized tag on an Interest is left untouched (plain forwarding).
   - Tag per Face: the Interest's own tag from the PIT; if that Interest had none (Consumer directly below), this router's `log_tag_name`, never another Interest's tag.
5. **Access log aggregation** (`cef_access_log.c/.h`, only when `ENABLE_ACCESS_LOG=1`). `cefnetd_access_log_record` records a Face only if its Data really carries this router's own tag (`tagged_ok[]` from the forward function; tag building can fail and fall back to the original msg). One aggregation state (fixed-size slots + hash + LRU) holds entries per (Face-ID, Name without chunk) with `first_ts`/`last_ts`/`data_return_count` (every Data, all chunks). When full the oldest entry is overwritten (`evicted`); a Name over `ACCESS_LOG_NAME_MAX` is skipped (`skipped_long_name`), never truncated. Time is split into fixed UTC windows (`ACCESS_LOG_WINDOW`, aligned to the Unix epoch) that `cef_access_log_tick` (once per event-loop iteration) and `cef_access_log_record` rotate through one function; the old window's final snapshot is created before the new window opens. A capacity snapshot is cumulative and fires when the entries created since the last snapshot reach `ACCESS_LOG_BUFFER_SIZE * ACCESS_LOG_SNAPSHOT_THRESHOLD / 100`. Snapshots are compact copies in a bounded queue (`ACCESS_LOG_QUEUE_LEN`; replaced by a newer snapshot of the same window only if no entry was evicted in between; when full, the oldest capacity snapshot, possibly the new one, is discarded, and a final snapshot only for another final one). `BUFFER_SIZE * NAME_MAX` is capped at `CefC_AccessLog_Max_NameMem` (64 MiB); `cefnetd_handle_create` fails to start above it and logs the allocated size otherwise. Keep `config/cefnetd.conf.def` and `doc/Configuration.md` in sync when changing parameters.
   - **Design decision (Face-ID in the key):** an entry represents "accesses through a Face", not a Consumer (ICN: Consumers are not identified). The Face-ID is a local, anonymous handle. A reused Face-ID can merge two peers into one entry, and a changed Face-ID can split one peer into two; both are accepted because the counts stay correct. Do not add generation numbers or peer addresses to the key. Face-IDs never leave the router (only `unique_face_count` is sent).
   - **Transfer** (`cef_access_log_xfer.c/.h`, design: `doc/Access Log Transfer Design.md`, reasons: `doc/Access Log Transfer Implementation Notes.md`). One transfer thread (started in `cefnetd_event_dispatch`, stopped and joined in `cefnetd_handle_destroy` before `cef_access_log_destroy`) dequeues snapshots, groups entries by Name, resolves the destination (manual `ACCESS_LOG_DEST` longest prefix, else the first `ACCESS_LOG_DEST_DEPTH` components + `/_system/access-log/report`; never the FIB), builds JSON parts (<= 4096 bytes, Name as Base64 of the Name TLVs) and sends them by Reflexive Forwarding (local socket to its own cefnetd, Trigger Interest resent every second up to `ACCESS_LOG_TRIGGER_RETRY_MAX`) or TCP (numeric addresses only, 4-byte length prefix). The thread never reads the aggregation state or the FIB, and does not use `cef_client_close` / `cef_client_rawdata_get` (they share a global buffer with cefnetd). The Producer side is `tools/cefcollectlog` (Reflexive Forwarding, and TCP if `TCP_LISTEN` is set).
   - **Reserved report Name:** `/_system/access-log/report` (`cef_access_log_is_reserved_name`) is never tagged (`cefnetd_interest_forward`), is treated as `collect: false` (`cefnetd_log_tag_lookup`) and is never recorded (`cefnetd_access_log_record`). Reflexive Data has no such components, so every Data whose Name has an RNP (`rnp_pos >= 0`: Reflexive Data and Trigger Data, of any application) is also treated as `collect: false`.
   - **Debug view:** `cefstatus --accesslog` (`cef_status_access_log_output` in `cef_status.c`) lists the open window from a copy made by `cef_access_log_peek` (the mutex is held only while copying, never while formatting; the cefstatus thread must never touch the state without it).

## Invariants for packet rewriting

- `cefnetd_packet_add_log_tag` / `_remove_log_tag` require `pkt_len == header_len + payload_len` and size limits; on failure add returns 0 and logs a warning for a length mismatch (for an Interest the caller keeps the original msg, i.e. forwards untagged; for a Data `cefnetd_object_forward_with_log_tag` keeps the original msg only if it already carries that Face's tag, otherwise it takes the strip path so another Interest's tag is never forwarded), remove returns -1 (the Data is dropped: fail-closed by design, so a tagged Data is never forwarded when the tag cannot be removed).
- Rebuilt packets go into `hdl->log_tag_buf`, never into the receive buffer or a cache entry; re-parse with `cefnetd_packet_reparse`.
- Adding a packet field: update the TLV type in `cef_frame.h`, the parse in `cef_frame.c`, PIT storage in `cef_pit.h/.c`, and every length fix-up where the packet is rebuilt.
