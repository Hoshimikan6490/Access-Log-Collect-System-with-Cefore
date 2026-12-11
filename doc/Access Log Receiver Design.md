# Access Log Receiver Design (`cefcollectlog`)

## 1. Purpose and Scope

`cefcollectlog` runs on the Producer side, receives the access-log reports sent by the routers, merges them and shows the results. It is not implemented yet.

The sender, the report format and the rules the numbers depend on are in [Access Log Transfer Design.md](<Access Log Transfer Design.md>) ("the transfer design"). This document does not repeat the report format (transfer design 6.1).

- Transport: Reflexive Forwarding first. TCP is added later.
- The routers (the sender) are not changed.
- Expected scale: tens of routers and thousands of contents.

## 2. Form and Command Line

A resident tool in C under `tools/cefcollectlog/`, using `libcefore`. It runs in the foreground and stops on Ctrl+C. It has no configuration file and no new library dependency.

`cefcollectlog uri... [-o data_file] [-f result_file] [-m chunk_file] [-r] [-d config_file_dir] [-p port_num]`

| Argument | Meaning | Default |
| --- | --- | --- |
| `uri` | What to receive; repeatable. A namespace (`ccnx:/ProducerA`) gets `/_system/access-log/report` appended. A URI which already contains these components is used as the report Name. | required, except with `-r` |
| `-o` | File of the received parts (section 5). | `~/cefcollectlog.jsonl` |
| `-f` | Also saves the results as CSV (section 6). | not saved |
| `-m` | File of the chunk counts (section 7). | `~/cefcollectlog_chunks.csv` |
| `-r` | Reads the data file, prints the results and exits. cefnetd is not needed. | off |
| `-d`, `-p` | Same as the other Cefore tools. | |

## 3. Receiving Address

Routers derive `<first ACCESS_LOG_DEST_DEPTH components>/_system/access-log/report` from each Contents Name, so a receiver started with that namespace needs no setting on the routers.

To receive at another Name, start the receiver with that Name and add a rule to each router:

```
ACCESS_LOG_DEST=<content prefix>,<report Name>
```

The report Name must contain `_system`, `access-log`, `report` consecutively (transfer design 2.4), for example `ccnx:/ProducerA/collector1/_system/access-log/report`. There is no automatic announcement of the address to the routers. A router accepts up to 16 rules.

Only one application can register a Name with cefnetd. A second receiver for the same Name gets no reports; cefnetd writes the warning, the receiver is not told.

## 4. Sessions

The protocol steps are in transfer design 6.4. Limits of this receiver:

| Item | Value |
| --- | --- |
| Concurrent sessions | 64. A new Trigger Interest beyond this is ignored. The sender resends it, but if no session becomes free before the resend limit, that report is lost. |
| Reflexive Interests | As `cefsubfile`: 8 at once, each resent about every 1.5 seconds, up to 5 times. |
| Parts of one report | At most 65536. A larger `end_chunk_num` drops the session. A report is one window and revision of one router; the default router settings give a few hundred parts. |
| Dropping a session | When nothing of the session has arrived for 10 seconds, or a Reflexive Interest reached its resend limit. The parts already received are kept. |
| Signature and verification | Not supported. |

A live sender resends the Trigger Interest every second, so the 10-second rule does not depend on `ACCESS_LOG_TRIGGER_RETRY_MAX`.

### 4.1 Checks on a Part

A part is used only if it is at most 4096 bytes, has no line break, is JSON of the expected types with `schema_version` 1, and every `name` is Base64 of valid Name TLVs. Otherwise it is discarded with a warning; the session continues and counts the chunk as received.

Names outside the receiver's namespaces are accepted: a manual rule can send any content prefix to this receiver.

## 5. Storage

- Every accepted part is appended to the data file as it was received, one part per line (JSON Lines).
- A part is written when it arrives. The file is synchronized (`fsync`) before the Trigger Data is sent and when a session is dropped. So the data of every session reported as complete to the sender survives a crash of the receiver machine.
- At start, the file is read and merged again. A broken last line is skipped with a warning.
- The file is not split and nothing is deleted automatically.
- One data file is used by one running receiver.

## 6. Merge and Output

### 6.1 Rows

One row is `(router_id, window_start, window_end, Contents Name)`. All parts and revisions of a row are merged as in transfer design 2.3: the maximum of `data_return_count` and of `unique_face_count`, the minimum of `first_event_ts`, the maximum of `last_event_ts`. Routers with different window lengths keep their own rows.

`unique_face_count` is the approximate number of terminals which retrieved the content below that router in that window. It shows which router served how many users. The name stays, since Faces are what is counted. **It is never added across windows, routers or Names.** A number of terminals across Names cannot be derived, because Face-IDs are not sent.

### 6.2 Results

| Column | Content |
| --- | --- |
| window start, window end | UTC, ISO 8601 |
| router | `router_id` (the router's `LOG_TAG_NAME`) |
| name | URI of the Contents Name |
| data | `data_return_count` |
| faces | `unique_face_count` |
| first, last | UTC, ISO 8601 |
| estimate | Estimated retrieval count (section 7), shown whenever it can be calculated, otherwise empty |

Each Contents Name also has a total row with only the sum of `data` over all windows and routers and its estimate.

- Terminal: a readable table. While running, the changed rows and their totals are printed when a session completes or is dropped. Reports are cumulative, so a row can appear again with larger values.
- `-f`: CSV with the same columns. The file is rewritten with the current merged results on each change; the router and window columns of a total row are empty.
- `-r`: prints all rows from the data file (and writes `-f` if given).
- No filtering by time or Name.

## 7. Estimated Retrieval Count

`data_return_count` divided by the number of chunks of the content, not rounded (transfer design 2.3). It is calculated for every row whose content has a known number of chunks:

- A row of one router and window uses the `data` of that row. It is only a guide, since one retrieval may span two windows and then counts as a fraction in each.
- A total row divides the summed `data`. It does not add up the estimates of the rows.

Chunk file: one `<URI>,<number of chunks>` per line; lines starting with `#` are comments.

- With the new option `-m chunk_file`, `cefputfile` appends a line to that file when it has published a file completely. Without the option it writes nothing. To be read by default, give it `~/cefcollectlog_chunks.csv`. This change to `cefputfile` is part of the implementation.
- Lines can be added by hand, which is needed for contents published by other applications. If the publisher is on another machine, copy the lines to the receiver.
- A URI matches a Contents Name exactly, compared as Name TLVs. For a Name listed twice, the last line wins.
- The file is read again when the results are printed.
- A content which is not listed has an empty estimate.

## 8. Work Items for the Implementation

1. `tools/cefcollectlog/` (source and `Makefile.am`), `tools/Makefile.am` and `configure.ac`. The user regenerates `configure` and `Makefile.in`. The tool needs `REFLEXIVE_FORWARDING`.
2. A small parser for the fixed report format.
3. The `-m` option of `cefputfile`.
4. `doc/Tools.md` and `CLAUDE.md`.

## 9. Limitations

- Reports are not authenticated, so anyone can forge them.
- Lost reports are not sent again (transfer design 1).
- The estimate is wrong if the content under a Name is replaced by one with a different number of chunks.
- All rows are kept in memory and the data file only grows.
- TCP reports are not received yet.
