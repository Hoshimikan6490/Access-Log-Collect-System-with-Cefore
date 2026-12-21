# Access Log Receiver Design (`cefcollectlog`)

## 1. Purpose and Scope

`cefcollectlog` runs on the Producer side, receives the access-log reports sent by the routers, merges them and shows the results. It is implemented in `tools/cefcollectlog/`.

The sender, the report format and the rules the numbers depend on are in [Access Log Transfer Design.md](<Access Log Transfer Design.md>) ("the transfer design"). This document does not repeat the report format (transfer design 6.1).

- Transport: Reflexive Forwarding (ICN), and TCP when `TCP_LISTEN` is set (section 4.2). TCP is off by default.
- Expected scale: tens of routers and thousands of contents.

## 2. Form and Command Line

A resident tool in C under `tools/cefcollectlog/`, using `libcefore`. It runs in the foreground and stops on Ctrl+C (or SIGTERM).

`cefcollectlog [uri...] [-f [result_dir]] [-m chunk_file] [-d config_file_dir] [-p port_num]`

| Argument | Meaning | Default |
| --- | --- | --- |
| `uri` | What to receive by ICN; repeatable. A namespace (`ccnx:/ProducerA`) gets `/_system/access-log/report` appended. A URI which already contains these components is used as the report Name. It has no effect on TCP. | required unless `TCP_LISTEN` is set |
| `-f` | Also saves the results as CSV files (section 5). The directory is optional: the next argument is taken as it unless it starts with `-` or contains `:/`. | not saved |
| `-m` | File of the chunk counts (section 7). | `CHUNK_FILE` |
| `-d`, `-p` | Same as the other Cefore tools. | |

Like the other tools it is installed set-user-ID, so that it can connect to cefnetd. It drops these rights right after connecting: every file is read and written as the user who started it. Messages go to standard error and results to standard output; messages of the Cefore library go to standard output, as in the other tools.

Without a `uri` the tool does not connect to cefnetd, so cefnetd need not run; `cefnetd.conf` must still exist in the configuration directory. At start-up it writes which of ICN and TCP are received, with a warning when no `uri` is given, so that a forgotten `uri` is noticed. With a `uri`, a lost connection to cefnetd stops the tool, TCP included.

### 2.1 Configuration File

`cefcollectlog.conf` in the Cefore configuration directory (the one `-d` selects), with `KEY=VALUE` lines as in `cefnetd.conf`. The command line overrides it. Without the file the defaults are used. A leading `~/` is `$HOME`.

| Key | Meaning | Default |
| --- | --- | --- |
| `CHUNK_FILE` | File of the chunk counts. | `~/cefcollectlog_chunks.csv` |
| `CSV_DIR` | Directory used by `-f` without a directory. | `~/AccessLog` |
| `CSV_ROTATE_INTERVAL` | Seconds after which a new CSV file is started; 60 to 2592000. | `3600` |
| `TCP_LISTEN` | Where TCP reports are received (section 4.2). It can be specified only once and has no command line argument. | none (TCP off) |
| `TCP_MAX_CONNECTIONS` | Concurrent TCP connections; 1 to 1000. | `64` |

## 3. Receiving Address

Routers derive `<first ACCESS_LOG_DEST_DEPTH components>/_system/access-log/report` from each Contents Name, so a receiver started with that namespace needs no setting on the routers.

To receive at another Name, start the receiver with that Name and add a rule to each router:

```
ACCESS_LOG_DEST=<content prefix>,<report Name>
```

The report Name must contain `_system`, `access-log`, `report` consecutively (transfer design 2.4), for example `ccnx:/ProducerA/collector1/_system/access-log/report`. There is no automatic announcement of the address to the routers. A router accepts up to 16 rules.

Only one application can register a Name with cefnetd. A second receiver for the same Name gets no reports; cefnetd writes the warning, the receiver is not told.

## 4. Reception

The protocol steps are in transfer design 6.4.

### 4.1 Reflexive Forwarding Sessions

Limits of this receiver:

| Item | Value |
| --- | --- |
| Concurrent sessions | 64. A new Trigger Interest beyond this is ignored. The sender resends it, but if no session becomes free before the resend limit, that report is lost. |
| Reflexive Interests | As `cefsubfile`: 8 at once, each resent about every 1.5 seconds, up to 5 times. |
| Parts of one report | At most 65536. A larger `end_chunk_num` drops the session. A report is one window and revision of one router; the default router settings give a few hundred parts. |
| Dropping a session | When nothing of the session has arrived for 10 seconds, or a Reflexive Interest reached its resend limit. The parts already received are kept. |
| Signature and verification | Not supported. |

A live sender resends the Trigger Interest every second, so the 10-second rule does not depend on `ACCESS_LOG_TRIGGER_RETRY_MAX`.

### 4.2 TCP

| `TCP_LISTEN` | Listens on |
| --- | --- |
| `<port>` | All interfaces, IPv4 and IPv6 (IPv4 only on a machine without IPv6). |
| `<IPv4 address>:<port>` | The interface with this address. |
| `[<IPv6 address>]:<port>` | The interface with this address (`[::]` is all interfaces). |

The address is one of the receiver's own, the one the routers name in `ACCESS_LOG_DEST`. Host names are not accepted. The port must be from 1024 to 65535: the set-user-ID rights are dropped before listening, and these ports need no root. An invalid value, or a port which cannot be listened on, is a start-up error.

| Item | Value |
| --- | --- |
| Concurrent connections | `TCP_MAX_CONNECTIONS` (default 64). A further one is closed at once, and that report is lost. The limit of open files (`ulimit -n`) must be at least this value plus 32, otherwise it is a start-up error. |
| Closing a connection | When the router closes it, when nothing arrives for 10 seconds, when it has been open for 60 seconds (a router sends a report within 10), or when a length is larger than 4096. The parts already received are kept. |
| Acknowledgement | None: the router does not learn whether the report was saved. |
| Access control | None. Restrict it with `TCP_LISTEN` or a firewall. |

The results are saved when a connection closes.

### 4.3 Checks on a Part

ICN and TCP parts are checked alike. A part is used only if it is at most 4096 bytes, has no line break, is JSON of the expected types with `schema_version` 1, and every `name` is Base64 of valid Name TLVs. Otherwise it is discarded with a warning; the session or connection continues (a session counts the chunk as received).

A part whose window times are implausible is discarded in the same way. The clocks of the routers and the receiver must be synchronized. A part is discarded if any of these is true:

- `window_start` is more than 5 minutes in the future. `window_end` is not used for this, because the window of a capacity report has not ended yet.
- `window_end` is more than 24 hours in the past.
- The window is longer than 86400 seconds, the maximum of `ACCESS_LOG_WINDOW`.

Names outside the receiver's namespaces are accepted: a manual rule can send any content prefix to this receiver.

## 5. Storage

The CSV files of `-f` are the only data the tool writes. The reports themselves are not stored. Without `-f` nothing is written, and the results exist only in the terminal output.

- One file holds the rows which were received first within one `CSV_ROTATE_INTERVAL`. The interval starts when the first such row arrives, and the file is named from that time in UTC: `YYYY-MM-DD_hh-mm.csv`. No file is made while nothing arrives.
- A later update of a row rewrites the file which holds the row, even an older one. So a row is in one file only (exception: section 9).
- The rows of a file are in the order in which they were first received. An update does not move a row.
- The interval is counted from the time in the file name (to the minute).
- A file is UTF-8 with a BOM, so that Excel reads it as UTF-8.
- A file is read back from its `name_tlv` column (the Base64 of the Name TLVs) and its `router_b64` column (the Base64 of the router ID as the router sent it), not from the `name` and `router` columns: a URI does not always convert back to the same Name, and the `router` column is the replaced copy for showing (6.2), which two router IDs can share.
- A row which is found in two read files is kept in the newer one, and the older file is written without it the next time the files are saved.
- After a restart, files whose interval has not passed, or passed less than 10 minutes ago, are read back and continued. So are files with a row whose window has not ended, or ended less than 10 minutes ago (a window may be longer than the interval); files not written for more than a day and 10 minutes are not opened. So a restart within the interval goes on in the same file. The whole file is rewritten from memory, which is why it has to be read first.
- A file which cannot be read back (for example, edited by hand, empty, or without the header line of this tool) is left as it is. The first line has to be the header, after an optional BOM; case, spaces and quotes are ignored, so a file saved again by a spreadsheet editor is still read. A new file never overwrites an existing one: if its name is taken, it is named with the next free minute.
- The directory is created if it is missing; its parent must exist.
- A file is replaced as a whole when a session completes or is dropped, when a TCP connection closes, and when the tool stops. It is synchronized (`fsync`) before the Trigger Data is sent, so the data of every session reported as complete to the sender survives a crash of the receiver machine. If a file which holds a row of the session cannot be written, no Trigger Data is sent; a failure of another file does not stop it. The rows are printed after the Trigger Data is sent.
- Rows are freed from memory when their file's interval has passed and, for every row of the file, 10 minutes have passed since its window end and its last update. A report arriving after that makes a new row in the current file. A Contents Name is freed with its last row.
- One directory is used by one running receiver.

## 6. Merge and Output

### 6.1 Rows

One row is `(router_id, window_start, window_end, Contents Name)`. The `router_id` is compared as the router sent it, so two IDs which look the same after the replacement of 6.2 (for example `+R` and `＋R`) keep their own rows. All parts and revisions of a row are merged as in transfer design 2.3: the maximum of `data_return_count` and of `unique_face_count`, the minimum of `first_event_ts`, the maximum of `last_event_ts`. Routers with different window lengths keep their own rows.

A row is final (`1`) once a part of a final report (`final` true) contained it; a capacity report which arrives later does not clear it. A row which is not final (`0`) holds only the values of capacity reports: the final report has not arrived yet or was lost, or the entry was evicted at the router before the window closed. A final row can still be an undercount (transfer design 2.3).

`unique_face_count` is the approximate number of terminals which retrieved the content below that router in that window. It shows which router served how many users. The name stays, since Faces are what is counted. **It is never added across windows, routers or Names.** A number of terminals across Names cannot be derived, because Face-IDs are not sent.

### 6.2 Results

| Column | Content |
| --- | --- |
| window start, window end | UTC, ISO 8601 |
| router | `router_id` (the router's `LOG_TAG_NAME`). A copy of it is replaced on output only, and the row keeps the original. The replacement is: a first character `=`, `+`, `-` or `@`, or its full-width form, becomes `꞊` (U+A78A), `➕` (U+2795), `‐` (U+2010) or `ⓐ` (U+24D0), so that a spreadsheet does not take it as a formula; an ASCII control character becomes its control picture (U+2400 to U+241F, U+2421 for DEL); a C1 control character (U+0080 to U+009F) and a byte which is not valid UTF-8 become U+FFFD. |
| name | URI of the Contents Name |
| data | `data_return_count` |
| faces | `unique_face_count` |
| first, last | UTC, ISO 8601 |
| final | `1` if a final report contained the row, otherwise `0` (6.1) |
| estimate | Estimated retrieval count (section 7), shown whenever it can be calculated, otherwise empty |
| name_tlv | CSV only: Base64 of the Name TLVs |
| router_b64 | CSV only: Base64 of the `router_id` as the router sent it (the last column) |

- Terminal: a readable table. While running, the changed rows are printed, in the order in which they changed, when a session completes or is dropped, or a TCP connection closes. Reports are cumulative, so a row can appear again with larger values.
- `-f`: CSV files with the same columns (section 5).
- No filtering by time or Name.

## 7. Estimated Retrieval Count

`data_return_count` divided by the number of chunks of the content, not rounded to a whole number (transfer design 2.3); it is shown with 3 decimals. It is calculated for every row whose content has a known number of chunks:

- A row of one router and window uses the `data` of that row. It is only a guide, since one retrieval may span two windows and then counts as a fraction in each.
- For a value over several windows or routers, add up `data` before dividing (transfer design 2.3).

Chunk file: one `<URI>,<number of chunks>` per line; lines starting with `#` are comments. The number is a positive decimal integer; a line with another value is ignored.

- With the new option `-m chunk_file`, `cefputfile` appends a line to that file when it has published a file completely. Without the option it writes nothing. To be read by default, give it `~/cefcollectlog_chunks.csv`.
- Lines can be added by hand, which is needed for contents published by other applications. If the publisher is on another machine, copy the lines to the receiver.
- A URI matches a Contents Name exactly, compared as Name TLVs. For a Name listed twice, the last line wins.
- The file is read again when the results are printed or saved. A BOM at its start is skipped.
- An ignored line is reported with a warning, once per change of the file.
- A content which is not listed has an empty estimate.
- A line is ignored if its URI has 2048 characters or more, or a component of 1024 or more.

## 8. Implementation

| File | Content |
| --- | --- |
| `tools/cefcollectlog/cefcollectlog.c` | Command line, configuration file, Reflexive Forwarding sessions, TCP connections |
| `tools/cefcollectlog/cefcollectlog_report.c` / `.h` | Parser of the report, merge, chunk file, table and CSV files |
| `config/cefcollectlog.conf.def` | Template of the configuration file |
| `tools/cefputfile/cefputfile.c` | The `-m` option |

Reception by ICN needs `REFLEXIVE_FORWARDING`; without it only TCP is received.

## 9. Limitations

- Reports are not authenticated, so anyone can forge them. TCP is plain text.
- Lost reports are not sent again (transfer design 1).
- The estimate is wrong if the content under a Name is replaced by one with a different number of chunks.
- Without `-f`, results are lost when the tool stops and the terminal output is gone.
- Older files are not read back, and a freed row is forgotten. A report for such a row makes it again in the new file. Rows of the same window, router and Name in two files must not be added: merge them as in 6.1 (the larger counts, and final if either is final).
- A file is rewritten at every session. With very many rows in one file this delays the sessions; a shorter interval reduces it. Old files are never deleted.
- A TCP report is lost if the receiver is not running or fails to save it; the router is not told.
