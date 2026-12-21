# Cefore Configurations

This document summarizes the configuration files used for Cefore. During the cefnetd installation, the sample configuration files (all commented out) are created in the path of "$CEFORE_DIR/cefore". The default for the environment variable CEFORE_DIR is "/usr/local". The configuration file is created only if the configuration file does not exist in the specified path. If the configuration file already exists in the specified path, that file is not changed.
Daemons such as cefnetd and tools such as cefgetfile can also specify the path where the configuration file is located at startup by using the "-d config_file_dir" option (See "1.1. Startup Option for Daemons and Tools" in Daemon document). This "-d config_file_dir" option takes precedence over the environment variable CEFORE_DIR. That is, daemons started with the "-d config_file_dir" option use the configuration file in the path specified by "-d config_file_dir".

## 1. cefnetd.conf
cefnetd.conf describes the cefnetd parameter settings. The parameters must be in the format, such as "Parameter=Default", on each line. If a parameter is not specified, the default value is used.

| Parameter | Description | Default |
| - | - | - |
| NODE_NAME     | Name of the node. <br> Specifies the name of your node in a string that can be used as a URI.| "" (null) |
| LOG_TAG_NAME | Name used as the router identifier in access log tags (maximum 20 bytes). It must be unique among the routers on a path: a router also records an access when the tag on the Data equals its own name, so duplicated names cause double counting. It must also be unique among all routers which report to the same receiver, because the receiver merges the reports of equal names and one of the counts is lost. If empty, `NODE_NAME` is used; when `NODE_NAME` is also unset, cefnetd uses its IP address as the node name. | "" (uses `NODE_NAME`) |
| ENABLE_ACCESS_LOG | Enables the access log tag collection. <br> 0: Disable <br> 1: Enable | 0 |
| ACCESS_LOG_BUFFER_SIZE | Number of entries of the access log aggregation state. Records of the same Face and the same Contents Name (without the chunk number) are aggregated into one entry, which holds the first/last event time and the number of Data returned (all chunks). When the state is full, the least recently accessed entry is overwritten. Only used when `ENABLE_ACCESS_LOG=1`. <br> Range: 1 <= n <= 1048576 | 4096 |
| ACCESS_LOG_NAME_MAX | Max length (bytes) of a Contents Name to record in the access log. A longer name is not recorded. Memory usage is about `(ACCESS_LOG_NAME_MAX + 64) * ACCESS_LOG_BUFFER_SIZE` bytes, plus up to `ACCESS_LOG_QUEUE_LEN` queued snapshots and the snapshot being sent. <br> Range: 1 <= n <= 1024. `ACCESS_LOG_BUFFER_SIZE * ACCESS_LOG_NAME_MAX` must be at most 67108864 (64 MiB); otherwise cefnetd fails to start. | 256 |
| ACCESS_LOG_WINDOW | Length (sec) of the aggregation window. Windows are fixed UTC intervals aligned to the Unix epoch, so the routers need synchronized clocks. The final report of a window is sent when it closes; an empty window is not sent. <br> Range: 10 <= n <= 86400 | 600 |
| ACCESS_LOG_SNAPSHOT_THRESHOLD | When the number of entries created since the last snapshot reaches this percentage of `ACCESS_LOG_BUFFER_SIZE`, a cumulative snapshot is created and queued for transfer (the window stays open). <br> Range: 1 <= n <= 100 | 80 |
| ACCESS_LOG_QUEUE_LEN | Number of snapshots which can wait for transfer. When the queue is full, the oldest unsent capacity snapshot (which may be the new one) is discarded. The final report of a window is discarded only when the queue holds nothing but final reports and another one arrives. <br> Range: 1 <= n <= 64 | 4 |
| ACCESS_LOG_DEST_DEPTH | Number of leading Name components used as the Producer namespace. A report is sent to `<namespace>/_system/access-log/report` (e.g. 1: `/ProducerA/video/videoA` is reported to `ccnx:/ProducerA/_system/access-log/report`). The Producer must accept that Name, and a FIB entry which covers it must exist on the router (the default route is enough). <br> Range: 1 <= n <= 32 | 1 |
| ACCESS_LOG_DEST | Manual destination rule, `ACCESS_LOG_DEST=<prefix>,<destination>`; the line can be repeated (up to 16). The rule with the longest matching prefix (on Name-component boundaries) wins over `ACCESS_LOG_DEST_DEPTH`. `<prefix>` is a `ccnx:/` URI without comma (`ccnx:/` matches every Name). `<destination>` is a report Name containing `/_system/access-log/report` (Reflexive Forwarding) or `tcp://address:port` (JSON parts, each prefixed with its length as a 4-byte network-byte-order integer; no response, no retry). The address is a numeric IPv4 address or `[IPv6 address]`; host names are not accepted. A malformed line is a start-up error. | none |
| ACCESS_LOG_TRIGGER_RETRY_MAX | Max number of resends of the Trigger Interest of one report (Reflexive Forwarding). The Trigger Interest is resent every 1 second until the Trigger Data arrives; after the last one, cefnetd waits 2 seconds (its lifetime) before giving up. <br> Range: 0 <= n <= 64 | 8 |
| ACCESS_LOG_SEND_JITTER | The final report of a window is sent after a random delay of 0 to n seconds. n is limited to `ACCESS_LOG_WINDOW`. <br> Range: 0 <= n <= 600 | 30 |
| CEF_LOG_LEVEL | Specifies the log output type for the cefnetd.<br>      Range: 0 <= n <= 3 <br> See "1.5. Logging and Debugging" for more information.| 0 |
| PORT_NUM | Port number cefnetd uses. <br> Range: 1024 < p < 65536 <br> If the startup option "-p port_num" is used, the port number specified by the "-p port_num" option takes precedence over this parameter. See "1.1. Startup Option for Daemons and Tools" for more information | 9695 |
| PIT_SIZE | Max number of PIT entries. <br> Range: 1 < n < 65536 | 2048 |
| PIT_SIZE_APP | Max number of the registered PIT (APP). <br> Range: 1 < n < 1025 | 64 |
| FIB_SIZE | Max number of FIB entries. <br> Range: 1 < n < 65536 | 1024 |
| FIB_SIZE_APP | Max number of the registered FIB (APP). <br> Range: 1 < n < 10240000 | 64 |
| CS_MODE | ContentStore mode Cefore uses. <br>  | 0: No cache used <br> 1: cefnetd's local cache <br> 2: csmgrd (with the number of the buffers defined in BUFFER_CAPACITY) |
| BUFFER_CAPACITY | Max Cob buffer size. <br> Range: 0 <= n < 65536 | 30000 |
| LOCAL_CACHE_CAPACITY | Max number of Cobs to use for the local cache in cefnetd. <br> Range: 1 < n <= 8000000 <br> Approximate memory usage: Cob size * 2 * num. of Cobs. | 65535 |
| LOCAL_CACHE_INTERVAL | Interval to check expired content in cefnetd's local cache (sec). <br> Range: 1 < n < 86400 (=24 hours) | 60 |
| CSMGR_NODE | csmgrd's IP address | localhost |
| CSMGR_PORT_NUM | TCP port number used by csmgrd to connect cefnetd. <br> Range: 1024 < p < 65536 | 9799 |
| LOCAL_SOCK_ID | UNIX domain socket ID. <br> Usually it is not necessary to change it. | 0 |
| CCNINFO_ACCESS_POLICY | CCNinfo access policy <br> 0: Allow all <br> 1: Request/Reply message forward only <br> 2: Deny all | 0 |
| CCNINFO_FULL_DISCOVERY | Permission of "Full discovery request" <br> 0: Deny <br> 1: Allow <br> 2: Allow if approved <br> | 0 |
| CCNINFO_VALID_ALG | Validation algorithm to attach to CCNinfo Reply messages if requested. <br> Specify either crc32c, rsa-sha256, or None. None means no validation attached to CCNinfo Reply messages. <br> If CCNINFO_VALID_ALG=rsa-sha256 is specified, both private and public keys are located in: <br> /usr/local/cefore/.ccninfo | crc32c |
| CCNINFO_SHA256_KEY_PRFX | Prefix name of secret/public keys. <br> Secret key name: specified prefix_name"-private-key" <br> Public key name: specified prefix_name"-public-key" | ccninfo_rt |
| CCNINFO_REPLY_TIMEOUT | PIT lifetime on "Full discovery request" (sec). <br> Range: 2 to 5 (sec.) | 4 |
| FORWARDING_INFO_STRATEGY | Forwarding strategy when sending Interest messages. <br> 0: Forward using one longest prefix match FIB entry <br> 1: Forward using all longest prefix match FIB entries | 0 |
| SYMBOLIC_INTEREST_MAX_LIFETIME | Symbolic Interest lifetime (sec). <br> Range: 1 <= x | 4 |
| REGULAR _INTEREST_MAX_LIFETIME | Regular Interest lifetime (sec). <br> Range: 1 <= x | 2 |
| CSMGR_ACCESS | Mode in which cefnetd accesses csmgrd <br> RW: read and write access <br> RO: read-only access | RW |
| BUFFER_CACHE_TIME | Interval cefnetd stores cache in its temporary buffer (msec). <br> Range: 0 <= x | 10000 |
| LOCAL_CACHE_DEFAULT_RCT | Cob's RCT (Recommended Cache Time) (sec). <br> This value is used if RCT is not specified in the Cob. <br> Range: 1 < n < 3600 (= 1 hour) | 600 |

## 2. cefnetd.fib
The cefnetd.fib is required only if you want to statically configure the FIB entry at cefnetd boot time. In the cefnetd.fib, describe each line in the format of "URI Protocol Destination_IP_address".
You can specify more than one IP address for each separating them by spaces or tabs. You can also specify the port number to use for each host by specifying "Destination_IP_address:Port_number". If no port number is specified, the connection is made with the port number specified in the boot option or cefnetd.conf.
When using IPv6, enclose the IP address in brackets ([]).
For link-local addresses, the IP address must be followed (in []) by the "%" (percent) followed by the interface name used by the local node, and the port number must be followed by the ":" outside of [].

> *ccnx:/news/today &nbsp;udp &nbsp;10.0.3.1 &nbsp;10.0.3.2:9876 &nbsp;10.0.3.3:8765*  
> *ccnx:/cinema/sf &nbsp;tcp &nbsp;10.0.2.1:9999 &nbsp;10.0.2.2:8888*  
> *ccnx:/weather/tokyo &nbsp;udp &nbsp;[fe80::fde:3f51:af6c:70cf%eth0]:12345*  
> *ccnx:/ &nbsp;udp &nbsp;10.0.1.1*

## 3. cefnetd.key
cefnetd.key specifies, for each URI, the public and private keys to use for the validation of the Interest and Content Objects in the form "URI Private_key Public_key". Both keys follow PEM format.
By default, only one line is provided to apply the pre-installed private and public keys to all URIs. These keys are prepared in the same path with the path of cefnetd.key. The matching between a URI and the URI described in the cefnetd.key is conducted by the longest prefix match same as FIB.

> *ccnx:/ &nbsp;/usr/local/cefore/default-private-key &nbsp;/usr/local/cefore/default-public-key*

The public and private keys distributed here are common to all cefore packages and do not make any sense in terms of Interest/Content Object validation. For this reason, it is recommended that you re-create the default private and public keys as needed and distribute the re-created or per-URI public keys to the communicating cefore nodes.
The following example shows how to specify the public and private keys to be used for each URI. The order of the URIs are not relevant with the processing. Internally, the content name and the prefix specified in cefnetd.key are matched with the longest forward match.

> *ccnx:/news/today &nbsp;xxx-private-key &nbsp;xxx-public-key*  
> *ccnx:/news/sports &nbsp;yyy-private-key &nbsp;yyy-public-key*  
> *ccnx:/news &nbsp;zzz-private-key &nbsp;zzz-public-key*  
> *ccnx:/ &nbsp;default-private-key &nbsp;default-public-key*


## 4. csmgrd.conf
csmgrd.conf describes the settings for the Content Store and csmgr. The parameters must be in the format "Parameter=Default" on each line. If a parameter is not specified, the default value is used.

| Parameter | Description | Default |
| --------- | ----------- | ------- |
|  CEF_LOG_LEVEL  | Specifies the log output level for the cefnetd.<br> Range: 0 <= n <= 3 <br> See "1.5. Logging and Debugging" in Daemon document for more information. | 0 |
|  PORT_NUM  | Port number used by csmgrd. <br> Range: 1024 < p < 65536 | 9799 |
|  CACHE_TYPE  | Plugin name used by csmgrd. <br> Currently, the following cache plugins are supported. <br> filesystem: cache located on UNIX filesystem <br> memory: cache located on memory (RAM) | filesystem |
|  CACHE_INTERVAL  | Csmgrd Expired Content Check Interval (ms) <br> Range: 1,000 < n < 86,400,000 (= 24 hours) | 10,000 |
|  CACHE_DEFAULT_RCT  | (In case of RCT unspecified) Cob's RCT (ms) <br> Range: 1,000 < n < 3,600,000 (= one hour)  | 600,000 |
|  ALLOW_NODE  | IP address of the host that is allowed to connect. <br> By default, only the localhost can connect; if you want to allow remote connections to the csmgrd, you must write the csmgrd's IP address. <br><br> Write "ALL" to allow all connections. <br> E.g., ALLOW_NODE=ALL <br><br> You can specify more than one by separating them with commas. <br> E.g., ALLOW_NODE=10.2.3.4,20.3.4.5 <br><br> You can specify multiple lines. <br> E.g.,<br> ALLOW_NODE=10.2.3.4 <br> ALLOW_NODE=20.3.4.5 <br><br> It can also be specified using a subnet, otherwise it will be an exact match comparison. <br> E.g., <br> ALLOW_NODE=10.2.3.0/24 <br> ALLOW_NODE=10.2.0.0/16 <br> | localhost |
|  CACHE_ALGORITHM  | Cache replacement algorithm library, e.g., libcsmgrd_lru <br> Specify the cache replacement algorithm library without a file extension (e.g., ".so"). If None is specified, the cache replacement algorithm library will not be used. | libcsmgrd_lru |
|  CACHE_PATH  | Directory used for filesystem cache. Only required to specify this value when filesystem cache is used. <br> Under this directory, csmgr_fsc_NNN sub-directory is created, and Cob is located in it. | $CEFORE_DIR/cefore |
|  CACHE_CAPACITY  | Max num. of the cached Cobs. <br> (819200 for lfu, and 2147483647 for other cache algorithms such as lru and fifo) <br> Range: 1 <= n <= 68,719,476,735 (=0xFFFFFFFFF) <br> Note specify either decimal value or hexadecimal value started with "0x". | 819200 |
|  CEF_DEBIG_LEVEL  | Specifies the debug output level for the cefnetd. <br> Range: 0 <= n <= 3 <br> See "1.5. Logging and Debugging" for more information. | 0 |
|  LOCAL_SOCK_ID  | UNIX domain socket ID. <br> Usually, it is not necessary to change it. | 0 |

## 5. plugin.conf
plugin.conf is required only when plug-in libraries are used. It must be placed in the plugin directory within the; default path of the configuration file. The parameters must be written in the format "Parameter=Default" on each line. If a parameter is not specified, the default value will be used.

| Tag       | Parameter | Description | Default |
| --------- | --------- | ----------- | ------- |
| COMMON    | log       | Logging of plugin. yes=enabled, no=disabled|no|
| TRANSPORT | samptp    | Sample transport plugin. yes=enabled, no=disabled|no|

## 6. log_tag.yaml
log_tag.yaml selects, by Contents Name, the content whose accesses are collected. It is placed in the configuration directory and is used on the Producer side only; routers need no entry. cefnetd reads it at start-up, so restart cefnetd after changing it. Without the file there are no entries.

```yaml
LCL:
  - name: "ccnx:/example/content"
    collect: false
  - name: "ccnx:/example/video/*"
    collect: true
```

| Key | Description |
| --- | ----------- |
| name | Contents Name in URI form. It must start with `ccnx:/`. A name matches exactly (case-sensitive, chunk number ignored). A name ending with `/*` matches every name under that prefix, at any depth. |
| collect | `true` (or `1`): a Log Tag is attached to the Data when this node acts as the Producer for the name. Any other value, or no `collect` line: any Log Tag is removed from the Data. |

- When several entries match, an exact name wins over a wildcard, and the longest prefix wins among wildcards. Between entries of the same name, `true` wins.
- A node with no matching entry for a name handles it as a router.
- The report Name of the access log (`/_system/access-log/report`) and Reflexive Forwarding session Data are never tagged, whatever the file says.
- The file is read line by line, not by a full YAML parser. Only the `name` and `collect` lines are used; do not put a comment after a value on the same line.
- Up to 128 entries are used. A further entry, a name without `ccnx:/`, or a name longer than 2047 bytes is ignored with a warning.
