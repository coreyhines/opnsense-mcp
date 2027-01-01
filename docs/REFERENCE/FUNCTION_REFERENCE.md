# OPNsense MCP Server - Function Reference

This document provides a comprehensive reference for all supported functions in the OPNsense MCP Server, what they do, and how to use them effectively.

## Network Discovery & Identification

### `arp` - ARP/NDP Table Information
**Purpose**: Shows the Address Resolution Protocol (ARP) table for IPv4 and Neighbor Discovery Protocol (NDP) table for IPv6, mapping IP addresses to MAC addresses.

**Use Case**: Find which device is using a specific IP address, or what IP a device with a known MAC address has.

**Parameters**:
- `mac` (optional): Filter by MAC address
- `ip` (optional): Filter by IP address
- `search` (optional): Search by IP/MAC/hostname

**Quick Example**:
```bash
# Find all devices on network
arp

# Find specific device by MAC
arp mac="aa:bb:cc:dd:ee:ff"

# Search for a specific host
arp search="dualStackPeer"
```

**What it returns**: List of devices with IP addresses, MAC addresses, and interface information.

---

### `dhcp` - DHCP Lease Information
**Purpose**: Shows Dynamic Host Configuration Protocol (DHCP) leases - which IP addresses have been assigned to which devices and when they expire.

**Use Case**: Find hostname/device information, track lease expiration, identify unauthorized devices.

**Parameters**:
- `search` (optional): Search by hostname/IP/MAC

**Quick Example**:
```bash
# Show all DHCP leases
dhcp

# Find lease for specific device
dhcp search="flathead"
```

**What it returns**: Active and expired DHCP leases with hostnames, IP addresses, MAC addresses, and expiration times.

---

### `dhcp_lease_delete` - DHCP Lease Deletion
**Purpose**: Deletes DHCP leases from OPNsense by hostname, IP address, or MAC address.

**Use Case**: Remove stale leases, force devices to request new IP addresses, manage network access.

**Parameters**:
- `hostname` (optional): Hostname to search for and delete
- `ip` (optional): IP address to delete directly
- `mac` (optional): MAC address to search for and delete

**Note**: You must provide exactly one of these parameters.

**Quick Example**:
```bash
# Delete lease by IP address
dhcp_lease_delete ip="192.168.1.100"

# Delete lease by hostname
dhcp_lease_delete hostname="my-device"

# Delete lease by MAC address
dhcp_lease_delete mac="aa:bb:cc:dd:ee:ff"
```

**What it returns**: Deletion results with status, list of deleted leases, and any errors encountered.

---

### `lldp` - Link Layer Discovery Protocol
**Purpose**: Shows LLDP neighbor information - what network devices are directly connected to each interface.

**Use Case**: Network topology discovery, identifying connected switches, routers, and managed devices.

**Parameters**: None

**Quick Example**:
```bash
# Show all LLDP neighbors
lldp
```

**What it returns**: Connected network devices with their capabilities, management IP addresses, and port information.

---

## System Monitoring

### `system` - System Status and Diagnostics
**Purpose**: Shows OPNsense firewall system status including CPU, memory, disk usage, and uptime.

**Use Case**: Monitor firewall health, check resource utilization, diagnose performance issues.

**Parameters**:
- `action` (optional): "status" (default) or "diagnose_mcp" for MCP server diagnostics

**Quick Example**:
```bash
# Get system status
system

# Diagnose MCP server issues
system action="diagnose_mcp"
```

**What it returns**: CPU usage, memory usage, disk space, uptime, and system health metrics.

---

## Firewall Management

### `fw_rules` - Firewall Rules Inspection
**Purpose**: Shows current firewall rule configuration for analysis and context.

**Use Case**: Understanding current security posture, troubleshooting connectivity issues, auditing rules.

**Parameters**:
- `interface` (optional): Filter by interface: an identifier, description, device or interface group, else part of an identifier. An unknown name is an error
- `action` (optional): Filter by action (pass, block, reject)
- `enabled` (optional): Filter by enabled status (true/false)
- `protocol` (optional): Filter by protocol (tcp, udp, icmp, etc.)

**Quick Example**:
```bash
# Show all firewall rules
fw_rules

# Show only blocking rules
fw_rules action="block"

# Show rules for WAN interface
fw_rules interface="wan"
```

**What it returns**: List of firewall rules with their conditions, actions, and descriptions.

---

### `mkfw_rule` - Create Firewall Rules
**Purpose**: Creates new firewall rules to control network traffic.

**Use Case**: Block/allow specific traffic, implement security policies, control access.

**Parameters**:
- `description` (required): Description of the rule
- `interface` (optional): Interface name (default: "lan")
- `action` (optional): pass, block, or reject (default: "pass")
- `protocol` (optional): any, tcp, udp, icmp, etc. (default: "any")
- `source_net` (optional): Source network/IP (default: "any")
- `source_port` (optional): Source port (default: "any")
- `destination_net` (optional): Destination network/IP (default: "any")
- `destination_port` (optional): Destination port (default: "any")
- `direction` (optional): in or out (default: "in")
- `ipprotocol` (optional): inet or inet6 (default: "inet")
- `enabled` (optional): true or false (default: true)
- `apply` (optional): Apply changes immediately (default: true)

**Quick Example**:
```bash
# Block a specific host from accessing web services
mkfw_rule description="Block host from web" action="block" source_net="192.168.1.100" destination_port="80,443"

# Allow SSH from management network
mkfw_rule description="Allow SSH from mgmt" source_net="172.20.1.0/24" destination_port="22"
```

**What it returns**: Success/failure status and rule UUID if created.

---

### `rmfw_rule` - Delete Firewall Rules
**Purpose**: Removes existing firewall rules.

**Use Case**: Clean up obsolete rules, remove temporary blocks, modify security policies.

**Parameters**:
- `rule_uuid` (required): UUID of the rule to delete
- `apply` (optional): Apply changes immediately (default: true)

**Quick Example**:
```bash
# Delete a specific rule
rmfw_rule rule_uuid="12345678-1234-1234-1234-123456789abc"
```

**What it returns**: Success/failure status of the deletion.

---

### `get_logs` - Firewall Log Analysis
**Purpose**: Retrieves and filters firewall logs to analyze network traffic and security events.

**Use Case**: Security monitoring, troubleshooting connectivity issues, traffic analysis.

**Parameters**:
- `limit` (optional): Number of log entries to return
- `action` (optional): Filter by action (pass, block, reject)
- `src_ip` (optional): Filter by source IP address
- `dst_ip` (optional): Filter by destination IP address
- `protocol` (optional): Filter by protocol (tcp, udp, icmp)
- `src_port` (optional): Filter by source port
- `dst_port` (optional): Filter by destination port
- `interface` (optional): Exact device name, identifier or description, in that order. An unknown or shared name is an error
- `include_rules` (optional): Correlate top log rules to configured rules (default: false)
- `summary_only` (optional): Return analysis without full log rows (default: false)

**Quick Example**:
```bash
# Show recent blocked traffic
get_logs action="block" limit=50

# Show traffic from specific host
get_logs src_ip="192.168.1.100"

# Show SSH connection attempts
get_logs dst_port="22" protocol="tcp"
```

**What it returns**: Firewall log entries with timestamps, source/destination, actions, and protocols. A filtered read searches only the newest rows (10 times `limit`, from 200 to 2000): `rows_searched` gives the number, and `search_complete` is false when older rows may match too.

---

### `pf_states` - Active PF State Table
**Purpose**: Lists active PF connection-tracking states with endpoint, protocol, interface, state, byte, and packet data.

**Use Case**: Determine whether a flow is currently established, identify top talkers, and inspect live state-table pressure before changing rules.

**Parameters**:
- `src_ip` (optional): Filter by exact source IP
- `dst_ip` (optional): Filter by exact destination IP
- `ip` (optional): Match either endpoint
- `protocol` (optional): Filter by protocol (tcp, udp, icmp, etc.)
- `src_port` (optional): Filter by source port
- `dst_port` (optional): Filter by destination port
- `interface` (optional): Filter by interface
- `state` (optional): Filter by state substring
- `limit` (optional): Maximum rows to fetch (default: 100, capped at 5000)
- `summary` (optional): Include aggregate summary (default: true)

**Quick Example**:
```bash
# Show active states for one host
pf_states ip="172.20.8.10" limit=50

# Show current TCP/443 states
pf_states protocol="tcp" dst_port=443 summary=true
```

**What it returns**: Normalized state rows plus protocol/interface/source/destination/port summaries and table pressure metadata.

---

### `pf_statistics` - PF Statistics and State Table Pressure
**Purpose**: Shows PF statistics when available and always reports state-table pressure from OPNsense metadata.

**Use Case**: Check state-table capacity and PF health without SSH or packet capture.

**Parameters**:
- `include_raw` (optional): Include raw API payload for parser debugging (default: false)

**Quick Example**:
```bash
# Show PF state table pressure
pf_statistics
```

**What it returns**: State-table current/limit/usage health, PF counters when the API provides them, and warnings when detailed stats are unavailable.

---

### `packet_capture` - Live Traffic Capture
**Purpose**: Captures live network packets for detailed traffic analysis and troubleshooting.

**Use Case**: Deep network troubleshooting, security analysis, protocol debugging, traffic inspection.

**Parameters**:
- `action` (optional): start, stop, fetch, or diagnose (default: "start")
- `interface` (optional): Interface to capture on (default: "wan"): an exact device name, an identifier or a description, in that order. An unknown or shared name is an error
- `filter` (optional): BPF filter expression for packet filtering, on one line; it must not start with `-`
- `duration` (optional): Duration in seconds (default: 30)
- `count` (optional): Packet count limit
- `stream` (optional): Stream packet data to chat (default: true)
- `preview_bytes` (optional): Number of bytes to preview (default: 1000)
- `raw` (optional): Return raw PCAP file (default: false)
- `local_path` (optional): Local path to save PCAP file

**Quick Example**:
```bash
# Capture 60 seconds of WAN traffic
packet_capture interface="wan" duration=60

# Capture HTTP traffic only
packet_capture interface="lan" filter="port 80 or port 443" duration=30

# Capture specific host traffic
packet_capture filter="host 192.168.1.100" count=100
```

**What it returns**: The captured packets as text, or as pcap bytes in hex with `mode="raw"`. `truncated` is true when the output was cut at `preview_bytes`. A tcpdump that fails gives `status: error` with its `exit_status`, and with the packets from before the failure.

`start` waits for its capture and returns the packets itself. It does not write `/tmp/mcp_capture.pcap` on the firewall, the file that `fetch` downloads and `stop` looks for. `fetch` gives the age of the file it found in `remote_modified`.

---

## Network Configuration

### `interface_list` - Available Interfaces
**Purpose**: Lists all available network interfaces that can be used with other tools.

**Use Case**: Discovering interface names for firewall rules, packet captures, and monitoring.

**Parameters**: None

**Quick Example**:
```bash
# Show all interfaces
interface_list
```

**What it returns**: List of available interfaces with their names and descriptions.

---

### `interface_health` - Interface Health Summary
**Purpose**: Summarizes interface status, counters, VLAN/bridge relationships, SFP metadata, and suspicious findings.

**Use Case**: Quickly find down, erroring, anomalous, or relationship-problem interfaces without reading the full `interface_list` payload.

**Parameters**:
- `interface` (optional): Match device name, identifier, or description
- `include_down` (optional): Include down/unassigned interfaces (default: true)
- `include_raw` (optional): Include raw interface rows for debugging (default: false)
- `warnings_only` (optional): Return only warning/critical rows (default: false)
- `sort_by` (optional): `severity`, `name`, `traffic`, or `errors` (default: severity)
- `max_results` (optional): Maximum returned rows (default: 50, capped at 200)

**Quick Example**:
```bash
# Show only interfaces with warnings or critical findings
interface_health warnings_only=true

# Inspect WAN health and include source data for debugging
interface_health interface="WAN" include_raw=true
```

**What it returns**: Compact interface health rows with findings, key counters, relationships, summary counts, and truncation metadata.

---

## Complex Query Examples

The MCP server is designed to handle complex queries that combine multiple functions. Here are examples of how the AI agent interprets and resolves multi-step questions:

### "What is flathead doing on the network?"

**Agent Resolution Process**:
1. **Identify and verify the device IP**: `dhcp search="flathead"` (plus DNS forward/PTR verification when available), then `arp search="<resolved_ip>"` for interface/MAC confirmation
2. **Get network details**: Extract IP address, MAC address, interface location
3. **Analyze current activity**: `get_logs src_ip="<flathead_ip>"` and `get_logs dst_ip="<flathead_ip>"`
4. **Live traffic analysis**: `packet_capture interface="<appropriate_interface>" filter="host <flathead_ip>"`
5. **Correlation**: Combine DHCP lease info, ARP entries, firewall logs, and live packet data

**Expected Result**: Complete picture of flathead including:
- Current IP address and lease status
- MAC address and physical interface location
- Recent network connections and blocked attempts
- Live traffic patterns and protocols in use
- Security events and policy violations

### "Is there suspicious traffic on the network?"

**Agent Resolution Process**:
1. **System health check**: `system` to check firewall status
2. **Review security logs**: `get_logs action="block"` to see what's being blocked
3. **Analyze traffic patterns**: `packet_capture` on WAN and key internal interfaces
4. **Check for unauthorized devices**: `dhcp` and `arp` to identify unknown devices
5. **Protocol analysis**: Look for unusual protocols, port scans, or data exfiltration patterns

**Expected Result**: Security assessment including:
- List of blocked connection attempts
- Unknown or unauthorized devices
- Unusual traffic patterns or protocols
- Potential security threats and recommendations

### "Why can't device X reach service Y?"

**Agent Resolution Process**:
1. **Device identification**: `dhcp search="X"` and `arp search="X"`
2. **Network path analysis**: Determine source interface and network
3. **Firewall rule analysis**: `fw_rules` filtered by source/destination
4. **Traffic inspection**: `packet_capture` with appropriate filters
5. **Log correlation**: `get_logs` for related source/destination traffic

**Expected Result**: Troubleshooting report including:
- Device network location and status
- Applicable firewall rules and their effects
- Live traffic analysis showing blocked/allowed packets
- Specific recommendations for resolution

---

## Best Practices

### Efficient Querying
- Use specific filters to reduce data volume
- Combine related queries (e.g., DHCP + ARP for device identification)
- Use packet capture judiciously - it can generate large amounts of data

### Security Considerations
- Review firewall logs regularly for security events
- Use packet capture to verify security policy effectiveness
- Monitor for unauthorized devices via DHCP/ARP analysis

### Troubleshooting Workflow
1. Start with device identification (DHCP/ARP)
2. Check system status and interface health
3. Review relevant firewall rules
4. Analyze historical logs
5. Use packet capture for real-time analysis
6. Correlate findings across all data sources

### Performance Tips
- Use time-limited packet captures (30-300 seconds)
- Apply BPF filters to focus on relevant traffic
- Limit log queries with appropriate filters
- Monitor system resources during intensive operations

---

## Integration with AI Agents

The OPNsense MCP Server is designed to work seamlessly with AI agents that can:

- **Interpret natural language queries** and translate them into appropriate function calls
- **Correlate data across multiple functions** to provide comprehensive answers
- **Suggest follow-up actions** based on discovered information
- **Provide security recommendations** based on traffic and log analysis
- **Automate routine monitoring tasks** using scheduled queries

The agent automatically handles the complexity of multi-step queries, allowing users to ask high-level questions and receive detailed, actionable responses.

---

## Traffic shaper & FQ-CoDel

The full specification lives with the project's working notes, which are kept
outside this repository because they describe a specific deployment.

### Read tools

| Tool | Purpose |
|------|---------|
| `list_shaper_pipes` / `get_shaper_pipe` | Pipe inventory and detail (`row_count`, `fetch_all` for search pagination) |
| `list_shaper_queues` / `get_shaper_queue` | Queue inventory and detail (`row_count`, `fetch_all`) |
| `list_shaper_rules` / `get_shaper_rule` | Rule inventory and detail (`row_count`, `fetch_all`) |
| `get_shaper_settings` | Global shaper settings summary |
| `shaper_statistics` | Runtime stats with baseline compare; hints for unused rules, droptail load, many flows, ECN, bandwidth mismatch; which pipes run CAKE |
| `audit_shaper_config` | Best-practice audit (schedulers, IPv6, bandwidth, CAKE entries that do nothing) |
| `explain_shaper_config` | Plain-language config explanation |

OPNsense does not report which scheduler a pipe runs. The `scheduler` block of
its statistics belongs to the pipe's template flowset and says FIFO on an
FQ-CoDel pipe too, so it is returned as `template_scheduler`. Each pipe also
gets `running_scheduler`: `CAKE` when the os-cake plugin says so, otherwise null
for unknown.

`rule_stats` adds up the ipfw counters per rule uuid since the last apply, which
resets them. It is null when the answer had items but no readable rule list, and a
`STATISTICS_SHAPE` finding then says so. It is empty when no pipe or no rule is
running, with a `NO_PIPES_RUNNING` or `NO_RULES_RUNNING` finding.

An apply restarts the counters of all rules together. When one of them went back,
or a rule came or went, every rule in `baseline_delta` has `counters_reset` and no
numbers. A restart after which every counter has passed its baseline again cannot
be seen, so take a new baseline after an apply.

`not_checked` names what OPNsense does not send: drops, ECN of FQ-CoDel and FQ-PIE
pipes, and the flows of queues on a pipe with FQ-CoDel, FQ-PIE, FIFO or CAKE. It
also names checks that need a pipe's scheduler when that is unknown, as when CAKE
could not be read.

`cake_check` in the audit and the statistics is `read`, `not_installed` or
`unreadable`. In the last case the audit has a `CAKE_UNCHECKED` warning. A pipe
with an enabled CAKE entry is not held to FQ-CoDel; its own scheduler is only
the fallback.

### Write tools

Each mutation captures a **snapshot_id** for rollback via `restore_shaper_snapshot`.
Destructive deletes require a **confirm** token from the first call.

Snapshots are files in `shaper-snapshots` under `OPNSENSE_BACKUP_DIR`, readable
by the server's user only; the newest 100 are kept. `snapshot_persisted` is
false when the file could not be written, and a hint says why. Such a snapshot
works until the server restarts. Confirm tokens never survive a restart.

With the os-cake plugin, every reload of the shaper loads or unloads the
dummynet-st kernel module when the stored settings call for it. That module is a
beta fork that can crash the firewall, and a change of module removes and
rebuilds every pipe. So any write that ends in such a reload, `apply_shaper`
included, first returns `confirmation_required` with `dummynet_module_change`
(`load`, `reload`, `unload`, or `unknown` when it cannot be told) and
`dummynet_module_effect`. Nothing is stored until the same call is repeated with
`confirm`. With `apply=false` the write is stored without a token, and the later
apply asks. `unknown` also covers an API user without the CAKE privilege on a
firewall that has the plugin: every applied write then asks.

`applied` on a pipe, queue or rule write means that OPNsense accepted the reload.
Their values are not compared with the running shaper, and `not_checked` names
them. After a delete, a pipe that stayed in the kernel makes `applied` false; so
does `apply_shaper` when it finds one. `flushreload_shaper` is `applied` only when
every enabled pipe is found in the running shaper.

With the os-cake plugin, every applied write also compares CAKE with its stored
settings, whatever the write was about. If a pipe with an enabled entry does not
run CAKE, `applied` is false and `cake_verification` says why. A disabled pipe
is not expected to run it. The module and the sub-tick details are only compared
when the write concerns them; otherwise `not_checked` has `subtick`.

A snapshot records which firewall it is of, by a salted hash of each network
card's hardware address. The salt is in the same file, so someone who has the file
can find the addresses by trying them all. A restore onto a firewall that has none
of those cards is refused with `error_code: other_firewall`, before anything is
written and before a confirm token is given out. The host name and address play no
part, and one card in common is enough. A cloned virtual machine that kept its
addresses therefore passes as the same firewall. After all cards were replaced, or
on a new machine with the old configuration, the snapshots that record the old
cards are refused.

`snapshot_origin` in the answer of a restore is `this_firewall`, `other_firewall` or
`unknown`. It is `unknown` for a snapshot that records no cards, such as every one
from before this check, and when the cards cannot be read, for example without the
`Status: Interfaces` privilege. With `unknown` the restore goes on, and a hint says
why it is not known. A write whose snapshot could not record the cards says so in a
hint.

A restore puts a deleted pipe, queue or rule back under its old uuid. It also gets
its old number, unless another object got that number since; then it gets a free
one. Restoring the same snapshot again changes nothing more.

`not_in_snapshot` in the answer of a restore lists the pipes, queues and rules that
exist beside the snapshot. If one of those rules matches the traffic of a restored
rule first, `rules_ahead` names both and `applied` is false. That happens with a
snapshot that version 1.4.0 already restored, because it recreated deleted objects
under new uuids. Nothing is deleted without `remove_orphans=true` and a token.

| Tool | Purpose |
|------|---------|
| `add_shaper_pipe` / `set_shaper_pipe` / `toggle_shaper_pipe` / `delete_shaper_pipe` | Pipe CRUD |
| `add_shaper_queue` / `set_shaper_queue` / `toggle_shaper_queue` / `delete_shaper_queue` | Queue CRUD |
| `add_shaper_rule` / `set_shaper_rule` / `toggle_shaper_rule` / `delete_shaper_rule` | Rule CRUD |
| `apply_shaper` | Explicit `service/reconfigure` |
| `flushreload_shaper` | Flush all ipfw rules and reload the shaper as last applied; interrupts shaping briefly, needs a **confirm** token |
| `restore_shaper_snapshot` | Roll back to a captured snapshot, CAKE entries included; optional `remove_orphans=true` deletes objects not in the snapshot |
| `apply_shaper_preset` | `bufferbloat_wan` — FQ-CoDel pipes at **85% rounded** ISP rates (`rate_policy: 85pct_round`) |

#### Fields

Create and update take these fields, and reads report them under the same names.
Values outside the model's ranges and option lists are refused before any
request, and the refusal names what is valid.

| Resource | Required by OPNsense | Optional |
|----------|----------------------|----------|
| Pipe | description, enabled, bandwidth, bandwidth_metric, mask, codel_enable, codel_ecn_enable, pie_enable | queue_size, buckets, scheduler, codel_target_ms, codel_interval_ms, fqcodel_quantum, fqcodel_limit, fqcodel_flows, delay_ms |
| Queue | description, enabled, pipe_uuid, weight, mask, codel_enable, codel_ecn_enable, pie_enable | buckets, codel_target_ms, codel_interval_ms |
| Rule | enabled, sequence, interface, proto, source, source_not, source_port, destination, destination_not, destination_port, target_uuid | description, interface2, iplen, dscp, direction |

An update leaves every field it does not name unchanged. To reset optional
fields to their default, name them in `clear`, for example
`clear=["queue_size", "delay_ms"]`. Required fields cannot be cleared; set them
to a value such as mask none or source any. CoDel and PIE cannot both be on,
counting what is already stored.

OPNsense judges addresses, service names and interface names when it saves.

#### Fields that cannot be written

| Model field | Resource | Reason |
|-------------|----------|--------|
| number | pipe, queue | Assigned by OPNsense when the record is created; a restore puts it back |
| origin | pipe, queue, rule | Set by OPNsense to mark which component owns the record |

### CAKE scheduler

These actions of the `shaper` tool need the third-party
[os-cake](https://github.com/pletch/opnsense-cake) plugin, and an API user with
the `Firewall: Shaper: CAKE` privilege. Without either, they return an error
that says which one is missing. The other shaper actions work without the plugin.

| Action | Purpose |
|--------|---------|
| `cake_status` | Kernel module loaded and usable or why not, pipes running CAKE, warnings, whether statistics are available |
| `list_cake` / `get_cake` | Stored CAKE entries, one per shaper pipe |
| `create_cake` | Put a pipe on CAKE. Refuses a pipe that is missing, masked, already has an entry, or is the direct target of an enabled rule |
| `update_cake` | Change only the fields passed, including `enabled`. Can also empty optional fields |
| `delete_cake` | Return the pipe to its own scheduler; needs a `confirm` token |
| `cake_settings` / `update_cake_settings` | Sub-tick release, its interval and scope, and skipping ipfw on output. Sub-tick release replaces the whole dummynet module with a beta fork |
| `cake_retry` | Clear the crash markers that keep dummynet-st out, and reload the shaper; needs a `confirm` token |

The plugin's reload answers ok even when CAKE cannot run and each pipe keeps its
own scheduler. `applied` is therefore true only when the plugin's status shows
the pipe of every enabled entry on CAKE with the stored settings, and a disabled
or deleted entry's pipe off it. The written values are also read back.
`verification` is `confirmed`, `mismatch` (see `problems`), `unverified` when the
status could not be read, or `partial`. In the last case `not_checked` names
written fields the kernel has nothing to compare with, such as the values of a
disabled entry, or `release_us` while dummynet-st is not loaded. They are stored,
but `applied` is false.

Every CAKE write except `cake_retry` returns a `snapshot_id`, and updates and
deletes also return the old values as `previous`. In the answer of a restore,
`cake` says what was done:

- Changed entries are updated and deleted ones recreated under their old uuid.
  Entries created since are listed in
  `not_in_snapshot`, and deleted only with `remove_orphans=true`.
- `subtick` and `subtick_scope` are never restored, because they decide which
  dummynet kernel module is loaded and a change of module flushes every pipe.
  Where they differ, `not_restored` shows both values and the status is
  `warning`. Change them with `update_cake_settings`.
- With sub-tick on, putting back or removing an entry or pipe can also load or
  unload that module. The restore then asks for a `confirm` token first, also
  with `apply=false`.
- If CAKE could not be read when the snapshot was taken, or cannot be read now,
  CAKE is left alone and `reason` says why.
- `applied` follows the plugin's status, as for the CAKE writes;
  `cake_verification` has the details.

Typical agent flows:

- **Audit**: `audit_shaper_config` → report missing pipes and IPv6 rules, bandwidth vs WAN, idle CAKE entries
- **Tune**: `set_shaper_pipe` / `set_shaper_rule` → auto-reconfigure → `shaper_statistics`
- **Explain**: `explain_shaper_config` after changes for non-technical users
- **Preset**: `apply_shaper_preset` (`bufferbloat_wan`) with dual-stack WAN rules
- **Rollback**: any write returns `snapshot_id` → `restore_shaper_snapshot` if needed
- **Orphan cleanup**: `restore_shaper_snapshot(..., remove_orphans=true)` removes pipes/queues/rules/CAKE entries created after the snapshot (opt-in; default false)

Correlates with existing `interface_list`, `gateway_status`, `get_logs`, and
`packet_capture` for before/after bufferbloat troubleshooting.
