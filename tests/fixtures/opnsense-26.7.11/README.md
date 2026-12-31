# OPNsense 26.7.11 fixtures

Derived from the published source, not captured from a firewall.

| File | Source | Used by |
|---|---|---|
| `traffic_shaper_model.xml` | core, `TrafficShaper.xml` | `tests/shaper_model.py` |
| `shaper_statistics.json` | `GET trafficshaper/service/statistics` | `tests/test_shaper_interpret.py` |

`shaper_statistics.json` was made in three steps, all at tag 26.7.11:

1. `dnctl pipe show`, `dnctl queue show` and `ipfw -aT list` output was written
   with the format strings of `sbin/ipfw/dummynet.c` (opnsense/src) and the rule
   layout of the `ipfw.conf` template (opnsense/core).
2. The real parser, `scripts/shaper/lib/__init__.py`, read that text.
3. `ServiceController::statisticsAction` was followed line by line in Python to
   build the answer. The PHP itself was not run.

`../shaper/statistics.json` and the statistics in
`examples/mock_data/traffic_shaper.json` were made the same way. Names, uuids and
counts are invented; addresses are from the documentation range.

What the source shows and the JSON does not explain:

- A rule is listed in the queue it feeds. A rule that feeds a pipe is listed in
  that pipe's `template` queue, whose traffic runs through a FIFO (pipe number
  + 65536) and not through the pipe's own scheduler.
- `flows` is a list. The kernel fills it for queues under WF2Q+, RR and QFQ only.
  For template queues, the parser reads the flows of the first pipe that has any.
- `drop_pkt` and `drop_bytes` hold dnctl's queue length columns. Its drop column
  is not read at all.
- The parameters of FQ-CoDel and FQ-PIE are not in the answer. Those of CoDel on a pipe or
  queue are, in `queue_params`.
