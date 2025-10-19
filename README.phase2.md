# QoSD Phase 2 (Beta) Completion Notes

This document summarizes the Phase 2 deliverables for `qosd-core-with-luci` on the
`feature/real-time-classifier` branch.

## UBUS API

The QoSD daemon now exposes three fully documented methods under the `qosd`
object:

- `classify` — Accepts flow hints (`src`, `dst`, `proto`, `bytes_total`,
  `latency_ms`, optional TLS metadata) and returns persona, priority,
  `policy_action`, DSCP, and confidence. Responses are also emitted as structured
  JSON telemetry for Fluent-Bit.
- `apply` — Allows operators or LuCI to pin a persona and policy for a LAN host.
  Supports optional confidence override and `alpha` tuning for EMA smoothing. All
  overrides persist in-memory and respect the new ACL policy.
- `live` — Streams a persona snapshot for the busiest LAN hosts. Each entry now
  includes RX/TX bytes in addition to existing bitrate, persona, policy, and
  metadata so the LuCI dashboard can show cumulative usage.

You can verify the interface with:

```sh
ubus -v list qosd
ubus call qosd live '{"limit":10}'
```

## UCI Schema

The main section in `/etc/config/qosd` now accepts:

| Option                | Description                                           | Default             |
|-----------------------|-------------------------------------------------------|---------------------|
| `enabled`             | Toggle the daemon                                     | `1`                 |
| `iface`               | Bridge or device to observe                           | `br-lan`            |
| `sample_interval_ms`  | Minimum poll interval for live snapshots (ms)         | `500`               |
| `min_confidence`      | Global floor applied during classification            | `70`                |
| `alpha`               | EMA smoothing factor for persona confidence           | `0.7`               |
| `syslog_remote`       | Enable Fluent-Bit/UDP JSON telemetry                  | `1`                 |
| `syslog_host`         | Collector IP                                          | `192.168.10.254`    |
| `syslog_port`         | Collector UDP port                                    | `5514`              |

Persona override blocks keep their existing schema; the new options only affect
the runtime classifier and telemetry pipeline.

## LuCI Real-time Dashboard

The LuCI JavaScript view has been rewritten (`view/qosd/realtime.js`) to use
`rpc.declare()` with a 1 s polling loop. `updateTable()` refreshes persona,
priority, DSCP, confidence, byte counters, and throughput for each LAN host.
The legacy `live.js` shims into the new module so existing menu entries keep
working.

## DPI Signatures

Static signatures have been externalised to `/etc/qosd/signatures.json`. The
daemon attempts to load JSON rules (field = `sni`/`dns`/`service`/`app`/`ja3`) at
startup and falls back to the compiled defaults if the file is missing or
invalid. Package installation ships an editable template with Zoom, Netflix, and
PlayStation entries.

## Fluent-Bit / Telemetry

When `syslog_remote=1` and a valid collector IP is provided, QoSD now sends each
classification and live snapshot as a UDP JSON message:

```json
{"timestamp":"2025-10-19T20:01:12Z","src_ip":"192.168.10.21",
 "persona":"gaming","policy":"boost","priority":"high",
 "dscp":"CS6","confidence":93,"bytes":3145728,"latency_ms":42}
```

Live records include `rx_bps`, `tx_bps`, and byte counters instead of the
latency field. Fluent-Bit can ingest the feed with a minimal configuration:

```ini
[INPUT]
    Name        udp
    Listen      0.0.0.0
    Port        5514
    Parser      json

[PARSER]
    Name        json
    Format      json

[FILTER]
    Name        modify
    Match       *
    Rename      policy_action  policy
```

## Phase 3 Stub

`policy_engine.c` has been added as a placeholder with TODOs for latency/jitter
aware actions. It is compiled into the daemon but not invoked yet.

## Build & Verification

Use the standard OpenWrt SDK targets:

```sh
make package/qosd/clean
make package/qosd/compile V=s
scp bin/packages/aarch64_generic/base/qosd_0.5-r1_aarch64_generic.ipk \
    root@openwrt:/tmp/
ssh root@openwrt 'opkg install /tmp/qosd_0.5-r1_aarch64_generic.ipk && /etc/init.d/qosd restart'

ubus call qosd live '{"limit":10}' | jsonfilter -e '@.hosts[0]'
logread | grep qosd
```

A sanitized SSH key template (`collector/keys/id_ed25519.example`) replaces the
previous private key, and `.gitignore` keeps real deployment keys out of the
tree.
