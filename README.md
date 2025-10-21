# QoSD Telemetry Stack

End-to-end, open tooling for persona-aware QoS on OpenWrt routers with historical analytics in OpenSearch.

## Why It Exists

- **Routers need context** – knowing whether a flow is gaming, streaming, or bulk enables better QoS policies.
- **Operators need observability** – raw syslog is not enough; we want structured telemetry, search, and dashboards.
- **The loop must close** – analytics (DPI, heuristics) should push persona overrides back to the edge automatically.

This project packages a Xiaomi AX3000T (OpenWrt Filogic) deployment with a companion Docker stack so anyone can reproduce the full pipeline or adapt it for their own routers.

---

## Architecture at a Glance

```
┌─────────────────────────────┐     syslog UDP 5514 + SSH/ubus
│  Xiaomi AX3000T (10.10.1.1) │ ───────────────────────────────► ┌─────────────────────────────────────┐
│  • qosd daemon              │                                   │  Telemetry Server 10.10.1.114      │
│  • LuCI dashboards          │                                   │  Docker Compose stack:              │
│  • BusyBox syslogd          │                                   │   • Fluent Bit (ingest & enrich)    │
└─────────────────────────────┘                                   │   • Collector API (policies/SSH)    │
                                                                  │   • OpenSearch + Dashboards         │
                                                                  │   • Suricata DPI (optional)         │
                                                                  │   • Synthetic log generator (opt)   │
                                                                  └─────────────────────────────────────┘
```

Telemetry flow:
1. `qosd` classifies LAN flows and pushes JSON events (`qosd_classify`, `qosd_live`, `qosd_apply`) to syslog.
2. Remote syslog forwarding (`log_ip 10.10.1.114`, `log_port 5514`) sends those records to Fluent Bit.
3. Fluent Bit parses, enriches, and mirrors each event to OpenSearch (`my-app-logs-YYYY.MM.DD`) **and** to the Collector API.
4. Collector keeps the last 200 events, exposes `/telemetry/*` and `/policy` REST endpoints, and—if enabled—SSHs back to the router to apply overrides via `ubus call qosd apply`.
5. OpenSearch Dashboards provides Discover/Lens views for long-term analysis.
6. Optional Suricata (host network) inspects traffic and feeds app hints into the feedback loop.

Additional diagrams and presenter notes live in [`docs/presentation.md`](docs/presentation.md).

---

## Features

- Persona-aware QoS daemon (`qosd`) written in C with ubus API (`classify`, `apply`, `live`).
- LuCI application (`luci-qosd`) with live, realtime, and overview dashboards.
- Fluent Bit ingestion pipeline tuned for syslog + Fluent Forward, with daily OpenSearch indices.
- Collector API to store recent telemetry, expose persona policy endpoints, and automate overrides.
- OpenSearch + Dashboards for historical search, Lens visualizations, and reporting.
- Optional Suricata DPI integration to improve persona detection without burdening the router.

---

## Quick Start (Telemetry Server)

> Tested on Ubuntu 24.04 LTS with Docker Engine ≥ 27.

1. **Clone & configure**
   ```bash
   git clone https://github.com/bariscanatakli/qosd-core-with-luci.git
   cd qosd-core-with-luci
   ```

2. **Bring up the stack**
   ```bash
   docker compose pull          # optional but recommended
   docker compose up -d
   docker compose ps
   ```

3. **Health checks**
   - Fluent Bit: `curl http://10.10.1.114:2020/`
   - Collector API: `curl http://10.10.1.114:4000/health`
   - OpenSearch: `curl http://10.10.1.114:9200/_cat/health`

4. **Explore OpenSearch Dashboards**  
   Browse to `http://10.10.1.114:5601`, create a data view `my-app-logs-*` using `@timestamp`, then filter Discover with `host.keyword:"sukran-router"` to see the real router logs.

> 💡 Disable the lab noise generator once you no longer need synthetic records:
> ```bash
> docker compose stop log-generator
> ```

---

## Router Integration (Xiaomi AX3000T / OpenWrt Filogic)

1. **Install QoSD + LuCI packages**  
   Build IPKs with the OpenWrt SDK (`mediatek/filogic` target) or reuse the binaries included in your deployment pipeline:
   ```sh
   ./scripts/feeds update -a
   ./scripts/feeds install qosd luci-app-qosd
   make menuconfig   # select Network → qosd, LuCI → Applications → luci-app-qosd
   make package/qosd/compile V=sc
   make package/luci-app-qosd/compile V=sc
   ```
   Transfer and install via `opkg install *.ipk`.

2. **Configure `/etc/config/qosd`**
   ```sh
   uci set qosd.main.enabled='1'
   uci set qosd.main.syslog_remote='1'
   uci set qosd.main.syslog_host='10.10.1.114'
   uci set qosd.main.syslog_port='5514'
   uci commit qosd
   /etc/init.d/qosd enable
   /etc/init.d/qosd restart
   ```

3. **Enable remote syslog for BusyBox**
   ```sh
   uci set system.@system[0].log_remote='1'
   uci set system.@system[0].log_ip='10.10.1.114'
   uci set system.@system[0].log_port='5514'
   uci set system.@system[0].log_proto='udp'
   uci commit system
   /etc/init.d/log restart    # or reboot
   ```

4. **Verify telemetry flow**
   ```sh
   logger -t sukran-router "edge syslog test $(date -Is)"
   ```
   Check Discover or run:
   ```bash
   today=$(date +%Y.%m.%d)
   curl -s "http://10.10.1.114:9200/my-app-logs-$today/_search" \
        -H 'Content-Type: application/json' \
        -d '{
              "size": 5,
              "sort": [{"@timestamp":{"order":"desc"}}],
              "query": { "match_phrase": { "message": "edge syslog test" } }
            }' | jq '.hits.hits[]._source'
   ```

---

## Observability Workflow

- **Live router view** – LuCI (`/admin/status/qosd/live`) polls ubus once per second. Each poll emits a `qosd_live` JSON record to syslog, so the OpenSearch index captures persona, DSCP, rx/tx bps, and confidence for *every* host in real time.
- **Discover** – Use filters such as:
  - `host.keyword:"sukran-router"`
  - `event:"qosd_apply"`
  - `ident.keyword:"qosd"`
- **Lens** – Create charts (e.g., average `rx_bps` grouped by persona) and save them to dashboards for management reports.
- **Collector API** – `curl http://10.10.1.114:4000/telemetry/recent | jq` shows the same events being mirrored over HTTP; `POST /policy` can adjust persona policies.

---

## Optional DPI Loop (Suricata)

- Container runs in host network mode and inspects interfaces such as `enp0s3` or a mirror port.
- `suricata/logs/eve.json` is mounted read-only into the Collector service (`SURICATA_EVE_PATH`).  
- When `QOSD_PUSH_OVERRIDES=1`, the collector watches for interesting `app_proto`/`http.hostname` values (Steam, Zoom, etc.) and issues `ubus call qosd apply` via SSH using the key in `collector/keys/id_ed25519.pub`.
- This allows persona labels on the router to be improved without modifying the embedded daemon.

---

## Security Considerations

- Syslog transport is UDP + plaintext; for production deployments place the telemetry server on a trusted LAN or tunnel the traffic (WireGuard, IPsec, or run Fluent Bit with TLS inputs).
- OpenSearch security plugin is disabled for lab simplicity—enable authentication/HTTPS before exposing the stack beyond a lab.
- SSH key for ubus overrides is stored in `collector/keys`; rotate and scope it per environment.
- Limit inbound ports (5514/udp, 24224/tcp, 9200/tcp, 5601/tcp, 4000/tcp) using host firewall rules.

---

## Repository Layout

```
fluent-bit/                 # Fluent Bit config and parsers
collector/                  # Node.js Collector API (policy + telemetry mirror)
luci-qosd/                  # LuCI application (controllers, JS views, templates)
qosd/                       # QoS daemon sources, init scripts, UCI defaults
suricata/                   # Optional Suricata config/log volumes
docs/presentation.md        # Advisor briefing / architecture narrative
docker-compose.yml          # Telemetry stack definition
```

---

## Roadmap

- [ ] Publish pre-built IPK packages for Filogic / Qualcomm targets.
- [ ] Add TLS to syslog/Fluent Forward paths (stunnel or Fluent Bit’s native TLS).
- [ ] Provide Grafana dashboards via OpenSearch Prometheus exporter.
- [ ] Reduce `qosd_live` log volume by emitting on change thresholds.
- [ ] Harden Collector API with persistent storage (Redis/PostgreSQL) for policy history.

---

## Contributing

Issues and pull requests are welcome!  
Please open a discussion before large rewrites. If you deploy on other OpenWrt hardware, share your findings so we can extend persona coverage.

---

## License

This repository is released under the MIT License. See [`LICENSE`](LICENSES/MIT) for details.

   ```sh
   opkg install qosd luci-app-qosd
   /etc/init.d/qosd enable
   /etc/init.d/qosd start
   ```

3. The daemon exposes two ubus methods that the bundled LuCI views (`overview.js`, `live.js`) call:
   - `ubus call qosd classify '{"src":"10.10.1.2","dst":"8.8.8.8","proto":"udp"}'`
   - `ubus call qosd live '{"limit":25}'`

   Each response is mirrored as a syslog JSON event (`event=qosd_classify` or `event=qosd_live`) so Fluent Bit’s syslog and forward inputs ship the same payload to OpenSearch. The LuCI pages give operators an interactive dashboard while the logs feed centralized analytics.

4. Ensure BusyBox syslog forwards to the gateway (`*.* @<gateway-ip>:5514`) so these QoSD events appear in OpenSearch.

5. From LuCI, open **Services → QoSD** and use the *Remote Telemetry Export* section to enable/disable forwarding and supply the Fluent Bit host/port/protocol. The init script applies the settings to `/etc/config/system` and restarts the local log daemon automatically.
6. Provide persona feedback by polling the collector: `curl http://<gateway>:4000/policy/streaming`. The `classify` ubus method accepts optional hints (`src_port`, `dst_port`, `service_hint`, `dns_name`, `app_hint`, `bytes_total`, `latency_ms`) and now returns `persona`, `policy_action`, `dscp`, and `confidence` fields that match the policy documents.

### 4. QoS / Traffic Module Hook

Sample shell wrapper for the `qosd` daemon to emit structured updates:

```sh
qosd publish | while read -r json_line; do
  logger -t qosd -p daemon.notice "$json_line"
done
```

If `qosd publish` outputs key-value pairs, wrap them in JSON before forwarding to retain schema consistency.

---

## Observability Workflow

1. **Verify ingestion**

   ```bash
   curl -s http://localhost:9200/_cat/indices/my-app-logs*?v
   curl -s http://localhost:9200/my-app-logs*/_count | jq
   ```

2. **Send test events**

   ```bash
   # UDP syslog test (replace router hostname as needed)
   echo "<134>$(date '+%b %d %H:%M:%S') lab-router qosd[1234]: qos=high-latency interface=pppoe-wan" \
     | nc -u -w1 localhost 5514

   # Fluent Forward test using nc (JSON payload)
   printf '<134>%s lab-router qosd: {"level":"warning","queue":"bulk","latency_ms":1200,"timestamp":"%s"}\n' \
     "$(date '+%b %d %H:%M:%S')" "$(date -u +"%Y-%m-%dT%H:%M:%S.%3NZ")" \
     | nc -u -w1 localhost 24224
   ```

   Retry `curl` commands above to confirm document counts increase.

3. **Dashboard setup**
   - Create a Lens or TSVB view scoped to `event:qosd_live` to visualize host throughput and classification decisions driven by the LuCI live view.
   - Navigate to http://localhost:5601.
   - Create a data view named `Telemetry Logs` with index pattern `my-app-logs-*` and timestamp field `@timestamp`.
   - Example saved search query:
     ```kql
     pipeline_input : "syslog" AND level : ("warning" OR "critical")
     ```
     For QoSD traffic use:
     ```kql
     event : "qosd_live" AND router.keyword : "<your-router>"
     ```
   - Suggested visualizations:
     1. **Router Event Volume** – vertical bar chart grouped by `router.keyword` with date histogram.
     2. **QoS Latency Heatmap** – heatmap plotting `timestamp` vs `interface.keyword` using `avg(latency_ms)`.
     3. **Alert Table** – data table filtering `level: error OR level: critical`.

   Export saved objects (`Stack Management → Saved Objects`) for inclusion in reports or automated provisioning.

---

## Validation Checklist

1. `docker-compose ps` shows all services `Up`.
2. `docker-compose logs fluent-bit` contains no `HTTP status=400` errors.
3. `curl -s http://localhost:4000/health | jq` reports `{ "status": "ok" }`.
4. `_cat/indices` lists `my-app-logs-*` with non-zero `docs.count`.
5. Dashboards data view resolves without errors.
6. Optional: run `curl http://localhost:2020/api/v1/metrics` for Fluent Bit KPIs and `curl http://localhost:4000/telemetry/persona` to inspect collector aggregation.

---

## Optional Enhancements

1. **OpenSearch ML plugin** – enable the bundled ML commons and create anomaly detection jobs targeting `my-app-logs-*` (see [OpenSearch Anomaly Detection](https://opensearch.org/docs/latest/ml-commons/)).
2. **Python analytics client** – use the `opensearch-py` SDK within a Jupyter notebook to train classifiers for persona-aware network behaviors.
3. **Systemd integration** – create `/etc/systemd/system/telemetry-gateway.service` with `ExecStart=/usr/bin/docker compose -f /opt/opensearch/docker-compose.yml up -d` to auto-start the stack on boot.
4. **SLO dashboards** – extend dashboards with percentile latency and bandwidth tracking to align with QoS targets.

---

## Troubleshooting

- **`fluent-bit` fails health checks**: confirm ports 24224/5514 are not in use and that SELinux/AppArmor rules permit bind.
- **Indexing errors**: the configuration disables `_type` usage; if you re-enable security plugins, create credentials with `bulk` privileges and populate `http_User` / `http_Passwd`.
- **High memory pressure**: adjust `OPENSEARCH_JAVA_OPTS` (e.g., `-Xms384m -Xmx384m`) and reduce dashboard retention by curating older indices.

---

## Reproducibility Notes

- All container images are pinned to OpenSearch `2.13.0` and Fluent Bit `2.1.10` for experiment parity.
- Configuration files (`docker-compose.yml`, `fluent-bit/fluent-bit.conf`, `fluent-bit/parsers.conf`) are version-controlled; document any deviations for academic submissions.
- Use `docker-compose config` to validate YAML syntax before deployment.

---

### Bonus Prompt (VS Code Codex Agent)

```
Refactor and document this Docker Compose + Fluent Bit + OpenSearch setup for a capstone project on network telemetry.
Explain the architecture (OpenWrt → Fluent Bit → OpenSearch → Dashboards), ensure configs are robust and academic-grade, add documentation, test steps, and prepare it for integration with a QoS/traffic monitoring module.
```
# qosd-core-with-luci
