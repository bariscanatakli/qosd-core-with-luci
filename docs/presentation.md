# Network Telemetry Platform – Advisor Briefing

This document distills the key points to cover when presenting the QoSD + observability platform to faculty or stakeholders. It is written from the perspective of “why this matters” and “how it runs end-to-end” on a real Xiaomi AX3000T gateway paired with an Ubuntu telemetry server.

---

## 1. What Problem Are We Solving?

- Home and SMB routers rarely expose granular Quality-of-Service telemetry.
- Operators need per-persona visibility (gaming, streaming, VoIP, bulk) and the ability to feed that context into automation pipelines.
- Goal: package an open solution that installs on commodity OpenWrt routers, streams enriched telemetry to an observability stack, and closes the loop with policy overrides.

---

## 2. High-Level Architecture

```
          ┌────────────────────────────────────────────────┐
          │  Xiaomi AX3000T (OpenWrt 24.10, 10.10.1.1)     │
          │                                                │
          │  • qosd daemon (C)                             │
          │  • LuCI dashboards (live / overview / realtime)│
          │  • BusyBox syslogd → remote target             │
          │                                                │
          └──────────────┬─────────────────────────────────┘
                         │  syslog UDP 5514 + optional ubus SSH
                         ▼
        ┌───────────────────────────────────────────────────────────┐
        │  Telemetry Server (Ubuntu 24.04, 10.10.1.114)             │
        │                                                           │
        │  Docker Compose stack:                                    │
        │   • Fluent Bit (ingest, enrich, deliver)                  │
        │   • Collector API (policy cache + ubus overrides)         │
        │   • OpenSearch + Dashboards (storage + visual analytics)  │
        │   • Suricata (optional DPI, host network mode)            │
        │   • Synthetic log generator (can be disabled)             │
        │                                                           │
        └───────────────────────────────────────────────────────────┘
```

Key talking points:
- The router keeps classification logic local (low-latency decisions) but mirrors telemetry outward.
- Fluent Bit normalizes both syslog and Fluent Forward streams, so the same server can ingest multiple routers or upstream agents.
- OpenSearch retains historical context, enabling after-the-fact investigations and dashboards consumable by non-specialists.
- Collector API creates the feedback channel—Suricata, or other analytics, can push persona overrides back to QoSD through SSH + ubus.

---

## 3. Live Demo Script

1. **LuCI dashboards** – open `https://10.10.1.1` → *Status → QoSD*. Show live persona table, highlight a Steam download switching to `gaming`.
2. **OpenSearch Dashboards** – at `http://10.10.1.114:5601`, use Discover with saved search `host.keyword:"sukran-router"`. Show `qosd_live`, `qosd_apply`, `dropbear` events.
3. **Collector API Perspective** – `curl http://10.10.1.114:4000/telemetry/recent | jq` to prove the HTTP mirror.
4. **Policy Override Loop** – tail `syslog` on the router, then run a Suricata-generated override or manual `curl -XPOST http://10.10.1.114:4000/policy` to switch a persona’s policy. Refresh LuCI to confirm the override is applied.
5. **Health Checks** – `curl http://10.10.1.114:2020/` (Fluent Bit), `curl http://10.10.1.114:9200/_cat/health` (OpenSearch).

---

## 4. Deployment Summary

- **Router (Xiaomi AX3000T / OpenWrt Filogic)**  
  - Install `qosd` and `luci-app-qosd` IPKs.  
  - Configure `/etc/config/qosd` for persona defaults and enable remote syslog (`syslog_remote 1`, `syslog_host 10.10.1.114`, `syslog_port 5514`).  
  - Ensure `/etc/syslog.conf` or `system.@system[0]` forwarding points to the telemetry server.  
  - Optional: set unique hostname (`uci set system.@system[0].hostname='sukran-router'`).  

- **Telemetry Server (Ubuntu)**  
  - Clone repository, copy `env` sample (if any), then `docker compose up -d`.  
  - Confirm ports 9200, 5601, 4000, 5514/udp, 24224/tcp are reachable from the router.  
  - Add the router’s public key to `collector/keys/id_ed25519.pub` if automated overrides are needed.  
  - Stop `log-generator` container for clean datasets (`docker compose stop log-generator`).  

- **Networking**  
  - Router LAN: `10.10.1.0/24`, router at `.1`, telemetry server at `.104`.  
  - Optional VLAN separation: replicate the same remote syslog settings per VLAN interface.  
  - Ensure UDP/5514 isn’t blocked by host firewall (`ufw allow 5514/udp`).  

---

## 5. Talking Points for Q&A

- **Scalability**: OpenSearch node is tuned for lab resources (320 MB heap). Can scale to multi-node cluster in production. Fluent Bit remains lightweight (< 256 MB).
- **Security**:  
  - Syslog not encrypted; for production, consider migrating to TLS or using VPN tunnels.  
  - OpenSearch security plugin is disabled by default for simplicity; highlight this as a TODO for hardened environments.  
  - SSH key for ubus overrides stored read-only; rotate keys per deployment.
- **Extensibility**:  
  - Additional persona rules can be added via `dpi_signatures.json` or Suricata EVE analytics.  
  - Collector API easily extends to send metrics to Prometheus/Grafana.  
  - Multiple routers can point at the same Fluent Bit endpoint—`host` field disambiguates sources.
- **Data Volume**:  
  - `qosd_live` events are emitted every poll; discuss strategies (rate limiting, change-only logging) if retention costs become an issue.
- **Future Work**:  
  - Reinforce persona detection with supervised learning using stored telemetry.  
  - Provide .ipk feeds for direct `opkg` install, publish to OpenWrt community package repo.  
  - Harden remote connections (MTLS, signed overrides).

---

## 6. Appendix – Glossary

- **QoSD**: Persona-aware QoS daemon written in C. Exposes ubus methods `classify`, `apply`, `live`.
- **LuCI**: Web interface framework for OpenWrt. Provides Javascript view modules (`live.js`, `realtime.js`, `overview.js`) in this project.
- **Fluent Bit**: CNCF log processor, used for forwarding syslog/JSON to OpenSearch and the Collector API.
- **Collector API**: Node.js microservice that stores recent events, exposes policy endpoints, and pushes overrides to routers.
- **Suricata**: Optional IDS/IPS. Here it provides Deep Packet Inspection metadata that the collector translates into persona overrides.
- **OpenSearch Dashboards**: Visualization layer; used for Discover, Lens, and Dashboard views.
- **Persona**: A traffic category (gaming, streaming, work, VoIP, IoT, bulk) derived from heuristics or DPI hints.

---

Prepared with the assumption that the reviewer can inspect the repository at:  
`https://github.com/bariscanatakli/qosd-core-with-luci`
