#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <ctype.h>
#include <errno.h>

#include <json-c/json.h>

#include <libubus.h>
#include <libubox/blobmsg.h>
#include <syslog.h>
#include <inttypes.h>
#include <arpa/inet.h>

#include "classifier.h"
#include "config.h"
#include "override_store.h"
#include "telemetry.h"
#include "util.h"

#define MAX_HOSTS 1024
#define LEASES_FILE "/tmp/dhcp.leases"
#define ARP_FILE    "/proc/net/arp"
#define NFCT_FILE   "/proc/net/nf_conntrack"

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#endif

struct host_stat {
    char ip[64];
    char mac[32];
    char hostname[64];
    char persona[32];
    char priority[16];
    char policy_action[32];
    char dscp[16];
    uint8_t confidence;
    char sni[128];
    char alpn[64];
    char ja3[64];

    uint64_t cur_rx_bytes;
    uint64_t cur_tx_bytes;

    uint64_t prev_rx_bytes;
    uint64_t prev_tx_bytes;

    uint64_t rx_bps;
    uint64_t tx_bps;

    time_t last_seen;
    bool used;
};

static struct host_stat g_hosts[MAX_HOSTS];
static time_t g_prev_tick = 0;
static const struct qosd_config *g_live_cfg;

void qosd_live_set_config(const struct qosd_config *cfg)
{
    g_live_cfg = cfg;
}

static inline char *next_token(char **p)
{
    if (!p || !*p)
        return NULL;

    char *s = *p;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s == '\0') {
        *p = s;
        return s;
    }

    char *start = s;
    while (*s && *s != ' ' && *s != '\t' && *s != '\n' && *s != '\r')
        s++;
    if (*s) {
        *s = '\0';
        s++;
    }
    *p = s;
    return start;
}

static void trim_delims(char *s)
{
    if (!s)
        return;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ',' || s[len - 1] == ';')) {
        s[len - 1] = '\0';
        len--;
    }
}

struct flow_record {
    char proto[16];
    char src[64];
    char dst[64];
    uint16_t sport;
    uint16_t dport;
    uint64_t orig_bytes;
    uint64_t reply_bytes;
    char sni[128];
    char alpn[64];
    char ja3[64];
};

static void flow_record_reset(struct flow_record *rec)
{
    if (rec)
        memset(rec, 0, sizeof(*rec));
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return (uint64_t)time(NULL) * 1000ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void update_host_with_flow(struct host_stat *h, const struct flow_record *rec,
                                  const char *lan_ip, const char *peer_ip,
                                  bool is_tx, uint64_t direction_bytes)
{
    if (!h || !rec || !lan_ip)
        return;

    if (is_tx)
        h->cur_tx_bytes += direction_bytes;
    else
        h->cur_rx_bytes += direction_bytes;

    h->last_seen = time(NULL);

    if (rec->sni[0])
        safe_copy(h->sni, rec->sni, sizeof(h->sni));
    if (rec->alpn[0])
        safe_copy(h->alpn, rec->alpn, sizeof(h->alpn));
    if (rec->ja3[0])
        safe_copy(h->ja3, rec->ja3, sizeof(h->ja3));

    struct persona_request req = {
        .proto = rec->proto[0] ? rec->proto : NULL,
        .src_port = rec->sport,
        .dst_port = rec->dport,
        .src_ip = lan_ip,
        .dst_ip = peer_ip,
        .hostname = h->hostname[0] ? h->hostname : NULL,
        .sni = h->sni[0] ? h->sni : (rec->sni[0] ? rec->sni : NULL),
        .alpn = h->alpn[0] ? h->alpn : (rec->alpn[0] ? rec->alpn : NULL),
        .ja3 = h->ja3[0] ? h->ja3 : (rec->ja3[0] ? rec->ja3 : NULL),
        .bytes_total = rec->orig_bytes + rec->reply_bytes,
    };

    struct persona_result res = {0};
    classify_persona(&req, &res);

    const struct persona_override *ov = override_store_lookup(lan_ip);
    if (ov && ov->persona[0] && ov->confidence >= res.confidence) {
        safe_copy(res.persona, ov->persona, sizeof(res.persona));
        safe_copy(res.priority, ov->priority, sizeof(res.priority));
        safe_copy(res.policy_action, ov->policy_action, sizeof(res.policy_action));
        safe_copy(res.dscp, ov->dscp, sizeof(res.dscp));
        res.confidence = (uint8_t)(ov->confidence > 100.0 ? 100 : (ov->confidence < 0 ? 0 : ov->confidence));
    }

    if (res.confidence >= h->confidence) {
        safe_copy(h->persona, res.persona, sizeof(h->persona));
        safe_copy(h->priority, res.priority, sizeof(h->priority));
        safe_copy(h->policy_action, res.policy_action, sizeof(h->policy_action));
        safe_copy(h->dscp, res.dscp, sizeof(h->dscp));
        h->confidence = res.confidence;
    }
}

static bool parse_nf_text_line(char *line, struct flow_record *rec)
{
    if (!line || !rec)
        return false;

    flow_record_reset(rec);
    char *cursor = line;
    bool seen_orig_bytes = false;

    while (cursor && *cursor) {
        char *token = next_token(&cursor);
        if (!token || !*token)
            break;

        if (token[0] == '[')
            continue;

        if (!rec->proto[0] && strchr(token, '=') == NULL) {
            if (!strcasecmp(token, "tcp") || !strcasecmp(token, "udp") || !strcasecmp(token, "icmp") ||
                !strcasecmp(token, "gre") || !strcasecmp(token, "sctp"))
                safe_copy(rec->proto, token, sizeof(rec->proto));
            continue;
        }

        if (strncmp(token, "src=", 4) == 0 && !rec->src[0]) {
            safe_copy(rec->src, token + 4, sizeof(rec->src));
            trim_delims(rec->src);
            continue;
        }
        if (strncmp(token, "dst=", 4) == 0 && !rec->dst[0]) {
            safe_copy(rec->dst, token + 4, sizeof(rec->dst));
            trim_delims(rec->dst);
            continue;
        }
        if (strncmp(token, "sport=", 6) == 0 && rec->sport == 0) {
            rec->sport = (uint16_t)strtoul(token + 6, NULL, 10);
            continue;
        }
        if (strncmp(token, "dport=", 6) == 0 && rec->dport == 0) {
            rec->dport = (uint16_t)strtoul(token + 6, NULL, 10);
            continue;
        }
        if (strncmp(token, "bytes=", 6) == 0) {
            uint64_t val = strtoull(token + 6, NULL, 10);
            if (!seen_orig_bytes) {
                rec->orig_bytes = val;
                seen_orig_bytes = true;
            } else if (rec->reply_bytes == 0) {
                rec->reply_bytes = val;
            }
            continue;
        }
        if (strncmp(token, "sni=", 4) == 0 && !rec->sni[0]) {
            safe_copy(rec->sni, token + 4, sizeof(rec->sni));
            trim_delims(rec->sni);
            continue;
        }
        if (strncmp(token, "alpn=", 5) == 0 && !rec->alpn[0]) {
            safe_copy(rec->alpn, token + 5, sizeof(rec->alpn));
            trim_delims(rec->alpn);
            continue;
        }
        if (strncmp(token, "ja3=", 4) == 0 && !rec->ja3[0]) {
            safe_copy(rec->ja3, token + 4, sizeof(rec->ja3));
            trim_delims(rec->ja3);
            continue;
        }
    }

    return rec->src[0] && rec->dst[0];
}

static bool parse_nf_json_line(const char *line, struct flow_record *rec)
{
    if (!line || !rec)
        return false;

    flow_record_reset(rec);
    struct json_object *root = json_tokener_parse(line);
    if (!root)
        return false;

    struct json_object *val;

    if (json_object_object_get_ex(root, "proto", &val) && json_object_is_type(val, json_type_string))
        safe_copy(rec->proto, json_object_get_string(val), sizeof(rec->proto));
    if (json_object_object_get_ex(root, "src", &val) && json_object_is_type(val, json_type_string)) {
        safe_copy(rec->src, json_object_get_string(val), sizeof(rec->src));
        trim_delims(rec->src);
    }
    if (json_object_object_get_ex(root, "dst", &val) && json_object_is_type(val, json_type_string)) {
        safe_copy(rec->dst, json_object_get_string(val), sizeof(rec->dst));
        trim_delims(rec->dst);
    }
    if (json_object_object_get_ex(root, "sport", &val))
        rec->sport = (uint16_t)json_object_get_int(val);
    if (json_object_object_get_ex(root, "dport", &val))
        rec->dport = (uint16_t)json_object_get_int(val);
    if (json_object_object_get_ex(root, "orig_bytes", &val))
        rec->orig_bytes = (uint64_t)json_object_get_int64(val);
    if (json_object_object_get_ex(root, "reply_bytes", &val))
        rec->reply_bytes = (uint64_t)json_object_get_int64(val);
    if (json_object_object_get_ex(root, "sni", &val) && json_object_is_type(val, json_type_string)) {
        safe_copy(rec->sni, json_object_get_string(val), sizeof(rec->sni));
        trim_delims(rec->sni);
    }
    if (json_object_object_get_ex(root, "alpn", &val) && json_object_is_type(val, json_type_string)) {
        safe_copy(rec->alpn, json_object_get_string(val), sizeof(rec->alpn));
        trim_delims(rec->alpn);
    }
    if (json_object_object_get_ex(root, "ja3", &val) && json_object_is_type(val, json_type_string)) {
        safe_copy(rec->ja3, json_object_get_string(val), sizeof(rec->ja3));
        trim_delims(rec->ja3);
    }

    json_object_put(root);
    return rec->src[0] && rec->dst[0];
}

static void iso8601_from_time(time_t ts, char *buf, size_t len)
{
    if (ts <= 0)
        ts = time(NULL);
    struct tm tm;
    if (!gmtime_r(&ts, &tm))
        memset(&tm, 0, sizeof(tm));
    strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

static const char *router_id(void)
{
    static char cached[64] = {0};
    static int initialized = 0;
    if (!initialized) {
        if (gethostname(cached, sizeof(cached)) != 0)
            cached[0] = '\0';
        cached[sizeof(cached) - 1] = '\0';
        if (cached[0] == '\0')
            safe_copy(cached, "openwrt", sizeof(cached));
        initialized = 1;
    }
    return cached;
}

static void json_escape(const char *in, char *out, size_t out_len)
{
    size_t oi = 0;
    for (size_t i = 0; in && in[i] && oi + 1 < out_len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            if (oi + 2 >= out_len)
                break;
            out[oi++] = '\\';
            out[oi++] = c;
        } else if (c <= 0x1F) {
            if (oi + 6 >= out_len)
                break;
            int written = snprintf(out + oi, out_len - oi, "\\u%04x", c);
            if (written < 0)
                break;
            oi += (size_t)written;
        } else {
            out[oi++] = c;
        }
    }
    out[oi] = '\0';
}

static bool is_private_v4(uint32_t addr)
{
    if ((addr & 0xff000000U) == 0x0a000000U)
        return true; /* 10/8 */
    if ((addr & 0xfff00000U) == 0xac100000U)
        return true; /* 172.16/12 */
    if ((addr & 0xffff0000U) == 0xc0a80000U)
        return true; /* 192.168/16 */
    if ((addr & 0xffff0000U) == 0xa9fe0000U)
        return true; /* 169.254/16 link local */
    return false;
}

static bool is_local_v6(const struct in6_addr *addr6)
{
    if (!addr6)
        return false;
    /* Unique local (fc00::/7) or link-local (fe80::/10) */
    if ((addr6->s6_addr[0] & 0xfe) == 0xfc)
        return true;
    if (addr6->s6_addr[0] == 0xfe && (addr6->s6_addr[1] & 0xc0) == 0x80)
        return true;
    return false;
}

static bool is_lan_ip(const char *ip)
{
    if (!ip || !*ip)
        return false;
    if (strchr(ip, ':')) {
        struct in6_addr addr6;
        if (inet_pton(AF_INET6, ip, &addr6) != 1)
            return false;
        return is_local_v6(&addr6);
    }

    struct in_addr addr4;
    if (inet_pton(AF_INET, ip, &addr4) != 1)
        return false;
    return is_private_v4(ntohl(addr4.s_addr));
}

static inline int find_host_idx(const char *ip, bool create)
{
    int free_idx = -1;
    for (int i = 0; i < (int)ARRAY_SIZE(g_hosts); i++) {
        if (g_hosts[i].used && strcmp(g_hosts[i].ip, ip) == 0)
            return i;
        if (!g_hosts[i].used && free_idx < 0)
            free_idx = i;
    }
    if (create && free_idx >= 0) {
        memset(&g_hosts[free_idx], 0, sizeof(g_hosts[free_idx]));
        safe_copy(g_hosts[free_idx].ip, ip, sizeof(g_hosts[free_idx].ip));
        g_hosts[free_idx].used = true;
        return free_idx;
    }
    return -1;
}

static void load_leases(void)
{
    FILE *f = fopen(LEASES_FILE, "r");
    if (!f)
        return;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char ts[64], mac[64], ip[64], host[128], id[64];
        if (sscanf(line, "%63s %63s %63s %127s %63s", ts, mac, ip, host, id) >= 4) {
            int idx = find_host_idx(ip, true);
            if (idx >= 0) {
                if (strcmp(host, "*") != 0)
                    safe_copy(g_hosts[idx].hostname, host, sizeof(g_hosts[idx].hostname));
                safe_copy(g_hosts[idx].mac, mac, sizeof(g_hosts[idx].mac));
            }
        }
    }
    fclose(f);
}

static void load_arp(void)
{
    FILE *f = fopen(ARP_FILE, "r");
    if (!f)
        return;

    char line[512];
    fgets(line, sizeof(line), f);
    while (fgets(line, sizeof(line), f)) {
        char ip[64], hwaddr[64], junk1[64], junk2[64], junk3[64], junk4[64];
        if (sscanf(line, "%63s %63s %63s %63s %63s %63s", ip, junk1, junk2, hwaddr, junk3, junk4) == 6) {
            int idx = find_host_idx(ip, true);
            if (idx >= 0 && g_hosts[idx].mac[0] == '\0')
                safe_copy(g_hosts[idx].mac, hwaddr, sizeof(g_hosts[idx].mac));
        }
    }
    fclose(f);
}

static void reset_current_counters(void)
{
    for (int i = 0; i < (int)ARRAY_SIZE(g_hosts); i++) {
        if (!g_hosts[i].used)
            continue;
        g_hosts[i].cur_rx_bytes = 0;
        g_hosts[i].cur_tx_bytes = 0;
        g_hosts[i].persona[0] = '\0';
        g_hosts[i].priority[0] = '\0';
        g_hosts[i].policy_action[0] = '\0';
        g_hosts[i].dscp[0] = '\0';
        g_hosts[i].sni[0] = '\0';
        g_hosts[i].alpn[0] = '\0';
        g_hosts[i].ja3[0] = '\0';
        g_hosts[i].confidence = 0;
    }
}

static void sample_nfconntrack(void)
{
    FILE *f = fopen(NFCT_FILE, "r");
    if (!f)
        return;

    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        struct flow_record rec;
        char *trim = line;
        while (*trim && isspace((unsigned char)*trim))
            trim++;

        bool ok;
        if (*trim == '{')
            ok = parse_nf_json_line(trim, &rec);
        else
            ok = parse_nf_text_line(trim, &rec);
        if (!ok)
            continue;

        if (!rec.proto[0])
            safe_copy(rec.proto, "unknown", sizeof(rec.proto));
        for (char *c = rec.proto; *c; ++c)
            *c = (char)tolower((unsigned char)*c);

        if (rec.src[0])
            trim_delims(rec.src);
        if (rec.dst[0])
            trim_delims(rec.dst);

        if (rec.src[0] && is_lan_ip(rec.src)) {
            int idx = find_host_idx(rec.src, true);
            if (idx >= 0) {
                struct host_stat *h = &g_hosts[idx];
                update_host_with_flow(h, &rec, rec.src, rec.dst[0] ? rec.dst : NULL, true, rec.orig_bytes);
            }
        }

        if (rec.dst[0] && is_lan_ip(rec.dst)) {
            int id = find_host_idx(rec.dst, true);
            if (id >= 0) {
                struct host_stat *h = &g_hosts[id];
                update_host_with_flow(h, &rec, rec.dst, rec.src[0] ? rec.src : NULL, false, rec.reply_bytes);
            }
        }
    }
    fclose(f);
}

static int cmp_bps_desc(const void *a, const void *b)
{
    const struct host_stat *ha = *(const struct host_stat *const *)a;
    const struct host_stat *hb = *(const struct host_stat *const *)b;
    uint64_t aa = ha->rx_bps + ha->tx_bps;
    uint64_t bb = hb->rx_bps + hb->tx_bps;
    return (aa < bb) ? 1 : (aa > bb ? -1 : 0);
}

static void compute_bps_and_sort(unsigned limit, struct host_stat **out_list, unsigned *out_n)
{
    time_t now = time(NULL);
    double dt = difftime(now, g_prev_tick);
    double min_dt = 1.0;
    if (g_live_cfg && g_live_cfg->main.sample_interval_ms > 0) {
        min_dt = (double)g_live_cfg->main.sample_interval_ms / 1000.0;
        if (min_dt <= 0.0)
            min_dt = 0.5;
    }
    if (g_prev_tick == 0)
        dt = min_dt;
    if (dt < min_dt)
        dt = min_dt;

    unsigned n = 0;
    for (int i = 0; i < (int)ARRAY_SIZE(g_hosts); i++) {
        if (!g_hosts[i].used)
            continue;

        uint64_t d_rx = 0, d_tx = 0;

        if (g_hosts[i].cur_rx_bytes >= g_hosts[i].prev_rx_bytes)
            d_rx = g_hosts[i].cur_rx_bytes - g_hosts[i].prev_rx_bytes;
        if (g_hosts[i].cur_tx_bytes >= g_hosts[i].prev_tx_bytes)
            d_tx = g_hosts[i].cur_tx_bytes - g_hosts[i].prev_tx_bytes;

        g_hosts[i].rx_bps = (uint64_t)((double)d_rx * 8.0 / dt);
        g_hosts[i].tx_bps = (uint64_t)((double)d_tx * 8.0 / dt);

        g_hosts[i].prev_rx_bytes = g_hosts[i].cur_rx_bytes;
        g_hosts[i].prev_tx_bytes = g_hosts[i].cur_tx_bytes;

        out_list[n++] = &g_hosts[i];
        if (n >= ARRAY_SIZE(g_hosts))
            break;
    }

    qsort(out_list, n, sizeof(out_list[0]), cmp_bps_desc);

    if (limit && n > limit)
        n = limit;
    *out_n = n;
    g_prev_tick = now;
}

static void refresh_snapshot(void)
{
    static uint64_t last_refresh_ms = 0;
    uint32_t interval = 500;
    if (g_live_cfg && g_live_cfg->main.sample_interval_ms > 0)
        interval = g_live_cfg->main.sample_interval_ms;

    uint64_t now_ms = monotonic_ms();
    if (last_refresh_ms && interval > 0 && (now_ms - last_refresh_ms) < interval)
        return;
    last_refresh_ms = now_ms;

    reset_current_counters();
    load_leases();
    load_arp();
    sample_nfconntrack();
}

static void log_live_snapshot(const struct host_stat *h)
{
    if (!h || !h->used)
        return;

    char ts_now[32];
    iso8601_from_time(time(NULL), ts_now, sizeof(ts_now));

    char ts_seen[32] = "";
    if (h->last_seen)
        iso8601_from_time(h->last_seen, ts_seen, sizeof(ts_seen));

    const char *hostname = h->hostname[0] ? h->hostname : "";
    const char *ip = h->ip[0] ? h->ip : "";
    const char *mac = h->mac[0] ? h->mac : "";
    const char *persona = h->persona[0] ? h->persona : "";
    const char *priority = h->priority[0] ? h->priority : "";
    const char *policy = h->policy_action[0] ? h->policy_action : "";
    const char *dscp = h->dscp[0] ? h->dscp : "";
    const char *router = router_id();
    const char *sni = h->sni[0] ? h->sni : "";
    const char *alpn = h->alpn[0] ? h->alpn : "";
    const char *ja3 = h->ja3[0] ? h->ja3 : "";

    char host_esc[128];
    char ip_esc[80];
    char mac_esc[48];
    char persona_esc[48];
    char pri_esc[48];
    char policy_esc[48];
    char dscp_esc[32];
    char router_esc[64];
    char seen_esc[40];
    char sni_esc[160];
    char alpn_esc[64];
    char ja3_esc[96];

    json_escape(hostname, host_esc, sizeof(host_esc));
    json_escape(ip, ip_esc, sizeof(ip_esc));
    json_escape(mac, mac_esc, sizeof(mac_esc));
    json_escape(persona, persona_esc, sizeof(persona_esc));
    json_escape(priority, pri_esc, sizeof(pri_esc));
    json_escape(policy, policy_esc, sizeof(policy_esc));
    json_escape(dscp, dscp_esc, sizeof(dscp_esc));
    json_escape(router, router_esc, sizeof(router_esc));
    json_escape(ts_seen, seen_esc, sizeof(seen_esc));
    json_escape(sni, sni_esc, sizeof(sni_esc));
    json_escape(alpn, alpn_esc, sizeof(alpn_esc));
    json_escape(ja3, ja3_esc, sizeof(ja3_esc));

    char payload[1024];
    snprintf(payload, sizeof(payload),
             "{\"event\":\"qosd_live\",\"timestamp\":\"%s\",\"hostname\":\"%s\"," 
             "\"ip\":\"%s\",\"mac\":\"%s\",\"persona\":\"%s\",\"priority\":\"%s\"," 
             "\"policy_action\":\"%s\",\"dscp\":\"%s\",\"confidence\":%u," 
             "\"rx_bps\":%" PRIu64 ",\"tx_bps\":%" PRIu64 ",\"last_seen\":\"%s\"," 
             "\"router\":\"%s\",\"sni\":\"%s\",\"alpn\":\"%s\",\"ja3\":\"%s\"}",
             ts_now, host_esc, ip_esc, mac_esc, persona_esc, pri_esc,
             policy_esc, dscp_esc, h->confidence,
             h->rx_bps, h->tx_bps, seen_esc, router_esc,
             sni_esc, alpn_esc, ja3_esc);
    syslog(LOG_INFO, "%s", payload);

    char fb_payload[512];
    snprintf(fb_payload, sizeof(fb_payload),
             "{\"timestamp\":\"%s\",\"src_ip\":\"%s\",\"persona\":\"%s\","
             "\"policy\":\"%s\",\"priority\":\"%s\",\"dscp\":\"%s\","
             "\"confidence\":%u,\"rx_bps\":%" PRIu64 ",\"tx_bps\":%" PRIu64 "}",
             ts_now, ip_esc, persona_esc, policy_esc, pri_esc, dscp_esc,
             h->confidence, h->rx_bps, h->tx_bps);
    telemetry_send(fb_payload);
}

static const struct blobmsg_policy live_policy[] = {
    { .name = "limit", .type = BLOBMSG_TYPE_INT32 },
};

int qosd_live_handler(struct ubus_context *ctx, struct ubus_object *obj,
                      struct ubus_request_data *req, const char *method,
                      struct blob_attr *msg)
{
    (void)obj;
    (void)method;

    int limit = 50;
    struct blob_attr *tb[ARRAY_SIZE(live_policy)];

    blobmsg_parse(live_policy, ARRAY_SIZE(live_policy), tb, blob_data(msg), blob_len(msg));
    if (tb[0])
        limit = blobmsg_get_u32(tb[0]);

    refresh_snapshot();

    struct host_stat *list[MAX_HOSTS];
    unsigned n = 0;
    compute_bps_and_sort(limit, list, &n);

    static struct blob_buf b;
    blob_buf_init(&b, 0);
    void *arr = blobmsg_open_array(&b, "hosts");

    for (unsigned i = 0; i < n; i++) {
        struct host_stat *h = list[i];
        void *t = blobmsg_open_table(&b, NULL);
        blobmsg_add_string(&b, "ip", h->ip[0] ? h->ip : "");
        blobmsg_add_string(&b, "mac", h->mac[0] ? h->mac : "");
        blobmsg_add_string(&b, "hostname", h->hostname[0] ? h->hostname : "");
        blobmsg_add_string(&b, "persona", h->persona[0] ? h->persona : "");
        blobmsg_add_string(&b, "category", h->persona[0] ? h->persona : "");
        blobmsg_add_string(&b, "priority", h->priority[0] ? h->priority : "");
        blobmsg_add_string(&b, "policy_action", h->policy_action[0] ? h->policy_action : "");
        blobmsg_add_string(&b, "dscp", h->dscp[0] ? h->dscp : "");
        blobmsg_add_u64(&b, "rx_bps", h->rx_bps);
        blobmsg_add_u64(&b, "tx_bps", h->tx_bps);
        blobmsg_add_u64(&b, "rx_bytes", h->cur_rx_bytes);
        blobmsg_add_u64(&b, "tx_bytes", h->cur_tx_bytes);
        blobmsg_add_u32(&b, "last_seen", (uint32_t)h->last_seen);
        blobmsg_add_u32(&b, "confidence", h->confidence);
        blobmsg_add_string(&b, "sni", h->sni[0] ? h->sni : "");
        blobmsg_add_string(&b, "alpn", h->alpn[0] ? h->alpn : "");
        blobmsg_add_string(&b, "ja3", h->ja3[0] ? h->ja3 : "");
        blobmsg_close_table(&b, t);

        log_live_snapshot(h);
    }

    blobmsg_close_array(&b, arr);
    return ubus_send_reply(ctx, req, b.head);
}

void qosd_live_method_init(struct ubus_method *method)
{
    *method = (struct ubus_method)UBUS_METHOD("live", qosd_live_handler, live_policy);
}
