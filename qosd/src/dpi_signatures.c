#include "dpi_signatures.h"
#include "util.h"

#include <json-c/json.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define DEFAULT_SIGNATURE_PATH "/etc/qosd/signatures.json"

/* Lightweight signature pack inspired by nDPI/Netify heuristics and
 * Dong et al. (IEEE Access 2019) context-aware persona templates. */

enum match_field {
    MATCH_SNI,
    MATCH_DNS,
    MATCH_JA3,
    MATCH_SERVICE,
    MATCH_APP_HINT,
};

struct signature_rule {
    enum match_field field;
    char pattern[128];
    char persona[32];
    char priority[16];
    char policy_action[32];
    char dscp[16];
    uint8_t confidence;
};

static struct signature_rule *signature_rules;
static size_t signature_rule_count;
static bool signature_rules_dynamic;

static const struct signature_rule fallback_rules[] = {
    { .field = MATCH_SNI,     .pattern = "zoom.us",         .persona = "voip",      .priority = "high",   .policy_action = "boost",    .dscp = "EF",   .confidence = 92 },
    { .field = MATCH_SNI,     .pattern = "teams.microsoft", .persona = "voip",      .priority = "high",   .policy_action = "boost",    .dscp = "EF",   .confidence = 90 },
    { .field = MATCH_SNI,     .pattern = "meet.google",     .persona = "voip",      .priority = "high",   .policy_action = "boost",    .dscp = "EF",   .confidence = 88 },
    { .field = MATCH_JA3,     .pattern = "769,49195-49199", .persona = "voip",      .priority = "high",   .policy_action = "boost",    .dscp = "EF",   .confidence = 86 },
    { .field = MATCH_SNI,     .pattern = "netflix.com",     .persona = "streaming", .priority = "medium", .policy_action = "boost",    .dscp = "AF41", .confidence = 82 },
    { .field = MATCH_SNI,     .pattern = "disneyplus",      .persona = "streaming", .priority = "medium", .policy_action = "boost",    .dscp = "AF41", .confidence = 80 },
    { .field = MATCH_SNI,     .pattern = "youtube",         .persona = "streaming", .priority = "medium", .policy_action = "boost",    .dscp = "AF41", .confidence = 83 },
    { .field = MATCH_SERVICE, .pattern = "twitch",          .persona = "streaming", .priority = "medium", .policy_action = "boost",    .dscp = "AF41", .confidence = 81 },
    { .field = MATCH_SNI,     .pattern = "psn",             .persona = "gaming",    .priority = "high",   .policy_action = "boost",    .dscp = "CS6",  .confidence = 86 },
    { .field = MATCH_SNI,     .pattern = "xboxlive",        .persona = "gaming",    .priority = "high",   .policy_action = "boost",    .dscp = "CS6",  .confidence = 86 },
    { .field = MATCH_APP_HINT,.pattern = "fortnite",        .persona = "gaming",    .priority = "high",   .policy_action = "boost",    .dscp = "CS6",  .confidence = 87 },
    { .field = MATCH_SNI,     .pattern = "riotgames",       .persona = "gaming",    .priority = "high",   .policy_action = "boost",    .dscp = "CS6",  .confidence = 85 },
    { .field = MATCH_SNI,     .pattern = "workplace.com",   .persona = "work",      .priority = "medium", .policy_action = "boost",    .dscp = "AF21", .confidence = 75 },
    { .field = MATCH_SERVICE, .pattern = "office365",       .persona = "work",      .priority = "medium", .policy_action = "boost",    .dscp = "AF21", .confidence = 74 },
    { .field = MATCH_SERVICE, .pattern = "vpn",             .persona = "work",      .priority = "medium", .policy_action = "boost",    .dscp = "AF21", .confidence = 76 },
    { .field = MATCH_SNI,     .pattern = "nest.com",        .persona = "iot",       .priority = "low",    .policy_action = "observe",  .dscp = "CS2",  .confidence = 60 },
    { .field = MATCH_SNI,     .pattern = "tplinkcloud",     .persona = "iot",       .priority = "low",    .policy_action = "observe",  .dscp = "CS2",  .confidence = 60 },
    { .field = MATCH_SNI,     .pattern = "update.apple",    .persona = "bulk",      .priority = "low",    .policy_action = "throttle", .dscp = "CS1",  .confidence = 62 },
    { .field = MATCH_SERVICE, .pattern = "backup",          .persona = "bulk",      .priority = "low",    .policy_action = "throttle", .dscp = "CS1",  .confidence = 65 },
};

static void use_fallback_rules(void)
{
    if (signature_rules_dynamic && signature_rules) {
        free(signature_rules);
    }
    signature_rules = (struct signature_rule *)fallback_rules;
    signature_rule_count = sizeof(fallback_rules) / sizeof(fallback_rules[0]);
    signature_rules_dynamic = false;
}

static enum match_field parse_field(const char *field)
{
    if (!field)
        return MATCH_SNI;
    if (strcasecmp(field, "dns") == 0)
        return MATCH_DNS;
    if (strcasecmp(field, "ja3") == 0)
        return MATCH_JA3;
    if (strcasecmp(field, "service") == 0)
        return MATCH_SERVICE;
    if (strcasecmp(field, "app") == 0 || strcasecmp(field, "app_hint") == 0)
        return MATCH_APP_HINT;
    return MATCH_SNI;
}

int dpi_signatures_init(const char *path)
{
    const char *sig_path = path ? path : DEFAULT_SIGNATURE_PATH;
    struct json_object *root = json_object_from_file(sig_path);
    if (!root) {
        use_fallback_rules();
        return -1;
    }

    if (!json_object_is_type(root, json_type_object)) {
        json_object_put(root);
        use_fallback_rules();
        return -1;
    }

    size_t capacity = (size_t)json_object_object_length(root);
    if (capacity == 0) {
        json_object_put(root);
        use_fallback_rules();
        return -1;
    }

    struct signature_rule *rules = calloc(capacity, sizeof(*rules));
    if (!rules) {
        json_object_put(root);
        use_fallback_rules();
        return -1;
    }

    size_t count = 0;
    json_object_object_foreach(root, key, val) {
        if (!json_object_is_type(val, json_type_object))
            continue;

        struct json_object *persona = NULL;
        struct json_object *priority = NULL;
        struct json_object *policy = NULL;
        struct json_object *dscp = NULL;
        struct json_object *confidence = NULL;
        struct json_object *field = NULL;

        json_object_object_get_ex(val, "persona", &persona);
        json_object_object_get_ex(val, "priority", &priority);
        json_object_object_get_ex(val, "policy", &policy);
        json_object_object_get_ex(val, "policy_action", &policy);
        json_object_object_get_ex(val, "dscp", &dscp);
        json_object_object_get_ex(val, "confidence", &confidence);
        json_object_object_get_ex(val, "field", &field);

        if (!persona || !priority || !policy || !dscp)
            continue;

        const char *persona_str = json_object_get_string(persona);
        const char *priority_str = json_object_get_string(priority);
        const char *policy_str = json_object_get_string(policy);
        const char *dscp_str = json_object_get_string(dscp);
        const char *field_str = field ? json_object_get_string(field) : NULL;
        if (!persona_str || !priority_str || !policy_str || !dscp_str)
            continue;

        struct signature_rule *rule = &rules[count];
        rule->field = parse_field(field_str);
        safe_copy(rule->pattern, key, sizeof(rule->pattern));
        safe_copy(rule->persona, persona_str, sizeof(rule->persona));
        safe_copy(rule->priority, priority_str, sizeof(rule->priority));
        safe_copy(rule->policy_action, policy_str, sizeof(rule->policy_action));
        safe_copy(rule->dscp, dscp_str, sizeof(rule->dscp));

        rule->confidence = 80;
        if (confidence && json_object_is_type(confidence, json_type_int)) {
            int val_int = json_object_get_int(confidence);
            if (val_int < 0)
                val_int = 0;
            if (val_int > 100)
                val_int = 100;
            rule->confidence = (uint8_t)val_int;
        }

        if (++count >= capacity)
            break;
    }

    json_object_put(root);

    if (count == 0) {
        free(rules);
        use_fallback_rules();
        return -1;
    }

    if (signature_rules_dynamic && signature_rules)
        free(signature_rules);

    signature_rules = rules;
    signature_rule_count = count;
    signature_rules_dynamic = true;
    return 0;
}

static int field_matches(enum match_field field, const struct persona_request *req, const char *pattern)
{
    if (!req || !pattern)
        return 0;

    switch (field) {
    case MATCH_SNI:
        return req->sni && strcasestr(req->sni, pattern);
    case MATCH_DNS:
        return req->dns_name && strcasestr(req->dns_name, pattern);
    case MATCH_JA3:
        return req->ja3 && strcasestr(req->ja3, pattern);
    case MATCH_SERVICE:
        return req->service_hint && strcasestr(req->service_hint, pattern);
    case MATCH_APP_HINT:
        return req->app_hint && strcasestr(req->app_hint, pattern);
    default:
        return 0;
    }
}

int dpi_signature_match(const struct persona_request *req, struct persona_result *out)
{
    if (!req || !out)
        return 0;

    if (!signature_rules || signature_rule_count == 0)
        use_fallback_rules();

    for (size_t i = 0; i < signature_rule_count; i++) {
        const struct signature_rule *rule = &signature_rules[i];
        if (!field_matches(rule->field, req, rule->pattern))
            continue;

        safe_copy(out->persona, rule->persona, sizeof(out->persona));
        safe_copy(out->priority, rule->priority, sizeof(out->priority));
        safe_copy(out->policy_action, rule->policy_action, sizeof(out->policy_action));
        safe_copy(out->dscp, rule->dscp, sizeof(out->dscp));
        out->confidence = rule->confidence;
        return 1;
    }

    return 0;
}
