#include "telemetry.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define TELEMETRY_DEFAULT_PORT 5514

static struct {
    bool enabled;
    struct sockaddr_in addr4;
} telemetry_state;

void telemetry_configure(const struct qosd_main_settings *cfg)
{
    telemetry_state.enabled = false;
    if (!cfg || !cfg->syslog_remote || !cfg->syslog_host[0])
        return;

    struct sockaddr_in sa = {
        .sin_family = AF_INET,
        .sin_port = htons(cfg->syslog_port ? cfg->syslog_port : TELEMETRY_DEFAULT_PORT),
    };

    if (inet_pton(AF_INET, cfg->syslog_host, &sa.sin_addr) != 1)
        return;

    telemetry_state.addr4 = sa;
    telemetry_state.enabled = true;
}

void telemetry_send(const char *payload)
{
    if (!telemetry_state.enabled || !payload || !*payload)
        return;

    size_t len = strlen(payload);
    if (len == 0)
        return;

    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0)
        return;

    sendto(sock, payload, len, 0, (struct sockaddr *)&telemetry_state.addr4, sizeof(telemetry_state.addr4));
    close(sock);
}
