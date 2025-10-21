#pragma once

#include "config.h"

void telemetry_configure(const struct qosd_main_settings *cfg);
void telemetry_send(const char *payload);
