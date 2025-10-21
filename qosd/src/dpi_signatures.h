#pragma once

#include "classifier.h"

int dpi_signatures_init(const char *path);
int dpi_signature_match(const struct persona_request *req, struct persona_result *out);
