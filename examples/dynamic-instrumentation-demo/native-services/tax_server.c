// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http_server.h"
#include "tax.h"

enum { k_default_port = 18086 };

static int handle_tax(const char *path, const char *query, char *body, size_t body_size) {
    char region[16];
    char amount[32];
    if (strcmp(path, "/taxes") != 0) {
        return 404;
    }
    if (!http_query_value(query, "region", region, sizeof(region)) ||
        !http_query_value(query, "amount_cents", amount, sizeof(amount))) {
        return 400;
    }

    const long tax = tax_cents(region, strtol(amount, NULL, 10));
    snprintf(body, body_size, "{\"tax_cents\":%ld}", tax);
    return 200;
}

int main(void) {
    return http_serve(http_port(k_default_port), handle_tax);
}
