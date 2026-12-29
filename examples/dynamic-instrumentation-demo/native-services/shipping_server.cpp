// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "http_server.h"
#include "shipping.hpp"

namespace {

constexpr uint16_t default_port = 18087;

int handle_quote(const char *path, const char *query, char *body, size_t body_size) {
    char region[16];
    char units[16];
    if (std::strcmp(path, "/quote") != 0) {
        return 404;
    }
    if (!http_query_value(query, "region", region, sizeof(region)) ||
        !http_query_value(query, "units", units, sizeof(units))) {
        return 400;
    }

    const long shipping = shipping::quote_cents(region, std::atoi(units));
    std::snprintf(body, body_size, "{\"shipping_cents\":%ld}", shipping);
    return 200;
}

} // namespace

int main() {
    return http_serve(http_port(default_port), handle_quote);
}
