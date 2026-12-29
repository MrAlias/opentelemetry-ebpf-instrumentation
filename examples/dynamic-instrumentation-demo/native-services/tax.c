// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include "tax.h"

#include <string.h>
#include <unistd.h>

enum {
    k_basis_points = 10000,
    k_lookup_us = 3000,
    k_district_lookup_us = 120000,
};

struct rate {
    const char *region;
    long basis_points;
};

static const struct rate k_rates[] = {
    {"CA", 725},
    {"HI", 400},
    {"NY", 888},
    {"OR", 0},
    {"WA", 650},
};

long tax_cents(const char *region, long amount_cents) {
    // Deliberate demo fault: New York looks up every tax district.
    usleep(strcmp(region, "NY") == 0 ? k_district_lookup_us : k_lookup_us);

    for (size_t i = 0; i < sizeof(k_rates) / sizeof(k_rates[0]); i++) {
        if (strcmp(region, k_rates[i].region) == 0) {
            return amount_cents * k_rates[i].basis_points / k_basis_points;
        }
    }
    return 0;
}
