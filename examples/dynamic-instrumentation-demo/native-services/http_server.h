// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Writes a JSON body and returns the HTTP status. query is empty when the request has none.
typedef int (*http_handler)(const char *path, const char *query, char *body, size_t body_size);

// Serves GET requests, each on its own thread. Returns only after an error.
int http_serve(uint16_t port, http_handler handler);

uint16_t http_port(uint16_t fallback);

// Copies a query parameter as it is, without URL decoding.
bool http_query_value(const char *query, const char *name, char *value, size_t value_size);

#ifdef __cplusplus
}
#endif
