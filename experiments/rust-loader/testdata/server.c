// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// An HTTP server with no language runtime, so only the kernel probes see it.

#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum { k_port = 18081, k_backlog = 16, k_slow_us = 50000 };

static void respond(int conn, const char *request) {
    const char *status = "200 OK";
    if (strstr(request, "/items/")) {
        status = "201 Created";
    } else if (strstr(request, " /fail")) {
        status = "500 Internal Server Error";
    } else if (strstr(request, " /missing")) {
        status = "404 Not Found";
    } else if (strstr(request, " /slow")) {
        usleep(k_slow_us);
    }
    dprintf(conn,
            "HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
            status);
}

int main(void) {
    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    const struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(k_port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    if (bind(listener, (const struct sockaddr *)&address, sizeof(address)) ||
        listen(listener, k_backlog)) {
        return 1;
    }

    for (;;) {
        const int conn = accept(listener, NULL, NULL);
        char request[4096];
        ssize_t len;
        while ((len = read(conn, request, sizeof(request) - 1)) > 0) {
            request[len] = 0;
            respond(conn, request);
        }
        close(conn);
    }
}
