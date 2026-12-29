// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include "http_server.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum {
    k_request_size = 8192,
    k_body_size = 1024,
    k_response_size = 2048,
    k_backlog = 64,
    k_read_timeout_seconds = 5,
};

struct connection {
    int fd;
    http_handler handler;
};

static bool read_request(int fd, char *request, size_t size) {
    size_t used = 0;
    while (used < size - 1) {
        const ssize_t count = recv(fd, request + used, size - 1 - used, 0);
        if (count <= 0) {
            return false;
        }
        used += (size_t)count;
        request[used] = '\0';
        if (strstr(request, "\r\n\r\n")) {
            return true;
        }
    }
    return false;
}

static void respond(int fd, char *request, http_handler handler) {
    char body[k_body_size] = "";
    int status = 400;

    char *save = NULL;
    const char *method = strtok_r(request, " ", &save);
    char *path = strtok_r(NULL, " ", &save);
    if (method && path && strcmp(method, "GET") == 0) {
        char *query = strchr(path, '?');
        if (query) {
            *query++ = '\0';
        }
        status = strcmp(path, "/healthz") == 0
                     ? 204
                     : handler(path, query ? query : "", body, sizeof(body));
    }

    char response[k_response_size];
    const int length = snprintf(response,
                                sizeof(response),
                                "HTTP/1.1 %d %s\r\n"
                                "Content-Type: application/json\r\n"
                                "Content-Length: %zu\r\n"
                                "Connection: close\r\n\r\n%s",
                                status,
                                status < 300 ? "OK" : "Error",
                                strlen(body),
                                body);
    send(fd, response, (size_t)length, 0);
}

static void *serve_connection(void *argument) {
    const struct connection connection = *(struct connection *)argument;
    free(argument);

    char request[k_request_size];
    if (read_request(connection.fd, request, sizeof(request))) {
        respond(connection.fd, request, connection.handler);
    }
    close(connection.fd);
    return NULL;
}

static void start_connection(int fd, http_handler handler) {
    const struct timeval timeout = {.tv_sec = k_read_timeout_seconds};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    struct connection *connection = malloc(sizeof(*connection));
    if (!connection) {
        close(fd);
        return;
    }
    *connection = (struct connection){.fd = fd, .handler = handler};

    pthread_t thread;
    if (pthread_create(&thread, NULL, serve_connection, connection) != 0) {
        free(connection);
        close(fd);
        return;
    }
    pthread_detach(thread);
}

int http_serve(uint16_t port, http_handler handler) {
    signal(SIGPIPE, SIG_IGN);

    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    const int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    const struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(port),
    };
    if (listener < 0 || bind(listener, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
        listen(listener, k_backlog) != 0) {
        perror("listen");
        return EXIT_FAILURE;
    }

    for (;;) {
        const int fd = accept(listener, NULL, NULL);
        if (fd >= 0) {
            start_connection(fd, handler);
        }
    }
}

uint16_t http_port(uint16_t fallback) {
    const char *port = getenv("PORT");
    return port ? (uint16_t)strtoul(port, NULL, 10) : fallback;
}

bool http_query_value(const char *query, const char *name, char *value, size_t value_size) {
    const size_t name_length = strlen(name);
    for (const char *part = query; part; part = strchr(part, '&')) {
        part += *part == '&';
        if (strncmp(part, name, name_length) == 0 && part[name_length] == '=') {
            part += name_length + 1;
            const size_t length = strcspn(part, "&");
            if (length == 0 || length >= value_size) {
                return false;
            }
            memcpy(value, part, length);
            value[length] = '\0';
            return true;
        }
    }
    return false;
}
