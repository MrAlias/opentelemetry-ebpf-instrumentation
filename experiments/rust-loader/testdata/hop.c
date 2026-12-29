// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// A service that calls another one without any tracing of its own. The sink
// prints the headers it receives, so it shows what an agent adds on the way.
// usage: hop (listens on 18082, calls 18090), hop sink (listens on 18090), or
// hop load <count> (sends requests to 18081 over one connection)

#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum {
  k_hop_port = 18082,
  k_sink_port = 18090,
  k_load_port = 18081,
  k_backlog = 16
};

static const char k_ok[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
static const char k_call[] = "GET /sink HTTP/1.1\r\nHost: sink\r\n\r\n";

static struct sockaddr_in loopback(int port) {
  return (struct sockaddr_in){
      .sin_family = AF_INET,
      .sin_port = htons(port),
      .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
  };
}

static void call_sink(void) {
  const int conn = socket(AF_INET, SOCK_STREAM, 0);
  const struct sockaddr_in address = loopback(k_sink_port);
  char response[1024];
  if (connect(conn, (const struct sockaddr *)&address, sizeof(address)) == 0 &&
      write(conn, k_call, sizeof(k_call) - 1) > 0) {
    while (read(conn, response, sizeof(response)) > 0) {
    }
  }
  close(conn);
}

static void print_headers(char *request) {
  const char *found = "none";
  for (char *line = strtok(request, "\r\n"); line;
       line = strtok(NULL, "\r\n")) {
    if (strncasecmp(line, "traceparent: ", strlen("traceparent: ")) == 0) {
      found = line + strlen("traceparent: ");
    }
  }
  printf("SINK %s\n", found);
  fflush(stdout);
}

static double now(void) {
  struct timespec time;
  clock_gettime(CLOCK_MONOTONIC, &time);
  return (double)time.tv_sec + (double)time.tv_nsec / 1e9;
}

static int load(int count) {
  const int conn = socket(AF_INET, SOCK_STREAM, 0);
  const struct sockaddr_in address = loopback(k_load_port);
  char response[1024];
  if (connect(conn, (const struct sockaddr *)&address, sizeof(address))) {
    return 1;
  }
  const double start = now();
  for (int i = 0; i < count; i++) {
    if (write(conn, k_call, sizeof(k_call) - 1) < 0 ||
        read(conn, response, sizeof(response)) <= 0) {
      return 1;
    }
  }
  printf("LOAD %d requests %.1f us each\n", count,
         (now() - start) * 1e6 / count);
  return 0;
}

int main(int argc, char **argv) {
  if (argc > 2 && strcmp(argv[1], "load") == 0) {
    return load(atoi(argv[2]));
  }
  const int is_sink = argc > 1 && strcmp(argv[1], "sink") == 0;
  const int listener = socket(AF_INET, SOCK_STREAM, 0);
  const struct sockaddr_in address =
      loopback(is_sink ? k_sink_port : k_hop_port);
  if (bind(listener, (const struct sockaddr *)&address, sizeof(address)) ||
      listen(listener, k_backlog)) {
    return 1;
  }

  for (;;) {
    const int conn = accept(listener, NULL, NULL);
    char request[4096];
    const ssize_t len = read(conn, request, sizeof(request) - 1);
    if (len > 0) {
      request[len] = 0;
      if (is_sink) {
        print_headers(request);
      } else {
        call_sink();
      }
      if (write(conn, k_ok, sizeof(k_ok) - 1) < 0) {
        perror("write");
      }
    }
    close(conn);
  }
}
