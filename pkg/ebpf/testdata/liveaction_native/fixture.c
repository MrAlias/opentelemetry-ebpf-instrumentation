// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXPORTED __attribute__((noinline))

struct pair {
    long first, second;
};
struct large {
    long values[4];
};
enum mode { MODE_A, MODE_B = 7 };

int executed;

EXPORTED long discount(const char *coupon, long total) {
    executed++;
    asm volatile("" : "+r"(total));
    return coupon[0] == 'F' ? total * 8 / 10 : total;
}

EXPORTED int fetch(int id, double ratio, bool strict, unsigned char limit, enum mode mode) {
    executed++;
    asm volatile("" : "+r"(id));
    return id * 1000 + strict * 100 + limit + mode + (int)ratio;
}

EXPORTED const char *lookup(const char *key, const char *fallback) {
    executed++;
    asm volatile("" : "+r"(key));
    return strcmp(key, "FROG20") == 0 ? "found" : fallback;
}

EXPORTED void notify(const char *coupon) {
    executed += coupon[0] == 'F' ? 100 : 1;
}

EXPORTED struct large make_large(long first, long second) {
    asm volatile("" : "+r"(first), "+r"(second));
    return (struct large){{first, second, 3, 4}};
}

EXPORTED long after_struct(struct pair pair, long value) {
    asm volatile("" : "+r"(value));
    return pair.first + pair.second + value;
}

EXPORTED double ratio(double value) {
    asm volatile("" : "+x"(value));
    return value * 2;
}

__attribute__((noreturn)) EXPORTED void fail(int code) {
    exit(code);
}

__attribute__((always_inline)) static inline long inlined_body(long value) {
    return value * 3 + executed;
}
long inlined(long value) {
    return inlined_body(value) * value;
}

EXPORTED long tail(long value) {
    asm volatile("" : "+r"(value));
    return discount("OTHER", value + 1);
}

// Does not change the register of its first argument.
EXPORTED long keeps_register(long value, long other) {
    asm volatile("" : "+r"(other));
    return value + other;
}

EXPORTED char *fill(char *buffer, const char *text) {
    asm volatile("" : "+r"(text));
    return strcpy(buffer, text);
}

int main(int argc, char **argv) {
    if (argc > 5) {
        fail(3);
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("READY");
    char code[128];
    while (fgets(code, sizeof(code), stdin)) {
        code[strcspn(code, "\n")] = 0;
        executed = 0;
        struct large large = make_large(argc, 2);
        long discounted = discount(code, 1000);
        int fetched = fetch(5, 2.5, true, 200, MODE_B);
        const char *found = lookup(code, "none");
        notify(code);
        char copy[sizeof(code)];
        fill(copy, code);
        long tailed = tail(argc);
        printf("RESULT discount=%ld fetch=%d lookup=%s large=%ld,%ld struct=%ld ratio=%g tail=%ld executed=%d inlined=%ld kept=%ld\n",
               discounted, fetched, found ? found : "(null)", large.values[0], large.values[1],
               after_struct((struct pair){1, 2}, argc), ratio(argc), tailed, executed, inlined(argc) * 0,
               keeps_register(argc, 4));
    }
}
