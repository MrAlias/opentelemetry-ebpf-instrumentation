#!/usr/bin/env python3
# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0
"""Compares the spans in two guest logs: compare.py <go log> <rust log>."""

import json
import re
import sys

INCOMING_TRACE = "0af7651916cd43dd8448eb211c80319c"
FIELDS = ("kind", "method", "url", "status", "peer", "host", "hostPort",
          "contentLen", "responseLen")


def normalize(span):
    values = {field: str(span[field]) for field in FIELDS}
    values["hasParent"] = set(span["parentSpanID"]) != {"0"}
    # Other trace ids are random, so only the one the client sent can match.
    values["incomingTrace"] = span["traceID"] == INCOMING_TRACE
    return values


def go_spans(text):
    decoder = json.JSONDecoder()
    for match in re.finditer(r'\[\{"type"', text):
        spans, _ = decoder.raw_decode(text[match.start():])
        for span in spans:
            if span["type"].startswith("HTTP"):
                yield normalize({**span, **span["attributes"]})


def rust_spans(text):
    for line in re.findall(r"^SPAN (\{.*\})", text, re.M):
        yield normalize(json.loads(line))


def main():
    logs = [open(path, errors="replace").read() for path in sys.argv[1:3]]
    go, rust = list(go_spans(logs[0])), list(rust_spans(logs[1]))
    print(f"Go agent: {len(go)} spans, Rust agent: {len(rust)} spans")

    differences = 0
    for index, (expected, actual) in enumerate(zip(go, rust)):
        for field, value in expected.items():
            if actual[field] != value:
                differences += 1
                print(f"span {index} {expected['method']} {expected['url']}: "
                      f"{field} is {value} in Go, {actual[field]} in Rust")
    if not go or len(go) != len(rust) or differences:
        sys.exit(f"DIFFERENT: {differences} fields")
    print(f"IDENTICAL: {len(go) * len(go[0])} fields")


if __name__ == "__main__":
    main()
