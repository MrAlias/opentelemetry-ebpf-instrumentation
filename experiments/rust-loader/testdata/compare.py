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
    values = {field: str(span[field]) for field in FIELDS if field in span}
    # The Go agent leaves the lengths out of client spans.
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


def check_injected(name, text):
    """Each call must carry the id of the client span reported for it."""
    headers = re.findall(r"^SINK (\S+)", text, re.M)
    if not headers:
        return
    ids = set(re.findall(r'"spanID":\s?"(\w+)"', text))
    matched = [h for h in headers if h != "none" and h.split("-")[2] in ids]
    print(f"{name} agent: {len(matched)} of {len(headers)} calls carry the id "
          "of a reported span")
    if len(matched) != len(headers):
        sys.exit(f"NOT INJECTED: {headers}")


def main():
    logs = [open(path, errors="replace").read() for path in sys.argv[1:3]]
    check_injected("Go", logs[0])
    check_injected("Rust", logs[1])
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
