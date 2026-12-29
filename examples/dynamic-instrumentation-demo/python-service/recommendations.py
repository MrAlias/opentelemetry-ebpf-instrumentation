# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

import time

RELATED = {
    "frog-plush": ["frog-mug", "frog-lamp", "frog-socks"],
    "frog-mug": ["frog-plush", "frog-teapot"],
    "frog-lamp": ["frog-plush", "frog-clock"],
}
POPULAR = ["frog-plush", "frog-mug"]


def recommend(sku, limit):
    # Deliberate demo fault: the lamp is missing from the cache, so its list is built every time.
    time.sleep(0.14 if sku == "frog-lamp" else 0.004)
    return RELATED.get(sku, POPULAR)[:limit]
