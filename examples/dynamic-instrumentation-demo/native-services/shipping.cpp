// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include "shipping.hpp"

#include <chrono>
#include <thread>

namespace shipping {

namespace {

constexpr long base_cents = 499;
constexpr long island_base_cents = 1899;
constexpr long unit_cents = 75;
constexpr auto quote_time = std::chrono::milliseconds(4);
constexpr auto island_quote_time = std::chrono::milliseconds(150);

} // namespace

long quote_cents(const std::string &region, int units) {
    const bool island = region == "HI";

    // Deliberate demo fault: island quotes wait for a slow air carrier.
    std::this_thread::sleep_for(island ? island_quote_time : quote_time);
    return (island ? island_base_cents : base_cents) + unit_cents * units;
}

} // namespace shipping
