// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

use std::thread::sleep;
use std::time::Duration;

const CHECK_TIME: Duration = Duration::from_millis(5);
const LEDGER_TIME: Duration = Duration::from_millis(130);
const LARGE_ORDER_CENTS: i64 = 50_000;

/// Returns a risk from 0 to 100.
#[inline(never)]
pub fn risk_score(payment_method: &str, total_cents: i64) -> i64 {
    let gift_card = payment_method == "gift_card";

    // Deliberate demo fault: gift cards are checked against a slow ledger.
    sleep(if gift_card { LEDGER_TIME } else { CHECK_TIME });

    let method_risk = if gift_card { 40 } else { 10 };
    let order_risk = if total_cents > LARGE_ORDER_CENTS { 35 } else { 0 };
    method_risk + order_risk
}
