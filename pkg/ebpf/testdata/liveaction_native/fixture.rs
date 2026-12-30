// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

use std::hint::black_box;
use std::io::{self, BufRead, Write};

pub struct Cart {
    total: i64,
}

#[derive(Clone, Copy)]
pub enum Mode {
    Fast,
    Slow,
}

impl Cart {
    #[inline(never)]
    pub fn discount(&self, coupon: &str, minimum: i64) -> i64 {
        if black_box(coupon) == "FROG20" && self.total > black_box(minimum) {
            self.total * 8 / 10
        } else {
            self.total
        }
    }
}

#[inline(never)]
pub fn find(names: &[String], wanted: usize) -> Option<&String> {
    names.get(black_box(wanted))
}

#[inline(never)]
pub fn label<'a>(code: &'a str, fallback: &'a str) -> &'a str {
    if black_box(code).len() > 5 { code } else { black_box(fallback) }
}

#[inline(never)]
pub fn parse(owned: String, scale: u32) -> Result<u64, String> {
    owned.len().checked_mul(black_box(scale) as usize).map(|v| v as u64).ok_or(owned)
}

#[inline(never)]
pub fn choose(mode: Mode, strict: bool) -> bool {
    match black_box(mode) {
        Mode::Fast => !black_box(strict),
        Mode::Slow => black_box(strict),
    }
}

#[inline(never)]
pub fn audit(count: &mut u32, by: u32) {
    *count += black_box(by);
}

#[inline(never)]
#[allow(clippy::ptr_arg)]
pub fn suffix(text: &String, size: usize) -> String {
    let start = black_box(text).len().saturating_sub(black_box(size));
    text[start..].to_string()
}

fn main() {
    println!("READY");
    let names = vec!["first".to_string(), "second".to_string()];
    for line in io::stdin().lock().lines() {
        let code = line.unwrap();
        let cart = Cart { total: black_box(1000) };
        let mut count = 0;
        // Values that the compiler knows would let it remove the arguments.
        audit(&mut count, black_box(5));
        black_box(suffix(&code, black_box(2)));
        println!(
            "RESULT discount={} find={:?} label={:?} parse={:?} choose={},{} audit={}",
            cart.discount(&code, black_box(10)),
            find(black_box(&names), black_box(1)),
            label(&code, black_box("short")),
            parse(code.clone(), black_box(2)),
            choose(black_box(Mode::Fast), black_box(true)),
            choose(black_box(Mode::Slow), black_box(true)),
            count
        );
        io::stdout().flush().unwrap();
    }
}
