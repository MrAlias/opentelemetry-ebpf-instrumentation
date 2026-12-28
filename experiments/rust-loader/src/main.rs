// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

mod elf;
mod event;
mod generic;
mod golang;
mod loader;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use libbpf_rs::{MapCore, RingBufferBuilder};

use loader::{Loader, default_constants};

const USAGE: &str = "usage: obi-rust-loader load <object.o>...
       obi-rust-loader trace <generic.o> <go.o> <pid>...";

const POLL_INTERVAL: Duration = Duration::from_millis(100);

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((command, objects)) if command == "load" && !objects.is_empty() => load(objects),
        Some((command, rest)) if command == "trace" && rest.len() >= 3 => {
            trace(&rest[0], &rest[1], &rest[2..])
        }
        _ => bail!(USAGE),
    }
}

/// Loads every object into one agent, sharing maps between them as OBI does.
fn load(objects: &[String]) -> Result<()> {
    let constants = default_constants()?;
    let mut loader = Loader::default();
    let mut loaded = Vec::new();
    let mut failed = 0;
    for path in objects {
        let started = Instant::now();
        match loader.load(&PathBuf::from(path), &constants) {
            Ok(object) => {
                println!(
                    "LOADED {path}: {} programs, {} maps created, {} shared, {:.1}s",
                    object.programs,
                    object.maps_created,
                    object.maps_reused,
                    started.elapsed().as_secs_f32()
                );
                loaded.push(object);
            }
            Err(err) => {
                failed += 1;
                println!("FAILED {path}: {err:#}");
            }
        }
    }
    let programs: usize = loaded.iter().map(|o| o.programs).sum();
    println!(
        "TOTAL {}/{} objects, {programs} programs accepted by the kernel",
        loaded.len(),
        objects.len()
    );
    if failed > 0 {
        bail!("{failed} objects did not load");
    }
    Ok(())
}

fn trace(generic_object: &str, go_object: &str, pids: &[String]) -> Result<()> {
    let constants = default_constants()?;
    let mut loader = Loader::default();
    let generic = loader.load(&PathBuf::from(generic_object), &constants)?;
    // The Go tracer always reads incoming traceparent headers, the generic one
    // only when configured to.
    let go_constants = [constants, vec![("g_bpf_traceparent_enabled", vec![1])]].concat();
    let go = loader.load(&PathBuf::from(go_object), &go_constants)?;
    event::check_layouts(&generic.struct_sizes)?;
    event::check_layouts(&go.struct_sizes)?;

    let mut go_links = Vec::new();
    for pid in pids {
        let pid = pid.parse()?;
        if golang::is_go(pid)? {
            go_links.extend(golang::attach(&go.object, pid)?);
        } else {
            generic::allow_pid(&generic.object, pid)?;
        }
    }
    let attached = generic::attach(&generic.object)?;
    println!(
        "READY {} kernel probes, {} Go probes",
        attached.links.len(),
        go_links.len()
    );

    // Both tracers write to one shared ring buffer.
    let events = generic
        .object
        .maps()
        .find(|m| m.name() == "events")
        .context("no events map")?;
    let mut builder = RingBufferBuilder::new();
    builder.add(&events, |record| {
        match event::to_span(record) {
            Ok(Some(span)) => println!("SPAN {span}"),
            Ok(None) => {}
            Err(err) => eprintln!("bad record: {err:#}"),
        }
        0
    })?;
    let ring = builder.build()?;
    loop {
        ring.poll(POLL_INTERVAL)?;
    }
}
