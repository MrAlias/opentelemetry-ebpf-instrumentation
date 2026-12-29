// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

mod elf;
mod event;
mod generic;
mod golang;
mod injector;
mod legacy;
mod loader;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use libbpf_rs::{MapCore, RingBufferBuilder};

use legacy::Kernel;
use loader::{Loader, default_constants};

const USAGE: &str = "usage: obi-rust-loader load <object.o>...
       obi-rust-loader trace [--inject <tpinjector.o>] <generic.o> <go.o> <pid>...";

const SOCKET_ITERATOR: &str = "tpinjector-bpfiter.o";

const POLL_INTERVAL: Duration = Duration::from_millis(100);

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((command, objects)) if command == "load" && !objects.is_empty() => load(objects),
        Some((command, rest)) if command == "trace" => match rest {
            [flag, injector, generic, go, pids @ ..] if flag == "--inject" => {
                trace(Some(injector), generic, go, pids)
            }
            [generic, go, pids @ ..] if !pids.is_empty() => trace(None, generic, go, pids),
            _ => bail!(USAGE),
        },
        _ => bail!(USAGE),
    }
}

/// Loads every object into one agent, sharing maps between them as OBI does.
fn load(objects: &[String]) -> Result<()> {
    let kernel = Kernel::current()?;
    let constants = default_constants(&kernel)?;
    let has_tcp_iterator_sockets = kernel.has_tcp_iterator_sockets;
    let mut loader = Loader::new(kernel);
    let mut loaded = Vec::new();
    let mut failed = 0;
    let mut skipped = 0;
    for path in objects {
        // Like the Go agent, whose comment on LoadSpecs has the reason.
        if !has_tcp_iterator_sockets && path.ends_with(SOCKET_ITERATOR) {
            skipped += 1;
            println!("SKIPPED {path}: needs Linux 5.11");
            continue;
        }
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
        objects.len() - skipped
    );
    if failed > 0 {
        bail!("{failed} objects did not load");
    }
    Ok(())
}

fn trace(
    injector: Option<&String>,
    generic_object: &str,
    go_object: &str,
    pids: &[String],
) -> Result<()> {
    let kernel = Kernel::current()?;
    let constants = default_constants(&kernel)?;
    let has_bpf_loop = kernel.has_bpf_loop;
    let mut loader = Loader::new(kernel);
    let mut generic_constants = constants.clone();
    if injector.is_some() {
        generic_constants.extend(injector::generic_constants());
    }
    let generic = loader.load(&PathBuf::from(generic_object), &generic_constants)?;
    // The Go tracer always reads incoming traceparent headers, the generic one
    // only when configured to.
    let go_constants = [
        constants.clone(),
        vec![("g_bpf_traceparent_enabled", vec![1])],
    ]
    .concat();
    let go = loader.load(&PathBuf::from(go_object), &go_constants)?;
    let injector_constants = [constants, injector::constants()].concat();
    let injector = injector
        .map(|path| loader.load(&PathBuf::from(path), &injector_constants))
        .transpose()?;
    event::check_layouts(&generic.struct_sizes)?;
    event::check_layouts(&go.struct_sizes)?;

    let mut go_links = Vec::new();
    for pid in pids {
        let pid = pid.parse()?;
        if golang::is_go(pid)? {
            go_links.extend(golang::attach(&go.object, pid, has_bpf_loop)?);
        } else {
            generic::allow_pid(&generic.object, pid)?;
        }
    }
    let attached = generic::attach(&generic.object, injector.is_some())?;
    let _injecting = injector
        .as_ref()
        .map(|loaded| injector::attach(&loaded.object))
        .transpose()?;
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
        // The kernel does not signal batches that are not full yet.
        ring.consume()?;
    }
}
