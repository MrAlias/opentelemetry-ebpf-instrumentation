// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Counterpart of `pkg/internal/ebpf/convenience`: constants, agent-wide maps
//! and pinned maps for one or more OBI objects.

use std::collections::HashMap;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use libbpf_rs::{MapCore, MapHandle, MapType, Object, ObjectBuilder, ProgramType};

use crate::elf::ObiObject;
use crate::event;
use crate::legacy::{self, Kernel};

/// The C source leaves the size of these maps to the agent's configuration.
const FLOW_MAPS: [&str; 3] = ["aggregated_flows", "flow_directions", "conn_initiators"];
/// `CacheMaxFlows` in the Go agent's default configuration.
const DEFAULT_MAX_FLOWS: u32 = 5000;

/// From `linux/bpf.h`.
const BPF_F_NO_PREALLOC: u32 = 1;

/// `WakeupLen` in the Go agent's default configuration: how many events the kernel
/// batches before it wakes the agent up.
const WAKEUP_EVENTS: u32 = 500;

const PIN_ROOT: &str = "/sys/fs/bpf/otel";

/// `procPIDInitIno` in `pkg/ebpf/common/pid_namespace.go`.
const PROC_PID_INIT_INO: u64 = 0xEFFF_FFFC;

pub struct Loader {
    kernel: Kernel,
    shared_maps: HashMap<String, MapHandle>,
}

pub struct Loaded {
    pub object: Object,
    pub struct_sizes: HashMap<String, usize>,
    pub programs: usize,
    pub maps_created: usize,
    pub maps_reused: usize,
}

impl Loader {
    pub fn new(kernel: Kernel) -> Self {
        Self {
            kernel,
            shared_maps: HashMap::new(),
        }
    }

    pub fn load(&mut self, path: &Path, constants: &[(&str, Vec<u8>)]) -> Result<Loaded> {
        let mut obi = ObiObject::parse(std::fs::read(path)?)?;
        if !self.kernel.has_bpf_loop {
            legacy::without_bpf_loop(&mut obi.bytes)?;
        }
        if !self.kernel.has_cmpxchg {
            legacy::without_cmpxchg(&mut obi.bytes)?;
        }
        std::fs::create_dir_all(PIN_ROOT)?;

        let mut open = ObjectBuilder::default()
            .pin_root_path(PIN_ROOT)?
            .open_memory(&obi.bytes)?;

        let mut maps_reused = 0;
        for mut map in open.maps_mut() {
            let name = map.name().to_string_lossy().into_owned();
            if name.ends_with(".rodata") {
                let data = map.initial_value_mut().context(".rodata has no data")?;
                set_constants(&obi, data, constants)?;
            }
            if FLOW_MAPS.contains(&name.as_str()) {
                map.set_max_entries(DEFAULT_MAX_FLOWS)?;
            }
            if !self.kernel.runtime_map_allocation && is_hash(map.map_type()) {
                map.set_map_flags(map.map_flags() & !BPF_F_NO_PREALLOC)?;
            }
            if let Some(shared) = self.shared_maps.get(&name)
                && obi.shared_maps.contains(&name)
            {
                map.reuse_fd(shared.as_fd())?;
                maps_reused += 1;
            }
        }

        let mut skipped = 0;
        for mut program in open.progs_mut() {
            if let Some(kind) = section_type(&program.section().to_string_lossy()) {
                program.set_prog_type(kind);
            }
            let name = program.name().to_string_lossy().into_owned();
            if !self.kernel.has_bpf_loop && !legacy::loads_without_bpf_loop(&name) {
                skipped += 1;
                program.set_autoload(false);
            }
        }

        let object = open.load()?;
        for map in object.maps() {
            let name = map.name().to_string_lossy().into_owned();
            if obi.shared_maps.contains(&name) && !self.shared_maps.contains_key(&name) {
                self.shared_maps.insert(name, MapHandle::try_from(&map)?);
            }
        }

        Ok(Loaded {
            programs: object.progs().count() - skipped,
            maps_created: object.maps().count() - maps_reused,
            maps_reused,
            struct_sizes: obi.struct_sizes,
            object,
        })
    }
}

/// Section names that cilium/ebpf understands and libbpf does not.
fn section_type(section: &str) -> Option<ProgramType> {
    match section {
        "tc_ingress" | "tc_egress" => Some(ProgramType::SchedCls),
        _ if section.starts_with("socket/") => Some(ProgramType::SocketFilter),
        _ => None,
    }
}

fn is_hash(kind: MapType) -> bool {
    matches!(
        kind,
        MapType::Hash | MapType::PercpuHash | MapType::HashOfMaps
    )
}

fn set_constants(obi: &ObiObject, rodata: &mut [u8], values: &[(&str, Vec<u8>)]) -> Result<()> {
    for (name, value) in values {
        // Each object declares only the constants its programs read.
        let Some(constant) = obi.constants.get(*name) else {
            continue;
        };
        ensure!(
            constant.size == value.len(),
            "constant {name} has {} bytes, not {}",
            constant.size,
            value.len()
        );
        rodata[constant.offset..constant.offset + constant.size].copy_from_slice(value);
    }
    Ok(())
}

/// The values the Go agent sets with its default configuration.
pub fn default_constants(kernel: &Kernel) -> Result<Vec<(&'static str, Vec<u8>)>> {
    // Without access to pid 1 the Go agent also assumes the initial namespace.
    let pid_ns = std::fs::metadata("/proc/1/ns/pid").map_or(0, |ns| ns.ino());
    let pid_ns_mode = u32::from(pid_ns != 0 && pid_ns != PROC_PID_INIT_INO);
    let wakeup_data_bytes = WAKEUP_EVENTS * event::KERNEL_HTTP_RECORD_LEN;
    let max_transaction_time_ns = 5 * 60 * 1_000_000_000_u64;
    Ok(vec![
        ("filter_pids", 1_i32.to_ne_bytes().to_vec()),
        (
            "wakeup_data_bytes",
            wakeup_data_bytes.to_ne_bytes().to_vec(),
        ),
        ("pid_ns_mode", pid_ns_mode.to_ne_bytes().to_vec()),
        ("obi_pid_ns_ino", pid_ns.to_ne_bytes().to_vec()),
        ("g_bpf_loop_enabled", vec![u8::from(kernel.has_bpf_loop)]),
        (
            "max_transaction_time",
            max_transaction_time_ns.to_ne_bytes().to_vec(),
        ),
    ])
}
