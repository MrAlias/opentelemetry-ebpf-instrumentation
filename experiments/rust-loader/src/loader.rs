// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Counterpart of `pkg/internal/ebpf/convenience`: constants, agent-wide maps
//! and pinned maps for one or more OBI objects.

use std::collections::HashMap;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use libbpf_rs::{MapCore, MapHandle, Object, ObjectBuilder, ProgramType};

use crate::elf::ObiObject;

/// The C source leaves the size of these maps to the agent's configuration.
const FLOW_MAPS: [&str; 3] = ["aggregated_flows", "flow_directions", "conn_initiators"];
/// `CacheMaxFlows` in the Go agent's default configuration.
const DEFAULT_MAX_FLOWS: u32 = 5000;

const PIN_ROOT: &str = "/sys/fs/bpf/otel";

/// `procPIDInitIno` in `pkg/ebpf/common/pid_namespace.go`.
const PROC_PID_INIT_INO: u64 = 0xEFFF_FFFC;

#[derive(Default)]
pub struct Loader {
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
    pub fn load(&mut self, path: &Path, constants: &[(&str, Vec<u8>)]) -> Result<Loaded> {
        let obi = ObiObject::parse(std::fs::read(path)?)?;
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
            if let Some(shared) = self.shared_maps.get(&name)
                && obi.shared_maps.contains(&name)
            {
                map.reuse_fd(shared.as_fd())?;
                maps_reused += 1;
            }
        }

        for mut program in open.progs_mut() {
            if let Some(kind) = section_type(&program.section().to_string_lossy()) {
                program.set_prog_type(kind);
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
            programs: object.progs().count(),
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

/// The values the Go agent sets with its default configuration on a kernel that
/// has `bpf_loop`.
pub fn default_constants() -> Result<Vec<(&'static str, Vec<u8>)>> {
    // Without access to pid 1 the Go agent also assumes the initial namespace.
    let pid_ns = std::fs::metadata("/proc/1/ns/pid").map_or(0, |ns| ns.ino());
    let pid_ns_mode = u32::from(pid_ns != 0 && pid_ns != PROC_PID_INIT_INO);
    let max_transaction_time_ns = 5 * 60 * 1_000_000_000_u64;
    Ok(vec![
        ("filter_pids", 1_i32.to_ne_bytes().to_vec()),
        ("pid_ns_mode", pid_ns_mode.to_ne_bytes().to_vec()),
        ("obi_pid_ns_ino", pid_ns.to_ne_bytes().to_vec()),
        ("g_bpf_loop_enabled", vec![1]),
        (
            "max_transaction_time",
            max_transaction_time_ns.to_ne_bytes().to_vec(),
        ),
    ])
}
