// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! The two things OBI's Go loader takes from the ELF that libbpf does not offer:
//! the custom OBI_PIN_INTERNAL pinning mode, and constants addressed by name.

use std::collections::{BTreeSet, HashMap};

use anyhow::{Context, Result, bail, ensure};
use object::{Object, ObjectSection, ObjectSymbol};

/// `OBI_PIN_INTERNAL` in `bpf/common/pin_internal.h`.
const PIN_INTERNAL: u32 = 100;

const BTF_HEADER_LEN: usize = 24;
const BTF_TYPE_LEN: usize = 12;
const BTF_ARRAY_NELEMS: usize = BTF_TYPE_LEN + 8;
const BTF_MEMBER_LEN: usize = 12;
const BTF_ENUM_LEN: usize = 8;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_ENUM64: u32 = 19;

pub struct Constant {
    pub offset: usize,
    pub size: usize,
}

pub struct ObiObject {
    /// The object, with OBI_PIN_INTERNAL rewritten to LIBBPF_PIN_NONE.
    pub bytes: Vec<u8>,
    /// Maps that every object of the agent shares, by name.
    pub shared_maps: BTreeSet<String>,
    /// `volatile const` variables in `.rodata`.
    pub constants: HashMap<String, Constant>,
    /// Sizes of the named structs, to check the Rust event layouts against.
    pub struct_sizes: HashMap<String, usize>,
}

impl ObiObject {
    pub fn parse(mut bytes: Vec<u8>) -> Result<Self> {
        let (btf_range, constants) = {
            let elf = object::File::parse(&*bytes)?;
            let btf = elf.section_by_name(".BTF").context("no .BTF section")?;
            let range = btf.file_range().context(".BTF has no data")?;
            (range, constants(&elf))
        };
        let start = btf_range.0 as usize;
        let btf = Btf::parse(&bytes[start..start + btf_range.1 as usize])?;
        let shared = btf.internal_pins()?;
        let struct_sizes = btf.struct_sizes();

        for nelems in shared.nelems_offsets {
            let at = start + nelems;
            bytes[at..at + 4].fill(0);
        }

        Ok(Self {
            bytes,
            shared_maps: shared.maps,
            constants,
            struct_sizes,
        })
    }
}

fn constants(elf: &object::File) -> HashMap<String, Constant> {
    let Some(rodata) = elf.section_by_name(".rodata").map(|s| s.index()) else {
        return HashMap::new();
    };
    elf.symbols()
        .filter(|s| s.section_index() == Some(rodata) && s.size() > 0)
        .filter_map(|s| {
            let constant = Constant {
                offset: s.address() as usize,
                size: s.size() as usize,
            };
            Some((s.name().ok()?.to_owned(), constant))
        })
        .collect()
}

struct InternalPins {
    maps: BTreeSet<String>,
    nelems_offsets: BTreeSet<usize>,
}

struct Btf<'a> {
    data: &'a [u8],
    strings: usize,
    /// Offset of every type; ids start at 1, id 0 is void.
    types: Vec<usize>,
}

impl<'a> Btf<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(data.len() > BTF_HEADER_LEN, "truncated BTF header");
        let header_len = read_u32(data, 4) as usize;
        let types_start = header_len + read_u32(data, 8) as usize;
        let types_end = types_start + read_u32(data, 12) as usize;
        let strings = header_len + read_u32(data, 16) as usize;
        ensure!(types_end <= data.len(), "truncated BTF types");

        let mut types = vec![0];
        let mut at = types_start;
        while at < types_end {
            types.push(at);
            let info = read_u32(data, at + 4);
            at += BTF_TYPE_LEN + trailing_len(info)?;
        }
        Ok(Self {
            data,
            strings,
            types,
        })
    }

    fn kind(&self, id: u32) -> u32 {
        if id == 0 {
            return 0;
        }
        kind(read_u32(self.data, self.types[id as usize] + 4))
    }

    fn vlen(&self, id: u32) -> usize {
        (read_u32(self.data, self.types[id as usize] + 4) & 0xffff) as usize
    }

    /// The size of a struct, or the type another type refers to.
    fn size_or_type(&self, id: u32) -> u32 {
        read_u32(self.data, self.types[id as usize] + 8)
    }

    fn string(&self, offset: u32) -> &'a str {
        let bytes = &self.data[self.strings + offset as usize..];
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        std::str::from_utf8(&bytes[..end]).unwrap_or_default()
    }

    fn name(&self, id: u32) -> &'a str {
        self.string(read_u32(self.data, self.types[id as usize]))
    }

    /// (name, type) of every member of a struct.
    fn members(&self, id: u32) -> impl Iterator<Item = (&'a str, u32)> + '_ {
        let base = self.types[id as usize] + BTF_TYPE_LEN;
        (0..self.vlen(id)).map(move |i| {
            let at = base + i * BTF_MEMBER_LEN;
            (
                self.string(read_u32(self.data, at)),
                read_u32(self.data, at + 4),
            )
        })
    }

    /// Resolves `int (*field)[N]`, how libbpf's `__uint` encodes N.
    fn uint_array(&self, member_type: u32) -> Option<u32> {
        if self.kind(member_type) != KIND_PTR {
            return None;
        }
        let array = self.size_or_type(member_type);
        (self.kind(array) == KIND_ARRAY).then_some(array)
    }

    fn nelems_offset(&self, array: u32) -> usize {
        self.types[array as usize] + BTF_ARRAY_NELEMS
    }

    fn ids(&self) -> impl Iterator<Item = u32> + use<> {
        1..self.types.len() as u32
    }

    fn internal_pins(&self) -> Result<InternalPins> {
        let mut pins = InternalPins {
            maps: BTreeSet::new(),
            nelems_offsets: BTreeSet::new(),
        };
        let mut pinned_structs = BTreeSet::new();
        let mut other_uses = BTreeSet::new();

        for id in self.ids().filter(|id| self.kind(*id) == KIND_STRUCT) {
            for (name, member_type) in self.members(id) {
                let Some(array) = self.uint_array(member_type) else {
                    continue;
                };
                let nelems = self.nelems_offset(array);
                if name == "pinning" && read_u32(self.data, nelems) == PIN_INTERNAL {
                    pinned_structs.insert(id);
                    pins.nelems_offsets.insert(nelems);
                } else {
                    other_uses.insert(nelems);
                }
            }
        }

        // clang emits one array type per distinct length, so a map with exactly
        // 100 entries would share the one being rewritten.
        if !pins.nelems_offsets.is_disjoint(&other_uses) {
            bail!("a map field other than pinning also has the value {PIN_INTERNAL}");
        }

        for id in self.ids().filter(|id| self.kind(*id) == KIND_VAR) {
            if pinned_structs.contains(&self.size_or_type(id)) {
                pins.maps.insert(self.name(id).to_owned());
            }
        }
        Ok(pins)
    }

    fn struct_sizes(&self) -> HashMap<String, usize> {
        self.ids()
            .filter(|id| self.kind(*id) == KIND_STRUCT)
            .map(|id| (self.name(id).to_owned(), self.size_or_type(id) as usize))
            .collect()
    }
}

fn kind(info: u32) -> u32 {
    (info >> 24) & 0x1f
}

fn trailing_len(info: u32) -> Result<usize> {
    let vlen = (info & 0xffff) as usize;
    Ok(match kind(info) {
        KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
        KIND_ARRAY => 12,
        KIND_STRUCT | KIND_UNION | KIND_DATASEC | KIND_ENUM64 => vlen * BTF_MEMBER_LEN,
        KIND_ENUM | KIND_FUNC_PROTO => vlen * BTF_ENUM_LEN,
        // PTR, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FLOAT, TYPE_TAG
        2 | 7..=12 | 16 | 18 => 0,
        other => bail!("unknown BTF kind {other}"),
    })
}

fn read_u32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().expect("four bytes"))
}
