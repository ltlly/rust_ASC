mod zip_fixture;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Output};

use rust_ASC::asc_client::apk_handler::ApkHandler;
use serde_json::Value;
use tempfile::tempdir;
use zip_fixture::{CompressionMethod, write_apk};

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust_ASC"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn assert_ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "CLI failed (code {:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        stdout(output),
        stderr(output)
    );
    stdout(output)
}

// =========================================================================
// Minimal standards-compliant binary resources.arsc builder
// =========================================================================

fn write_arsc_string_pool(strings: &[&str]) -> Vec<u8> {
    // RES_STRING_POOL_TYPE (0x0001), UTF-8 flag (0x0100)
    let mut string_data = Vec::new();
    let mut offsets = Vec::with_capacity(strings.len());
    for s in strings {
        offsets.push(string_data.len() as u32);
        let utf16_len = s.encode_utf16().count();
        let byte_len = s.len();
        assert!(utf16_len < 128 && byte_len < 128);
        string_data.push(utf16_len as u8);
        string_data.push(byte_len as u8);
        string_data.extend_from_slice(s.as_bytes());
        string_data.push(0);
    }
    while !string_data.len().is_multiple_of(4) {
        string_data.push(0);
    }
    let header_size: u16 = 28;
    let strings_start: u32 = u32::from(header_size) + (strings.len() as u32) * 4;
    let total_size: u32 = strings_start + string_data.len() as u32;

    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&0x0001u16.to_le_bytes()); // type = RES_STRING_POOL_TYPE
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // style_count
    out.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF-8 flag
    out.extend_from_slice(&strings_start.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styles_start
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&string_data);
    out
}

enum ArscEntrySpec {
    Default {
        key_idx: u32,
        data_type: u8,
        data: u32,
    },
    Compact {
        key_idx: u16,
        data_type: u8,
        data: u32,
    },
}

fn write_arsc_type_chunk(type_id: u8, entries: &[ArscEntrySpec]) -> Vec<u8> {
    // ResTable_type header (20 bytes) + ResTable_config (64 bytes) = 84 bytes
    let config_size: u32 = 64;
    let header_size: u16 = 20 + config_size as u16;
    let mut entry_offsets = Vec::with_capacity(entries.len());
    let mut entry_blob = Vec::new();
    for entry in entries {
        entry_offsets.push(entry_blob.len() as u32);
        match *entry {
            ArscEntrySpec::Default {
                key_idx,
                data_type,
                data,
            } => {
                // ResTable_entry (8 bytes) + Res_value (8 bytes)
                entry_blob.extend_from_slice(&8u16.to_le_bytes()); // size
                entry_blob.extend_from_slice(&0u16.to_le_bytes()); // flags
                entry_blob.extend_from_slice(&key_idx.to_le_bytes());
                entry_blob.extend_from_slice(&8u16.to_le_bytes()); // Res_value.size
                entry_blob.push(0); // res0
                entry_blob.push(data_type);
                entry_blob.extend_from_slice(&data.to_le_bytes());
            }
            ArscEntrySpec::Compact {
                key_idx,
                data_type,
                data,
            } => {
                // ResTable_entry compact (8 bytes total): key (u16), flags (FLAG_COMPACT | data_type<<8), data (u32)
                let flags: u16 = 0x0008 | (u16::from(data_type) << 8);
                entry_blob.extend_from_slice(&key_idx.to_le_bytes());
                entry_blob.extend_from_slice(&flags.to_le_bytes());
                entry_blob.extend_from_slice(&data.to_le_bytes());
            }
        }
    }

    let entries_start: u32 = u32::from(header_size) + (entries.len() as u32) * 4;
    let total_size: u32 = entries_start + entry_blob.len() as u32;

    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&0x0201u16.to_le_bytes()); // RES_TABLE_TYPE_TYPE
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.push(type_id);
    out.push(0); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&entries_start.to_le_bytes());
    // Default ResTable_config (64 bytes, starting with size = 64)
    out.extend_from_slice(&config_size.to_le_bytes());
    out.resize(out.len() + (config_size as usize - 4), 0);
    for off in entry_offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&entry_blob);
    out
}

fn write_arsc_type_spec(type_id: u8, entry_count: u32) -> Vec<u8> {
    let header_size: u16 = 16;
    let total_size: u32 = u32::from(header_size) + entry_count * 4;
    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&0x0202u16.to_le_bytes()); // RES_TABLE_TYPE_SPEC_TYPE
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.push(type_id);
    out.push(0);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.resize(total_size as usize, 0);
    out
}

/// Builds a binary `resources.arsc` with package `com.demo.app` (0x7f):
/// - `0x7f010000`: `R.string.api_host` = `"https://api.example.com"` (Default entry)
/// - `0x7f010001`: `R.string.app_name` = `"DemoApp"` (Compact entry!)
/// - `0x7f020000`: `R.id.login_btn` (dummy bool false -> omitted value)
/// - `0x7f020001`: `R.id.cancel_btn` (dummy bool false -> omitted value)
/// - `0x7f030000`: `R.color.accent` = `#ff112233`
/// - `0x7f040000`: `R.layout.activity_main` = `"res/layout/activity_main.xml"`
fn build_sample_arsc() -> Vec<u8> {
    let global_pool = write_arsc_string_pool(&[
        "https://api.example.com",
        "DemoApp",
        "res/layout/activity_main.xml",
    ]);
    let type_pool = write_arsc_string_pool(&["string", "id", "color", "layout"]);
    let key_pool = write_arsc_string_pool(&[
        "api_host",
        "app_name",
        "login_btn",
        "cancel_btn",
        "accent",
        "activity_main",
    ]);

    let spec_string = write_arsc_type_spec(1, 2);
    let type_string = write_arsc_type_chunk(
        1,
        &[
            ArscEntrySpec::Default {
                key_idx: 0,
                data_type: 0x03, // String
                data: 0,         // "https://api.example.com"
            },
            ArscEntrySpec::Compact {
                key_idx: 1,
                data_type: 0x03, // String
                data: 1,         // "DemoApp"
            },
        ],
    );
    let spec_id = write_arsc_type_spec(2, 2);
    let type_id = write_arsc_type_chunk(
        2,
        &[
            ArscEntrySpec::Default {
                key_idx: 2,
                data_type: 0x12, // Boolean(false) dummy id value
                data: 0,
            },
            ArscEntrySpec::Default {
                key_idx: 3,
                data_type: 0x12,
                data: 0,
            },
        ],
    );
    let spec_color = write_arsc_type_spec(3, 1);
    let type_color = write_arsc_type_chunk(
        3,
        &[ArscEntrySpec::Default {
            key_idx: 4,
            data_type: 0x1c, // ColorArgb8
            data: 0xff11_2233,
        }],
    );
    let spec_layout = write_arsc_type_spec(4, 1);
    let type_layout = write_arsc_type_chunk(
        4,
        &[ArscEntrySpec::Default {
            key_idx: 5,
            data_type: 0x03, // String
            data: 2,         // "res/layout/activity_main.xml"
        }],
    );

    let pkg_header_size: u16 = 288;
    let type_strings_off: u32 = u32::from(pkg_header_size);
    let key_strings_off: u32 = type_strings_off + type_pool.len() as u32;
    let mut pkg_body = Vec::new();
    pkg_body.extend_from_slice(&type_pool);
    pkg_body.extend_from_slice(&key_pool);
    pkg_body.extend_from_slice(&spec_string);
    pkg_body.extend_from_slice(&type_string);
    pkg_body.extend_from_slice(&spec_id);
    pkg_body.extend_from_slice(&type_id);
    pkg_body.extend_from_slice(&spec_color);
    pkg_body.extend_from_slice(&type_color);
    pkg_body.extend_from_slice(&spec_layout);
    pkg_body.extend_from_slice(&type_layout);
    let pkg_total_size: u32 = u32::from(pkg_header_size) + pkg_body.len() as u32;

    let mut pkg = Vec::with_capacity(pkg_total_size as usize);
    pkg.extend_from_slice(&0x0200u16.to_le_bytes()); // RES_TABLE_PACKAGE_TYPE
    pkg.extend_from_slice(&pkg_header_size.to_le_bytes());
    pkg.extend_from_slice(&pkg_total_size.to_le_bytes());
    pkg.extend_from_slice(&0x7fu32.to_le_bytes()); // package id
    let mut name_utf16 = [0u8; 256];
    for (i, unit) in "com.demo.app".encode_utf16().enumerate() {
        name_utf16[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    pkg.extend_from_slice(&name_utf16);
    pkg.extend_from_slice(&type_strings_off.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes()); // last_public_type
    pkg.extend_from_slice(&key_strings_off.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes()); // last_public_key
    pkg.extend_from_slice(&0u32.to_le_bytes()); // type_id_offset
    pkg.extend_from_slice(&pkg_body);

    let table_header_size: u16 = 12;
    let table_total_size: u32 =
        u32::from(table_header_size) + global_pool.len() as u32 + pkg.len() as u32;
    let mut out = Vec::with_capacity(table_total_size as usize);
    out.extend_from_slice(&0x0002u16.to_le_bytes()); // RES_TABLE_TYPE
    out.extend_from_slice(&table_header_size.to_le_bytes());
    out.extend_from_slice(&table_total_size.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // package_count = 1
    out.extend_from_slice(&global_pool);
    out.extend_from_slice(&pkg);
    out
}

// =========================================================================
// Flexible DEX builder for multi-DEX, fields, overloads, callgraph, and
// invoke-custom (DEX 038)
// =========================================================================

fn uleb(mut value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while value > 127 {
        out.push(((value & 127) | 128) as u8);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

fn align4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

struct ProtoSpec<'a> {
    shorty: &'a str,
    ret: &'a str,
    params: &'a [&'a str],
}

struct FieldSpec<'a> {
    class: &'a str,
    ty: &'a str,
    name: &'a str,
}

struct MethodSpec<'a> {
    class: &'a str,
    proto: usize,
    name: &'a str,
}

struct CodeSpec {
    regs: u16,
    ins: u16,
    outs: u16,
    insns: Vec<u16>,
}

struct EncodedFieldSpec {
    field_idx: u32,
    access: u32,
}

struct EncodedMethodSpec {
    method_idx: u32,
    access: u32,
    code: Option<CodeSpec>,
}

struct ClassSpec<'a> {
    descriptor: &'a str,
    super_descriptor: &'a str,
    access: u32,
    static_fields: Vec<EncodedFieldSpec>,
    instance_fields: Vec<EncodedFieldSpec>,
    direct_methods: Vec<EncodedMethodSpec>,
    virtual_methods: Vec<EncodedMethodSpec>,
}

struct MethodHandleSpec {
    kind: u16,
    member_idx: u16,
}

struct DexBuilder<'a> {
    strings: Vec<String>,
    types: Vec<String>,
    protos: Vec<ProtoSpec<'a>>,
    fields: Vec<FieldSpec<'a>>,
    methods: Vec<MethodSpec<'a>>,
    classes: Vec<ClassSpec<'a>>,
    method_handles: Vec<MethodHandleSpec>,
    call_sites: Vec<Vec<u8>>,
}

impl<'a> DexBuilder<'a> {
    fn new() -> Self {
        Self {
            strings: Vec::new(),
            types: Vec::new(),
            protos: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            classes: Vec::new(),
            method_handles: Vec::new(),
            call_sites: Vec::new(),
        }
    }

    fn str_idx(&mut self, s: &str) -> u32 {
        if let Some(pos) = self.strings.iter().position(|x| x == s) {
            return pos as u32;
        }
        self.strings.push(s.to_owned());
        (self.strings.len() - 1) as u32
    }

    fn type_idx(&mut self, desc: &str) -> u32 {
        if let Some(pos) = self.types.iter().position(|x| x == desc) {
            return pos as u32;
        }
        self.str_idx(desc);
        self.types.push(desc.to_owned());
        (self.types.len() - 1) as u32
    }

    fn add_proto(&mut self, shorty: &'a str, ret: &'a str, params: &'a [&'a str]) -> usize {
        self.str_idx(shorty);
        self.type_idx(ret);
        for p in params {
            self.type_idx(p);
        }
        self.protos.push(ProtoSpec { shorty, ret, params });
        self.protos.len() - 1
    }

    fn add_field(&mut self, class: &'a str, ty: &'a str, name: &'a str) -> u32 {
        self.type_idx(class);
        self.type_idx(ty);
        self.str_idx(name);
        self.fields.push(FieldSpec { class, ty, name });
        (self.fields.len() - 1) as u32
    }

    fn add_method(&mut self, class: &'a str, proto: usize, name: &'a str) -> u32 {
        self.type_idx(class);
        self.str_idx(name);
        self.methods.push(MethodSpec { class, proto, name });
        (self.methods.len() - 1) as u32
    }

    fn add_method_handle(&mut self, kind: u16, member_idx: u16) -> u32 {
        self.method_handles
            .push(MethodHandleSpec { kind, member_idx });
        (self.method_handles.len() - 1) as u32
    }

    fn add_call_site(&mut self, encoded_array: Vec<u8>) -> u32 {
        self.call_sites.push(encoded_array);
        (self.call_sites.len() - 1) as u32
    }

    fn build(mut self) -> Vec<u8> {
        let mut s_set = BTreeSet::new();
        for s in &self.strings {
            s_set.insert(s.clone());
        }
        for c in &self.classes {
            s_set.insert(c.descriptor.to_owned());
            s_set.insert(c.super_descriptor.to_owned());
        }
        let sorted_strings: Vec<String> = s_set.into_iter().collect();
        let str_id = |s: &str| -> u32 {
            sorted_strings
                .binary_search_by(|cand| cand.as_str().cmp(s))
                .expect("string exists") as u32
        };

        let mut t_set = BTreeSet::new();
        for t in &self.types {
            t_set.insert(t.clone());
        }
        for c in &self.classes {
            t_set.insert(c.descriptor.to_owned());
            t_set.insert(c.super_descriptor.to_owned());
        }
        let sorted_types: Vec<String> = t_set.into_iter().collect();
        let type_id = |t: &str| -> u32 {
            sorted_types
                .binary_search_by(|cand| cand.as_str().cmp(t))
                .expect("type exists") as u32
        };

        let version: &[u8; 8] = if self.call_sites.is_empty() && self.method_handles.is_empty() {
            b"dex\n035\0"
        } else {
            b"dex\n038\0"
        };

        let mut buf = vec![0u8; 0x70];
        buf[0..8].copy_from_slice(version);
        buf[36..40].copy_from_slice(&0x70u32.to_le_bytes());
        buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());

        let string_ids_off = buf.len() as u32;
        buf.resize(buf.len() + sorted_strings.len() * 4, 0);

        let type_ids_off = buf.len() as u32;
        for t in &sorted_types {
            buf.extend_from_slice(&str_id(t).to_le_bytes());
        }

        let proto_ids_off = if self.protos.is_empty() {
            0
        } else {
            buf.len() as u32
        };
        buf.resize(buf.len() + self.protos.len() * 12, 0);

        let field_ids_off = if self.fields.is_empty() {
            0
        } else {
            buf.len() as u32
        };
        for f in &self.fields {
            buf.extend_from_slice(&(type_id(f.class) as u16).to_le_bytes());
            buf.extend_from_slice(&(type_id(f.ty) as u16).to_le_bytes());
            buf.extend_from_slice(&str_id(f.name).to_le_bytes());
        }

        let method_ids_off = if self.methods.is_empty() {
            0
        } else {
            buf.len() as u32
        };
        for m in &self.methods {
            buf.extend_from_slice(&(type_id(m.class) as u16).to_le_bytes());
            buf.extend_from_slice(&(m.proto as u16).to_le_bytes());
            buf.extend_from_slice(&str_id(m.name).to_le_bytes());
        }

        let class_defs_off = if self.classes.is_empty() {
            0
        } else {
            buf.len() as u32
        };
        buf.resize(buf.len() + self.classes.len() * 32, 0);

        align4(&mut buf);
        let call_site_ids_off = if self.call_sites.is_empty() {
            0
        } else {
            buf.len() as u32
        };
        buf.resize(buf.len() + self.call_sites.len() * 4, 0);

        align4(&mut buf);
        let method_handles_off = if self.method_handles.is_empty() {
            0
        } else {
            buf.len() as u32
        };
        for mh in &self.method_handles {
            buf.extend_from_slice(&mh.kind.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&mh.member_idx.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
        }

        let data_off = buf.len() as u32;

        // Proto parameter type_lists
        for (i, p) in self.protos.iter().enumerate() {
            let params_off = if p.params.is_empty() {
                0
            } else {
                align4(&mut buf);
                let off = buf.len() as u32;
                buf.extend_from_slice(&(p.params.len() as u32).to_le_bytes());
                for pt in p.params {
                    buf.extend_from_slice(&(type_id(pt) as u16).to_le_bytes());
                }
                off
            };
            let entry = proto_ids_off as usize + i * 12;
            buf[entry..entry + 4].copy_from_slice(&str_id(p.shorty).to_le_bytes());
            buf[entry + 4..entry + 8].copy_from_slice(&type_id(p.ret).to_le_bytes());
            buf[entry + 8..entry + 12].copy_from_slice(&params_off.to_le_bytes());
        }

        // String data
        for (i, s) in sorted_strings.iter().enumerate() {
            let off = buf.len() as u32;
            let entry = string_ids_off as usize + i * 4;
            buf[entry..entry + 4].copy_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(&uleb(s.encode_utf16().count()));
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
        }

        // Call site encoded arrays (NOTE: string indices inside call_sites are not used here;
        // method_handle / proto indices are stable!)
        for (i, arr) in self.call_sites.iter().enumerate() {
            let off = buf.len() as u32;
            let entry = call_site_ids_off as usize + i * 4;
            buf[entry..entry + 4].copy_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(arr);
        }

        // Code items & class data
        let classes = std::mem::take(&mut self.classes);
        let mut class_data_offs = Vec::with_capacity(classes.len());
        let mut code_item_count = 0u32;
        let mut code_item_start = 0u32;
        for c in &classes {
            let mut direct_codes = Vec::new();
            for m in &c.direct_methods {
                let off = match &m.code {
                    Some(code) => {
                        align4(&mut buf);
                        let o = buf.len() as u32;
                        if code_item_count == 0 {
                            code_item_start = o;
                        }
                        code_item_count += 1;
                        buf.extend_from_slice(&code.regs.to_le_bytes());
                        buf.extend_from_slice(&code.ins.to_le_bytes());
                        buf.extend_from_slice(&code.outs.to_le_bytes());
                        buf.extend_from_slice(&0u16.to_le_bytes()); // tries_size
                        buf.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
                        buf.extend_from_slice(&(code.insns.len() as u32).to_le_bytes());
                        for &u in &code.insns {
                            buf.extend_from_slice(&u.to_le_bytes());
                        }
                        o
                    }
                    None => 0,
                };
                direct_codes.push(off);
            }
            let mut virtual_codes = Vec::new();
            for m in &c.virtual_methods {
                let off = match &m.code {
                    Some(code) => {
                        align4(&mut buf);
                        let o = buf.len() as u32;
                        if code_item_count == 0 {
                            code_item_start = o;
                        }
                        code_item_count += 1;
                        buf.extend_from_slice(&code.regs.to_le_bytes());
                        buf.extend_from_slice(&code.ins.to_le_bytes());
                        buf.extend_from_slice(&code.outs.to_le_bytes());
                        buf.extend_from_slice(&0u16.to_le_bytes());
                        buf.extend_from_slice(&0u32.to_le_bytes());
                        buf.extend_from_slice(&(code.insns.len() as u32).to_le_bytes());
                        for &u in &code.insns {
                            buf.extend_from_slice(&u.to_le_bytes());
                        }
                        o
                    }
                    None => 0,
                };
                virtual_codes.push(off);
            }

            let cd_off = buf.len() as u32;
            class_data_offs.push(cd_off);
            buf.extend_from_slice(&uleb(c.static_fields.len()));
            buf.extend_from_slice(&uleb(c.instance_fields.len()));
            buf.extend_from_slice(&uleb(c.direct_methods.len()));
            buf.extend_from_slice(&uleb(c.virtual_methods.len()));
            let mut prev = 0u32;
            for f in &c.static_fields {
                buf.extend_from_slice(&uleb((f.field_idx - prev) as usize));
                buf.extend_from_slice(&uleb(f.access as usize));
                prev = f.field_idx;
            }
            let mut prev = 0u32;
            for f in &c.instance_fields {
                buf.extend_from_slice(&uleb((f.field_idx - prev) as usize));
                buf.extend_from_slice(&uleb(f.access as usize));
                prev = f.field_idx;
            }
            let mut prev = 0u32;
            for (m, &code_off) in c.direct_methods.iter().zip(&direct_codes) {
                buf.extend_from_slice(&uleb((m.method_idx - prev) as usize));
                buf.extend_from_slice(&uleb(m.access as usize));
                buf.extend_from_slice(&uleb(code_off as usize));
                prev = m.method_idx;
            }
            let mut prev = 0u32;
            for (m, &code_off) in c.virtual_methods.iter().zip(&virtual_codes) {
                buf.extend_from_slice(&uleb((m.method_idx - prev) as usize));
                buf.extend_from_slice(&uleb(m.access as usize));
                buf.extend_from_slice(&uleb(code_off as usize));
                prev = m.method_idx;
            }
        }

        for (i, c) in classes.iter().enumerate() {
            let entry = class_defs_off as usize + i * 32;
            buf[entry..entry + 4].copy_from_slice(&type_id(c.descriptor).to_le_bytes());
            buf[entry + 4..entry + 8].copy_from_slice(&c.access.to_le_bytes());
            buf[entry + 8..entry + 12].copy_from_slice(&type_id(c.super_descriptor).to_le_bytes());
            buf[entry + 12..entry + 16].copy_from_slice(&0u32.to_le_bytes());
            buf[entry + 16..entry + 20].copy_from_slice(&u32::MAX.to_le_bytes());
            buf[entry + 20..entry + 24].copy_from_slice(&0u32.to_le_bytes());
            buf[entry + 24..entry + 28].copy_from_slice(&class_data_offs[i].to_le_bytes());
            buf[entry + 28..entry + 32].copy_from_slice(&0u32.to_le_bytes());
        }

        // Map list
        align4(&mut buf);
        let map_off = buf.len() as u32;
        let mut map_items: Vec<(u16, u32, u32)> = vec![(0x0000, 1, 0)];
        if !sorted_strings.is_empty() {
            map_items.push((0x0001, sorted_strings.len() as u32, string_ids_off));
        }
        if !sorted_types.is_empty() {
            map_items.push((0x0002, sorted_types.len() as u32, type_ids_off));
        }
        if !self.protos.is_empty() {
            map_items.push((0x0003, self.protos.len() as u32, proto_ids_off));
        }
        if !self.fields.is_empty() {
            map_items.push((0x0004, self.fields.len() as u32, field_ids_off));
        }
        if !self.methods.is_empty() {
            map_items.push((0x0005, self.methods.len() as u32, method_ids_off));
        }
        if !classes.is_empty() {
            map_items.push((0x0006, classes.len() as u32, class_defs_off));
        }
        if !self.call_sites.is_empty() {
            map_items.push((0x0007, self.call_sites.len() as u32, call_site_ids_off));
        }
        if !self.method_handles.is_empty() {
            map_items.push((0x0008, self.method_handles.len() as u32, method_handles_off));
        }
        if code_item_count > 0 {
            map_items.push((0x2001, code_item_count, code_item_start));
        }
        map_items.push((0x1000, 1, map_off));

        buf.extend_from_slice(&(map_items.len() as u32).to_le_bytes());
        for (ty, size, off) in map_items {
            buf.extend_from_slice(&ty.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&size.to_le_bytes());
            buf.extend_from_slice(&off.to_le_bytes());
        }

        let file_size = buf.len() as u32;
        let data_size = file_size - data_off;
        buf[32..36].copy_from_slice(&file_size.to_le_bytes());
        buf[52..56].copy_from_slice(&map_off.to_le_bytes());
        buf[56..60].copy_from_slice(&(sorted_strings.len() as u32).to_le_bytes());
        buf[60..64].copy_from_slice(&string_ids_off.to_le_bytes());
        buf[64..68].copy_from_slice(&(sorted_types.len() as u32).to_le_bytes());
        buf[68..72].copy_from_slice(&type_ids_off.to_le_bytes());
        buf[72..76].copy_from_slice(&(self.protos.len() as u32).to_le_bytes());
        buf[76..80].copy_from_slice(&proto_ids_off.to_le_bytes());
        buf[80..84].copy_from_slice(&(self.fields.len() as u32).to_le_bytes());
        buf[84..88].copy_from_slice(&field_ids_off.to_le_bytes());
        buf[88..92].copy_from_slice(&(self.methods.len() as u32).to_le_bytes());
        buf[92..96].copy_from_slice(&method_ids_off.to_le_bytes());
        buf[96..100].copy_from_slice(&(classes.len() as u32).to_le_bytes());
        buf[100..104].copy_from_slice(&class_defs_off.to_le_bytes());
        buf[104..108].copy_from_slice(&data_size.to_le_bytes());
        buf[108..112].copy_from_slice(&data_off.to_le_bytes());
        buf
    }
}

fn enc_u32_val(val_type: u8, v: u32) -> Vec<u8> {
    let bytes = v.to_le_bytes();
    let mut len = 4;
    while len > 1 && bytes[len - 1] == 0 {
        len -= 1;
    }
    let header = val_type | (((len - 1) as u8) << 5);
    let mut out = vec![header];
    out.extend_from_slice(&bytes[..len]);
    out
}

/// Builds a DEX containing:
/// - `Lcom/demo/Service;`:
///   - `usedField: I`, `unusedField: I`
///   - `process(I)I`: reads `this.usedField`, returns `0x7f020000` (`R.id.login_btn`)
///   - `process(Ljava/lang/String;)I`: returns `0x7f010000` (`R.string.api_host`)
///   - `getAppNameId()I`: returns `0x7f010001` (`R.string.app_name` - compact ARSC entry!)
///   - `getAndroidContentId()I`: returns `0x01020002` (`android.R.id.content`)
///   - `unrelatedHuge()V`: returns void
/// - `LLoginActivity;` (starts with 'L' to verify normalization!)
///   - `onCreate()V`: calls `Service.process(I)I`
fn build_resources_and_methods_dex() -> Vec<u8> {
    let mut b = DexBuilder::new();
    let p_i_i = b.add_proto("II", "I", &["I"]);
    let p_str_i = b.add_proto("IL", "I", &["Ljava/lang/String;"]);
    let p_ret_i = b.add_proto("I", "I", &[]);
    let p_void = b.add_proto("V", "V", &[]);

    let used_field = b.add_field("Lcom/demo/Service;", "I", "usedField");
    let unused_field = b.add_field("Lcom/demo/Service;", "I", "unusedField");

    let proc_int = b.add_method("Lcom/demo/Service;", p_i_i, "process");
    let proc_str = b.add_method("Lcom/demo/Service;", p_str_i, "process");
    let get_app_name = b.add_method("Lcom/demo/Service;", p_ret_i, "getAppNameId");
    let get_sys_id = b.add_method("Lcom/demo/Service;", p_ret_i, "getAndroidContentId");
    let unrelated = b.add_method("Lcom/demo/Service;", p_void, "unrelatedHuge");
    let login_on_create = b.add_method("LLoginActivity;", p_void, "onCreate");

    b.classes.push(ClassSpec {
        descriptor: "Lcom/demo/Service;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![
            EncodedFieldSpec {
                field_idx: used_field,
                access: 0x0001,
            },
            EncodedFieldSpec {
                field_idx: unused_field,
                access: 0x0001,
            },
        ],
        direct_methods: vec![
            EncodedMethodSpec {
                method_idx: get_app_name,
                access: 0x0009,
                code: Some(CodeSpec {
                    regs: 1,
                    ins: 0,
                    outs: 0,
                    insns: vec![
                        0x0014, 0x0001, 0x7f01, // const v0, 0x7f010001 (R.string.app_name)
                        0x000f, // return v0
                    ],
                }),
            },
            EncodedMethodSpec {
                method_idx: get_sys_id,
                access: 0x0009,
                code: Some(CodeSpec {
                    regs: 1,
                    ins: 0,
                    outs: 0,
                    insns: vec![
                        0x0014, 0x0002, 0x0102, // const v0, 0x01020002 (android.R.id.content)
                        0x000f,
                    ],
                }),
            },
            EncodedMethodSpec {
                method_idx: unrelated,
                access: 0x0009,
                code: Some(CodeSpec {
                    regs: 1,
                    ins: 0,
                    outs: 0,
                    insns: vec![0x000e],
                }),
            },
        ],
        virtual_methods: vec![
            EncodedMethodSpec {
                method_idx: proc_int,
                access: 0x0001,
                code: Some(CodeSpec {
                    regs: 3, // v0 local, v1=this, v2=p1
                    ins: 2,
                    outs: 0,
                    insns: vec![
                        0x1052, used_field as u16, // 0..2: iget v0, v1, usedField
                        0x0038, 0x0003, // 2..4: if-eqz v0, +3 (to unit 5)
                        0x000f, // 4..5: return v0
                        0x0014, 0x0000, 0x7f02, // 5..8: const v0, 0x7f020000 (R.id.login_btn)
                        0x000f, // 8..9: return v0
                    ],
                }),
            },
            EncodedMethodSpec {
                method_idx: proc_str,
                access: 0x0001,
                code: Some(CodeSpec {
                    regs: 3,
                    ins: 2,
                    outs: 0,
                    insns: vec![
                        0x0014, 0x0000, 0x7f01, // const v0, 0x7f010000 (R.string.api_host)
                        0x000f,
                    ],
                }),
            },
        ],
    });

    b.classes.push(ClassSpec {
        descriptor: "LLoginActivity;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![],
        virtual_methods: vec![EncodedMethodSpec {
            method_idx: login_on_create,
            access: 0x0001,
            code: Some(CodeSpec {
                regs: 3,
                ins: 1,
                outs: 2,
                insns: vec![
                    0x0012, // const/4 v0, 0
                    0x0112, // const/4 v1, 0
                    0x206e, proc_int as u16, 0x0010, // invoke-virtual {v0, v1}, Service.process(I)I
                    0x000e, // return-void
                ],
            }),
        }],
    });

    b.build()
}

/// Builds a DEX for field read/write separation tests:
/// - `Lcom/demo/Vault;` with `secret: Ljava/lang/String;` and static `count: I`
/// - `Reader.readOnly()` -> `iget-object` + `sget`
/// - `Writer.writeOnly()` -> `iput-object` + `sput`
/// - `ReadWriter.both()` -> `iget-object` + `iput-object`
fn build_field_access_dex() -> Vec<u8> {
    let mut b = DexBuilder::new();
    let p_void = b.add_proto("V", "V", &[]);
    let p_vault = b.add_proto("VL", "V", &["Lcom/demo/Vault;"]);

    let f_secret = b.add_field("Lcom/demo/Vault;", "Ljava/lang/String;", "secret");
    let f_count = b.add_field("Lcom/demo/Vault;", "I", "count");

    let m_read = b.add_method("Lcom/demo/Reader;", p_vault, "readOnly");
    let m_write = b.add_method("Lcom/demo/Writer;", p_vault, "writeOnly");
    let m_both = b.add_method("Lcom/demo/ReadWriter;", p_vault, "both");
    let m_static_read = b.add_method("Lcom/demo/Reader;", p_void, "readCount");
    let m_static_write = b.add_method("Lcom/demo/Writer;", p_void, "writeCount");

    b.classes.push(ClassSpec {
        descriptor: "Lcom/demo/Vault;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![EncodedFieldSpec {
            field_idx: f_count,
            access: 0x0009,
        }],
        instance_fields: vec![EncodedFieldSpec {
            field_idx: f_secret,
            access: 0x0001,
        }],
        direct_methods: vec![],
        virtual_methods: vec![],
    });
    b.classes.push(ClassSpec {
        descriptor: "Lcom/demo/Reader;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![
            EncodedMethodSpec {
                method_idx: m_read,
                access: 0x0009,
                code: Some(CodeSpec {
                    regs: 2, // v0 local, v1 param Vault
                    ins: 1,
                    outs: 0,
                    insns: vec![
                        0x1054, f_secret as u16, // iget-object v0, v1, secret
                        0x000e,
                    ],
                }),
            },
            EncodedMethodSpec {
                method_idx: m_static_read,
                access: 0x0009,
                code: Some(CodeSpec {
                    regs: 1,
                    ins: 0,
                    outs: 0,
                    insns: vec![
                        0x0060, f_count as u16, // sget v0, count
                        0x000e,
                    ],
                }),
            },
        ],
        virtual_methods: vec![],
    });
    b.classes.push(ClassSpec {
        descriptor: "Lcom/demo/Writer;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![
            EncodedMethodSpec {
                method_idx: m_write,
                access: 0x0009,
                code: Some(CodeSpec {
                    regs: 2, // v0 local, v1 param Vault
                    ins: 1,
                    outs: 0,
                    insns: vec![
                        0x0012, // const/4 v0, 0
                        0x105b, f_secret as u16, // iput-object v0, v1, secret
                        0x000e,
                    ],
                }),
            },
            EncodedMethodSpec {
                method_idx: m_static_write,
                access: 0x0009,
                code: Some(CodeSpec {
                    regs: 1,
                    ins: 0,
                    outs: 0,
                    insns: vec![
                        0x1012, // const/4 v0, 1
                        0x0067, f_count as u16, // sput v0, count
                        0x000e,
                    ],
                }),
            },
        ],
        virtual_methods: vec![],
    });
    b.classes.push(ClassSpec {
        descriptor: "Lcom/demo/ReadWriter;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![EncodedMethodSpec {
            method_idx: m_both,
            access: 0x0009,
            code: Some(CodeSpec {
                regs: 2,
                ins: 1,
                outs: 0,
                insns: vec![
                    0x1054, f_secret as u16, // iget-object v0, v1, secret
                    0x105b, f_secret as u16, // iput-object v0, v1, secret
                    0x000e,
                ],
            }),
        }],
        virtual_methods: vec![],
    });

    b.build()
}

/// Builds 2 DEX files for multi-DEX callgraph testing (including cycle, external, and invoke-custom):
/// - `classes.dex`:
///   - `A.entry()V` -> calls `B.step1()V`
///   - `B.step1()V` -> calls `C.step2()V`
///   - `C.step2()V` -> calls `A.entry()V` (cycle!) AND `Ljava/lang/System;->currentTimeMillis()J` (external!)
///   - `D.lambdaCaller()Ljava/lang/Runnable;` -> `invoke-custom` (`LambdaMetafactory`) targeting `B.step1()V`
/// - `classes2.dex`:
///   - `E.crossDexCaller()V` -> calls `A.entry()V`
fn build_callgraph_multidex() -> (Vec<u8>, Vec<u8>) {
    let mut d1 = DexBuilder::new();
    let p_void = d1.add_proto("V", "V", &[]);
    let p_long = d1.add_proto("J", "J", &[]);
    let p_runnable = d1.add_proto("L", "Ljava/lang/Runnable;", &[]);

    let m_a = d1.add_method("Lcom/cg/A;", p_void, "entry");
    let m_b = d1.add_method("Lcom/cg/B;", p_void, "step1");
    let m_c = d1.add_method("Lcom/cg/C;", p_void, "step2");
    let m_sys = d1.add_method("Ljava/lang/System;", p_long, "currentTimeMillis");
    let m_bsm = d1.add_method("Ljava/lang/invoke/LambdaMetafactory;", p_void, "metafactory");
    let m_d = d1.add_method("Lcom/cg/D;", p_runnable, "lambdaCaller");

    let mh_bsm = d1.add_method_handle(0x04, m_bsm as u16);
    let mh_impl_b = d1.add_method_handle(0x04, m_b as u16);

    // call_site[0]: [bsm_handle, method_name_idx(unused=0), method_type(p_runnable), sam(p_void), impl(mh_impl_b), inst(p_void)]
    let mut cs = uleb(6);
    cs.extend(enc_u32_val(0x16, mh_bsm)); // METHOD_HANDLE
    cs.extend(enc_u32_val(0x17, 0)); // STRING (any valid string index)
    cs.extend(enc_u32_val(0x15, p_runnable as u32)); // METHOD_TYPE
    cs.extend(enc_u32_val(0x15, p_void as u32)); // static_args[0]
    cs.extend(enc_u32_val(0x16, mh_impl_b)); // static_args[1] = impl B.step1()V
    cs.extend(enc_u32_val(0x15, p_void as u32)); // static_args[2]
    let cs_idx = d1.add_call_site(cs);

    d1.classes.push(ClassSpec {
        descriptor: "Lcom/cg/A;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![EncodedMethodSpec {
            method_idx: m_a,
            access: 0x0009,
            code: Some(CodeSpec {
                regs: 1,
                ins: 0,
                outs: 0,
                insns: vec![
                    0x0071, m_b as u16, 0x0000, // invoke-static B.step1()
                    0x000e,
                ],
            }),
        }],
        virtual_methods: vec![],
    });
    d1.classes.push(ClassSpec {
        descriptor: "Lcom/cg/B;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![EncodedMethodSpec {
            method_idx: m_b,
            access: 0x0009,
            code: Some(CodeSpec {
                regs: 1,
                ins: 0,
                outs: 0,
                insns: vec![
                    0x0071, m_c as u16, 0x0000, // invoke-static C.step2()
                    0x000e,
                ],
            }),
        }],
        virtual_methods: vec![],
    });
    d1.classes.push(ClassSpec {
        descriptor: "Lcom/cg/C;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![EncodedMethodSpec {
            method_idx: m_c,
            access: 0x0009,
            code: Some(CodeSpec {
                regs: 2,
                ins: 0,
                outs: 0,
                insns: vec![
                    0x0071, m_a as u16, 0x0000, // invoke-static A.entry() (cycle)
                    0x0071, m_sys as u16, 0x0000, // invoke-static System.currentTimeMillis() (external)
                    0x000e,
                ],
            }),
        }],
        virtual_methods: vec![],
    });
    d1.classes.push(ClassSpec {
        descriptor: "Lcom/cg/D;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![EncodedMethodSpec {
            method_idx: m_d,
            access: 0x0009,
            code: Some(CodeSpec {
                regs: 1,
                ins: 0,
                outs: 0,
                insns: vec![
                    0x00fc, cs_idx as u16, 0x0000, // invoke-custom {}, cs@0
                    0x000c, // move-result-object v0
                    0x0011, // return-object v0
                ],
            }),
        }],
        virtual_methods: vec![],
    });

    let mut d2 = DexBuilder::new();
    let p2_void = d2.add_proto("V", "V", &[]);
    let m2_a = d2.add_method("Lcom/cg/A;", p2_void, "entry");
    let m2_e = d2.add_method("Lcom/cg/E;", p2_void, "crossDexCaller");
    d2.classes.push(ClassSpec {
        descriptor: "Lcom/cg/E;",
        super_descriptor: "Ljava/lang/Object;",
        access: 0x0001,
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: vec![EncodedMethodSpec {
            method_idx: m2_e,
            access: 0x0009,
            code: Some(CodeSpec {
                regs: 1,
                ins: 0,
                outs: 0,
                insns: vec![
                    0x0071, m2_a as u16, 0x0000, // invoke-static A.entry()
                    0x000e,
                ],
            }),
        }],
        virtual_methods: vec![],
    });

    (d1.build(), d2.build())
}

// =========================================================================
// Integration Tests
// =========================================================================

#[test]
fn resources_arsc_lazy_mmap_resolution_listres_findres_getclass_and_export() {
    let dir = tempdir().unwrap();
    let dex = build_resources_and_methods_dex();
    let arsc = build_sample_arsc();

    for (label, compression) in [
        ("stored", CompressionMethod::Stored),
        ("deflated", CompressionMethod::Deflated),
    ] {
        let apk_dir = dir.path().join(label);
        std::fs::create_dir_all(&apk_dir).unwrap();
        let apk = apk_dir.join("app.apk");
        write_apk(
            &apk,
            &[("classes.dex", &dex), ("resources.arsc", &arsc)],
            compression,
        );
        let apk_s = apk.to_str().unwrap();

        // 1. LRU cache lazy loading via library API
        let handler = ApkHandler::new(apk_s, false, 2);
        let table1 = handler.try_require_resources().unwrap();
        let table2 = handler.try_require_resources().unwrap();
        assert!(std::sync::Arc::ptr_eq(&table1, &table2));
        assert_eq!(table1.len(), 6);

        // 2. listres CLI (text, filtered, JSON, -o)
        let listed = assert_ok(&run_cli(&["listres", apk_s]));
        assert!(listed.contains("0x7f010000 | R.string.api_host | https://api.example.com"), "{listed}");
        assert!(listed.contains("0x7f010001 | R.string.app_name | DemoApp"), "{listed}");
        assert!(listed.contains("0x7f020000 | R.id.login_btn"), "{listed}");
        assert!(!listed.contains("R.id.login_btn | false"), "id must omit dummy bool: {listed}");
        assert!(listed.contains("0x7f030000 | R.color.accent | #ff112233"), "{listed}");
        assert!(listed.contains("0x7f040000 | R.layout.activity_main | res/layout/activity_main.xml"), "{listed}");

        let strings_only = assert_ok(&run_cli(&["listres", "--type", "string", "--prefix", "api_", apk_s]));
        assert_eq!(
            strings_only.trim(),
            "0x7f010000 | R.string.api_host | https://api.example.com"
        );

        let list_json: Value =
            serde_json::from_str(&assert_ok(&run_cli(&["listres", "--json", apk_s]))).unwrap();
        assert_eq!(list_json.as_array().unwrap().len(), 6);

        // 3. findres bidirectional lookup (hex ID, decimal ID, system ID, name, value)
        let by_hex = assert_ok(&run_cli(&["findres", apk_s, "0x7f010000"]));
        assert!(by_hex.contains("R.string.api_host"), "{by_hex}");

        let dec_id = 0x7f01_0001u32.to_string();
        let by_dec = assert_ok(&run_cli(&["findres", "--id", &dec_id, apk_s]));
        assert!(by_dec.contains("R.string.app_name | DemoApp"), "{by_dec}");

        let by_sys = assert_ok(&run_cli(&["findres", "--id", "0x01020002", apk_s]));
        assert!(by_sys.contains("android.R.id.content"), "{by_sys}");

        let by_val = assert_ok(&run_cli(&["findres", "--value", "api.example.com", "--json", apk_s]));
        let val_json: Value = serde_json::from_str(&by_val).unwrap();
        assert_eq!(val_json.as_array().unwrap().len(), 1);
        assert_eq!(val_json[0]["symbol"], "R.string.api_host");
        assert_eq!(val_json[0]["hex_id"], "0x7f010000");

        // 4. getclass text & --json auto-resolves R.* + string values + android.R.* with exact spans
        let cls_text = assert_ok(&run_cli(&["getclass", apk_s, "com.demo.Service"]));
        assert!(
            cls_text.contains("R.string.api_host /* \"https://api.example.com\" */"),
            "expected resolved string resource:\n{cls_text}"
        );
        assert!(
            cls_text.contains("R.string.app_name /* \"DemoApp\" */"),
            "expected resolved compact ARSC string resource:\n{cls_text}"
        );
        assert!(
            cls_text.contains("R.id.login_btn"),
            "expected resolved id resource:\n{cls_text}"
        );
        assert!(
            cls_text.contains("android.R.id.content"),
            "expected resolved android framework resource:\n{cls_text}"
        );

        let cls_json: Value = serde_json::from_str(&assert_ok(&run_cli(&[
            "getclass",
            "--json",
            apk_s,
            "com.demo.Service",
        ])))
        .unwrap();
        let src = cls_json[0]["source"].as_str().unwrap();
        let res_refs = cls_json[0]["resource_references"].as_array().unwrap();
        assert_eq!(res_refs.len(), 4, "expected 4 resolved resource_references: {res_refs:?}");
        for r in res_refs {
            let start = r["start"].as_u64().unwrap() as usize;
            let end = r["end"].as_u64().unwrap() as usize;
            let sym = r["symbol"].as_str().unwrap();
            assert_eq!(&src[start..end], sym, "resource span mismatch for {r}");
        }

        // Verify zero disk cache files created next to APK before export
        assert_eq!(std::fs::read_dir(&apk_dir).unwrap().count(), 1);

        // 5. export also resolves R.* in exported .java files
        let export_dir = dir.path().join(format!("export_{label}"));
        assert_ok(&run_cli(&[
            "export",
            "--thread",
            "1",
            apk_s,
            export_dir.to_str().unwrap(),
        ]));
        let exported = std::fs::read_to_string(export_dir.join("com/demo/Service.java")).unwrap();
        assert!(exported.contains("R.string.api_host"), "{exported}");
        assert!(exported.contains("R.id.login_btn"), "{exported}");
    }
}

#[test]
fn getmethod_disambiguates_overloads_prunes_context_and_guides_on_missing() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("methods.apk");
    write_apk(
        &apk,
        &[
            ("classes.dex", &build_resources_and_methods_dex()),
            ("resources.arsc", &build_sample_arsc()),
        ],
        CompressionMethod::Deflated,
    );
    let apk_s = apk.to_str().unwrap();

    // Overload selected via --descriptor
    let str_overload = assert_ok(&run_cli(&[
        "getmethod",
        apk_s,
        "com.demo.Service",
        "process",
        "--descriptor",
        "(Ljava/lang/String;)I",
    ]));
    assert!(str_overload.contains("class Service"), "{str_overload}");
    assert!(str_overload.contains("R.string.api_host"), "{str_overload}");
    assert!(!str_overload.contains("R.id.login_btn"), "other overload leaked:\n{str_overload}");
    assert!(!str_overload.contains("unrelatedHuge"), "unrelated method leaked:\n{str_overload}");
    assert!(!str_overload.contains("unusedField"), "unused field leaked:\n{str_overload}");

    // Overload selected via combined Class->method(param-only)
    let int_overload = assert_ok(&run_cli(&[
        "getmethod",
        apk_s,
        "Lcom/demo/Service;->process(I)",
    ]));
    assert!(int_overload.contains("R.id.login_btn"), "{int_overload}");
    assert!(int_overload.contains("usedField"), "referenced field should be kept:\n{int_overload}");
    assert!(!int_overload.contains("unusedField"), "{int_overload}");
    assert!(!int_overload.contains("R.string.api_host"), "{int_overload}");

    // All overloads via --json
    let both_json: Value = serde_json::from_str(&assert_ok(&run_cli(&[
        "getmethod",
        "--json",
        apk_s,
        "com.demo.Service",
        "process",
    ])))
    .unwrap();
    assert_eq!(both_json["class"], "Lcom/demo/Service;");
    assert_eq!(both_json["dex"], "classes.dex");
    assert_eq!(both_json["matched_methods"].as_array().unwrap().len(), 2);
    assert_eq!(both_json["resource_references"].as_array().unwrap().len(), 2);

    // Missing method produces actionable error listing available methods
    let missing = run_cli(&["getmethod", apk_s, "com.demo.Service", "noSuchMethod"]);
    assert_eq!(missing.status.code(), Some(1));
    let err = stderr(&missing);
    assert!(err.contains("Available methods:"), "{err}");
    assert!(err.contains("process(I)I"), "{err}");
    assert!(err.contains("process(Ljava/lang/String;)I"), "{err}");
}

#[test]
fn findrefs_field_separates_read_and_write_in_text_and_json() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("fields.apk");
    write_apk(
        &apk,
        &[("classes.dex", &build_field_access_dex())],
        CompressionMethod::Stored,
    );
    let apk_s = apk.to_str().unwrap();

    // --access read
    let reads = assert_ok(&run_cli(&[
        "findrefs",
        apk_s,
        "field",
        "secret",
        "--class",
        "com.demo.Vault",
        "--access",
        "read",
    ]));
    assert!(reads.contains("Lcom/demo/Reader;->readOnly | access=read"), "{reads}");
    assert!(reads.contains("Lcom/demo/ReadWriter;->both | access=read"), "{reads}");
    assert!(!reads.contains("Writer;->writeOnly"), "{reads}");

    // --access write
    let writes = assert_ok(&run_cli(&[
        "findrefs",
        apk_s,
        "field",
        "secret",
        "--class",
        "com.demo.Vault",
        "--access",
        "write",
    ]));
    assert!(writes.contains("Lcom/demo/Writer;->writeOnly | access=write"), "{writes}");
    assert!(writes.contains("Lcom/demo/ReadWriter;->both | access=write"), "{writes}");
    assert!(!writes.contains("Reader;->readOnly"), "{writes}");

    // --access all with --json (also verifies static sget/sput and combined read,write)
    let all_json: Value = serde_json::from_str(&assert_ok(&run_cli(&[
        "findrefs",
        "--json",
        apk_s,
        "field",
        "secret",
        "--class",
        "com.demo.Vault",
        "--access",
        "all",
    ])))
    .unwrap();
    let records = all_json.as_array().unwrap();
    assert_eq!(records.len(), 3, "{records:?}");
    let find_rec = |caller: &str| {
        records
            .iter()
            .find(|r| r["caller"] == caller)
            .unwrap_or_else(|| panic!("missing caller {caller} in {records:?}"))
    };
    assert_eq!(find_rec("Lcom/demo/Reader;->readOnly")["access"], serde_json::json!(["read"]));
    assert_eq!(find_rec("Lcom/demo/Writer;->writeOnly")["access"], serde_json::json!(["write"]));
    assert_eq!(
        find_rec("Lcom/demo/ReadWriter;->both")["access"],
        serde_json::json!(["read", "write"])
    );
    assert_eq!(
        find_rec("Lcom/demo/ReadWriter;->both")["field_accesses"][0]["access"],
        serde_json::json!(["read", "write"])
    );

    // Static field sget vs sput
    let static_reads = assert_ok(&run_cli(&[
        "findrefs",
        apk_s,
        "field",
        "com.demo.Vault->count:I",
        "--access",
        "read",
    ]));
    assert!(static_reads.contains("Reader;->readCount"), "{static_reads}");
    assert!(!static_reads.contains("Writer;->writeCount"), "{static_reads}");

    let static_writes = assert_ok(&run_cli(&[
        "findrefs",
        apk_s,
        "field",
        "com.demo.Vault->count:int",
        "--access",
        "write",
    ]));
    assert!(static_writes.contains("Writer;->writeCount"), "{static_writes}");
    assert!(!static_writes.contains("Reader;->readCount"), "{static_writes}");

    // Invalid --access value gives friendly error
    let bad = run_cli(&["findrefs", apk_s, "field", "secret", "--access", "bogus"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(stderr(&bad).contains("Expected one of: read, write, all"));
}

#[test]
fn callgraph_traces_multidex_callers_callees_cycles_lambdas_and_limits() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("cg.apk");
    let (dex1, dex2) = build_callgraph_multidex();
    write_apk(
        &apk,
        &[("classes.dex", &dex1), ("classes2.dex", &dex2)],
        CompressionMethod::Deflated,
    );
    let apk_s = apk.to_str().unwrap();

    // 1. Callees with depth=3: A -> B -> C -> {A [cycle], System.currentTimeMillis [external]}
    let callees_tree = assert_ok(&run_cli(&[
        "callgraph",
        "--direction",
        "callees",
        "--depth",
        "3",
        apk_s,
        "com.cg.A",
        "entry",
    ]));
    assert!(callees_tree.contains("Lcom/cg/A;->entry()V [classes.dex]"), "{callees_tree}");
    assert!(callees_tree.contains("  -> Lcom/cg/B;->step1()V [classes.dex]"), "{callees_tree}");
    assert!(callees_tree.contains("    -> Lcom/cg/C;->step2()V [classes.dex]"), "{callees_tree}");
    assert!(callees_tree.contains("      -> Lcom/cg/A;->entry()V [classes.dex] [cycle]"), "{callees_tree}");
    assert!(
        callees_tree.contains("Ljava/lang/System;->currentTimeMillis()J [external]"),
        "{callees_tree}"
    );

    let callees_json: Value = serde_json::from_str(&assert_ok(&run_cli(&[
        "callgraph",
        "--direction",
        "callees",
        "--depth",
        "3",
        "--json",
        apk_s,
        "com.cg.A",
        "entry",
    ])))
    .unwrap();
    assert_eq!(callees_json["direction"], "callees");
    assert_eq!(callees_json["truncated"], false);
    assert!(
        callees_json["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["from"] == "Lcom/cg/C;->step2()V"
                && e["to"] == "Lcom/cg/A;->entry()V"
                && e["cycle"] == true),
        "{callees_json}"
    );
    assert!(
        callees_json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"] == "Ljava/lang/System;->currentTimeMillis()J" && n["external"] == true),
        "{callees_json}"
    );

    // 2. Depth cap (--depth 1) stops at B.step1
    let depth1: Value = serde_json::from_str(&assert_ok(&run_cli(&[
        "callgraph",
        "--direction",
        "callees",
        "--depth",
        "1",
        "--json",
        apk_s,
        "com.cg.A",
        "entry",
    ])))
    .unwrap();
    assert_eq!(depth1["nodes"].as_array().unwrap().len(), 2);

    // 3. Node cap (--max-nodes 2) truncates deterministically
    let capped: Value = serde_json::from_str(&assert_ok(&run_cli(&[
        "callgraph",
        "--direction",
        "callees",
        "--depth",
        "3",
        "--max-nodes",
        "2",
        "--json",
        apk_s,
        "com.cg.A",
        "entry",
    ])))
    .unwrap();
    assert_eq!(capped["truncated"], true);
    assert_eq!(capped["nodes"].as_array().unwrap().len(), 2);

    // 4. Callers across multi-DEX + invoke-custom LambdaMetafactory!
    let callers_tree = assert_ok(&run_cli(&[
        "callgraph",
        "--direction",
        "callers",
        "--depth",
        "2",
        apk_s,
        "Lcom/cg/B;->step1()V",
    ]));
    assert!(callers_tree.contains("<- Lcom/cg/A;->entry()V [classes.dex]"), "{callers_tree}");
    assert!(
        callers_tree.contains("<- Lcom/cg/D;->lambdaCaller()Ljava/lang/Runnable; [classes.dex]"),
        "expected invoke-custom LambdaMetafactory caller:\n{callers_tree}"
    );
    assert!(
        callers_tree.contains("<- Lcom/cg/E;->crossDexCaller()V [classes2.dex]"),
        "expected cross-DEX caller at depth 2:\n{callers_tree}"
    );
}

#[test]
fn agent_input_normalization_handles_l_names_signatures_spaces_and_clear_errors() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("norm.apk");
    write_apk(
        &apk,
        &[("classes.dex", &build_resources_and_methods_dex())],
        CompressionMethod::Stored,
    );
    let apk_s = apk.to_str().unwrap();

    // L-prefixed top-level class name `LoginActivity` (would previously fail!)
    let login_src = assert_ok(&run_cli(&["getclass", apk_s, "  LoginActivity  "]));
    assert!(login_src.contains("class LoginActivity"), "{login_src}");

    let list_l = assert_ok(&run_cli(&["listclass", "--prefix", "Login", apk_s]));
    assert_eq!(list_l.trim(), "LLoginActivity;");

    let methods_l = assert_ok(&run_cli(&["listmethod", "--class", " LoginActivity ", apk_s]));
    assert_eq!(methods_l.trim(), "LLoginActivity;->onCreate()V");

    // findrefs method with attached signature disambiguates overloads cleanly!
    let ref_int = assert_ok(&run_cli(&[
        "findrefs",
        apk_s,
        "method",
        "  process(I)I  ",
        "--class",
        " com.demo.Service ",
    ]));
    assert!(ref_int.contains("LLoginActivity;->onCreate"), "{ref_int}");

    let ref_str = assert_ok(&run_cli(&[
        "findrefs",
        apk_s,
        "method",
        "process(Ljava/lang/String;)I",
        "--class",
        "Lcom/demo/Service;",
    ]));
    assert!(ref_str.trim().is_empty(), "String overload has no callers: {ref_str}");

    // Combined Class->method(Args)Ret form in findrefs method
    let ref_combined = assert_ok(&run_cli(&[
        "findrefs",
        apk_s,
        "method",
        "Lcom/demo/Service;->process(I)I",
    ]));
    assert!(ref_combined.contains("LLoginActivity;->onCreate"), "{ref_combined}");

    // Helpful actionable errors
    let bad_class = run_cli(&["getclass", apk_s, "Lcom/demo/Service;->process(I)I"]);
    assert_eq!(bad_class.status.code(), Some(1));
    assert!(stderr(&bad_class).contains("getmethod"), "{}", stderr(&bad_class));

    let bad_parens = run_cli(&["findrefs", apk_s, "method", "process(Ljava/lang/String;"]);
    assert_eq!(bad_parens.status.code(), Some(1));
    assert!(stderr(&bad_parens).contains("missing closing ')'"), "{}", stderr(&bad_parens));

    let missing_method_arg = run_cli(&["getmethod", apk_s, "com.demo.Service"]);
    assert_eq!(missing_method_arg.status.code(), Some(1));
    assert!(
        stderr(&missing_method_arg).contains("Method name is required"),
        "{}",
        stderr(&missing_method_arg)
    );

    // Non-existent APK with findres / listres returns clean error
    let missing_apk = Path::new("/nonexistent/does_not_exist.apk");
    let res_err = run_cli(&["listres", missing_apk.to_str().unwrap()]);
    assert_eq!(res_err.status.code(), Some(1));
    assert!(stderr(&res_err).contains("cannot open APK"), "{}", stderr(&res_err));
}
