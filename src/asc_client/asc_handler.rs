// Auth: MG1937
// Strict 1:1 translation from Python asc_handler.py

use std::collections::HashMap;
use std::sync::Arc;

use serde::Serialize;

use crate::asc_core::core::dex::dex_manager::DexManager;
use crate::asc_core::findrefs::findrefs_manager::{
    FindRefInput, FindRefManager, FindRefResult,
};
use crate::asc_core::findrefs::locator::field_locator::FieldAccess;
use crate::asc_core::findrefs::scan::code_item_scan::{
    is_field_read_opcode, is_field_write_opcode,
};
use crate::asc_core::utils::decompiler::{
    MemberReference, MethodDecompileOutput, ResourceReference, ResourceResolver,
    decompile_dex_bytes_full, decompile_dex_bytes_with_resources, decompile_methods_from_dex,
};
use crate::asc_core::utils::tinydex::DEX;

#[derive(Clone, Debug, Default)]
pub struct FindRefsDisplayOptions {
    pub max_match: Option<usize>,
    pub no_match: bool,
    pub field_access: FieldAccess,
    pub method_descriptor: Option<String>,
    pub field_type: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct FieldAccessEntry {
    pub field: String,
    pub access: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FindRefJsonRecord {
    pub dex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matched: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub field_accesses: Vec<FieldAccessEntry>,
}

impl FindRefJsonRecord {
    pub fn format_line(&self, no_match: bool) -> String {
        if let (Some(class), Some(relation), Some(target)) =
            (self.class.as_deref(), self.relation.as_deref(), self.target.as_deref())
        {
            return format!("{} | {} {} {}", self.dex, class, relation, target);
        }
        let caller = self.caller.as_deref().unwrap_or_default();
        if !self.access.is_empty() {
            let access_str = self.access.join(",");
            if no_match {
                return format!("{} | {} | access={}", self.dex, caller, access_str);
            }
            let detail = if !self.field_accesses.is_empty() {
                self.field_accesses
                    .iter()
                    .map(|entry| format!("{} [{}]", entry.field, entry.access.join(",")))
                    .collect::<Vec<_>>()
                    .join("; ")
            } else {
                self.matched.join("; ")
            };
            return format!(
                "{} | {} | access={} | matched=({})",
                self.dex, caller, access_str, detail
            );
        }
        if no_match {
            format!("{} | {}", self.dex, caller)
        } else {
            format!("{} | {} | matched=({})", self.dex, caller, self.matched.join("; "))
        }
    }
}

fn access_mask_to_labels(mask: u8) -> Vec<&'static str> {
    let mut labels = Vec::new();
    if (mask & 1) != 0 {
        labels.push("read");
    }
    if (mask & 2) != 0 {
        labels.push("write");
    }
    labels
}

fn opcode_to_access_mask(opcode: u8) -> u8 {
    let mut mask = 0u8;
    if is_field_read_opcode(opcode) {
        mask |= 1;
    }
    if is_field_write_opcode(opcode) {
        mask |= 2;
    }
    mask
}

fn truncate_chars(text: &str, max_chars: Option<usize>) -> String {
    let Some(limit) = max_chars else {
        return text.to_owned();
    };
    let mut chars = text.char_indices();
    if let Some((byte_idx, _)) = chars.nth(limit) {
        let mut out = text[..byte_idx].to_owned();
        out.push_str("...");
        out
    } else {
        text.to_owned()
    }
}

// -----------------------------------------------------------------

/// Core orchestrator integrating DexManager, FindRefManager and decompiler
pub struct AscHandler {
    pub debug: bool,
}

impl AscHandler {
    pub fn new(debug: bool) -> Self {
        AscHandler { debug }
    }

    /// Extract and decompile the specified class.
    pub fn getclass(&self, dex_buf: &[u8], dalvik_class: &str) -> String {
        self.getclass_with_resources(dex_buf, dalvik_class, None)
    }

    pub fn getclass_with_resources(
        &self,
        dex_buf: &[u8],
        dalvik_class: &str,
        resources: Option<Arc<dyn ResourceResolver>>,
    ) -> String {
        let direct = decompile_dex_bytes_with_resources(dex_buf, dalvik_class, resources.clone());
        if !direct.starts_with("/* RadGuard decompiler error:")
            && !direct.starts_with("Error: Class ")
        {
            if self.debug {
                eprintln!("[Decompiler] path=direct class={dalvik_class}");
            }
            return direct;
        }
        if self.debug {
            eprintln!(
                "[Decompiler] path=fallback reason={} class={dalvik_class}",
                direct.lines().next().unwrap_or("direct decompile failed")
            );
        }
        let mut manager = DexManager::from_bytes(dex_buf.to_vec(), self.debug);
        let new_dex_bytes = manager.extract_and_rebuild(dalvik_class);
        decompile_dex_bytes_with_resources(&new_dex_bytes, dalvik_class, resources)
    }

    pub fn getclass_with_metadata(
        &self,
        dex_buf: &[u8],
        dalvik_class: &str,
    ) -> (String, Vec<MemberReference>) {
        let (source, refs, _) = self.getclass_with_full_metadata(dex_buf, dalvik_class, None);
        (source, refs)
    }

    pub fn getclass_with_full_metadata(
        &self,
        dex_buf: &[u8],
        dalvik_class: &str,
        resources: Option<Arc<dyn ResourceResolver>>,
    ) -> (String, Vec<MemberReference>, Vec<ResourceReference>) {
        let (direct_source, direct_refs, direct_res) =
            decompile_dex_bytes_full(dex_buf, dalvik_class, resources.clone());
        if !direct_source.starts_with("/* RadGuard decompiler error:")
            && !direct_source.starts_with("Error: Class ")
        {
            if self.debug {
                eprintln!("[Decompiler] path=direct class={dalvik_class}");
            }
            return (direct_source, direct_refs, direct_res);
        }
        if self.debug {
            eprintln!(
                "[Decompiler] path=fallback reason={} class={dalvik_class}",
                direct_source
                    .lines()
                    .next()
                    .unwrap_or("direct decompile failed")
            );
        }
        let mut manager = DexManager::from_bytes(dex_buf.to_vec(), self.debug);
        let new_dex_bytes = manager.extract_and_rebuild(dalvik_class);
        decompile_dex_bytes_full(&new_dex_bytes, dalvik_class, resources)
    }

    pub fn getclass_from_decompiler(
        &self,
        decompiler: &radguard::Decompiler<'_>,
        dex_buf: &[u8],
        dalvik_class: &str,
    ) -> (String, Vec<MemberReference>) {
        let (source, refs, _) =
            self.getclass_from_decompiler_full(decompiler, dex_buf, dalvik_class, None);
        (source, refs)
    }

    pub fn getclass_from_decompiler_full(
        &self,
        decompiler: &radguard::Decompiler<'_>,
        dex_buf: &[u8],
        dalvik_class: &str,
        resources: Option<Arc<dyn ResourceResolver>>,
    ) -> (String, Vec<MemberReference>, Vec<ResourceReference>) {
        match decompiler.decompile_class(dalvik_class) {
            Ok(Some(output)) => {
                if self.debug {
                    eprintln!("[Decompiler] path=direct class={dalvik_class}");
                }
                (
                    output.source,
                    output.member_references,
                    output.resource_references,
                )
            }
            Ok(None) => {
                if self.debug {
                    eprintln!(
                        "[Decompiler] path=fallback reason=class not found in direct DEX table class={dalvik_class}"
                    );
                }
                let mut manager = DexManager::from_bytes(dex_buf.to_vec(), self.debug);
                let new_dex_bytes = manager.extract_and_rebuild(dalvik_class);
                decompile_dex_bytes_full(&new_dex_bytes, dalvik_class, resources)
            }
            Err(error) => {
                if self.debug {
                    eprintln!("[Decompiler] path=fallback reason={error} class={dalvik_class}");
                }
                let mut manager = DexManager::from_bytes(dex_buf.to_vec(), self.debug);
                let new_dex_bytes = manager.extract_and_rebuild(dalvik_class);
                decompile_dex_bytes_full(&new_dex_bytes, dalvik_class, resources)
            }
        }
    }

    pub fn getmethod_with_resources(
        &self,
        dex_buf: &[u8],
        dalvik_class: &str,
        method_name: &str,
        descriptor: Option<&str>,
        resources: Option<Arc<dyn ResourceResolver>>,
    ) -> Result<Option<MethodDecompileOutput>, String> {
        match decompile_methods_from_dex(
            dex_buf,
            dalvik_class,
            method_name,
            descriptor,
            resources.clone(),
        ) {
            Ok(Some(output)) => Ok(Some(output)),
            Ok(None) => Ok(None),
            Err(direct_err) => {
                if self.debug {
                    eprintln!(
                        "[Decompiler] getmethod fallback reason={direct_err} class={dalvik_class} method={method_name}"
                    );
                }
                let mut manager = DexManager::from_bytes(dex_buf.to_vec(), self.debug);
                let new_dex_bytes = manager.extract_and_rebuild(dalvik_class);
                decompile_methods_from_dex(
                    &new_dex_bytes,
                    dalvik_class,
                    method_name,
                    descriptor,
                    resources,
                )
            }
        }
    }

    fn _format_method(&self, dex: &DEX, midx: usize) -> String {
        let method = dex.get_method(midx as u32);
        format!("{}->{}", method.cls().fullname, method.name())
    }

    fn _format_matched_name(&self, dex: &DEX, find_type: &str, idx: usize) -> String {
        match find_type {
            "string" => dex.get_string(idx).value,
            "type" => dex.get_type(idx as u32).descriptor,
            "method" => {
                let method = dex.get_method(idx as u32);
                format!("{}->{}", method.cls().fullname, method.name())
            }
            _ => {
                // field
                let field = dex.get_field(idx as u32);
                format!("{}->{}", field.cls().fullname, field.name())
            }
        }
    }

    /// Find references and return formatted result lines
    pub fn findrefs(
        &self,
        dex_name: &str,
        dex_buf: &[u8],
        find_type: &str,
        find: &FindRefInput,
        aggregate: bool,
    ) -> Vec<String> {
        let dex = DEX::parse(dex_buf, dex_name);
        self._findrefs(dex_name, &dex, find_type, find, aggregate)
    }

    pub fn findrefs_vec(
        &self,
        dex_name: &str,
        dex_buf: Vec<u8>,
        find_type: &str,
        find: &FindRefInput,
        aggregate: bool,
    ) -> Vec<String> {
        let dex = DEX::from_vec(dex_buf, dex_name);
        self._findrefs(dex_name, &dex, find_type, find, aggregate)
    }

    pub(crate) fn _findrefs(
        &self,
        dex_name: &str,
        dex: &DEX,
        find_type: &str,
        find: &FindRefInput,
        aggregate: bool,
    ) -> Vec<String> {
        self._findrefs_with_options(
            dex_name,
            dex,
            find_type,
            find,
            aggregate,
            &FindRefsDisplayOptions::default(),
        )
    }

    pub(crate) fn _findrefs_with_options(
        &self,
        dex_name: &str,
        dex: &DEX,
        find_type: &str,
        find: &FindRefInput,
        aggregate: bool,
        display: &FindRefsDisplayOptions,
    ) -> Vec<String> {
        let records = self._findrefs_records(dex_name, dex, find_type, find, aggregate, display);
        records
            .into_iter()
            .map(|record| record.format_line(display.no_match))
            .collect()
    }

    pub(crate) fn _findrefs_records(
        &self,
        dex_name: &str,
        dex: &DEX,
        find_type: &str,
        find: &FindRefInput,
        aggregate: bool,
        display: &FindRefsDisplayOptions,
    ) -> Vec<FindRefJsonRecord> {
        let mut ref_manager = FindRefManager::new(dex, self.debug);
        let profile = std::env::var_os("RASC_PROFILE").is_some();
        let tf0 = profile.then(std::time::Instant::now);
        let output = ref_manager.find_ref_with_options(
            find,
            true,
            display.field_access,
            display.method_descriptor.as_deref(),
            display.field_type.as_deref(),
        );
        let tf1 = profile.then(std::time::Instant::now);

        let Some(output) = output else {
            return Vec::new();
        };

        if profile {
            eprintln!(
                "[PROF] find_ref={:.3}ms",
                (tf1.unwrap() - tf0.unwrap()).as_secs_f64() * 1e3
            );
        }
        let out = match output {
            FindRefResult::ClassDefs(class_idxs) => {
                let (target, verb) = if find_type == "extends" {
                    (find.extends.as_deref(), "extends")
                } else {
                    (find.impl_.as_deref(), "implements")
                };
                let Some(target) = target else {
                    return Vec::new();
                };
                return class_idxs
                    .into_iter()
                    .map(|class_idx| FindRefJsonRecord {
                        dex: dex_name.to_owned(),
                        caller: None,
                        class: Some(dex.get_type(class_idx).descriptor),
                        relation: Some(verb.to_owned()),
                        target: Some(target.to_owned()),
                        matched: Vec::new(),
                        access: Vec::new(),
                        field_accesses: Vec::new(),
                    })
                    .collect();
            }
            FindRefResult::Refs(out) => out,
        };
        let matched_idxs: Vec<usize> = out.mark_idx.iter().map(|&x| x as usize).collect();
        let matched_opcodes = &out.mark_opcode;

        let mids: &Vec<Option<Vec<u32>>> = match find_type {
            "string" => &out.string,
            "type" => &out.type_,
            "method" => &out.method,
            "field" => &out.field,
            _ => return Vec::new(),
        };

        if matched_idxs.is_empty() {
            return Vec::new();
        }

        let is_field = find_type == "field";
        let format_match = |idx: usize| -> String {
            let raw = self._format_matched_name(dex, find_type, idx);
            if find_type == "string" {
                truncate_chars(&raw, display.max_match)
            } else {
                raw
            }
        };

        if !aggregate {
            let mut ret = Vec::new();
            for (i, mid_entry) in mids.iter().enumerate() {
                let idx = matched_idxs.get(i).copied().unwrap_or(0);
                let name = format_match(idx);
                let matched = if display.no_match {
                    Vec::new()
                } else {
                    vec![name.clone()]
                };
                let mask = if is_field {
                    opcode_to_access_mask(matched_opcodes.get(i).copied().unwrap_or(0))
                } else {
                    0
                };
                let access = access_mask_to_labels(mask);
                let field_accesses = if is_field && !access.is_empty() {
                    vec![FieldAccessEntry {
                        field: name,
                        access: access.clone(),
                    }]
                } else {
                    Vec::new()
                };
                let Some(mid_list) = mid_entry else {
                    continue;
                };
                for &mid in mid_list {
                    ret.push(FindRefJsonRecord {
                        dex: dex_name.to_owned(),
                        caller: Some(self._format_method(dex, mid as usize)),
                        class: None,
                        relation: None,
                        target: None,
                        matched: matched.clone(),
                        access: access.clone(),
                        field_accesses: field_accesses.clone(),
                    });
                }
            }
            return ret;
        }

        // aggregate = true
        let mut grouped: HashMap<usize, HashMap<usize, u8>> = HashMap::new();
        for (i, mid_entry) in mids.iter().enumerate() {
            let idx = matched_idxs.get(i).copied().unwrap_or(0);
            let mask = if is_field {
                opcode_to_access_mask(matched_opcodes.get(i).copied().unwrap_or(0))
            } else {
                0
            };
            let Some(mid_list) = mid_entry else {
                continue;
            };
            for &mid in mid_list {
                *grouped
                    .entry(mid as usize)
                    .or_default()
                    .entry(idx)
                    .or_default() |= mask;
            }
        }

        let mut ret = Vec::new();
        let mut sorted_mids: Vec<usize> = grouped.keys().copied().collect();
        sorted_mids.sort_unstable();
        for mid in sorted_mids {
            let idx_map = &grouped[&mid];
            let mut sorted_idxs: Vec<(usize, u8)> = idx_map.iter().map(|(&k, &v)| (k, v)).collect();
            sorted_idxs.sort_by_key(|&(idx, _)| idx);

            let mut union_mask = 0u8;
            let mut matched = Vec::new();
            let mut field_accesses = Vec::new();
            for (idx, mask) in sorted_idxs {
                union_mask |= mask;
                let formatted = format_match(idx);
                if !display.no_match {
                    matched.push(formatted.clone());
                }
                if is_field {
                    let labels = access_mask_to_labels(mask);
                    if !labels.is_empty() {
                        field_accesses.push(FieldAccessEntry {
                            field: formatted,
                            access: labels,
                        });
                    }
                }
            }
            ret.push(FindRefJsonRecord {
                dex: dex_name.to_owned(),
                caller: Some(self._format_method(dex, mid)),
                class: None,
                relation: None,
                target: None,
                matched,
                access: access_mask_to_labels(union_mask),
                field_accesses,
            });
        }
        ret
    }
}
