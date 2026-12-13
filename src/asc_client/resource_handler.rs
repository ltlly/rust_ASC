use std::collections::HashMap;

use apk_info_axml::ARSC;
use apk_info_axml::structs::{
    ResTableConfig, ResTableEntry, ResourceValue, ResourceValueType, system_types,
};
use radguard::{ResolvedResource, ResourceResolver};
use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ResourceEntry {
    pub id: u32,
    pub hex_id: String,
    pub package: String,
    pub package_id: u8,
    pub res_type: String,
    pub name: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
}

impl ResourceEntry {
    pub fn format_line(&self) -> String {
        match &self.value {
            Some(value) if !value.is_empty() => {
                format!("{} | {} | {}", self.hex_id, self.symbol, value)
            }
            _ => format!("{} | {}", self.hex_id, self.symbol),
        }
    }
}

#[derive(Debug, Default)]
pub struct ResourceTable {
    entries: Vec<ResourceEntry>,
    by_id: HashMap<u32, usize>,
}

impl ResourceTable {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let mut slice = bytes;
        let arsc = ARSC::new(&mut slice)
            .map_err(|error| format!("cannot parse resources.arsc: {error:?}"))?;

        let default_config = ResTableConfig::default();
        let mut by_id_map: HashMap<u32, (bool, ResourceEntry)> = HashMap::new();

        let mut packages: Vec<_> = arsc.packages().collect();
        packages.sort_by_key(|pkg| pkg.header.id);

        for pkg in packages {
            let pkg_id = (pkg.header.id & 0xff) as u8;
            let pkg_name = pkg.header.name();

            // 优先扫描默认配置，再补充其他配置独有的条目或值
            let mut configs: Vec<(&ResTableConfig, &HashMap<u8, apk_info_axml::structs::ResTableTypeEntries>)> =
                pkg.resources.iter().collect();
            configs.sort_by_key(|(cfg, _)| usize::from(**cfg != default_config));

            for (config, type_map) in configs {
                let is_default = *config == default_config;
                let mut type_ids: Vec<u8> = type_map.keys().copied().collect();
                type_ids.sort_unstable();

                for type_id in type_ids {
                    let Some(type_entries) = type_map.get(&type_id) else {
                        continue;
                    };
                    let Some(res_type) = pkg.type_strings.get(type_id.saturating_sub(1) as u32)
                    else {
                        continue;
                    };

                    for (pos, entry) in type_entries.entries.iter().enumerate() {
                        if matches!(entry, ResTableEntry::NoEntry) {
                            continue;
                        }
                        let entry_id = match &type_entries.entry_ids {
                            Some(ids) => match ids.get(pos).copied() {
                                Some(id) => id,
                                None => continue,
                            },
                            None => match u16::try_from(pos) {
                                Ok(id) => id,
                                Err(_) => continue,
                            },
                        };

                        let key_index = match entry {
                            ResTableEntry::Default(e) => e.index,
                            ResTableEntry::Compact(e) => u32::from(e.key),
                            ResTableEntry::Complex(e) => e.index,
                            ResTableEntry::NoEntry => continue,
                        };
                        let Some(key_name) = pkg.key_strings.get(key_index) else {
                            continue;
                        };

                        let id = (u32::from(pkg_id) << 24)
                            | (u32::from(type_id) << 16)
                            | u32::from(entry_id);

                        let (value, value_type) = decode_entry_value(&arsc, entry, res_type, id);

                        if let Some((existing_is_default, existing)) = by_id_map.get_mut(&id) {
                            if !*existing_is_default && is_default {
                                existing.value = value;
                                existing.value_type = value_type;
                                *existing_is_default = true;
                            } else if existing.value.is_none() && value.is_some() {
                                existing.value = value;
                                if existing.value_type.is_none() {
                                    existing.value_type = value_type;
                                }
                            }
                            continue;
                        }

                        let symbol = if pkg_id == 0x01 {
                            format!("android.R.{res_type}.{key_name}")
                        } else {
                            format!("R.{res_type}.{key_name}")
                        };
                        by_id_map.insert(
                            id,
                            (
                                is_default,
                                ResourceEntry {
                                    id,
                                    hex_id: format!("0x{id:08x}"),
                                    package: pkg_name.clone(),
                                    package_id: pkg_id,
                                    res_type: res_type.clone(),
                                    name: key_name.clone(),
                                    symbol,
                                    value,
                                    value_type,
                                },
                            ),
                        );
                    }
                }
            }
        }

        let mut entries: Vec<ResourceEntry> =
            by_id_map.into_values().map(|(_, entry)| entry).collect();
        entries.sort_by_key(|entry| entry.id);
        let by_id: HashMap<u32, usize> = entries
            .iter()
            .enumerate()
            .map(|(idx, entry)| (entry.id, idx))
            .collect();

        Ok(Self { entries, by_id })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[ResourceEntry] {
        &self.entries
    }

    pub fn get(&self, id: u32) -> Option<&ResourceEntry> {
        self.by_id.get(&id).map(|&idx| &self.entries[idx])
    }

    pub fn get_including_system(&self, id: u32) -> Option<ResourceEntry> {
        if let Some(entry) = self.get(id) {
            return Some(entry.clone());
        }
        resolve_android_system_entry(id)
    }

    pub fn list(&self, res_type: Option<&str>, prefix: Option<&str>) -> Vec<&ResourceEntry> {
        let res_type_norm = res_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let prefix_norm = prefix.map(str::trim).filter(|s| !s.is_empty());

        self.entries
            .iter()
            .filter(|entry| matches_type_and_prefix(entry, res_type_norm.as_deref(), prefix_norm))
            .collect()
    }

    pub fn find(
        &self,
        query: Option<&str>,
        id: Option<u32>,
        res_type: Option<&str>,
        prefix: Option<&str>,
        value: Option<&str>,
    ) -> Vec<ResourceEntry> {
        let res_type_norm = res_type
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let prefix_norm = prefix.map(str::trim).filter(|s| !s.is_empty());
        let value_norm = value
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let query_trimmed = query.map(str::trim).filter(|s| !s.is_empty());

        let parsed_query_id = id.or_else(|| query_trimmed.and_then(parse_resource_id));
        if let Some(target_id) = parsed_query_id {
            let Some(entry) = self.get_including_system(target_id) else {
                return Vec::new();
            };
            if !matches_type_and_prefix(&entry, res_type_norm.as_deref(), prefix_norm) {
                return Vec::new();
            }
            if let Some(ref val_needle) = value_norm
                && !entry
                    .value
                    .as_deref()
                    .is_some_and(|v| v.to_lowercase().contains(val_needle.as_str()))
            {
                return Vec::new();
            }
            return vec![entry];
        }

        let query_lower = query_trimmed.map(str::to_lowercase);
        self.entries
            .iter()
            .filter(|entry| {
                if !matches_type_and_prefix(entry, res_type_norm.as_deref(), prefix_norm) {
                    return false;
                }
                if let Some(ref val_needle) = value_norm
                    && !entry
                        .value
                        .as_deref()
                        .is_some_and(|v| v.to_lowercase().contains(val_needle.as_str()))
                {
                    return false;
                }
                if let Some(ref q) = query_lower {
                    let slash_name = format!("{}/{}", entry.res_type, entry.name);
                    let matches_symbol = entry.symbol.to_lowercase().contains(q.as_str())
                        || slash_name.to_lowercase().contains(q.as_str())
                        || entry.name.to_lowercase().contains(q.as_str())
                        || entry.hex_id.contains(q.as_str());
                    let matches_val = entry
                        .value
                        .as_deref()
                        .is_some_and(|v| v.to_lowercase().contains(q.as_str()));
                    if !matches_symbol && !matches_val {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }
}

impl ResourceResolver for ResourceTable {
    fn resolve_resource(&self, id: u32) -> Option<ResolvedResource> {
        if let Some(entry) = self.get(id) {
            let is_string = entry.value_type.as_deref() == Some("string");
            let value = if should_annotate_inline(entry) {
                entry.value.clone()
            } else {
                None
            };
            return Some(ResolvedResource {
                symbol: entry.symbol.clone(),
                value,
                is_string,
            });
        }
        if (id >> 24) == 0x01
            && let Some(raw) = system_types::get_type_name(&id)
        {
            let symbol = format_android_system_symbol(raw);
            return Some(ResolvedResource {
                symbol,
                value: None,
                is_string: false,
            });
        }
        None
    }
}

pub fn parse_resource_id(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).ok();
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u32>().ok();
    }
    None
}

fn should_annotate_inline(entry: &ResourceEntry) -> bool {
    if entry.res_type == "id" || entry.value.as_deref().is_none_or(str::is_empty) {
        return false;
    }
    matches!(
        entry.value_type.as_deref(),
        Some("string" | "color" | "bool" | "int" | "float" | "dimen" | "fraction" | "reference")
    )
}

fn matches_type_and_prefix(
    entry: &ResourceEntry,
    res_type_lower: Option<&str>,
    prefix: Option<&str>,
) -> bool {
    if let Some(t) = res_type_lower
        && !entry.res_type.eq_ignore_ascii_case(t)
    {
        return false;
    }
    if let Some(p) = prefix {
        let slash_name = format!("{}/{}", entry.res_type, entry.name);
        if !entry.name.starts_with(p)
            && !entry.symbol.starts_with(p)
            && !slash_name.starts_with(p)
        {
            return false;
        }
    }
    true
}

fn format_android_system_symbol(raw: &str) -> String {
    let stripped = raw.strip_prefix("android:").unwrap_or(raw);
    if let Some((ty, name)) = stripped.split_once('/') {
        format!("android.R.{ty}.{name}")
    } else {
        format!("android.R.{stripped}")
    }
}

fn resolve_android_system_entry(id: u32) -> Option<ResourceEntry> {
    if (id >> 24) != 0x01 {
        return None;
    }
    let raw = system_types::get_type_name(&id)?;
    let stripped = raw.strip_prefix("android:").unwrap_or(raw);
    let (res_type, name) = stripped.split_once('/')?;
    Some(ResourceEntry {
        id,
        hex_id: format!("0x{id:08x}"),
        package: "android".to_owned(),
        package_id: 0x01,
        res_type: res_type.to_owned(),
        name: name.to_owned(),
        symbol: format!("android.R.{res_type}.{name}"),
        value: None,
        value_type: None,
    })
}

fn decode_entry_value(
    arsc: &ARSC,
    entry: &ResTableEntry,
    res_type: &str,
    id: u32,
) -> (Option<String>, Option<String>) {
    match entry {
        ResTableEntry::Default(e) => decode_resource_value(arsc, &e.value, res_type, id),
        ResTableEntry::Compact(e) => {
            let val = ResourceValue {
                size: 8,
                res: 0,
                data_type: ResourceValueType::from((e.flags >> 8) as u8),
                data: e.data,
            };
            decode_resource_value(arsc, &val, res_type, id)
        }
        ResTableEntry::Complex(_) => (None, Some("complex".to_owned())),
        ResTableEntry::NoEntry => (None, None),
    }
}

fn decode_resource_value(
    arsc: &ARSC,
    val: &ResourceValue,
    res_type: &str,
    id: u32,
) -> (Option<String>, Option<String>) {
    if res_type == "id"
        && matches!(
            val.data_type,
            ResourceValueType::Boolean | ResourceValueType::Null
        )
    {
        return (None, Some("id".to_owned()));
    }
    match val.data_type {
        ResourceValueType::Null => (None, None),
        ResourceValueType::String => (Some(arsc.value_to_string(val)), Some("string".to_owned())),
        ResourceValueType::Reference | ResourceValueType::DynamicReference => {
            if res_type == "string"
                && val.data != id
                && let Some(resolved) = arsc.get_resource_value(val.data)
            {
                return (Some(resolved), Some("string".to_owned()));
            }
            (Some(arsc.value_to_string(val)), Some("reference".to_owned()))
        }
        ResourceValueType::Attribute | ResourceValueType::DynamicAttribute => {
            (Some(arsc.value_to_string(val)), Some("attr".to_owned()))
        }
        ResourceValueType::Dec | ResourceValueType::Hex => {
            (Some(arsc.value_to_string(val)), Some("int".to_owned()))
        }
        ResourceValueType::Boolean => (Some(arsc.value_to_string(val)), Some("bool".to_owned())),
        ResourceValueType::Float => (Some(arsc.value_to_string(val)), Some("float".to_owned())),
        ResourceValueType::Dimension => {
            (Some(arsc.value_to_string(val)), Some("dimen".to_owned()))
        }
        ResourceValueType::Fraction => (
            Some(arsc.value_to_string(val)),
            Some("fraction".to_owned()),
        ),
        ResourceValueType::ColorArgb8
        | ResourceValueType::ColorRgb8
        | ResourceValueType::ColorArgb4
        | ResourceValueType::ColorRgb4 => {
            (Some(arsc.value_to_string(val)), Some("color".to_owned()))
        }
        ResourceValueType::Unknown(_) => (Some(arsc.value_to_string(val)), None),
    }
}
