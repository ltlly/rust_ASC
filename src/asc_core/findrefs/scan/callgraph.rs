use std::collections::{BTreeMap, HashMap, HashSet};

use radguard::dex::instruction::{Operands, decode};
use radguard::dex::{DexFile, EncodedValue, ResolvedMethod};
use serde::Serialize;

use crate::asc_core::findrefs::locator::insn_locator::InsnLocator;
use crate::asc_core::findrefs::scan::code_item_scan::CodeItemScanner;
use crate::asc_core::utils::tinydex::DEX;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CallDirection {
    #[default]
    Callees,
    Callers,
}

impl CallDirection {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "callees" | "callee" | "out" => Ok(Self::Callees),
            "callers" | "caller" | "in" => Ok(Self::Callers),
            other => Err(format!(
                "Invalid callgraph direction '{other}'. Expected 'callers' or 'callees'."
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct MethodKey {
    pub class: String,
    pub name: String,
    pub descriptor: String,
}

impl MethodKey {
    pub fn from_resolved(method: &ResolvedMethod<'_>) -> Self {
        Self {
            class: method.class.to_owned(),
            name: method.name.to_owned(),
            descriptor: compact_descriptor(method.descriptor),
        }
    }

    pub fn signature(&self) -> String {
        format!("{}->{}{}", self.class, self.name, self.descriptor)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CallGraphNode {
    pub id: String,
    pub class: String,
    pub name: String,
    pub descriptor: String,
    pub depth: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dex: Option<String>,
    pub external: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct CallGraphEdge {
    pub from: String,
    pub to: String,
    pub depth: usize,
    pub cycle: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct CallGraph {
    pub direction: CallDirection,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub truncated: bool,
    pub roots: Vec<String>,
    pub nodes: Vec<CallGraphNode>,
    pub edges: Vec<CallGraphEdge>,
}

impl CallGraph {
    pub fn format_tree(&self) -> String {
        let node_by_id: HashMap<&str, &CallGraphNode> = self
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();

        let mut adj: HashMap<&str, Vec<(&str, bool)>> = HashMap::new();
        for edge in &self.edges {
            match self.direction {
                CallDirection::Callees => {
                    adj.entry(edge.from.as_str())
                        .or_default()
                        .push((edge.to.as_str(), edge.cycle));
                }
                CallDirection::Callers => {
                    adj.entry(edge.to.as_str())
                        .or_default()
                        .push((edge.from.as_str(), edge.cycle));
                }
            }
        }
        for children in adj.values_mut() {
            children.sort_by(|a, b| a.0.cmp(b.0));
            children.dedup_by(|a, b| a.0 == b.0);
        }

        let arrow = match self.direction {
            CallDirection::Callees => "->",
            CallDirection::Callers => "<-",
        };

        let mut out = String::new();
        let mut expanded = HashSet::new();
        for (root_idx, root) in self.roots.iter().enumerate() {
            if root_idx > 0 {
                out.push('\n');
            }
            let tag = format_node_tag(node_by_id.get(root.as_str()).copied());
            out.push_str(&format!("{root}{tag}\n"));
            let mut stack = HashSet::from([root.as_str()]);
            render_tree_children(
                root.as_str(),
                1,
                self.max_depth,
                arrow,
                &adj,
                &node_by_id,
                &mut stack,
                &mut expanded,
                &mut out,
            );
        }

        if self.truncated {
            out.push_str(&format!("... truncated at max_nodes={}\n", self.max_nodes));
        }
        out
    }
}

fn format_node_tag(node: Option<&CallGraphNode>) -> String {
    let Some(node) = node else {
        return String::new();
    };
    if node.external {
        " [external]".to_owned()
    } else if let Some(ref dex) = node.dex {
        format!(" [{dex}]")
    } else {
        String::new()
    }
}

#[allow(clippy::too_many_arguments)]
fn render_tree_children<'a>(
    parent: &'a str,
    depth: usize,
    max_depth: usize,
    arrow: &str,
    adj: &HashMap<&'a str, Vec<(&'a str, bool)>>,
    node_by_id: &HashMap<&'a str, &'a CallGraphNode>,
    stack: &mut HashSet<&'a str>,
    expanded: &mut HashSet<&'a str>,
    out: &mut String,
) {
    if depth > max_depth {
        return;
    }
    let Some(children) = adj.get(parent) else {
        return;
    };
    let indent = "  ".repeat(depth);
    for &(child, edge_cycle) in children {
        let tag = format_node_tag(node_by_id.get(child).copied());
        let is_cycle = edge_cycle || stack.contains(child);
        if is_cycle {
            out.push_str(&format!("{indent}{arrow} {child}{tag} [cycle]\n"));
            continue;
        }
        let already_expanded = expanded.contains(child) && adj.contains_key(child);
        if already_expanded {
            out.push_str(&format!("{indent}{arrow} {child}{tag} [visited]\n"));
            continue;
        }
        out.push_str(&format!("{indent}{arrow} {child}{tag}\n"));
        expanded.insert(child);
        stack.insert(child);
        render_tree_children(
            child,
            depth + 1,
            max_depth,
            arrow,
            adj,
            node_by_id,
            stack,
            expanded,
            out,
        );
        stack.remove(child);
    }
}

pub fn compact_descriptor(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_whitespace()).collect()
}

pub fn descriptor_matches(compact_method_desc: &str, query: Option<&str>) -> bool {
    let Some(query) = query else {
        return true;
    };
    let compact_query = compact_descriptor(query);
    if compact_query.ends_with(')') {
        compact_method_desc.starts_with(compact_query.as_str())
    } else {
        compact_method_desc == compact_query
    }
}

/// Resolve all methods in `dalvik_class` matching `method_name` and optional
/// `descriptor`, along with the list of available methods for error reporting.
pub fn resolve_class_methods_in_dex(
    dex_bytes: &[u8],
    dalvik_class: &str,
    method_name: &str,
    descriptor: Option<&str>,
) -> Result<(Vec<MethodKey>, Vec<String>), String> {
    let dex = DexFile::parse(dex_bytes).map_err(|error| error.to_string())?;
    let Some(class_def) = dex.class(dalvik_class) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut matched = Vec::new();
    let mut available = Vec::new();
    for encoded in class_def.methods() {
        let Ok(resolved) = dex.method(encoded.method_idx) else {
            continue;
        };
        let key = MethodKey::from_resolved(&resolved);
        available.push(format!("{}{}", key.name, key.descriptor));
        if key.name == method_name && descriptor_matches(&key.descriptor, descriptor) {
            matched.push(key);
        }
    }
    Ok((matched, available))
}

/// Extract direct callees for each target method defined in `dex_bytes`.
/// Returns `(target_key, callees_vec)` for every target defined in this DEX.
pub fn extract_callees_from_dex(
    dex_bytes: &[u8],
    targets: &HashSet<MethodKey>,
) -> Result<Vec<(MethodKey, Vec<MethodKey>)>, String> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let dex = DexFile::parse(dex_bytes).map_err(|error| error.to_string())?;
    let mut by_class: BTreeMap<&str, Vec<&MethodKey>> = BTreeMap::new();
    for target in targets {
        by_class
            .entry(target.class.as_str())
            .or_default()
            .push(target);
    }

    let mut results = Vec::new();
    for (class_desc, wanted_methods) in by_class {
        let Some(class_def) = dex.class(class_desc) else {
            continue;
        };
        for encoded in class_def.methods() {
            let Ok(resolved) = dex.method(encoded.method_idx) else {
                continue;
            };
            let key = MethodKey::from_resolved(&resolved);
            if !wanted_methods.iter().any(|w| **w == key) {
                continue;
            }
            let mut callees = Vec::new();
            let mut seen = HashSet::new();
            if let Ok(Some(code_item)) = dex.code(encoded)
                && let Ok(insns) = decode(&code_item)
            {
                for insn in insns {
                    let target_mid = match insn.opcode {
                        0x6e..=0x72 | 0x74..=0x78 => match insn.operands {
                            Operands::Invoke { index, .. } | Operands::InvokeRange { index, .. } => {
                                Some(index)
                            }
                            _ => None,
                        },
                        0xfa | 0xfb => match insn.operands {
                            Operands::InvokePolymorphic { method_idx, .. }
                            | Operands::InvokePolymorphicRange { method_idx, .. } => {
                                Some(method_idx)
                            }
                            _ => None,
                        },
                        0xfc | 0xfd => match insn.operands {
                            Operands::Invoke { index, .. } | Operands::InvokeRange { index, .. } => {
                                resolve_call_site_lambda_target(&dex, index)
                            }
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(mid) = target_mid
                        && let Ok(callee_resolved) = dex.method(mid)
                    {
                        let callee_key = MethodKey::from_resolved(&callee_resolved);
                        if seen.insert(callee_key.clone()) {
                            callees.push(callee_key);
                        }
                    }
                }
            }
            results.push((key, callees));
        }
    }
    Ok(results)
}

/// Extract direct callers inside `dex_bytes` referencing any method in `targets`
/// (including `invoke-*`, `invoke-polymorphic*`, and `LambdaMetafactory` `invoke-custom`).
/// Returns deduplicated `(caller, callee)` pairs.
pub fn extract_callers_from_dex(
    dex_bytes: &[u8],
    dex_name: &str,
    targets: &HashSet<MethodKey>,
) -> Result<Vec<(MethodKey, MethodKey)>, String> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let dex = DexFile::parse(dex_bytes).map_err(|error| error.to_string())?;

    let target_names: HashSet<&str> = targets.iter().map(|t| t.name.as_str()).collect();
    let target_classes: HashSet<&str> = targets.iter().map(|t| t.class.as_str()).collect();

    let mut target_method_ids: HashMap<u32, MethodKey> = HashMap::new();
    for mid in 0..dex.method_ids().len() as u32 {
        let Ok(resolved) = dex.method(mid) else {
            continue;
        };
        if !target_names.contains(resolved.name) || !target_classes.contains(resolved.class) {
            continue;
        }
        let key = MethodKey::from_resolved(&resolved);
        if targets.contains(&key) {
            target_method_ids.insert(mid, key);
        }
    }

    let mut target_call_sites: HashMap<u32, MethodKey> = HashMap::new();
    for (cs_idx, _) in dex.call_sites().iter().enumerate() {
        if let Some(impl_mid) = resolve_call_site_lambda_target(&dex, cs_idx as u32)
            && let Some(callee_key) = target_method_ids.get(&impl_mid)
        {
            target_call_sites.insert(cs_idx as u32, callee_key.clone());
        }
    }

    if target_method_ids.is_empty() && target_call_sites.is_empty() {
        return Ok(Vec::new());
    }

    let tiny = DEX::parse(dex_bytes, dex_name);
    let mut insn_locator = InsnLocator::new(&tiny);
    insn_locator.parse();

    let mut pairs: HashSet<(MethodKey, MethodKey)> = HashSet::new();

    if !target_method_ids.is_empty() {
        let mut scanner = CodeItemScanner::new(&insn_locator);
        let mut scan_map: HashMap<String, Vec<Option<Vec<u32>>>> = HashMap::new();
        scan_map.insert(
            "method".to_owned(),
            target_method_ids
                .keys()
                .map(|&mid| Some(vec![mid]))
                .collect(),
        );
        scanner.scan(&mut scan_map, true, &mut insn_locator);
        if let Some(hits) = scan_map.get("method") {
            for (i, caller_mids_opt) in hits.iter().enumerate() {
                let Some(&callee_mid) = scanner.mark_idx.get(i) else {
                    continue;
                };
                let Some(callee_key) = target_method_ids.get(&callee_mid) else {
                    continue;
                };
                let Some(caller_mids) = caller_mids_opt else {
                    continue;
                };
                for &caller_mid in caller_mids {
                    if let Ok(caller_resolved) = dex.method(caller_mid) {
                        pairs.insert((MethodKey::from_resolved(&caller_resolved), callee_key.clone()));
                    }
                }
            }
        }
    }

    if !target_call_sites.is_empty() {
        let mut scanner = CodeItemScanner::new(&insn_locator);
        let mut scan_map: HashMap<String, Vec<Option<Vec<u32>>>> = HashMap::new();
        scan_map.insert(
            "call_site".to_owned(),
            target_call_sites
                .keys()
                .map(|&cs_idx| Some(vec![cs_idx]))
                .collect(),
        );
        scanner.scan(&mut scan_map, true, &mut insn_locator);
        if let Some(hits) = scan_map.get("call_site") {
            for (i, caller_mids_opt) in hits.iter().enumerate() {
                let Some(&cs_idx) = scanner.mark_idx.get(i) else {
                    continue;
                };
                let Some(callee_key) = target_call_sites.get(&cs_idx) else {
                    continue;
                };
                let Some(caller_mids) = caller_mids_opt else {
                    continue;
                };
                for &caller_mid in caller_mids {
                    if let Ok(caller_resolved) = dex.method(caller_mid) {
                        pairs.insert((MethodKey::from_resolved(&caller_resolved), callee_key.clone()));
                    }
                }
            }
        }
    }

    let mut out: Vec<(MethodKey, MethodKey)> = pairs.into_iter().collect();
    out.sort();
    Ok(out)
}

fn resolve_call_site_lambda_target(dex: &DexFile<'_>, call_site_idx: u32) -> Option<u32> {
    let cs = dex.call_site(call_site_idx).ok()?;
    let bsm = dex.method_handle(cs.bootstrap_handle_idx).ok()?;
    if bsm.kind.is_field() {
        return None;
    }
    let bsm_method = dex.method(u32::from(bsm.member_idx)).ok()?;
    if bsm_method.class != "Ljava/lang/invoke/LambdaMetafactory;" {
        return None;
    }
    // LambdaMetafactory.(alt)metafactory: static_args[1] is the implementation MethodHandle.
    let EncodedValue::MethodHandle(impl_mh_idx) = cs.static_args.get(1)? else {
        return None;
    };
    let impl_mh = dex.method_handle(*impl_mh_idx).ok()?;
    if impl_mh.kind.is_field() {
        return None;
    }
    Some(u32::from(impl_mh.member_idx))
}
