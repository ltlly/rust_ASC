// Auth: MG1937

use std::sync::Arc;

pub use radguard::decompiler::{MatchedMethodInfo, MethodDecompileOutput};
pub use radguard::writer::{MemberKind, MemberReference, ResourceReference, ResourceResolver};

/// Decompile a target class from an in-memory DEX using RadGuard.
pub fn decompile_dex_bytes(dex_bytes: &[u8], dalvik_class_fmt: &str) -> String {
    decompile_dex_bytes_with_resources(dex_bytes, dalvik_class_fmt, None)
}

/// Decompile a target class with optional resource symbol resolution (`R.*`).
pub fn decompile_dex_bytes_with_resources(
    dex_bytes: &[u8],
    dalvik_class_fmt: &str,
    resources: Option<Arc<dyn ResourceResolver>>,
) -> String {
    radguard::decompile_dex_bytes_with_resources(dex_bytes, dalvik_class_fmt, resources)
        .map(|output| output.source)
        .unwrap_or_else(|error| format!("/* RadGuard decompiler error: {error} */\n"))
}

pub fn decompile_dex_bytes_with_metadata(
    dex_bytes: &[u8],
    dalvik_class_fmt: &str,
) -> (String, Vec<MemberReference>) {
    let (source, members, _) = decompile_dex_bytes_full(dex_bytes, dalvik_class_fmt, None);
    (source, members)
}

pub fn decompile_dex_bytes_full(
    dex_bytes: &[u8],
    dalvik_class_fmt: &str,
    resources: Option<Arc<dyn ResourceResolver>>,
) -> (String, Vec<MemberReference>, Vec<ResourceReference>) {
    radguard::decompile_dex_bytes_with_resources(dex_bytes, dalvik_class_fmt, resources)
        .map(|output| {
            (
                output.source,
                output.member_references,
                output.resource_references,
            )
        })
        .unwrap_or_else(|error| {
            (
                format!("/* RadGuard decompiler error: {error} */\n"),
                Vec::new(),
                Vec::new(),
            )
        })
}

pub fn decompile_methods_from_dex(
    dex_bytes: &[u8],
    dalvik_class_fmt: &str,
    method_name: &str,
    descriptor: Option<&str>,
    resources: Option<Arc<dyn ResourceResolver>>,
) -> Result<Option<MethodDecompileOutput>, String> {
    let decompiler = radguard::Decompiler::parse(dex_bytes)
        .map_err(|error| error.to_string())?
        .with_optional_resource_resolver(resources);
    let compact_query = descriptor.map(|d| d.chars().filter(|c| !c.is_whitespace()).collect::<String>());
    decompiler
        .decompile_methods(dalvik_class_fmt, |method| {
            if method.name != method_name {
                return false;
            }
            let Some(ref query) = compact_query else {
                return true;
            };
            let compact_desc: String = method
                .descriptor
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if query.ends_with(')') {
                compact_desc.starts_with(query.as_str())
            } else {
                compact_desc == *query
            }
        })
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{decompile_dex_bytes, decompile_dex_bytes_with_metadata};

    #[test]
    fn decompiles_with_radguard() {
        let dex = include_bytes!("../../../radguard/tests/fixtures/sample.dex");
        let source = decompile_dex_bytes(dex, "Lkotlinx/coroutines/flow/AbstractFlow$collect$1;");
        assert!(source.contains("class AbstractFlow$collect$1"));
    }

    #[test]
    fn reports_invalid_dex_without_panicking() {
        let source = decompile_dex_bytes(b"not a dex", "Lexample/Test;");
        assert!(source.starts_with("/* RadGuard decompiler error:"));
    }

    #[test]
    fn metadata_errors_do_not_panic() {
        let (source, references) =
            decompile_dex_bytes_with_metadata(b"not a dex", "Lexample/Test;");
        assert!(source.starts_with("/* RadGuard decompiler error:"));
        assert!(references.is_empty());
    }
}
