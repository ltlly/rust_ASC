#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedMethodQuery {
    pub class: Option<String>,
    pub name: Option<String>,
    pub descriptor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFieldQuery {
    pub class: Option<String>,
    pub name: Option<String>,
    pub field_type: Option<String>,
}

/// Normalize a class name (dotted, slash, or Dalvik `L...;`) into an exact
/// Dalvik class descriptor (`Lpkg/Class;`).
pub fn normalize_class_descriptor(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Class name cannot be empty".to_owned());
    }
    if trimmed.contains("->") {
        return Err(format!(
            "Invalid class name '{trimmed}': contains '->'. Pass only the class name (e.g. 'com.poc.Main' or 'Lcom/poc/Main;'), or use getmethod / callgraph for a method."
        ));
    }
    if trimmed.contains('(') || trimmed.contains(')') {
        return Err(format!(
            "Invalid class name '{trimmed}': contains method signature parentheses. Pass only the class name (e.g. 'com.poc.Main' or 'Lcom/poc/Main;')."
        ));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(format!(
            "Invalid class name '{trimmed}': unexpected whitespace inside class name."
        ));
    }
    if trimmed.starts_with('[') {
        return Err(format!(
            "Invalid class name '{trimmed}': array descriptor is not a class definition. Pass a class name like 'com.poc.Main' or 'Lcom/poc/Main;'."
        ));
    }

    if trimmed.starts_with('L') && trimmed.ends_with(';') {
        let inner = &trimmed[1..trimmed.len() - 1];
        if inner.is_empty() {
            return Err("Invalid empty class descriptor 'L;'.".to_owned());
        }
        return Ok(format!("L{};", inner.replace('.', "/")));
    }
    if let Some(without_semi) = trimmed.strip_suffix(';') {
        if without_semi.is_empty() {
            return Err("Invalid empty class descriptor ';'.".to_owned());
        }
        return Ok(format!("L{};", without_semi.replace('.', "/")));
    }
    if trimmed.starts_with('L') && trimmed.contains('/') && !trimmed.contains('.') {
        // Dalvik descriptor missing its trailing ';' (e.g. `Lcom/poc/Main`).
        return Ok(format!("{trimmed};"));
    }
    Ok(format!("L{};", trimmed.replace('.', "/")))
}

/// Normalize a package or class prefix for `listclass` / `export`.
/// Preserves existing `Lcom/xxx` and `Lalpha/` inputs while avoiding the bug
/// where top-level class names starting with `'L'` (e.g. `LoginActivity` or
/// `Location.Builder`) were missing their Dalvik `'L'` prefix.
pub fn normalize_class_prefix(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Class prefix cannot be empty".to_owned());
    }
    if trimmed.contains("->") {
        return Err(format!(
            "Invalid class prefix '{trimmed}': contains '->'. Expected a package or class prefix (e.g. 'com.poc' or 'Lcom/poc')."
        ));
    }
    if trimmed.starts_with('L') && (trimmed.contains('/') || trimmed.ends_with(';')) {
        return Ok(trimmed.replace('.', "/"));
    }
    Ok(format!("L{}", trimmed.replace('.', "/")))
}

/// Normalize a fuzzy class substring query (trims spaces, converts `.` to `/`).
pub fn normalize_fuzzy_class_query(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Class pattern cannot be empty".to_owned());
    }
    Ok(trimmed.replace('.', "/"))
}

/// Normalize a `findrefs type` query. Trims whitespace, converts dotted names
/// to `/`, and converts Java array notation (`java.lang.String[]`, `int[][]`).
pub fn normalize_type_query(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Type query cannot be empty".to_owned());
    }
    if trimmed.ends_with("[]") {
        let mut base = trimmed;
        let mut dims = 0usize;
        while let Some(stripped) = base.strip_suffix("[]") {
            base = stripped.trim_end();
            dims += 1;
        }
        let elem = normalize_single_dalvik_type(base)?;
        return Ok(format!("{}{elem}", "[".repeat(dims)));
    }
    Ok(trimmed.replace('.', "/"))
}

/// Normalize a single Dalvik type descriptor or Java primitive/class type name.
pub fn normalize_single_dalvik_type(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Type descriptor cannot be empty".to_owned());
    }
    if trimmed.ends_with("[]") {
        let mut base = trimmed;
        let mut dims = 0usize;
        while let Some(stripped) = base.strip_suffix("[]") {
            base = stripped.trim_end();
            dims += 1;
        }
        let elem = normalize_single_dalvik_type(base)?;
        return Ok(format!("{}{elem}", "[".repeat(dims)));
    }
    if trimmed.starts_with('[') {
        let dims = trimmed.bytes().take_while(|&b| b == b'[').count();
        let rest = &trimmed[dims..];
        let elem = normalize_single_dalvik_type(rest)?;
        return Ok(format!("{}{elem}", "[".repeat(dims)));
    }
    match trimmed {
        "V" | "void" => Ok("V".to_owned()),
        "Z" | "boolean" => Ok("Z".to_owned()),
        "B" | "byte" => Ok("B".to_owned()),
        "S" | "short" => Ok("S".to_owned()),
        "C" | "char" => Ok("C".to_owned()),
        "I" | "int" => Ok("I".to_owned()),
        "J" | "long" => Ok("J".to_owned()),
        "F" | "float" => Ok("F".to_owned()),
        "D" | "double" => Ok("D".to_owned()),
        _ => normalize_class_descriptor(trimmed),
    }
}

/// Normalize a Dalvik method descriptor such as `(Ljava/lang/String;I)V`,
/// `(Ljava.lang.String; I)V`, or parameter-only `(Ljava/lang/String;I)`.
pub fn normalize_method_descriptor(raw: &str) -> Result<String, String> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err("Method descriptor cannot be empty".to_owned());
    }
    if !compact.starts_with('(') {
        return Err(format!(
            "Invalid method descriptor '{raw}': must start with '(' (e.g. '(Ljava/lang/String;)V' or '(I)')."
        ));
    }
    let Some(close_idx) = compact.find(')') else {
        return Err(format!(
            "Invalid method descriptor '{raw}': missing closing ')' (e.g. '(Ljava/lang/String;)V')."
        ));
    };
    if compact[close_idx + 1..].contains('(') || compact[close_idx + 1..].contains(')') {
        return Err(format!(
            "Invalid method descriptor '{raw}': unexpected parentheses after ')'."
        ));
    }
    let params_raw = &compact[1..close_idx];
    let ret_raw = &compact[close_idx + 1..];

    let normalized_params = normalize_descriptor_type_list(params_raw, raw)?;
    if ret_raw.is_empty() {
        return Ok(format!("({normalized_params})"));
    }
    let normalized_ret = normalize_descriptor_single_token(ret_raw, raw)?;
    Ok(format!("({normalized_params}){normalized_ret}"))
}

fn normalize_descriptor_type_list(raw_list: &str, full_input: &str) -> Result<String, String> {
    let bytes = raw_list.as_bytes();
    let mut out = String::with_capacity(raw_list.len());
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] == b'[' {
            out.push('[');
            i += 1;
        }
        if i >= bytes.len() {
            return Err(format!(
                "Invalid method descriptor '{full_input}': dangling '[' in parameter list."
            ));
        }
        match bytes[i] {
            b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' => {
                out.push(bytes[i] as char);
                i += 1;
            }
            b'L' => {
                let Some(rel_semi) = raw_list[i..].find(';') else {
                    return Err(format!(
                        "Invalid method descriptor '{full_input}': object parameter starting at '{}' is missing terminating ';'.",
                        &raw_list[i..]
                    ));
                };
                let token = &raw_list[i..=i + rel_semi];
                out.push_str(&token.replace('.', "/"));
                i += rel_semi + 1;
            }
            other => {
                return Err(format!(
                    "Invalid method descriptor '{full_input}': unexpected type code '{}' in parameter list. Use Dalvik descriptors such as I, Z, Ljava/lang/String;.",
                    other as char
                ));
            }
        }
    }
    Ok(out)
}

fn normalize_descriptor_single_token(raw_ret: &str, full_input: &str) -> Result<String, String> {
    if raw_ret == "V" {
        return Ok("V".to_owned());
    }
    let bytes = raw_ret.as_bytes();
    let mut i = 0;
    let mut out = String::with_capacity(raw_ret.len());
    while i < bytes.len() && bytes[i] == b'[' {
        out.push('[');
        i += 1;
    }
    if i >= bytes.len() {
        return Err(format!(
            "Invalid method descriptor '{full_input}': incomplete return type '{raw_ret}'."
        ));
    }
    match bytes[i] {
        b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' if i + 1 == bytes.len() => {
            out.push(bytes[i] as char);
            Ok(out)
        }
        b'L' if raw_ret.ends_with(';') => {
            out.push_str(&raw_ret[i..].replace('.', "/"));
            Ok(out)
        }
        _ => Err(format!(
            "Invalid method descriptor '{full_input}': invalid return type '{raw_ret}'. Expected Dalvik type (e.g. V, I, Ljava/lang/String;)."
        )),
    }
}

/// Split an optional attached signature from a method token, e.g.
/// `foo(Ljava/lang/String;)V` -> `("foo", Some("(Ljava/lang/String;)V"))`.
pub fn split_method_name_and_descriptor(
    raw: &str,
) -> Result<(Option<String>, Option<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((None, None));
    }
    if let Some(open_idx) = trimmed.find('(') {
        let name_part = trimmed[..open_idx].trim();
        let desc_part = &trimmed[open_idx..];
        let desc = normalize_method_descriptor(desc_part)?;
        let name = if name_part.is_empty() {
            None
        } else {
            Some(name_part.to_owned())
        };
        return Ok((name, Some(desc)));
    }
    if trimmed.contains(')') {
        return Err(format!(
            "Invalid method name '{trimmed}': unmatched ')'. Expected 'methodName' or 'methodName(Args)Ret'."
        ));
    }
    Ok((Some(trimmed.to_owned()), None))
}

/// Parse flexible method queries for `findrefs method` (handles `Class->method(Args)Ret`,
/// `method(Args)Ret`, `--class`, `--fuzzy-class`, and whitespace).
pub fn parse_findrefs_method_query(
    class_opt: Option<&str>,
    name_opt: Option<&str>,
    fuzzy_class: bool,
) -> Result<ParsedMethodQuery, String> {
    let mut class_raw = class_opt.map(str::trim).filter(|s| !s.is_empty());
    let mut member_raw = name_opt.map(str::trim).filter(|s| !s.is_empty());

    if let Some(m) = member_raw
        && let Some((lhs, rhs)) = m.split_once("->")
    {
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if !lhs.is_empty() {
            if let Some(existing) = class_raw {
                let norm_a = if fuzzy_class {
                    normalize_fuzzy_class_query(existing)?
                } else {
                    normalize_class_descriptor(existing)?
                };
                let norm_b = if fuzzy_class {
                    normalize_fuzzy_class_query(lhs)?
                } else {
                    normalize_class_descriptor(lhs)?
                };
                if norm_a != norm_b {
                    return Err(format!(
                        "Conflicting class names: --class '{existing}' vs '{lhs}' in '{m}'."
                    ));
                }
            } else {
                class_raw = Some(lhs);
            }
        }
        member_raw = (!rhs.is_empty()).then_some(rhs);
    }

    if let Some(c) = class_raw
        && let Some((lhs, rhs)) = c.split_once("->")
    {
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        class_raw = (!lhs.is_empty()).then_some(lhs);
        if !rhs.is_empty() {
            if member_raw.is_some() {
                return Err(format!(
                    "Class argument '{c}' already specifies method '{rhs}'; do not pass a second method name."
                ));
            }
            member_raw = Some(rhs);
        }
    }

    let (name, descriptor) = match member_raw {
        Some(raw) => split_method_name_and_descriptor(raw)?,
        None => (None, None),
    };

    let class = match class_raw {
        Some(raw) => Some(if fuzzy_class {
            normalize_fuzzy_class_query(raw)?
        } else {
            normalize_class_descriptor(raw)?
        }),
        None => None,
    };

    if class.is_none() && name.is_none() && descriptor.is_none() {
        return Err("method query needs at least one of class or method name".to_owned());
    }

    Ok(ParsedMethodQuery {
        class,
        name,
        descriptor,
    })
}

/// Parse flexible field queries for `findrefs field` (handles `Class->field:Type`,
/// `Class->field`, `field:Type`, `--class`, `--fuzzy-class`, and whitespace).
pub fn parse_findrefs_field_query(
    class_opt: Option<&str>,
    name_opt: Option<&str>,
    fuzzy_class: bool,
) -> Result<ParsedFieldQuery, String> {
    let mut class_raw = class_opt.map(str::trim).filter(|s| !s.is_empty());
    let mut member_raw = name_opt.map(str::trim).filter(|s| !s.is_empty());

    if let Some(m) = member_raw
        && let Some((lhs, rhs)) = m.split_once("->")
    {
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if !lhs.is_empty() {
            if let Some(existing) = class_raw {
                let norm_a = if fuzzy_class {
                    normalize_fuzzy_class_query(existing)?
                } else {
                    normalize_class_descriptor(existing)?
                };
                let norm_b = if fuzzy_class {
                    normalize_fuzzy_class_query(lhs)?
                } else {
                    normalize_class_descriptor(lhs)?
                };
                if norm_a != norm_b {
                    return Err(format!(
                        "Conflicting class names: --class '{existing}' vs '{lhs}' in '{m}'."
                    ));
                }
            } else {
                class_raw = Some(lhs);
            }
        }
        member_raw = (!rhs.is_empty()).then_some(rhs);
    }

    if let Some(c) = class_raw
        && let Some((lhs, rhs)) = c.split_once("->")
    {
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        class_raw = (!lhs.is_empty()).then_some(lhs);
        if !rhs.is_empty() {
            if member_raw.is_some() {
                return Err(format!(
                    "Class argument '{c}' already specifies field '{rhs}'; do not pass a second field name."
                ));
            }
            member_raw = Some(rhs);
        }
    }

    let (name, field_type) = match member_raw {
        Some(raw) => {
            if let Some((fname, ftype)) = raw.split_once(':') {
                let fname = fname.trim();
                let ftype = ftype.trim();
                let normalized_type = if ftype.is_empty() {
                    return Err(format!(
                        "Invalid field specification '{raw}': empty type after ':'."
                    ));
                } else {
                    Some(normalize_single_dalvik_type(ftype)?)
                };
                ((!fname.is_empty()).then(|| fname.to_owned()), normalized_type)
            } else {
                (Some(raw.to_owned()), None)
            }
        }
        None => (None, None),
    };

    let class = match class_raw {
        Some(raw) => Some(if fuzzy_class {
            normalize_fuzzy_class_query(raw)?
        } else {
            normalize_class_descriptor(raw)?
        }),
        None => None,
    };

    if class.is_none() && name.is_none() {
        return Err("field query needs at least one of class or field name".to_owned());
    }

    Ok(ParsedFieldQuery {
        class,
        name,
        field_type,
    })
}

/// Parse `(class, method_name, optional_descriptor)` for `getmethod` and `callgraph`.
/// Accepts either `<class> <method>` (with optional attached signature or `--descriptor`)
/// or combined `<class>-><method>` / `<class>-><method>(Args)Ret`.
pub fn parse_target_class_and_method(
    class_arg: &str,
    method_arg: Option<&str>,
    descriptor_arg: Option<&str>,
) -> Result<(String, String, Option<String>), String> {
    let class_trimmed = class_arg.trim();
    let method_trimmed = method_arg.map(str::trim).filter(|s| !s.is_empty());
    let desc_trimmed = descriptor_arg.map(str::trim).filter(|s| !s.is_empty());

    let (raw_class, raw_method) = if let Some((lhs, rhs)) = class_trimmed.split_once("->") {
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if lhs.is_empty() || rhs.is_empty() {
            return Err(format!(
                "Invalid target '{class_trimmed}'. Expected '<class>-><method>' (e.g. 'Lcom/poc/Main;->onCreate(Landroid/os/Bundle;)V')."
            ));
        }
        if let Some(extra_method) = method_trimmed {
            return Err(format!(
                "Target '{class_trimmed}' already includes method '{rhs}'; remove extra method argument '{extra_method}'."
            ));
        }
        (lhs, rhs)
    } else if let Some(m) = method_trimmed {
        if let Some((lhs, rhs)) = m.split_once("->") {
            let norm_arg_cls = normalize_class_descriptor(class_trimmed)?;
            let norm_emb_cls = normalize_class_descriptor(lhs)?;
            if norm_arg_cls != norm_emb_cls {
                return Err(format!(
                    "Conflicting class names: '{class_trimmed}' vs '{lhs}' in '{m}'."
                ));
            }
            (lhs, rhs)
        } else {
            (class_trimmed, m)
        }
    } else {
        return Err(format!(
            "Method name is required for class '{class_trimmed}'. Pass `<class_name> <method_name>` or `<class_name>-><method_name>`."
        ));
    };

    let dalvik_class = normalize_class_descriptor(raw_class)?;
    let (parsed_name, attached_desc) = split_method_name_and_descriptor(raw_method)?;
    let method_name = parsed_name.ok_or_else(|| {
        format!(
            "Method name cannot be empty in '{raw_method}'. Expected e.g. 'onCreate' or 'onCreate(Landroid/os/Bundle;)V'."
        )
    })?;

    let explicit_desc = desc_trimmed.map(normalize_method_descriptor).transpose()?;
    let descriptor = match (attached_desc, explicit_desc) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "Conflicting method descriptors: '{a}' in method name vs --descriptor '{b}'."
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    Ok((dalvik_class, method_name, descriptor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_class_descriptors_including_l_prefixed_names() {
        assert_eq!(normalize_class_descriptor("com.poc.Main").unwrap(), "Lcom/poc/Main;");
        assert_eq!(normalize_class_descriptor("  Lcom/poc/Main;  ").unwrap(), "Lcom/poc/Main;");
        assert_eq!(normalize_class_descriptor("Lcom.poc.Main;").unwrap(), "Lcom/poc/Main;");
        assert_eq!(normalize_class_descriptor("Lcom/poc/Main").unwrap(), "Lcom/poc/Main;");
        assert_eq!(normalize_class_descriptor("LoginActivity").unwrap(), "LLoginActivity;");
        assert_eq!(normalize_class_descriptor("Location.Builder").unwrap(), "LLocation/Builder;");
        assert!(normalize_class_descriptor("Lcom/poc/Main;->foo()V").is_err());
        assert!(normalize_class_descriptor("com.poc.Main()").is_err());
    }

    #[test]
    fn normalizes_class_prefixes_without_breaking_l_names() {
        assert_eq!(normalize_class_prefix("com.xxx").unwrap(), "Lcom/xxx");
        assert_eq!(normalize_class_prefix("com/xxx").unwrap(), "Lcom/xxx");
        assert_eq!(normalize_class_prefix("Lcom/xxx").unwrap(), "Lcom/xxx");
        assert_eq!(normalize_class_prefix("Lalpha/").unwrap(), "Lalpha/");
        assert_eq!(normalize_class_prefix("Login").unwrap(), "LLogin");
        assert_eq!(normalize_class_prefix("Location.Builder").unwrap(), "LLocation/Builder");
    }

    #[test]
    fn normalizes_method_signatures_and_rejects_malformed_parens() {
        let parsed = parse_findrefs_method_query(
            Some("  com.poc.Main "),
            Some(" foo(Ljava.lang.String; I)V "),
            false,
        )
        .unwrap();
        assert_eq!(parsed.class.as_deref(), Some("Lcom/poc/Main;"));
        assert_eq!(parsed.name.as_deref(), Some("foo"));
        assert_eq!(parsed.descriptor.as_deref(), Some("(Ljava/lang/String;I)V"));

        let combined = parse_target_class_and_method("Lcom/poc/Main;->bar(I)Z", None, None).unwrap();
        assert_eq!(combined.0, "Lcom/poc/Main;");
        assert_eq!(combined.1, "bar");
        assert_eq!(combined.2.as_deref(), Some("(I)Z"));

        assert!(parse_findrefs_method_query(None, Some("foo(Ljava/lang/String;"), false).is_err());
        assert!(parse_findrefs_method_query(None, Some("foo)V"), false).is_err());
    }

    #[test]
    fn normalizes_field_and_type_queries() {
        assert_eq!(normalize_type_query("  java.lang.String[] ").unwrap(), "[Ljava/lang/String;");
        assert_eq!(normalize_type_query("com.poc.Main").unwrap(), "com/poc/Main");

        let parsed = parse_findrefs_field_query(None, Some("com.poc.Cfg->token:java.lang.String"), false).unwrap();
        assert_eq!(parsed.class.as_deref(), Some("Lcom/poc/Cfg;"));
        assert_eq!(parsed.name.as_deref(), Some("token"));
        assert_eq!(parsed.field_type.as_deref(), Some("Ljava/lang/String;"));
    }
}
