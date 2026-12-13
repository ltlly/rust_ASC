#![cfg(feature = "mcp")]

mod dex_fixture;
mod zip_fixture;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use dex_fixture::{make_dex, make_instance_field_dex, make_invoke_dex, make_static_field_dex};
use serde_json::{Value, json};
use tempfile::tempdir;
use zip_fixture::{CompressionMethod, write_apk};

struct Client {
    child: Child,
    input: Option<ChildStdin>,
    output: Receiver<Result<Value, String>>,
    stdout: Option<JoinHandle<()>>,
    stderr: Option<JoinHandle<String>>,
    next_id: u64,
}

impl Client {
    fn new() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rust_ASC"))
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let stderr = std::thread::spawn(move || {
            let mut text = String::new();
            stderr.read_to_string(&mut text).unwrap();
            text
        });
        let (send, output) = mpsc::channel();
        let stdout = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let result = line.map_err(|error| error.to_string()).and_then(|line| {
                    serde_json::from_str(&line)
                        .map_err(|error| format!("non-protocol stdout: {line}: {error}"))
                });
                if send.send(result).is_err() {
                    break;
                }
            }
        });
        let mut client = Self {
            child,
            input,
            output,
            stdout: Some(stdout),
            stderr: Some(stderr),
            next_id: 1,
        };
        client.send(
            json!({"jsonrpc":"2.0", "id":0, "method":"initialize", "params":{
                "protocolVersion":"2025-11-25",
                "capabilities":{},
                "clientInfo":{"name":"test", "version":"1"}
            }}),
        );
        let response = client.recv();
        assert_eq!(response["id"], 0);
        assert_eq!(response["result"]["serverInfo"]["name"], "rust_ASC");
        client.send(json!({"jsonrpc":"2.0", "method":"notifications/initialized"}));
        client
    }

    fn send(&mut self, value: Value) {
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{value}").unwrap();
        input.flush().unwrap();
    }

    fn recv(&self) -> Value {
        self.output
            .recv_timeout(Duration::from_secs(30))
            .expect("MCP reply timeout/disconnect")
            .expect("stdout must contain only JSON-RPC")
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(
            json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{
                "name":name, "arguments":args
            }}),
        );
        let response = self.recv();
        assert_eq!(response["id"], id, "{response}");
        assert!(response.get("error").is_none(), "{response}");
        response["result"].clone()
    }

    fn finish(mut self) {
        self.input.take();
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                let stderr = self.stderr.take().unwrap().join().unwrap();
                assert!(status.success(), "MCP exit: {status}; {stderr}");
                assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "MCP did not exit on EOF"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        self.stdout.take().unwrap().join().unwrap();
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.input.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn text(result: &Value) -> &str {
    result["content"][0]["text"].as_str().unwrap()
}

fn run_cli(args: impl IntoIterator<Item = OsString>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust_ASC"))
        .args(args)
        .output()
        .unwrap()
}

fn cli_stdout(args: impl IntoIterator<Item = OsString>) -> String {
    let output = run_cli(args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn exposes_six_documented_cli_wrappers() {
    let mut client = Client::new();
    client.send(json!({"jsonrpc":"2.0", "id":99, "method":"tools/list"}));
    let response = client.recv();
    let tools = response["result"]["tools"].as_array().unwrap();
    let mut names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "callgraph",
            "export",
            "findrefs",
            "findres",
            "getclass",
            "getmanifest",
            "getmethod",
            "listclass",
            "listmethod",
            "listres",
            "liststring"
        ]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        assert_eq!(tool["annotations"]["readOnlyHint"], false);
        assert_eq!(tool["annotations"]["destructiveHint"], true);
        assert!(tool.get("outputSchema").is_none());
        let description = tool["description"].as_str().unwrap();
        assert!(
            (20..=80).contains(&description.len()),
            "tool description is not concise: {description}"
        );
        for forbidden in ["-", "—", "{", "apk_path", "class_name", "fuzzy_class"] {
            assert!(
                !description.contains(forbidden),
                "tool description contains {forbidden}: {description}"
            );
        }
        assert_described_properties(&tool["inputSchema"]);
        assert_concise_descriptions(&tool["inputSchema"]);
        let output = tool["inputSchema"]["properties"]["output"]["description"]
            .as_str()
            .unwrap();
        if ["listclass", "listmethod", "listres", "liststring"]
            .contains(&tool["name"].as_str().unwrap())
        {
            assert!(output.contains("stdout is empty."));
        } else {
            assert!(output.contains("Content is also returned."));
        }
    }
    client.send(
        json!({"jsonrpc":"2.0", "id":100, "method":"tools/call", "params":{
            "name":"unknown_tool", "arguments":{}
        }}),
    );
    assert_eq!(client.recv()["error"]["code"], -32602);
    client.finish();
}

fn assert_described_properties(schema: &Value) {
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (name, property) in properties {
            if name != "kind" {
                assert!(
                    property
                        .get("description")
                        .and_then(Value::as_str)
                        .is_some_and(|description| !description.is_empty()),
                    "parameter {name} has no description: {property}"
                );
            }
        }
    }
    if let Some(object) = schema.as_object() {
        for value in object.values() {
            assert_described_properties(value);
        }
    } else if let Some(array) = schema.as_array() {
        for value in array {
            assert_described_properties(value);
        }
    }
}

fn assert_concise_descriptions(schema: &Value) {
    if let Some(object) = schema.as_object() {
        if let Some(description) = object.get("description").and_then(Value::as_str) {
            assert!(
                description.len() <= 120,
                "description is too long: {description}"
            );
            assert!(
                !description.contains('-') && !description.contains('—'),
                "description contains a dash: {description}"
            );
        }
        for value in object.values() {
            assert_concise_descriptions(value);
        }
    } else if let Some(array) = schema.as_array() {
        for value in array {
            assert_concise_descriptions(value);
        }
    }
}

#[test]
fn tool_results_are_exact_cli_stdout() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("fixture with space.apk");
    let dex = make_dex();
    let manifest = minimal_manifest();
    write_apk(
        &apk,
        &[("classes.dex", &dex), ("AndroidManifest.xml", &manifest)],
        CompressionMethod::Deflated,
    );
    let path = apk.to_string_lossy().into_owned();
    let mut client = Client::new();

    let result = client.call(
        "listclass",
        json!({"apk_path":path, "prefix":"example", "thread":1}),
    );
    assert_eq!(result["isError"], false);
    assert_eq!(
        text(&result),
        cli_stdout(
            ["listclass", "--thread", "1", "--prefix", "example", &path,].map(OsString::from)
        )
    );

    let result = client.call(
        "liststring",
        json!({"apk_path":path, "filter":"first", "thread":1}),
    );
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        text(&result),
        cli_stdout(["liststring", "--thread", "1", "--filter", "first", "--", &path].map(OsString::from))
    );

    let result = client.call(
        "listmethod",
        json!({"apk_path":path, "class_name":"example.Test", "filter":"ECON", "thread":1}),
    );
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(text(&result), "Lexample/Test;->second()V\n");
    assert_eq!(
        text(&result),
        cli_stdout(
            [
                "listmethod",
                "--thread",
                "1",
                "--class",
                "example.Test",
                "--filter",
                "ECON",
                &path
            ]
            .map(OsString::from)
        )
    );
    let result = client.call(
        "listmethod",
        json!({"apk_path":path, "filter":"--not-a-flag"}),
    );
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(text(&result), "");

    let result = client.call(
        "getclass",
        json!({"apk_path":path, "class_name":"example.Test", "thread":1}),
    );
    assert_eq!(result["isError"], false);
    assert_eq!(
        text(&result),
        cli_stdout(["getclass", "--thread", "1", &path, "example.Test"].map(OsString::from))
    );

    let result = client.call("getmanifest", json!({"apk_path":path}));
    assert_eq!(result["isError"], false);
    assert_eq!(
        text(&result),
        cli_stdout(["getmanifest", &path].map(OsString::from))
    );

    let result = client.call(
        "findrefs",
        json!({
            "apk_path":path,
            "thread":1,
            "query":{"kind":"string", "value":"token"}
        }),
    );
    assert_eq!(result["isError"], false);
    assert_eq!(
        text(&result),
        cli_stdout(["findrefs", "--thread", "1", &path, "string", "token"].map(OsString::from))
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    client.finish();
}

#[test]
fn optional_output_writes_files_with_cli_semantics() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("fixture.apk");
    let dex = make_dex();
    let manifest = minimal_manifest();
    write_apk(
        &apk,
        &[("classes.dex", &dex), ("AndroidManifest.xml", &manifest)],
        CompressionMethod::Deflated,
    );
    let path = apk.to_string_lossy().into_owned();
    let mut client = Client::new();

    let class_output = dir.path().join("Test.java");
    let result = client.call(
        "getclass",
        json!({
            "apk_path":path,
            "class_name":"example.Test",
            "thread":1,
            "output":class_output
        }),
    );
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        std::fs::read_to_string(&class_output).unwrap().trim_end(),
        text(&result).trim_end()
    );

    let classes_output = dir.path().join("classes.txt");
    let result = client.call(
        "listclass",
        json!({"apk_path":path, "thread":1, "output":classes_output}),
    );
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        std::fs::read_to_string(&classes_output).unwrap(),
        "Lexample/Test;\n"
    );
    assert_eq!(text(&result), "");

    let methods_output = dir.path().join("methods.txt");
    let result = client.call(
        "listmethod",
        json!({"apk_path":path, "class_name":"example.Test", "filter":"first", "thread":1, "output":methods_output}),
    );
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(text(&result), "");
    assert_eq!(
        std::fs::read_to_string(&methods_output).unwrap(),
        "Lexample/Test;->first()V\n"
    );

    let manifest_output = dir.path().join("AndroidManifest.xml");
    let result = client.call(
        "getmanifest",
        json!({"apk_path":path, "output":manifest_output}),
    );
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        std::fs::read_to_string(&manifest_output)
            .unwrap()
            .trim_end(),
        text(&result).trim_end()
    );

    let refs_output = dir.path().join("references.txt");
    let result = client.call(
        "findrefs",
        json!({
            "apk_path":path,
            "thread":1,
            "query":{"kind":"string", "value":"token"},
            "output":refs_output
        }),
    );
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(
        std::fs::read_to_string(&refs_output).unwrap(),
        text(&result)
    );
    client.finish();
}

#[test]
fn findrefs_query_variants_map_to_cli_arguments() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("references.apk");
    let mut type_dex = make_dex();
    let instruction = type_dex
        .windows(6)
        .position(|bytes| bytes == b"\x1a\0\x05\0\x0e\0")
        .unwrap();
    type_dex[instruction..instruction + 4].copy_from_slice(b"\x1c\0\0\0");
    write_apk(
        &apk,
        &[
            ("classes.dex", &type_dex),
            ("classes2.dex", &make_invoke_dex()),
            ("classes3.dex", &make_instance_field_dex()),
        ],
        CompressionMethod::Stored,
    );
    let path = apk.to_string_lossy().into_owned();
    let mut client = Client::new();
    let cases = [
        (
            json!({"kind":"type", "value":"example"}),
            vec!["type", "example"],
        ),
        (
            json!({
                "kind":"method",
                "name":"callToMethod",
                "class_name":"example.Target"
            }),
            vec!["method", "callToMethod", "--class", "example.Target"],
        ),
        (
            json!({
                "kind":"field",
                "name":"a",
                "class_name":"example",
                "fuzzy_class":true
            }),
            vec!["field", "a", "--class", "example", "--fuzzy-class"],
        ),
    ];
    for (query, query_args) in cases {
        let result = client.call("findrefs", json!({"apk_path":path, "query":query}));
        assert_eq!(result["isError"], false, "{result}");
        let mut cli_args = vec![OsString::from("findrefs"), OsString::from(&path)];
        cli_args.extend(query_args.into_iter().map(OsString::from));
        assert_eq!(text(&result), cli_stdout(cli_args));
    }
    client.finish();
}

#[test]
fn cli_failures_are_isolated_and_the_server_remains_usable() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("fixture.apk");
    write_apk(
        &apk,
        &[("classes.dex", &make_dex())],
        CompressionMethod::Stored,
    );
    let path = apk.to_string_lossy().into_owned();
    let mut client = Client::new();

    let result = client.call("getclass", json!({"apk_path":path}));
    assert_eq!(result["isError"], true);
    assert!(text(&result).contains("invalid arguments"), "{result}");

    let cli = run_cli(
        ["getclass", &path, "example.Missing"]
            .map(OsString::from)
            .into_iter(),
    );
    assert!(!cli.status.success());
    let result = client.call(
        "getclass",
        json!({"apk_path":path, "class_name":"example.Missing"}),
    );
    assert_eq!(result["isError"], true);
    assert_eq!(text(&result), String::from_utf8_lossy(&cli.stderr).trim());

    for args in [
        json!({"apk_path":path, "thread":0}),
        json!({"apk_path":path, "class_name":" "}),
        json!({"apk_path":path, "filter":true}),
        json!({"apk_path":path, "unexpected":1}),
    ] {
        let result = client.call("listmethod", args);
        assert_eq!(result["isError"], true, "{result}");
    }
    let result = client.call("listmethod", json!({"apk_path":path}));
    assert_eq!(result["isError"], false);
    assert_eq!(
        text(&result),
        "Lexample/Test;->first()V\nLexample/Test;->second()V\n"
    );
    let result = client.call("listclass", json!({"apk_path":path}));
    assert_eq!(result["isError"], false);
    assert_eq!(text(&result), "Lexample/Test;\n");
    client.finish();
}

fn minimal_arsc() -> Vec<u8> {
    fn pool(strings: &[&str]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offs = Vec::with_capacity(strings.len());
        for s in strings {
            offs.push(data.len() as u32);
            data.push(s.encode_utf16().count() as u8);
            data.push(s.len() as u8);
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        }
        while !data.len().is_multiple_of(4) {
            data.push(0);
        }
        let header_size: u16 = 28;
        let strings_start: u32 = u32::from(header_size) + (strings.len() as u32) * 4;
        let total_size: u32 = strings_start + data.len() as u32;
        let mut out = Vec::with_capacity(total_size as usize);
        out.extend_from_slice(&0x0001u16.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&total_size.to_le_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0x0100u32.to_le_bytes());
        out.extend_from_slice(&strings_start.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for off in offs {
            out.extend_from_slice(&off.to_le_bytes());
        }
        out.extend_from_slice(&data);
        out
    }

    let global = pool(&["https://mcp.example.com"]);
    let types = pool(&["string"]);
    let keys = pool(&["endpoint"]);

    let mut spec = Vec::new();
    spec.extend_from_slice(&0x0202u16.to_le_bytes());
    spec.extend_from_slice(&16u16.to_le_bytes());
    spec.extend_from_slice(&20u32.to_le_bytes());
    spec.push(1);
    spec.push(0);
    spec.extend_from_slice(&0u16.to_le_bytes());
    spec.extend_from_slice(&1u32.to_le_bytes());
    spec.extend_from_slice(&0u32.to_le_bytes());

    let mut tchunk = Vec::new();
    let header_size: u16 = 84;
    let entries_start: u32 = u32::from(header_size) + 4;
    let total_size: u32 = entries_start + 16;
    tchunk.extend_from_slice(&0x0201u16.to_le_bytes());
    tchunk.extend_from_slice(&header_size.to_le_bytes());
    tchunk.extend_from_slice(&total_size.to_le_bytes());
    tchunk.push(1);
    tchunk.push(0);
    tchunk.extend_from_slice(&0u16.to_le_bytes());
    tchunk.extend_from_slice(&1u32.to_le_bytes());
    tchunk.extend_from_slice(&entries_start.to_le_bytes());
    tchunk.extend_from_slice(&64u32.to_le_bytes());
    tchunk.resize(tchunk.len() + 60, 0);
    tchunk.extend_from_slice(&0u32.to_le_bytes()); // entry 0 offset
    tchunk.extend_from_slice(&8u16.to_le_bytes());
    tchunk.extend_from_slice(&0u16.to_le_bytes());
    tchunk.extend_from_slice(&0u32.to_le_bytes()); // key 0 ("endpoint")
    tchunk.extend_from_slice(&8u16.to_le_bytes());
    tchunk.push(0);
    tchunk.push(0x03); // String
    tchunk.extend_from_slice(&0u32.to_le_bytes()); // global[0]

    let pkg_header: u16 = 288;
    let mut pkg_body = Vec::new();
    pkg_body.extend_from_slice(&types);
    pkg_body.extend_from_slice(&keys);
    pkg_body.extend_from_slice(&spec);
    pkg_body.extend_from_slice(&tchunk);
    let pkg_total = u32::from(pkg_header) + pkg_body.len() as u32;
    let mut pkg = Vec::with_capacity(pkg_total as usize);
    pkg.extend_from_slice(&0x0200u16.to_le_bytes());
    pkg.extend_from_slice(&pkg_header.to_le_bytes());
    pkg.extend_from_slice(&pkg_total.to_le_bytes());
    pkg.extend_from_slice(&0x7fu32.to_le_bytes());
    let mut name = [0u8; 256];
    for (i, u) in "example.app".encode_utf16().enumerate() {
        name[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    pkg.extend_from_slice(&name);
    pkg.extend_from_slice(&u32::from(pkg_header).to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes());
    pkg.extend_from_slice(&(u32::from(pkg_header) + types.len() as u32).to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes());
    pkg.extend_from_slice(&0u32.to_le_bytes());
    pkg.extend_from_slice(&pkg_body);

    let table_total = 12 + global.len() as u32 + pkg.len() as u32;
    let mut out = Vec::with_capacity(table_total as usize);
    out.extend_from_slice(&0x0002u16.to_le_bytes());
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&table_total.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&global);
    out.extend_from_slice(&pkg);
    out
}

#[test]
fn new_jadx_parity_mcp_tools_match_cli_and_support_json() {
    let dir = tempdir().unwrap();
    let apk = dir.path().join("parity.apk");
    let arsc = minimal_arsc();
    write_apk(
        &apk,
        &[
            ("classes.dex", &make_invoke_dex()),
            ("classes2.dex", &make_static_field_dex()),
            ("resources.arsc", &arsc),
        ],
        CompressionMethod::Deflated,
    );
    let path = apk.to_string_lossy().into_owned();
    let mut client = Client::new();

    // listres
    let res = client.call("listres", json!({"apk_path": path, "json": true}));
    assert_eq!(res["isError"], false, "{res}");
    assert_eq!(
        text(&res),
        cli_stdout(["listres", "--json", &path].map(OsString::from))
    );
    assert!(text(&res).contains("R.string.endpoint"), "{res}");

    // findres by value
    let found = client.call(
        "findres",
        json!({"apk_path": path, "value": "mcp.example.com", "json": true}),
    );
    assert_eq!(found["isError"], false, "{found}");
    assert_eq!(
        text(&found),
        cli_stdout(["findres", "--value", "mcp.example.com", "--json", &path].map(OsString::from))
    );

    // getmethod
    let gm = client.call(
        "getmethod",
        json!({"apk_path": path, "class_name": "example.Test", "method_name": "run", "json": true}),
    );
    assert_eq!(gm["isError"], false, "{gm}");
    assert_eq!(
        text(&gm),
        cli_stdout(["getmethod", "--json", &path, "example.Test", "run"].map(OsString::from))
    );
    assert!(text(&gm).contains("callToMethod"), "{gm}");

    // callgraph
    let cg = client.call(
        "callgraph",
        json!({
            "apk_path": path,
            "class_name": "example.Test",
            "method_name": "run",
            "direction": "callees",
            "depth": 2,
            "json": true
        }),
    );
    assert_eq!(cg["isError"], false, "{cg}");
    assert_eq!(
        text(&cg),
        cli_stdout(
            [
                "callgraph",
                "--direction",
                "callees",
                "--depth",
                "2",
                "--json",
                &path,
                "example.Test",
                "run"
            ]
            .map(OsString::from)
        )
    );
    assert!(text(&cg).contains("callToMethod"), "{cg}");

    // findrefs field with access filter (static sget read on Lexample/Statics;->SECOND)
    let fref = client.call(
        "findrefs",
        json!({
            "apk_path": path,
            "json": true,
            "query": {
                "kind": "field",
                "name": "SECOND",
                "class_name": "example.Statics",
                "access": "read"
            }
        }),
    );
    assert_eq!(fref["isError"], false, "{fref}");
    assert_eq!(
        text(&fref),
        cli_stdout(
            [
                "findrefs",
                "--json",
                &path,
                "field",
                "SECOND",
                "--class",
                "example.Statics",
                "--access",
                "read"
            ]
            .map(OsString::from)
        )
    );
    assert!(text(&fref).contains("\"read\""), "{fref}");
    // Zero disk cache files created in APK directory
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    client.finish();
}

fn minimal_manifest() -> Vec<u8> {
    fn u16_(out: &mut Vec<u8>, value: u16) {
        out.extend(value.to_le_bytes());
    }
    fn u32_(out: &mut Vec<u8>, value: u32) {
        out.extend(value.to_le_bytes());
    }
    fn header(out: &mut Vec<u8>, kind: u16, header_size: u16, size: u32) {
        u16_(out, kind);
        u16_(out, header_size);
        u32_(out, size);
    }

    let mut out = Vec::new();
    header(&mut out, 3, 8, 120);
    header(&mut out, 1, 28, 44);
    for value in [1, 0, 0x100, 32, 0, 0] {
        u32_(&mut out, value);
    }
    out.extend(b"\x08\x08manifest\0\0");
    header(&mut out, 0x180, 8, 8);
    header(&mut out, 0x102, 16, 36);
    for value in [1, u32::MAX, u32::MAX, 0] {
        u32_(&mut out, value);
    }
    for value in [20, 20, 0, 0, 0, 0] {
        u16_(&mut out, value);
    }
    header(&mut out, 0x103, 16, 24);
    for value in [1, u32::MAX, u32::MAX, 0] {
        u32_(&mut out, value);
    }
    assert_eq!(out.len(), 120);
    out
}
