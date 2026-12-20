//! The offline audit summary: exact counters, no content in the output, integrity respected,
//! bounded and refusing unsuitable inputs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::super::audit::{line_hash, Audit, CallInfo, GENESIS};
use super::super::audit_review::Format;
use super::super::catalog::{Capability, ENTRIES};
use super::super::native::Native;
use super::super::protocol::RpcError;
use super::super::{run, McpArgs};
use super::*;
use clap::Parser as _;
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

const CANARY_URL: &str = "https://canary-host-7731.invalid/private/path?token=SECRET-CANARY";
const SCRAPE_TOOL: &str = "firecrawl_scrape"; // wire-compat: MCP tool name

#[derive(clap::Parser, Debug)]
struct Wrapper {
    #[command(flatten)]
    args: McpArgs,
}

fn tool_params(name: &str, arguments: &Value) -> Value {
    json!({ "name": name, "arguments": arguments })
}

fn compat_call(arguments: &Value) -> CallInfo {
    CallInfo::for_request("tools/call", Some(&tool_params(SCRAPE_TOOL, arguments)), None).unwrap()
}

fn log_path() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    (dir, path)
}

/// Append a hand-made record that is correctly chained and hashed to `path`.
fn forge(path: &Path, fields: Value) {
    use std::io::Write as _;
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let last: Option<Value> = text
        .lines()
        .last()
        .map(|line| serde_json::from_str(line).unwrap());
    let mut record = fields;
    record["seq"] = json!(last.as_ref().map_or(1, |last| last["seq"].as_u64().unwrap() + 1));
    record["prev"] = last.map_or_else(|| json!(GENESIS), |last| last["hash"].clone());
    let hash = line_hash(&record).unwrap();
    record["hash"] = json!(hash);
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(file, "{record}").unwrap();
}

fn forged_result(outcome: &str, bytes: Value) -> Value {
    json!({ "phase": "result", "outcome": outcome, "result_bytes": bytes, "error_code": null,
            "capability": "inspect", "tool": "canary_tool", "ts": "2026-01-01T00:00:00Z" })
}

fn count(summary: &Summary, label: &str) -> u64 {
    summary.calls.iter().find(|(name, _)| *name == label).unwrap().1
}

/// A log of every kind of call: native calls of each capability, compat calls, an unknown tool,
/// a refusal, an error, a cancelled call and one call whose result never arrived.
fn mixed_log(path: &Path) {
    let audit = Arc::new(Audit::open(path).unwrap());
    let native = Native::new(&Capability::ALL, 1 << 20, &[]).unwrap();
    let finish = |call: CallInfo, result: Result<Value, RpcError>| {
        audit.begin(call).unwrap().finish(&result).unwrap();
    };
    // `local_upload` guards a tool argument and owns no tool
    for capability in Capability::ALL
        .into_iter()
        .filter(|capability| *capability != Capability::LocalUpload)
    {
        let entry = ENTRIES
            .iter()
            .find(|entry| entry.capability == capability)
            .unwrap();
        let params = tool_params(entry.name, &json!({ "url": CANARY_URL }));
        let call = CallInfo::for_request("tools/call", Some(&params), Some(&native)).unwrap();
        finish(call, Ok(json!({ "isError": false })));
    }
    finish(
        compat_call(&json!({ "url": CANARY_URL })),
        Ok(json!({ "isError": false })),
    );
    finish(compat_call(&json!({ "n": 1 })), Ok(json!({ "isError": true })));
    finish(
        compat_call(&json!({ "n": 2 })),
        Ok(
            json!({ "isError": true, "structuredContent": { "error": { "status": 403, "code": "forbidden" } } }),
        ),
    );
    let unknown =
        CallInfo::for_request("tools/call", Some(&tool_params("canary_tool", &json!({}))), None).unwrap();
    finish(
        unknown,
        Err(RpcError::invalid_params(format!("bad {CANARY_URL}"))),
    );
    // cancelled: the guard is dropped before it finished
    drop(audit.begin(compat_call(&json!({ "n": 3 }))).unwrap());
    // unanswered: the process ended before the result
    std::mem::forget(audit.begin(compat_call(&json!({ "n": 4 }))).unwrap());
}

#[test]
fn counts_calls_bytes_and_outcomes_of_every_kind() {
    let (_dir, path) = log_path();
    mixed_log(&path);
    let summary = summarize(&path).unwrap();
    // 7 native + 5 compat + 1 unknown tool = 13 calls; the unknown tool is refused
    assert_eq!(summary.broken, None);
    assert_eq!(summary.intents, 13);
    assert_eq!(summary.results, 12);
    assert_eq!(summary.entries, 25);
    assert_eq!(summary.unanswered(), 1);
    assert_eq!(summary.ok, 8);
    assert_eq!(summary.error, 2, "an error result and a cancelled call");
    assert_eq!(summary.refused, 2);
    assert_eq!(summary.cancelled, 1);
    assert_eq!(summary.unrecognized, 0);
    assert_eq!(summary.record_bytes, std::fs::metadata(&path).unwrap().len());
    assert!(summary.result_bytes > 0);
    for capability in Capability::ALL {
        let expected = u64::from(capability != Capability::LocalUpload);
        assert_eq!(
            count(&summary, capability.name()),
            expected,
            "{}",
            capability.name()
        );
    }
    assert_eq!(count(&summary, "compat"), 5);
    assert_eq!(count(&summary, "none"), 1);
    assert_eq!(
        summary.calls.iter().map(|(_, calls)| calls).sum::<u64>(),
        summary.intents
    );
}

#[test]
fn the_output_holds_fixed_names_and_numbers_only() {
    let (_dir, path) = log_path();
    mixed_log(&path);
    let text = summarize(&path).unwrap().render();
    for line in text.lines() {
        let (name, value) = line.split_once(": ").unwrap();
        assert!(name.chars().all(|c| c.is_ascii_lowercase() || c == '_'), "{line}");
        assert!(value.chars().all(|c| c.is_ascii_digit()), "{line}");
    }
    let names: Vec<&str> = text.lines().map(|line| line.split_once(':').unwrap().0).collect();
    assert_eq!(
        names,
        [
            "entries",
            "intents",
            "results",
            "unanswered_intents",
            "record_bytes",
            "result_bytes",
            "outcome_ok",
            "outcome_error",
            "outcome_refused",
            "cancelled",
            "unrecognized",
            "calls_inspect",
            "calls_control",
            "calls_create",
            "calls_export",
            "calls_interact",
            "calls_erase",
            "calls_local_upload",
            "calls_operator",
            "calls_compat",
            "calls_none",
        ]
    );
    assert!(!text.contains("canary") && !text.contains("SECRET"));
}

#[test]
fn an_empty_log_summarizes_to_zeros() {
    let (_dir, path) = log_path();
    std::fs::write(&path, b"").unwrap();
    let summary = summarize(&path).unwrap();
    assert_eq!(summary, Summary::empty());
    assert!(summary.render().lines().all(|line| line.ends_with(": 0")));
}

#[test]
fn an_edited_line_ends_the_summary_at_the_intact_prefix() {
    let (_dir, path) = log_path();
    let audit = Arc::new(Audit::open(&path).unwrap());
    for n in 0..3 {
        let guard = audit.begin(compat_call(&json!({ "n": n }))).unwrap();
        guard.finish(&Ok(json!({ "isError": false }))).unwrap();
    }
    drop(audit);
    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    lines[3] = lines[3].replace("\"ok\"", "\"error\"");
    std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
    let summary = summarize(&path).unwrap();
    assert_eq!(summary.entries, 3);
    assert_eq!(summary.broken.map(|(line, _)| line), Some(4));
    assert_eq!(
        (summary.intents, summary.results, summary.ok, summary.error),
        (2, 1, 1, 0)
    );
    assert!(summary
        .render()
        .ends_with(&format!("broken: line 4: {}\n", summary.broken.unwrap().1)));
}

#[test]
fn a_cut_short_last_line_is_not_counted() {
    let (_dir, path) = log_path();
    mixed_log(&path);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 20);
    std::fs::write(&path, bytes).unwrap();
    let summary = summarize(&path).unwrap();
    assert_eq!(summary.entries, 24);
    assert_eq!(summary.broken.map(|(line, _)| line), Some(25));
    assert_eq!((summary.intents, summary.unanswered()), (12, 0));
}

#[test]
fn a_record_outside_the_schema_is_counted_apart_and_never_named() {
    let (_dir, path) = log_path();
    forge(
        &path,
        json!({ "phase": "intent", "outcome": "intent", "capability": "dyn-label-9f3a" }),
    );
    forge(
        &path,
        json!({ "phase": "exfil", "outcome": "ok", "capability": "inspect" }),
    );
    forge(&path, forged_result("weird-outcome", json!(5)));
    forge(&path, forged_result("ok", json!("5")));
    forge(&path, forged_result("ok", json!(-1)));
    forge(&path, json!({ "phase": 7 }));
    forge(&path, forged_result("ok", json!(u64::MAX)));
    forge(&path, forged_result("refused", json!(u64::MAX)));
    let summary = summarize(&path).unwrap();
    assert_eq!(summary.broken, None);
    assert_eq!(summary.entries, 8);
    assert_eq!(summary.unrecognized, 6);
    assert_eq!(
        (summary.intents, summary.results, summary.ok, summary.refused),
        (0, 2, 1, 1)
    );
    assert_eq!(
        summary.result_bytes,
        u64::MAX,
        "the sum saturates instead of wrapping"
    );
    let text = summary.render();
    for secret in ["dyn-label", "exfil", "weird", "canary_tool", "2026"] {
        assert!(!text.contains(secret), "{secret}");
    }
}

#[test]
fn a_record_line_over_the_record_limit_stops_the_summary_at_that_line() {
    let (_dir, path) = log_path();
    forge(&path, forged_result("ok", json!(1)));
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(&"x".repeat(70 * 1024));
    text.push('\n');
    std::fs::write(&path, text).unwrap();
    let summary = summarize(&path).unwrap();
    assert_eq!((summary.entries, summary.results), (1, 1));
    assert_eq!(summary.broken.map(|(line, _)| line), Some(2));
    assert!(summary.broken.unwrap().1.contains("longer"));
}

#[test]
fn a_log_over_the_limit_is_refused_before_it_is_read() {
    let (_dir, path) = log_path();
    mixed_log(&path);
    let size = std::fs::metadata(&path).unwrap().len();
    let error = summarize_with_limit(&path, size - 1).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("rotate the log"), "{error}");
    assert_eq!(summarize_with_limit(&path, size).unwrap().entries, 25);
    assert_eq!(MAX_LOG_BYTES, 1 << 30);
}

#[test]
fn a_missing_a_directory_and_a_pipe_are_errors_not_summaries() {
    let (dir, path) = log_path();
    assert_eq!(summarize(&path).unwrap_err().kind(), io::ErrorKind::NotFound);
    let error = summarize(dir.path()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("not a regular file"), "{error}");
    let fifo = dir.path().join("pipe");
    rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, rustix::fs::Mode::RUSR).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for path in [dir.path(), fifo.as_path()] {
            assert_eq!(summarize(path).unwrap_err().kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                audit::verify(path).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert!(super::super::audit_review::render(path, true, Format::Json).is_err());
        }
        tx.send(()).unwrap();
    });
    rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
}

#[test]
fn offline_readers_reject_links_to_valid_inputs() {
    use super::super::audit_review::render;
    use std::os::unix::fs::symlink;

    let (dir, path) = log_path();
    mixed_log(&path);
    let log_link = dir.path().join("latest");
    symlink(&path, &log_link).unwrap();
    assert!(audit::verify(&log_link).is_err());
    assert!(summarize(&log_link).is_err());
    assert!(render(&log_link, false, Format::Json).is_err());

    let report = dir.path().join("report.json");
    let report_link = dir.path().join("latest.json");
    let counts = render(&path, false, Format::Json).unwrap();
    std::fs::write(&report, &counts).unwrap();
    assert_eq!(render(&report, true, Format::Json).unwrap(), counts);
    symlink(report, &report_link).unwrap();
    assert!(render(&report_link, true, Format::Json).is_err());
}

/// Every offline reader over `path`: verify, summary and both review modes.
fn read_everywhere(path: &Path) -> (Verification, Summary, String, String) {
    use super::super::audit_review::render;
    (
        audit::verify(path).unwrap(),
        summarize(path).unwrap(),
        render(path, false, Format::Text).unwrap(),
        render(path, false, Format::Json).unwrap(),
    )
}

#[test]
fn a_hard_link_to_a_regular_file_is_accepted() {
    use super::super::audit_review::render;

    let (dir, path) = log_path();
    mixed_log(&path);
    let linked = dir.path().join("hard.jsonl");
    std::fs::hard_link(&path, &linked).unwrap();
    assert_eq!(read_everywhere(&linked), read_everywhere(&path));
    let report = dir.path().join("report.json");
    std::fs::write(&report, render(&path, false, Format::Json).unwrap()).unwrap();
    let report_link = dir.path().join("hard-report.json");
    std::fs::hard_link(&report, &report_link).unwrap();
    assert_eq!(
        render(&report_link, true, Format::Json).unwrap(),
        render(&report, true, Format::Json).unwrap()
    );
}

#[test]
fn a_symlinked_parent_directory_is_accepted() {
    use super::super::audit_review::render;
    use std::os::unix::fs::symlink;

    let (dir, path) = log_path();
    mixed_log(&path);
    let report = dir.path().join("report.json");
    std::fs::write(&report, render(&path, false, Format::Json).unwrap()).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let parent = elsewhere.path().join("parent");
    symlink(dir.path(), &parent).unwrap();
    assert_eq!(
        read_everywhere(&parent.join("audit.jsonl")),
        read_everywhere(&path)
    );
    assert_eq!(
        render(&parent.join("report.json"), true, Format::Json).unwrap(),
        render(&report, true, Format::Json).unwrap()
    );
    // only the final component is policed: a link there is still refused
    let last = elsewhere.path().join("last.jsonl");
    symlink(parent.join("audit.jsonl"), &last).unwrap();
    assert!(summarize(&last).is_err());
}

#[test]
fn a_device_node_is_rejected_without_reading_it() {
    use super::super::audit_review::render;

    let device = Path::new("/dev/null");
    assert!(!std::fs::metadata(device).unwrap().is_file());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for path in [device, Path::new("/dev/zero")] {
            assert_eq!(
                audit::verify(path).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(summarize(path).unwrap_err().kind(), io::ErrorKind::InvalidInput);
            for report in [false, true] {
                for format in [Format::Text, Format::Json, Format::Markdown] {
                    assert!(render(path, report, format).is_err());
                }
            }
        }
        tx.send(()).unwrap();
    });
    rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
}

#[test]
fn it_reads_a_log_that_the_server_still_holds() {
    let (_dir, path) = log_path();
    let audit = Arc::new(Audit::open(&path).unwrap());
    audit
        .begin(compat_call(&json!({})))
        .unwrap()
        .finish(&Ok(json!({})))
        .unwrap();
    // the writer's lock is advisory and the summary only reads: the log in use summarizes
    let summary = summarize(&path).unwrap();
    assert_eq!((summary.entries, summary.intents, summary.results), (2, 1, 1));
    drop(audit);
}

async fn summary_cli(path: &Path) -> anyhow::Result<(ExitCode, String)> {
    let args = Wrapper::try_parse_from(["crawlx-mcp", "audit-summary", path.to_str().unwrap()])
        .unwrap()
        .args;
    let mut out = Vec::new();
    let code = run(args, &mut out).await?;
    Ok((code, String::from_utf8(out).unwrap()))
}

#[tokio::test]
async fn the_command_prints_the_counters_and_exits_by_the_integrity_check() {
    let (dir, path) = log_path();
    mixed_log(&path);
    let (code, text) = summary_cli(&path).await.unwrap();
    assert_eq!(code, ExitCode::SUCCESS);
    assert_eq!(text, summarize(&path).unwrap().render());
    assert!(text.starts_with("entries: 25\nintents: 13\n"), "{text}");

    let mut lines: Vec<String> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    lines.remove(10);
    std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
    let (code, text) = summary_cli(&path).await.unwrap();
    assert_eq!(code, ExitCode::from(1));
    assert!(text.starts_with("entries: 10\n"), "{text}");
    assert!(text.contains("\nbroken: line 11: "), "{text}");

    let error = summary_cli(&dir.path().join("none.jsonl")).await.unwrap_err();
    let error = format!("{error:#}");
    assert!(
        error.contains("none.jsonl") && error.contains("summarize"),
        "{error}"
    );
}

#[test]
fn clap_accepts_the_subcommand() {
    let parsed = Wrapper::try_parse_from(["crawlx-mcp", "audit-summary", "/var/log/mcp.jsonl"]).unwrap();
    assert!(matches!(
        parsed.args.command,
        Some(super::super::McpCommand::AuditSummary { .. })
    ));
    assert!(Wrapper::try_parse_from(["crawlx-mcp", "audit-summary"]).is_err());
}
