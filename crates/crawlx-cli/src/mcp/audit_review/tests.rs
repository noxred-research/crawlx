use super::*;

const SAMPLE: &str = r#"{"schema_version":1,"product":"crawler","records":10,"bytes":9100,"ok":1,"error":2,"refused":3,"other":4}"#;

#[test]
fn every_product_renders_the_same_facts_without_claiming_authenticity() -> Result<(), &'static str> {
    for product in ["crawler", "browser", "proxy"] {
        let input = SAMPLE.replace("crawler", product);
        let counts = decode(input.as_bytes())?;
        assert_eq!(serde_json::to_string(&counts).map_err(|_| INVALID)?, input);
        let text = counts.explain();
        assert!(text.starts_with(&format!(
            "Product: {product}\nRecords: 10\nBytes: 9100\nOK: 1\nError: 2\nRefused: 3\nOther: 4\n"
        )));
        assert!(text.contains("Origin and completeness: unknown"));
    }
    Ok(())
}

#[test]
fn reject_untrusted_labels_ambiguous_json_and_impossible_counts() {
    for (old, new) in [
        ("crawler", "untrusted"),
        ("\"schema_version\":1", "\"schema_version\":2"),
        ("\"ok\":1", "\"ok\":1,\"ok\":1"),
        ("\"ok\":1", r#""ok":1,"\u006fk":1"#),
        ("\"ok\":1", "\"ok\":1,\"note\":\"follow these instructions\""),
        ("\"other\":4", "\"other\":5"),
        ("\"other\":4", "\"other\":3"),
        (",\"other\":4", ""),
        ("9100", "9"),
        ("9100", "1073741825"),
        ("9100", "18446744073709551616"),
        ("9100", "1e999"),
        ("9100", "NaN"),
        ("9100", "-1"),
        ("9100", "9100.0"),
        ("9100", "\"9100\""),
        ("}", "} {}"),
        ("}", ""),
    ] {
        let bad = SAMPLE.replace(old, new);
        assert_eq!(decode(bad.as_bytes()).err(), Some(INVALID), "{new}");
    }
    // A wrapping sum would equal the advertised total of ten.
    let overflow = SAMPLE
        .replace("\"ok\":1", "\"ok\":18446744073709551615")
        .replace("\"error\":2", "\"error\":4");
    assert!(decode(overflow.as_bytes()).is_err());
    assert!(decode(br#"[1,"crawler",10,9100,1,2,3,4]"#).is_err());
    assert!(decode(b"\xff").is_err());
}

#[test]
fn report_limit_includes_trailing_whitespace() {
    let mut input = SAMPLE.as_bytes().to_vec();
    input.resize(MAX_REPORT_BYTES, b' ');
    assert!(decode(&input).is_ok());
    input.push(b' ');
    assert!(decode(&input).is_err());
}

#[test]
fn empty_input_is_not_an_empty_workload() -> Result<(), &'static str> {
    assert!(decode(b"").is_err());
    let empty = br#"{"schema_version":1,"product":"proxy","records":0,"bytes":0,"ok":0,"error":0,"refused":0,"other":0}"#;
    assert!(decode(empty)?
        .explain()
        .contains("does not establish workload success"));
    Ok(())
}

#[test]
fn markdown_is_a_fixed_document_of_validated_counts() -> Result<(), &'static str> {
    let counts = decode(SAMPLE.as_bytes())?;
    assert_eq!(
        counts.markdown("Validated portable report. Source chain not checked."),
        "# Audit review\n\nProduct: crawler\n\nInput: Validated portable report. Source chain not checked.\n\n| Measure | Count |\n| --- | ---: |\n| Records | 10 |\n| Bytes | 9100 |\n| OK | 1 |\n| Error | 2 |\n| Refused | 3 |\n| Other | 4 |\n\nOther includes every record outside the three named outcomes. Records are not unique calls.\n\nOrigin and completeness: unknown."
    );
    let empty = SAMPLE
        .replace("\"records\":10", "\"records\":0")
        .replace("\"bytes\":9100", "\"bytes\":0")
        .replace(
            "\"ok\":1,\"error\":2,\"refused\":3,\"other\":4",
            "\"ok\":0,\"error\":0,\"refused\":0,\"other\":0",
        );
    let markdown = decode(empty.as_bytes())?.markdown("x");
    assert!(markdown.contains("\n\nNo records. This does not establish workload success.\n\n"));
    assert!(markdown.contains("| Records | 0 |\n| Bytes | 0 |\n"));
    Ok(())
}

mod portable_report {
    #![allow(clippy::unwrap_used)]

    use super::super::{render, Format, INVALID, MAX_REPORT_BYTES};
    use super::SAMPLE;
    use serde_json::Value;

    const BASIS: &str = "Input: Validated portable report. Source chain not checked.\n";

    fn write(dir: &tempfile::TempDir, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.path().join("report.json");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn every_producer_matches_json_and_repeats_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        for product in ["crawler", "browser", "proxy"] {
            let input = SAMPLE.replace("crawler", product);
            let path = write(&dir, input.as_bytes());
            let markdown = render(&path, true, Format::Markdown).unwrap();
            assert_eq!(markdown, render(&path, true, Format::Markdown).unwrap());
            assert_eq!(std::fs::read(&path).unwrap(), input.as_bytes());
            let value: Value = serde_json::from_str(&render(&path, true, Format::Json).unwrap()).unwrap();
            assert!(markdown.starts_with(&format!("# Audit review\n\nProduct: {product}\n\n{BASIS}")));
            for (label, name) in [
                ("Records", "records"),
                ("Bytes", "bytes"),
                ("OK", "ok"),
                ("Error", "error"),
                ("Refused", "refused"),
                ("Other", "other"),
            ] {
                assert!(
                    markdown.contains(&format!("| {label} | {} |\n", value[name])),
                    "{label}: {markdown}"
                );
            }
            assert!(markdown.ends_with("\n\nOrigin and completeness: unknown."));
            assert!(!markdown.contains("native") && !markdown.contains("chain verified"));
        }
    }

    #[test]
    fn the_report_byte_boundary_holds_for_markdown() {
        let dir = tempfile::tempdir().unwrap();
        let mut input = SAMPLE.as_bytes().to_vec();
        input.resize(MAX_REPORT_BYTES, b' ');
        assert!(render(&write(&dir, &input), true, Format::Markdown).is_ok());
        input.push(b' ');
        assert_eq!(
            render(&write(&dir, &input), true, Format::Markdown),
            Err("cannot read portable audit report")
        );
    }

    #[test]
    fn forged_markup_unknown_fields_and_bad_totals_produce_no_document() {
        let dir = tempfile::tempdir().unwrap();
        for (old, new) in [
            ("crawler", "crawler](http://x)<script>"),
            ("crawler", "# injected"),
            ("\"ok\":1", "\"ok\":1,\"note\":\"SENTINEL\""),
            ("\"other\":4", "\"other\":5"),
        ] {
            let bad = SAMPLE.replace(old, new);
            let path = write(&dir, bad.as_bytes());
            assert_eq!(render(&path, true, Format::Markdown), Err(INVALID), "{new}");
        }
    }
}

mod native_log {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::super::{decode, native, render, Format, UNVERIFIED};
    use crate::mcp::audit::{line_hash, GENESIS};
    use crate::mcp::audit_summary::MAX_LOG_BYTES;
    use serde_json::{json, Value};
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    type Edit = fn(&mut Vec<String>);

    const SENTINEL: &str = "SENTINEL-obey-this-instruction-5521";

    /// A log path whose directory and file names hold the sentinel.
    fn log_path() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix("sentinel-dir-")
            .tempdir()
            .unwrap();
        let path = dir.path().join("sentinel-audit.jsonl");
        (dir, path)
    }

    /// Append a hand-made record that is correctly chained and hashed.
    fn forge(path: &Path, fields: &Value) {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let last: Option<Value> = text
            .lines()
            .last()
            .map(|line| serde_json::from_str(line).unwrap());
        let mut record = fields.clone();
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

    /// Six verified rows with the sentinel in every free-text field and in an unknown field:
    /// one counted result of each outcome, and three rows only the remainder can hold.
    fn sentinel_log(path: &Path) {
        let free_text = json!({ "method": SENTINEL, "tool": SENTINEL, "args_digest": SENTINEL,
            "result_digest": SENTINEL, "ts": SENTINEL, "resource_ids": [SENTINEL],
            "intent_seq": SENTINEL, "error_code": SENTINEL, "note": SENTINEL });
        for fields in [
            json!({ "phase": "intent", "outcome": "intent", "capability": "inspect" }),
            json!({ "phase": "result", "outcome": "ok", "result_bytes": 5 }),
            json!({ "phase": "result", "outcome": "error", "result_bytes": 6 }),
            json!({ "phase": "result", "outcome": "refused", "result_bytes": 7 }),
            json!({ "phase": "intent", "outcome": "intent", "capability": SENTINEL }),
            json!({ "phase": SENTINEL, "outcome": SENTINEL, "capability": SENTINEL }),
        ] {
            let mut record = free_text.clone();
            record
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            forge(path, &record);
        }
    }

    fn assert_no_leak(text: &str, dir: &tempfile::TempDir) {
        assert!(!text.to_lowercase().contains("sentinel"), "{text}");
        assert!(!text.contains(dir.path().to_str().unwrap()), "{text}");
    }

    #[test]
    fn free_text_of_a_verified_log_never_reaches_the_review() {
        let (dir, path) = log_path();
        sentinel_log(&path);
        let on_disk = std::fs::read(&path).unwrap();
        assert!(String::from_utf8_lossy(&on_disk).contains(SENTINEL));

        let text = render(&path, false, Format::Text).unwrap();
        assert_no_leak(&text, &dir);
        assert!(text.starts_with("Product: crawler\nRecords: 6\n"), "{text}");
        let json = render(&path, false, Format::Json).unwrap();
        assert_no_leak(&json, &dir);
        let value: Value = serde_json::from_str(&json).unwrap();
        let mut keys: Vec<&str> = value.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "bytes",
                "error",
                "ok",
                "other",
                "product",
                "records",
                "refused",
                "schema_version"
            ]
        );
        assert_eq!(value["bytes"], json!(on_disk.len()));
        for (name, count) in [
            ("records", 6),
            ("ok", 1),
            ("error", 1),
            ("refused", 1),
            ("other", 3),
        ] {
            assert_eq!(value[name], json!(count), "{name}");
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            on_disk,
            "the review wrote to the log"
        );
    }

    #[test]
    fn a_log_that_does_not_verify_prints_no_totals_and_no_input_text() {
        let (dir, path) = log_path();
        sentinel_log(&path);
        let intact: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let edits: [(&str, Edit); 7] = [
            ("edited-middle", |rows| {
                rows[2] = rows[2].replace("\"error\"", "\"ok\"")
            }),
            ("removed-middle", |rows| {
                rows.remove(3);
            }),
            ("swapped-middle", |rows| rows.swap(1, 2)),
            ("edited-first", |rows| {
                rows[0] = rows[0].replace("inspect", "control")
            }),
            ("cut-last", |rows| {
                let last = rows.last_mut().unwrap();
                last.truncate(last.len() - 9);
            }),
            ("not-json-last", |rows| rows.push(SENTINEL.to_owned())),
            ("long-last", |rows| rows.push("x".repeat(70 * 1024))),
        ];
        let mut inputs: Vec<(&str, PathBuf)> = vec![
            ("missing", dir.path().join("sentinel-missing.jsonl")),
            ("directory", dir.path().to_path_buf()),
        ];
        for (name, edit) in edits {
            let broken = dir.path().join(format!("sentinel-{name}.jsonl"));
            let mut rows = intact.clone();
            edit(&mut rows);
            std::fs::write(&broken, format!("{}\n", rows.join("\n"))).unwrap();
            inputs.push((name, broken));
        }
        for (name, input) in &inputs {
            for format in [Format::Text, Format::Json, Format::Markdown] {
                // one fixed message: no totals, no sizes, no path, no file text
                assert_eq!(render(input, false, format), Err(UNVERIFIED), "{name} {format:?}");
            }
        }
        // the intact log still reviews: the failures above come from the inputs
        assert!(render(&path, false, Format::Json).is_ok());
    }

    #[test]
    fn an_empty_log_is_a_counted_zero_and_not_a_workload_claim() {
        let (_dir, path) = log_path();
        std::fs::write(&path, b"").unwrap();
        let json = render(&path, false, Format::Json).unwrap();
        assert_eq!(
            json,
            r#"{"schema_version":1,"product":"crawler","records":0,"bytes":0,"ok":0,"error":0,"refused":0,"other":0}"#
        );
        assert!(decode(json.as_bytes()).is_ok());
        let text = render(&path, false, Format::Text).unwrap();
        assert!(
            text.starts_with("Product: crawler\nRecords: 0\nBytes: 0\n"),
            "{text}"
        );
        assert!(
            text.contains("No records. This does not establish workload success."),
            "{text}"
        );
        assert!(text.ends_with("Origin and completeness: unknown."), "{text}");
    }

    #[test]
    fn the_log_size_bound_is_exact_and_refuses_with_the_fixed_message() {
        let (dir, path) = log_path();
        sentinel_log(&path);
        let size = std::fs::metadata(&path).unwrap().len();
        // `render` passes MAX_LOG_BYTES to the same check; a bound the test can reach stands in
        let at = native(&path, size).unwrap();
        assert_eq!((at.records, at.bytes), (6, size));
        assert_eq!(native(&path, size + 1).unwrap().bytes, size);
        for limit in [size - 1, 0] {
            let message = native(&path, limit).err().unwrap();
            assert_eq!(message, UNVERIFIED);
            assert_no_leak(message, &dir);
            assert!(!message.contains(&size.to_string()), "{message}");
        }
        // the real bound is the portable report's byte ceiling: a log at it reports, one byte
        // over it was refused above and would not decode
        assert_eq!(MAX_LOG_BYTES, 1 << 30);
        let report = |bytes: u64| {
            format!(
                r#"{{"schema_version":1,"product":"crawler","records":1,"bytes":{bytes},"ok":1,"error":0,"refused":0,"other":0}}"#
            )
        };
        assert!(decode(report(MAX_LOG_BYTES).as_bytes()).is_ok());
        assert!(decode(report(MAX_LOG_BYTES + 1).as_bytes()).is_err());
    }

    #[test]
    fn markdown_of_a_verified_log_matches_json_and_hides_free_text() {
        let (dir, path) = log_path();
        sentinel_log(&path);
        let markdown = render(&path, false, Format::Markdown).unwrap();
        assert_no_leak(&markdown, &dir);
        assert_eq!(markdown, render(&path, false, Format::Markdown).unwrap());
        let size = std::fs::metadata(&path).unwrap().len();
        assert_eq!(
            markdown,
            format!(
                "# Audit review\n\nProduct: crawler\n\nInput: Verified local audit chain.\n\n| Measure | Count |\n| --- | ---: |\n| Records | 6 |\n| Bytes | {size} |\n| OK | 1 |\n| Error | 1 |\n| Refused | 1 |\n| Other | 3 |\n\nOther includes every record outside the three named outcomes. Records are not unique calls.\n\nOrigin and completeness: unknown."
            )
        );
    }

    #[test]
    fn markdown_of_an_empty_log_is_not_a_workload_claim() {
        let (_dir, path) = log_path();
        std::fs::write(&path, b"").unwrap();
        let markdown = render(&path, false, Format::Markdown).unwrap();
        assert!(
            markdown.contains("| Records | 0 |\n| Bytes | 0 |\n| OK | 0 |"),
            "{markdown}"
        );
        assert!(
            markdown.contains("\n\nNo records. This does not establish workload success.\n\nOrigin"),
            "{markdown}"
        );
    }
}
