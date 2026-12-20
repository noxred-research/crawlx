//! Independent offline archive validation on real writer output.
//!
//! `ci/validate-archive.py` is a Python-standard-library validator that shares no code with the
//! Rust codec. This target feeds it WARC and WACZ files produced by the actual writers
//! (`warc::write_record`, `cdxj::Sorter`, `wacz::write`) and proves it rejects corrupted copies.
//! It needs a local `python3` (override with `CRAWLX_ARCHIVE_VALIDATOR_PYTHON`), installs nothing and
//! makes no network request. A missing interpreter fails the test: this check must not skip in CI.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crawlx_core::archive::ArchiveManifestV1;
use crawlx_core::time::FixedDateTime;
use crawlx_storage::archive::{cdxj, wacz, warc, Limits};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

type RecordEdit = Box<dyn Fn(Vec<u8>) -> Vec<u8>>;
type ManifestEdit = Box<dyn Fn(&mut Value)>;
type IndexRows = Vec<(String, String, Value)>;
type IndexEdit = Box<dyn Fn(&mut IndexRows)>;

const DATE: &str = "2026-11-04T12:34:56.789Z";

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/validate-archive.py")
}

/// Run the validator; returns (exit code, stdout, stderr).
fn validator<I, S>(args: I) -> (i32, String, String)
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let python = std::env::var_os("CRAWLX_ARCHIVE_VALIDATOR_PYTHON").unwrap_or_else(|| "python3".into());
    let output = std::process::Command::new(&python)
        .arg("-B")
        .arg(script())
        .args(args)
        .output()
        .unwrap_or_else(|error| {
            panic!("the independent archive validator needs {python:?} on PATH (or CRAWLX_ARCHIVE_VALIDATOR_PYTHON): {error}")
        });
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn accept(mode: &str, files: &[(&str, &[u8])]) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let mut args = vec![mode.to_owned()];
    for (name, bytes) in files {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        args.push(path.display().to_string());
    }
    let (code, stdout, stderr) = validator(&args);
    assert_eq!(code, 0, "validator rejected valid writer output: {stderr}");
    serde_json::from_str(stdout.trim()).unwrap()
}

/// The validator must exit 1 with a reasoned `invalid:` message, not crash.
fn reject(case: &str, mode: &str, bytes: &[u8], reason: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("subject");
    std::fs::write(&path, bytes).unwrap();
    let (code, stdout, stderr) = validator([mode, &path.display().to_string()]);
    assert_eq!(
        code, 1,
        "{case}: expected rejection, got exit {code}; stdout {stdout}; stderr {stderr}"
    );
    assert!(
        stderr.starts_with("invalid: ") && stderr.contains(reason),
        "{case}: expected `invalid: ...{reason}...`, got {stderr:?}"
    );
}

// ---- real writer fixtures -------------------------------------------------------------------

struct Spec {
    id: u16,
    kind: &'static str,
    body: Vec<u8>,
    payload_offset: u64,
    extra: Vec<(&'static str, String)>,
}

fn uuid(id: u16) -> String {
    format!("<urn:uuid:00000000-0000-8000-8000-{id:012}>")
}

fn spec(
    id: u16,
    kind: &'static str,
    body: &[u8],
    payload_offset: u64,
    extra: &[(&'static str, &str)],
) -> Spec {
    Spec {
        id,
        kind,
        body: body.to_vec(),
        payload_offset,
        extra: extra.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
    }
}

fn write_shard(specs: &[Spec]) -> (Vec<u8>, Vec<warc::RecordSummary>) {
    let mut output = Cursor::new(Vec::new());
    let mut rows = Vec::new();
    for spec in specs {
        let mut fields = BTreeMap::from([
            ("WARC-Type".to_owned(), spec.kind.to_owned()),
            ("WARC-Record-ID".to_owned(), uuid(spec.id)),
            ("WARC-Date".to_owned(), DATE.to_owned()),
            ("Content-Type".to_owned(), "text/plain".to_owned()),
        ]);
        if spec.kind != "warcinfo" {
            fields.insert(
                "WARC-Target-URI".into(),
                format!("https://archive.example.test/{}", spec.kind),
            );
        }
        match spec.kind {
            "request" | "response" => {
                fields.insert(
                    "Content-Type".into(),
                    format!("application/http; msgtype={}", spec.kind),
                );
            }
            "warcinfo" | "metadata" => {
                fields.insert("Content-Type".into(), "application/warc-fields".into());
            }
            _ => {}
        }
        for (name, value) in &spec.extra {
            fields.insert((*name).to_owned(), value.clone());
        }
        let header = warc::RecordHeader {
            fields,
            payload_offset: spec.payload_offset,
        };
        let row = warc::write_record(
            &mut output,
            &header,
            &mut Cursor::new(&spec.body),
            u64::try_from(spec.body.len()).unwrap(),
            Limits::default(),
        )
        .unwrap();
        rows.push(row);
    }
    (output.into_inner(), rows)
}

const RESPONSE_HEAD: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 16\r\nX-Fixture: one\r\nX-Fixture: two\r\n\r\n";
const REQUEST: &[u8] = b"GET /response HTTP/1.1\r\nHost: archive.example.test\r\n\r\n";

/// All seven record types the writer emits, one record each.
fn matrix() -> Vec<Spec> {
    let response = [RESPONSE_HEAD, b"response payload"].concat();
    let baseline = ("WARC-Refers-To", uuid(3));
    let revisit = vec![
        baseline.clone(),
        (
            "WARC-Profile",
            "http://netpreserve.org/warc/1.1/revisit/identical-payload-digest".to_owned(),
        ),
        ("WARC-Payload-Digest", warc::digest(b"resource payload")),
    ];
    vec![
        spec(
            0,
            "warcinfo",
            b"software: CrawlX\r\nformat: WARC File Format 1.1\r\n",
            0,
            &[],
        ),
        spec(1, "request", REQUEST, REQUEST.len() as u64, &[]),
        spec(2, "response", &response, RESPONSE_HEAD.len() as u64, &[]),
        spec(3, "resource", b"resource payload", 0, &[]),
        spec(4, "metadata", b"fixture: metadata\r\n", 0, &[]),
        Spec {
            id: 5,
            kind: "conversion",
            body: b"converted payload".to_vec(),
            payload_offset: 0,
            extra: vec![baseline],
        },
        Spec {
            id: 6,
            kind: "revisit",
            body: Vec::new(),
            payload_offset: 0,
            extra: revisit,
        },
    ]
}

/// A normalized HTTP/2 exchange in a second shard, referencing nothing in the first.
fn normalized() -> Vec<Spec> {
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 16\r\n\r\n";
    let response = [head.as_slice(), b"normalized body!"].concat();
    let request = b"GET /page HTTP/1.1\r\nhost: archive.example.test\r\n\r\n";
    let proto = &[("WARC-Protocol", "h2")];
    vec![
        spec(100, "response", &response, head.len() as u64, proto),
        spec(101, "request", request, request.len() as u64, proto),
        spec(
            102,
            "resource",
            b"protocol: h2\r\nrepresentation: normalized_http\r\n",
            0,
            proto,
        ),
    ]
}

struct Parts {
    shards: Vec<(String, Vec<u8>)>,
    rows: Vec<Vec<warc::RecordSummary>>,
    index: Vec<u8>,
    pages: Vec<u8>,
    manifest: Vec<u8>,
}

fn build_index(shards: &[(String, Vec<u8>)], rows: &[Vec<warc::RecordSummary>]) -> Vec<u8> {
    let mut sorter = cdxj::Sorter::new().unwrap();
    for ((name, _), rows) in shards.iter().zip(rows) {
        for row in rows.iter().filter(|r| r.record_type != "warcinfo") {
            sorter
                .push(cdxj::Entry::from_record(row, name).unwrap().line(row).unwrap())
                .unwrap();
        }
    }
    let mut index = Vec::new();
    sorter.finish(&mut index).unwrap();
    index
}

fn parts(shards: Vec<(&str, Vec<Spec>)>) -> Parts {
    let mut written = Vec::new();
    let mut all_rows = Vec::new();
    let mut pages = b"{\"format\":\"json-pages-1.0\",\"id\":\"pages\"}\n".to_vec();
    for (name, specs) in shards {
        let (bytes, rows) = write_shard(&specs);
        for row in rows.iter().filter(|r| r.record_type == "response") {
            let line = json!({"url": row.target, "ts": warc::date(row.date)});
            pages.extend_from_slice(format!("{line}\n").as_bytes());
        }
        written.push((name.to_owned(), bytes));
        all_rows.push(rows);
    }
    let owner = "00000000-0000-8000-8000-000000000001".parse().unwrap();
    let manifest = ArchiveManifestV1::available(
        owner,
        "00000000-0000-8000-8000-000000000999".parse().unwrap(),
        FixedDateTime::parse_rfc3339(DATE).unwrap().to_utc(),
    );
    Parts {
        index: build_index(&written, &all_rows),
        shards: written,
        rows: all_rows,
        pages,
        manifest: serde_json::to_vec(&manifest).unwrap(),
    }
}

fn fixture() -> Parts {
    parts(vec![("data.warc.gz", matrix()), ("second.warc.gz", normalized())])
}

fn package(parts: &Parts) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let mut inputs: Vec<(String, &[u8])> = parts
        .shards
        .iter()
        .map(|(name, bytes)| (format!("archive/{name}"), bytes.as_slice()))
        .collect();
    inputs.push(("indexes/index.cdxj".into(), &parts.index));
    inputs.push(("pages/pages.jsonl".into(), &parts.pages));
    inputs.push(("crawlx/manifest.json".into(), &parts.manifest));
    let files = inputs
        .iter()
        .enumerate()
        .map(|(n, (name, bytes))| {
            let path = dir.path().join(n.to_string());
            std::fs::write(&path, bytes).unwrap();
            (name.clone(), path)
        })
        .collect::<Vec<_>>();
    wacz::write(Cursor::new(Vec::new()), &files, DATE, Limits::default())
        .unwrap()
        .into_inner()
}

// ---- mutation helpers -----------------------------------------------------------------------

/// Decompress each member, edit its record text, and recompress as separate members.
fn rewrite_records(
    shard: &[u8],
    rows: &[warc::RecordSummary],
    edit: impl Fn(usize, Vec<u8>) -> Vec<u8>,
) -> Vec<u8> {
    let mut out = Vec::new();
    for (ordinal, row) in rows.iter().enumerate() {
        let start = usize::try_from(row.offset).unwrap();
        let end = start + usize::try_from(row.length).unwrap();
        let mut raw = Vec::new();
        GzDecoder::new(&shard[start..end]).read_to_end(&mut raw).unwrap();
        out.extend_from_slice(&gzip(&edit(ordinal, raw)));
    }
    out
}

fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

fn replace(raw: Vec<u8>, from: &[u8], to: &[u8]) -> Vec<u8> {
    let position = raw
        .windows(from.len())
        .position(|w| w == from)
        .unwrap_or_else(|| panic!("fixture lacks {:?}", String::from_utf8_lossy(from)));
    [&raw[..position], to, &raw[position + from.len()..]].concat()
}

/// Change the last hex digit of a digest header so only that digest is wrong.
fn spoil_digest(raw: Vec<u8>, header: &str) -> Vec<u8> {
    let needle = format!("\r\n{header}: sha256:");
    let start = raw
        .windows(needle.len())
        .position(|w| w == needle.as_bytes())
        .unwrap()
        + needle.len();
    let end = start + raw[start..].iter().position(|b| *b == b'\r').unwrap();
    let mut raw = raw;
    raw[end - 1] = if raw[end - 1] == b'0' { b'1' } else { b'0' };
    raw
}

fn index_rows(index: &[u8]) -> IndexRows {
    String::from_utf8(index.to_vec())
        .unwrap()
        .lines()
        .map(|line| {
            let mut parts = line.splitn(3, ' ');
            (
                parts.next().unwrap().to_owned(),
                parts.next().unwrap().to_owned(),
                serde_json::from_str(parts.next().unwrap()).unwrap(),
            )
        })
        .collect()
}

fn index_bytes(rows: &[(String, String, Value)]) -> Vec<u8> {
    rows.iter()
        .map(|(key, stamp, entry)| format!("{key} {stamp} {entry}\n"))
        .collect::<String>()
        .into_bytes()
}

/// Rebuild a package's ZIP with an edited manifest, extra entries or different framing.
struct Repack<'a> {
    compression: CompressionMethod,
    zip64: bool,
    manifest_first: bool,
    refresh_digest: bool,
    extra: Vec<(&'a str, &'a [u8])>,
    edit: &'a dyn Fn(&mut Value),
}

impl Default for Repack<'_> {
    fn default() -> Self {
        Self {
            compression: CompressionMethod::Stored,
            zip64: true,
            manifest_first: false,
            refresh_digest: true,
            extra: Vec::new(),
            edit: &|_| {},
        }
    }
}

fn repackage(original: &[u8], options: &Repack<'_>) -> Vec<u8> {
    let mut archive = ZipArchive::new(Cursor::new(original)).unwrap();
    let mut entries = Vec::new();
    for index in 0..archive.len() {
        let mut file = archive.by_index(index).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        entries.push((file.name().unwrap().into_owned(), bytes));
    }
    let (digest_name, digest_bytes) = entries.pop().unwrap();
    let (manifest_name, manifest_bytes) = entries.pop().unwrap();
    let mut manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    (options.edit)(&mut manifest);
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let digest_bytes = if options.refresh_digest {
        serde_json::to_vec(&json!({"path": "datapackage.json", "hash": warc::digest(&manifest_bytes)}))
            .unwrap()
    } else {
        digest_bytes
    };
    entries.extend(options.extra.iter().map(|(n, b)| ((*n).to_owned(), b.to_vec())));
    let mut tail = vec![(manifest_name, manifest_bytes), (digest_name, digest_bytes)];
    if options.manifest_first {
        tail.reverse();
    }
    entries.extend(tail);
    let file_options = SimpleFileOptions::default()
        .compression_method(options.compression)
        .large_file(options.zip64);
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in entries {
        zip.start_file(name, file_options).unwrap();
        zip.write_all(&bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn repackage_with(original: &[u8], edit: &dyn Fn(&mut Value)) -> Vec<u8> {
    repackage(
        original,
        &Repack {
            edit,
            ..Repack::default()
        },
    )
}

// ---- tests ----------------------------------------------------------------------------------

#[test]
fn independent_validator_accepts_real_writer_warc_and_wacz_output() {
    let parts = fixture();
    let (first, second) = (&parts.shards[0].1, &parts.shards[1].1);

    let summary = accept("warc", &[("data.warc.gz", first)]);
    assert_eq!(
        summary["records"].as_object().map(|r| r.len()),
        Some(1),
        "{summary}"
    );
    assert_eq!(
        summary["records"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .as_array()
            .map(Vec::len),
        Some(7)
    );
    let summary = accept("warc", &[("data.warc.gz", first), ("second.warc.gz", second)]);
    assert_eq!(
        summary["records"]
            .as_object()
            .unwrap()
            .values()
            .collect::<Vec<_>>(),
        [
            &json!([
                "warcinfo",
                "request",
                "response",
                "resource",
                "metadata",
                "conversion",
                "revisit"
            ]),
            &json!(["response", "request", "resource"])
        ]
    );

    let summary = accept("wacz", &[("fixture.wacz", &package(&parts))]);
    assert_eq!(summary["format"], "wacz");
    assert_eq!(summary["resources"], 5);
    assert_eq!(
        summary["indexed"], 9,
        "every record except warcinfo is indexed: {summary}"
    );
    assert_eq!(summary["pages"], 2);
    assert_eq!(
        summary["records"]["archive/data.warc.gz"],
        json!([
            "warcinfo",
            "request",
            "response",
            "resource",
            "metadata",
            "conversion",
            "revisit"
        ])
    );
}

#[test]
fn warc_validation_rejects_corrupted_gzip_framing() {
    let parts = fixture();
    let shard = &parts.shards[0].1;
    let rows = &parts.rows[0];
    let resource = &rows[3];
    let inside = usize::try_from(resource.offset + resource.length / 2).unwrap();

    let mut flipped = shard.clone();
    flipped[inside] ^= 0x55;
    reject("flipped deflate byte", "warc", &flipped, "gzip member");

    let mut trailer = shard.clone();
    let crc = shard.len() - 8;
    trailer[crc] ^= 0xff;
    reject("flipped CRC32 trailer", "warc", &trailer, "corrupt gzip member");

    reject(
        "truncated final member",
        "warc",
        &shard[..shard.len() - 5],
        "gzip member",
    );
    reject("empty file", "warc", b"", "empty gzip file");
    reject(
        "trailing garbage",
        "warc",
        &[shard.as_slice(), b"garbage"].concat(),
        "not a gzip member",
    );

    let mut merged = Vec::new();
    for row in &rows[..2] {
        let (start, end) = (
            usize::try_from(row.offset).unwrap(),
            usize::try_from(row.offset + row.length).unwrap(),
        );
        GzDecoder::new(&shard[start..end])
            .read_to_end(&mut merged)
            .unwrap();
    }
    reject("two records in one member", "warc", &gzip(&merged), "disagrees");
}

#[test]
fn warc_validation_rejects_corrupted_record_framing_and_digests() {
    let parts = fixture();
    let shard = &parts.shards[0].1;
    let rows = &parts.rows[0];
    let cases: Vec<(&str, usize, RecordEdit, &str)> = vec![
        (
            "block digest",
            3,
            Box::new(|raw| spoil_digest(raw, "warc-block-digest")),
            "block: digest mismatch",
        ),
        (
            "payload digest",
            2,
            Box::new(|raw| spoil_digest(raw, "warc-payload-digest")),
            "payload: digest mismatch",
        ),
        (
            "same-length block edit",
            3,
            Box::new(|raw| replace(raw, b"resource payload", b"resource PAYLOAD")),
            "block: digest mismatch",
        ),
        (
            "content length too large",
            3,
            Box::new(|raw| replace(raw, b"content-length: 16", b"content-length: 17")),
            "disagrees",
        ),
        (
            "missing record terminator",
            3,
            Box::new(|mut raw| {
                raw.truncate(raw.len() - 4);
                raw.extend_from_slice(b"XXXX");
                raw
            }),
            "not terminated",
        ),
        (
            "duplicate header",
            0,
            Box::new(|raw| {
                replace(
                    raw,
                    b"WARC/1.1\r\n",
                    b"WARC/1.1\r\nwarc-date: 2026-11-04T12:34:56.789Z\r\n",
                )
            }),
            "duplicate header",
        ),
        (
            "unknown WARC version",
            0,
            Box::new(|raw| replace(raw, b"WARC/1.1", b"WARC/2.0")),
            "bad version",
        ),
        (
            "impossible date",
            3,
            Box::new(|raw| replace(raw, b"2026-11-04T", b"2026-13-04T")),
            "impossible date",
        ),
        (
            "malformed record id",
            3,
            Box::new(|raw| {
                replace(
                    raw,
                    b"<urn:uuid:00000000-0000-8000-8000-000000000003>",
                    b"<urn:uuid:3>",
                )
            }),
            "malformed WARC-Record-ID",
        ),
        (
            "resource without target",
            3,
            Box::new(|raw| {
                replace(
                    raw,
                    b"warc-target-uri: https://archive.example.test/resource\r\n",
                    b"",
                )
            }),
            "without WARC-Target-URI",
        ),
        (
            "warcinfo with a payload digest",
            0,
            Box::new(|raw| {
                replace(
                    raw,
                    b"warc-type: warcinfo",
                    b"warc-payload-digest: sha256:00\r\nwarc-type: warcinfo",
                )
            }),
            "no defined payload",
        ),
        (
            "unsupported digest algorithm",
            3,
            Box::new(|raw| replace(raw, b"warc-block-digest: sha256:", b"warc-block-digest: md5:")),
            "unsupported digest algorithm",
        ),
    ];
    for (case, victim, edit, reason) in cases {
        let corrupted = rewrite_records(shard, rows, |n, raw| if n == victim { edit(raw) } else { raw });
        reject(case, "warc", &corrupted, reason);
    }
}

#[test]
fn warc_validation_rejects_writer_output_with_broken_cross_record_references() {
    let resource = |id| spec(id, "resource", b"a", 0, &[]);
    let revisit = |id: u16, baseline: u16, payload: &[u8]| {
        spec(
            id,
            "revisit",
            b"",
            0,
            &[
                ("WARC-Refers-To", uuid(baseline).as_str()),
                (
                    "WARC-Profile",
                    "http://netpreserve.org/warc/1.1/revisit/identical-payload-digest",
                ),
                ("WARC-Payload-Digest", warc::digest(payload).as_str()),
            ],
        )
    };
    let write = |specs: Vec<Spec>| write_shard(&specs).0;

    accept(
        "warc",
        &[("ok.warc.gz", &write(vec![resource(1), revisit(2, 1, b"a")]))],
    );
    reject(
        "revisit digest differs from its baseline",
        "warc",
        &write(vec![resource(1), revisit(2, 1, b"b")]),
        "differs from its baseline",
    );
    reject(
        "revisit baseline absent",
        "warc",
        &write(vec![resource(1), revisit(2, 99, b"a")]),
        "unavailable record",
    );
    reject(
        "duplicate record id",
        "warc",
        &write(vec![resource(1), resource(1)]),
        "duplicate WARC-Record-ID",
    );
}

#[test]
fn wacz_validation_rejects_corrupted_zip_framing_and_manifest() {
    let parts = fixture();
    let original = package(&parts);

    let mut flipped = original.clone();
    let data_start = {
        let mut archive = ZipArchive::new(Cursor::new(&original)).unwrap();
        let file = archive.by_name("archive/data.warc.gz").unwrap();
        usize::try_from(file.data_start().unwrap()).unwrap()
    };
    flipped[data_start + 20] ^= 0x55;
    reject(
        "flipped stored resource byte",
        "wacz",
        &flipped,
        "ZIP CRC check failed",
    );
    reject(
        "truncated package",
        "wacz",
        &original[..original.len() - 30],
        "not a readable ZIP",
    );
    reject("not a ZIP", "wacz", b"PK not really", "not a readable ZIP");

    let repacked = |options: &Repack<'_>| repackage(&original, options);
    reject(
        "deflated resources",
        "wacz",
        &repacked(&Repack {
            compression: CompressionMethod::Deflated,
            ..Repack::default()
        }),
        "resource is compressed",
    );
    reject(
        "non-ZIP64 entries",
        "wacz",
        &repacked(&Repack {
            zip64: false,
            ..Repack::default()
        }),
        "not a ZIP64 entry",
    );
    reject(
        "manifest before its digest",
        "wacz",
        &repacked(&Repack {
            manifest_first: true,
            ..Repack::default()
        }),
        "final entries",
    );
    reject(
        "unsafe extra entry",
        "wacz",
        &repacked(&Repack {
            extra: vec![("archive/../evil.warc.gz", b"x")],
            ..Repack::default()
        }),
        "unsafe ZIP entry name",
    );
    reject(
        "data entry absent from the manifest",
        "wacz",
        &repacked(&Repack {
            extra: vec![("archive/unlisted.warc.gz", b"x")],
            ..Repack::default()
        }),
        "does not describe exactly",
    );
    reject(
        "stale manifest digest",
        "wacz",
        &repacked(&Repack {
            refresh_digest: false,
            edit: &|m| m["title"] = json!("changed after digesting"),
            ..Repack::default()
        }),
        "datapackage.json: digest mismatch",
    );

    let manifest_cases: Vec<(&str, ManifestEdit, &str)> = vec![
        (
            "resource hash",
            Box::new(|m| {
                let hash = m["resources"][0]["hash"].as_str().unwrap().to_owned();
                let last = if hash.ends_with('0') { '1' } else { '0' };
                m["resources"][0]["hash"] = json!(format!("{}{last}", &hash[..hash.len() - 1]));
            }),
            "digest mismatch",
        ),
        (
            "resource byte count",
            Box::new(|m| {
                let bytes = m["resources"][0]["bytes"].as_u64().unwrap();
                m["resources"][0]["bytes"] = json!(bytes + 1);
            }),
            "byte count differs",
        ),
        (
            "resource dropped from the manifest",
            Box::new(|m| {
                m["resources"].as_array_mut().unwrap().pop();
            }),
            "does not describe exactly",
        ),
        (
            "resources out of path order",
            Box::new(|m| m["resources"].as_array_mut().unwrap().reverse()),
            "unsorted or duplicated",
        ),
        (
            "resource name differs from its path",
            Box::new(|m| m["resources"][0]["name"] = json!("other.bin")),
            "wrong name",
        ),
        (
            "WACZ version",
            Box::new(|m| m["wacz_version"] = json!("1.0.0")),
            "unexpected package profile",
        ),
        (
            "profile",
            Box::new(|m| m["profile"] = json!("tabular-data-package")),
            "unexpected package profile",
        ),
    ];
    for (case, edit, reason) in manifest_cases {
        reject(case, "wacz", &repackage_with(&original, &*edit), reason);
    }
}

#[test]
fn wacz_validation_rejects_corrupted_members_indexes_and_pages() {
    let with = |edit: &dyn Fn(&mut Parts)| {
        let mut parts = fixture();
        edit(&mut parts);
        package(&parts)
    };
    // Valid control: re-packaging untouched parts is accepted, so every rejection below is
    // caused by its own edit.
    accept("wacz", &[("control.wacz", &with(&|_| {}))]);

    let shard_cases: Vec<(&str, usize, RecordEdit, &str)> = vec![
        (
            "archive member payload digest",
            2,
            Box::new(|raw| spoil_digest(raw, "warc-payload-digest")),
            "payload: digest mismatch",
        ),
        (
            "archive member body",
            3,
            Box::new(|raw| replace(raw, b"resource payload", b"resource PAYLOAD")),
            "block: digest mismatch",
        ),
    ];
    for (case, victim, edit, reason) in shard_cases {
        let archive = with(&|parts| {
            let rewritten = rewrite_records(&parts.shards[0].1, &parts.rows[0], |n, raw| {
                if n == victim {
                    edit(raw)
                } else {
                    raw
                }
            });
            parts.shards[0].1 = rewritten;
        });
        reject(case, "wacz", &archive, reason);
    }

    let index_cases: Vec<(&str, IndexEdit, &str)> = vec![
        (
            "range starts inside a member",
            Box::new(|rows| rows[0].2["offset"] = json!(rows[0].2["offset"].as_u64().unwrap() + 1)),
            "starts no archive member",
        ),
        (
            "range is shorter than its member",
            Box::new(|rows| rows[0].2["length"] = json!(rows[0].2["length"].as_u64().unwrap() - 1)),
            "not exactly one gzip member",
        ),
        (
            "range names an absent shard",
            Box::new(|rows| rows[0].2["filename"] = json!("missing.warc.gz")),
            "starts no archive member",
        ),
        (
            "index omits a member",
            Box::new(|rows| {
                rows.pop();
            }),
            "does not cover exactly",
        ),
        (
            "index lines unsorted",
            Box::new(|rows| rows.reverse()),
            "not in byte order",
        ),
        (
            "lookup key differs from its URL",
            Box::new(|rows| rows[0].0 = rows[0].0.replace("archive)", "archivd)")),
            "lookup key differs",
        ),
        (
            "indexed URL differs from the record",
            Box::new(|rows| rows[0].2["url"] = json!("https://archive.example.test/elsewhere")),
            "indexed URL differs",
        ),
        (
            "indexed digest differs",
            Box::new(|rows| rows[0].2["digest"] = json!(warc::digest(b"not the payload"))),
            "indexed digest differs",
        ),
        (
            "timestamp differs from WARC-Date",
            Box::new(|rows| rows[0].1 = format!("{}0", &rows[0].1[..16])),
            "timestamp differs",
        ),
        (
            "malformed timestamp",
            Box::new(|rows| rows[0].1 = "2026110412".into()),
            "malformed timestamp",
        ),
        (
            "response status differs",
            Box::new(|rows| {
                let response = rows
                    .iter_mut()
                    .find(|r| r.0.ends_with(")/response") && r.2["status"] == json!(200))
                    .unwrap();
                response.2["status"] = json!(404);
            }),
            "status differs",
        ),
        (
            "response mime differs",
            Box::new(|rows| {
                let response = rows
                    .iter_mut()
                    .find(|r| r.0.ends_with(")/response") && r.2["status"] == json!(200))
                    .unwrap();
                response.2["mime"] = json!("application/octet-stream");
            }),
            "mime differs",
        ),
    ];
    for (case, edit, reason) in index_cases {
        let archive = with(&|parts| {
            let mut rows = index_rows(&parts.index);
            edit(&mut rows);
            parts.index = index_bytes(&rows);
        });
        reject(case, "wacz", &archive, reason);
    }

    let page = |url: &str, ts: &str| json!({"url": url, "ts": ts}).to_string() + "\n";
    let page_cases = [
        (
            "page URL was never archived",
            page("https://archive.example.test/never", DATE),
        ),
        (
            "page time differs from its capture",
            page(
                "https://archive.example.test/response",
                "2026-11-04T12:34:56.790Z",
            ),
        ),
    ];
    for (case, row) in page_cases {
        let archive = with(&|parts| parts.pages.extend_from_slice(row.as_bytes()));
        reject(case, "wacz", &archive, "has no archived record");
    }
    reject(
        "pages file is not JSON",
        "wacz",
        &with(&|parts| parts.pages.extend_from_slice(b"not json\n")),
        "is not JSON",
    );
}
