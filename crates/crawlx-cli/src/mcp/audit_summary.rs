//! `crawlx mcp audit-summary`: a content-free, offline summary of a finished audit log.
//!
//! The summary is computed in one streaming pass over the same line-by-line check as
//! `audit-verify` ([`audit::scan`]): only lines whose hash and links verify are counted, so a
//! log that fails its check yields the totals of its intact prefix and the first broken line.
//! Memory is bounded by one line; the file is never loaded whole, never written, and nothing
//! leaves the machine.
//!
//! What it reports is a fixed set of counters: how many records and calls, how many bytes, and
//! how the calls ended. A counter is only ever one of a fixed, compiled-in set of names (the
//! phase, the outcome, the capability family), so it never depends on what the log holds. A
//! record that does not fit that schema is counted once under `unrecognized` and its text is
//! discarded: tool names, error codes, hashes, timestamps, ids and every other value of the
//! log stay out of the output.

use super::audit::{self, Verification};
use super::catalog::Capability;
use serde_json::Value;
use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

/// Largest log, in bytes, the summary reads. A bigger file is refused instead of read: rotate
/// the log, or check it with `audit-verify`, which has no size limit.
pub(crate) const MAX_LOG_BYTES: u64 = 1024 * 1024 * 1024;

/// Capability labels a record may carry besides the [`Capability`] names.
const OTHER_CAPABILITIES: [&str; 2] = ["compat", "none"];

/// The one error code the summary counts apart: a call the client cancelled after its intent.
const CANCELLED: &str = "cancelled";

/// Every capability label, in the order the summary prints it.
fn capability_labels() -> impl Iterator<Item = &'static str> {
    Capability::ALL
        .iter()
        .map(|capability| capability.name())
        .chain(OTHER_CAPABILITIES)
}

/// Counters of one audit log. Every field is a count or a byte total; nothing is a label taken
/// from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Summary {
    /// Lines that verified before the first break (all of them when intact).
    pub(crate) entries: u64,
    /// The first broken line (1-based) and why; the other counters cover the lines before it.
    pub(crate) broken: Option<(u64, &'static str)>,
    /// Verified `intent` records: one per call, so the number of calls.
    pub(crate) intents: u64,
    /// Verified `result` records.
    pub(crate) results: u64,
    /// Bytes of the verified lines, line ends included.
    pub(crate) record_bytes: u64,
    /// Sum of `result_bytes` over the result records (saturating).
    pub(crate) result_bytes: u64,
    /// Result records with outcome `ok`.
    pub(crate) ok: u64,
    /// Result records with outcome `error` (cancelled calls included).
    pub(crate) error: u64,
    /// Result records with outcome `refused`.
    pub(crate) refused: u64,
    /// Result records of calls the client cancelled.
    pub(crate) cancelled: u64,
    /// Records that do not fit the schema and were left out of the counters above.
    pub(crate) unrecognized: u64,
    /// Calls (intent records) per capability label, in [`capability_labels`] order.
    pub(crate) calls: Vec<(&'static str, u64)>,
}

impl Summary {
    fn empty() -> Self {
        Self {
            entries: 0,
            broken: None,
            intents: 0,
            results: 0,
            record_bytes: 0,
            result_bytes: 0,
            ok: 0,
            error: 0,
            refused: 0,
            cancelled: 0,
            unrecognized: 0,
            calls: capability_labels().map(|label| (label, 0)).collect(),
        }
    }

    /// Intents that have no result: calls still running when the log was read, or cut short by
    /// the end of the server process.
    pub(crate) fn unanswered(&self) -> u64 {
        self.intents.saturating_sub(self.results)
    }

    /// Count one verified record of `bytes` bytes.
    fn add(&mut self, record: &Value, bytes: usize) {
        self.record_bytes = self.record_bytes.saturating_add(bytes as u64);
        let text = |name: &str| record.get(name).and_then(Value::as_str);
        match (text("phase"), text("outcome")) {
            (Some("intent"), Some("intent")) => {
                let label = text("capability")
                    .and_then(|name| self.calls.iter_mut().find(|(label, _)| *label == name));
                if let Some((_, calls)) = label {
                    *calls = calls.saturating_add(1);
                    self.intents = self.intents.saturating_add(1);
                } else {
                    self.unrecognized = self.unrecognized.saturating_add(1);
                }
            }
            (Some("result"), Some(outcome @ ("ok" | "error" | "refused")))
                if record.get("result_bytes").is_some_and(Value::is_u64) =>
            {
                self.results = self.results.saturating_add(1);
                self.result_bytes = self
                    .result_bytes
                    .saturating_add(record.get("result_bytes").and_then(Value::as_u64).unwrap_or(0));
                let counter = match outcome {
                    "ok" => &mut self.ok,
                    "error" => &mut self.error,
                    _ => &mut self.refused,
                };
                *counter = counter.saturating_add(1);
                if outcome == "error" && text("error_code") == Some(CANCELLED) {
                    self.cancelled = self.cancelled.saturating_add(1);
                }
            }
            _ => self.unrecognized = self.unrecognized.saturating_add(1),
        }
    }

    /// The summary as `name: value` lines: fixed names in a fixed order, so equal logs give
    /// equal text. A broken log adds the `broken` line last, as `audit-verify` prints it.
    pub(crate) fn render(&self) -> String {
        let mut text = String::new();
        let mut line = |name: &str, value: u64| text.push_str(&format!("{name}: {value}\n"));
        line("entries", self.entries);
        line("intents", self.intents);
        line("results", self.results);
        line("unanswered_intents", self.unanswered());
        line("record_bytes", self.record_bytes);
        line("result_bytes", self.result_bytes);
        line("outcome_ok", self.ok);
        line("outcome_error", self.error);
        line("outcome_refused", self.refused);
        line("cancelled", self.cancelled);
        line("unrecognized", self.unrecognized);
        for (label, calls) in &self.calls {
            line(&format!("calls_{label}"), *calls);
        }
        if let Some((number, reason)) = self.broken {
            text.push_str(&format!("broken: line {number}: {reason}\n"));
        }
        text
    }
}

/// Summarize the log at `path`.
///
/// # Errors
/// When the path is not a regular file, the file is larger than [`MAX_LOG_BYTES`], or it cannot
/// be opened or read. A log that fails its integrity check is not an error: the summary holds
/// the intact prefix and names the first broken line.
pub(crate) fn summarize(path: &Path) -> io::Result<Summary> {
    summarize_with_limit(path, MAX_LOG_BYTES)
}

fn summarize_with_limit(path: &Path, limit: u64) -> io::Result<Summary> {
    let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidInput, message);
    // a pipe or device would block or never end: look before opening
    let seen = std::fs::metadata(path)?;
    if !seen.is_file() {
        return Err(invalid("it is not a regular file".to_owned()));
    }
    let file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
        return Err(invalid("it is not a regular file".to_owned()));
    }
    // the size at this moment: a log that is still growing is read up to here only
    let length = opened.len();
    if length > limit {
        return Err(invalid(format!(
            "it is {length} bytes, more than the {limit} bytes a summary reads; rotate the log or use audit-verify"
        )));
    }
    let mut summary = Summary::empty();
    let Verification { entries, broken, .. } = audit::scan(file.take(length), |record, bytes| {
        summary.add(record, bytes);
    })?;
    summary.entries = entries;
    summary.broken = broken;
    Ok(summary)
}

#[cfg(test)]
#[path = "audit_summary_tests.rs"]
mod tests;
