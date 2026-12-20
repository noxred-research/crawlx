# Changelog

All notable changes to crawlx are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The
project is pre-1.0; minor versions may contain breaking changes.

## [Unreleased]

### Added

- `crawlx mcp audit-review PATH [--report] --markdown` prints the same validated counts as one fixed
  Markdown document with a table, the input basis and an origin and completeness caveat, for example
  `crawlx mcp audit-review review.json --report --markdown > review.md`. It cannot be combined with
  `--json`, adds no text from the input and, like the other formats, prints nothing on failure. Text and
  JSON output are unchanged.
- `ci/validate-archive.py`, an independent standard-library WARC and WACZ validator, now runs in the
  workspace tests against real writer output and rejects a matrix of corrupted copies. It needs only a local
  `python3` and no network. See `docs/ops/README.md`.
- `ci/release-inputs.py` writes the release-gate evidence files that had no producer: the previous
  release's Chromium pin baseline from its tag, the restore-drill date from a drill whose required
  checks all passed, open S1/S2 counts from a complete tracker export, and the different-seed and
  paired-coverage comparisons from two matching scorecard sets. It refuses missing or inconsistent
  input and writes nothing then, so those items stay `unmeasured`. See `docs/ops/release-gates.md`.

### Changed

- `mcp audit-verify`, `audit-summary` and `audit-review` now require a regular file, including for
  portable reports. Pass the retained filename instead of a `latest` symlink. A hard link to a regular
  file and a path through a symlinked directory are still accepted. The audit log and these commands
  are Unix-only (tested on Linux); see `docs/mcp.md`.

### Upgrade notes

- Canonical JSON and JSONL stored by a version before 0.4.0 can fail approval since the name/value redaction
  fix: a record such as `{"name":"Authorization","value":"..."}` with an unmasked value is now refused. Do not
  edit or re-sign the stored file in place. Regenerate a scrubbed derivative from the source, then compute new
  digests from the derivative. Until then, withhold the affected output; do not bypass the redaction check.
  A `null` value stays approved as it was.

## [0.4.0] - 2026-12-18

Source release only. No binaries, container images or crates.io packages are published.
The source archive is accompanied by a CycloneDX SBOM and `SHA256SUMS`. The release gates in
`docs/ops/release-gates.md` have not been measured for this version. It is not qualified for production.

### Added

- `crawlx mcp audit-summary PATH` prints a content-free, offline summary of an MCP audit log: record, call and byte counts, outcome counts and calls per capability family, as fixed `name: number` lines with no tool names, hashes, timestamps, ids or other log text. It applies the `audit-verify` integrity check, counts only lines that verify, exits `1` naming the first broken line, and refuses non-regular files and logs over 1 GiB.
- `crawlx mcp audit-review PATH [--report] [--json]` prints a fixed, counts-only review of one finished MCP audit log, or with `--report` of one portable report (at most 4096 bytes, one strict JSON object) that CrawlX, BrowserX and ProxyX can all produce: product, records, bytes and an `ok`, `error`, `refused` and `other` split that always adds up to the records. It runs offline before any configuration, logging, secret or service is read, prints only when the whole log verifies (no partial totals for a broken log), never repeats the path or any file text in an error, and exits `2` on failure. An empty log is reported as not establishing workload success. `--json` prints one compact JSON object. `audit-verify` and `audit-summary` are unchanged.

### Fixed

- JSON artifact and text redaction now mask `value` when a sibling `name` identifies a sensitive field. Canonical JSON and JSONL checks reject unmasked non-null values in those records.

## [0.3.1] - 2026-12-11

Patch source release. Distribution is unchanged: the GitHub repository and the tagged source
archive, with a CycloneDX SBOM and `SHA256SUMS`; no binaries, container images or crates.io packages
are published. Production qualification is still in progress: the release-gate checklist in
`docs/ops/release-gates.md` has not been measured for this release (a tag run has no producer jobs
and records no soak, flake window, restore drill or model calibration), so do not treat it as qualified
for production use.

### Highlights

- `crawlx crawl --output DIR` now publishes its output files owner-only (`0600` on Unix), one file at a time.

### Upgrade notes

- Output files written by `crawlx crawl --output DIR` are created with mode `0600` on Unix; 0.3.0 created them
  with the process default (the umask). Another user, group or service that read the bundle through its file
  permissions loses that access: change the mode after the crawl (for example `chmod`) or run that reader as the
  crawl's user. An existing file is replaced by a new `0600` file on the next crawl into the same directory.
  No Windows ACL is applied. The `--jsonl`, `-o` and `--error-log` files are unchanged.
- A crash during a crawl can leave a `.tmp*` staging file beside the output; it is safe to delete.

### Changed

- `crawlx crawl --output DIR` publishes `pages/*.md`, `metadata.json`, `links.json` and `report.json`
  file by file: owner-only (`0600` on Unix), staged and renamed into place, a failed write leaves the previous
  file and no staging file, and a symlink at the name is replaced instead of followed. `report.json` is written
  last. The directory is not atomic as a whole.

## [0.3.0] - 2026-12-08

Third source release. Distribution is unchanged: the GitHub repository and the tagged source
archive, with a CycloneDX SBOM and `SHA256SUMS`; no binaries, container images or crates.io packages
are published. Production qualification is still in progress: the release-gate checklist in
`docs/ops/release-gates.md` has not been measured for this release (a tag run has no producer jobs
and records no soak, flake window, restore drill or model calibration), so do not treat it as qualified
for production use.

### Highlights

- Browser plane: opt-in `safety.robotsScope` extends `robots.txt` to embedded frames and subresources, a
  failed page fails only that state instead of the whole run, and the page's own `window` property names reach
  technology detection.
- Static plane: links and metadata of a page the parser refuses are recovered, same-origin URLs named by JSON
  responses are admitted, and the `X-Robots-Tag` header is recorded. Pages between 1 MiB and 8 MiB no longer
  fail with a varying `extract_failed`.
- Politeness: back-off after `429`/`503` is gentler by default (`politeness.backoffProfile = "balanced"`).
- Opt-in `soft_404` host check (`scope.hostChecks`) and five bot-defence entries in the technology catalog.
- Dependencies: `chrono` and `chrono-tz` are removed, `url` 2.5.9, `sqlx` 0.9.1, `libsqlite3-sys` 0.40.0, and the
  remaining advisory findings of `Cargo.lock` are gone.

### Upgrade notes

- Embedders implementing `NavigationGuard`: `check_subresource` gains a `ResourceKind` argument and the trait gains
  `vets_frame_sessions` (breaking for implementors; see *Added*).
- Embedders: `crawlx_core::time::Timestamp` is no longer a `chrono::DateTime<Utc>`; use the `crawlx_core::time`
  facade (see *Changed*).
- Back-off after `429`/`503` changes by default. To keep the 0.2.0 curve, set `politeness.backoffProfile` to
  `"conservative"` (or pass `--backoff-profile conservative`).
- `scope.jsonEndpoints` defaults to `true`; `--compat-defaults` sets it to `false`.
- The extension filter no longer drops sitemap documents, so an allow list in `scope.extensionMatch` no longer
  needs `xml` or `gz` for sitemaps.
- YAML configuration files are read by `serde-saphyr`: merge keys (`<<`) are applied, `.inf` and `.nan` are refused,
  and error texts for malformed YAML differ.
- The default `CRAWLX_PARSER_HELPER_ADDRESS_SPACE_BYTES` is 2 GiB, and helper limits scale with the input size.

### Added

- `safety.robotsScope` (`document` | `frames` | `all`, default `document`) extends `robots.txt` in the browser
  plane beyond main-frame documents (#73). The default is the previous behaviour: only the pages the
  browser visits are checked, so an allowed page that embeds a disallowed script or iframe still makes the
  browser fetch it. `frames` also refuses the documents of embedded frames that `robots.txt` disallows;
  `all` also refuses disallowed scripts, stylesheets, XHR/`fetch()` calls, images, fonts and media in the
  paused-request hook that `ScopedNetworkGuard` already uses, including requests of out-of-process frames.
  A refused request is aborted before it leaves the browser and the page keeps loading, so blocking
  scripts can change what the page does; the decision uses the per-origin `robots.txt` cache shared with
  the document checks (one fetch per origin). Each refusal increments `crawlx.robots.blocked{resource_type}`,
  and a run that refused anything reports `observationPartial` (reason, scope, refused count per resource
  type) and a `browser.observation_partial` run event. Embedders implementing `NavigationGuard` see
  `check_subresource` gain a `ResourceKind` argument and a new `vets_frame_sessions` method. To get the
  old behaviour, leave the option unset or set it to `document`.
- Technology catalog: five `security` entries for bot-defence and device-intelligence products, written from
  each vendor's own public documentation (script host, cookie name or global; the source URL of every entry
  is in the `crates/crawlx-extract/src/technologies.rs` module docs): DataDome, HUMAN Security, Akamai Bot
  Manager (cookie `bm_sv`), Cloudflare Bot Management (cookie `__cf_bm`), Fingerprint (`fpjscdn.net`).
  <!-- detection-data: the vendor names above are catalog data -->
  Script patterns are anchored to the documented host, and the
  `data-site-key` attribute is not used because other widgets share it. A detection shows that the response
  carried the marker, not that the product ran or is effective.
- Static plane: the same-origin URLs named by the string values of a fetched `application/json` response
  (root-relative paths and absolute URLs on the response's origin) are admitted as links with request source
  `json_endpoint`, so a single-page application's route table in a JSON endpoint no longer needs a browser
  (crawlx#74). They pass scope, robots, egress and budgets like any link; reading is bounded to 1 MiB,
  16 nesting levels and 500 URLs per document. New key `scope.jsonEndpoints` (default `true`; a check on
  the CrawlerGym found no false positive); `--compat-defaults` sets it to `false`.
- Tests: an RFC 9309 conformance corpus (#77). `crates/crawlx-policy/tests/robots_rfc9309.rs` is a pure
  table of parser, matcher and `robots.txt` fetch-outcome vectors (RFC section 2.2 patterns, 2.3.1 fetch
  results, 2.4 caching, 5.1 sample file). `crawlx-bench` gains a deterministic loopback `robots-edge` fixture
  family (`crawlx_bench::robots_edge`) whose oracle compares the request log the origin received with the
  request set the RFC prescribes, not the crawler's counters. The static plane runs in `cargo test`; the
  browser plane runs the same cases when `CRAWLX_CHROMIUM_PATH` is set. No product behaviour changes.
- Browser plane: in dynamic and hybrid runs, after the page settles, the context lists the own, non-native
  properties the page's scripts added to `window` (names only, never values; identifier-shaped, at most 64
  bytes each and 512 per page; none under the `stealth` profile) and the worker passes them to technology
  detection as `TechInput::js_globals` (`ExtractOptions::js_globals`), so catalog `js_globals` patterns now
  match (crawlx#75). The page record states the source: `browser.jsGlobals.source = "browser_plane"`.
  This replaces the matcher-only note of crawlx#68 in `docs/reference.md` and the `technologies` docs.
- Static plane: a page the parser refuses for resources (a helper limit, or the shared parse-memory budget) no
  longer costs the crawl its subtree (issue #71, third point). `crawlx_extract::link_scan` tokenizes the body
  with `html5ever`'s tokenizer alone (no tree), in 32 KiB decoded chunks, and recovers every `a[href]` and
  `area[href]` link (resolved against `<base href>`, `http(s)` only, fragments removed, duplicates merged, with
  anchor text and `rel`), the title, description, canonical URL, language and `robots` meta. The links are
  discovered through the same scope, robots and dedupe gates as the links of a parsed page. The page itself
  still fails as `parser_limit_exceeded` (no content was extracted); its `page.failed` event gains
  `metadataOnly` with the recovered metadata, the link count, `linksFollowed` and `linksTruncated`, or
  `{"status":"unavailable"}` when the shared byte budget refuses the scan's reservation. The scan keeps at
  most 100000 links and 16 MiB of link text and reserves `64 x input + 33 MiB` from the shared budget first.
- Docs and tests: a static crawl requests a page's `<base href>` URL once, as a structural endpoint like every
  other URL-bearing attribute (the unexplained lone `GET /p/` 404 of the benchmark fixture came from
  `<base href="/p/">`). The behaviour is unchanged, now documented in `docs/reference.md` and pinned by
  `crates/crawlx-cli/tests/base_href_request.rs`.
- Static plane: the `X-Robots-Tag` response header is read and recorded in page metadata. When a response carries
  the header, the page metadata gains `x_robots_tag` (the `noindex`, `nofollow`, `noarchive`, `nosnippet` and
  `noimageindex` directives it sets for this crawler) and, for document pages, `robots_effective` (those merged
  with the page's robots meta element). Directive names are case-insensitive, `none` means `noindex` and
  `nofollow`, repeated header lines are combined (8 KiB cap), a `<token>: directives` line applies only for `*`
  or the configured robots user agent's product token, and `unavailable_after`, `max-snippet` and unknown
  directives are ignored without error. Record only: no URL is skipped or requested differently because of
  the header, and there is no new configuration key. The `robots` metadata object also gains `nosnippet` and
  `noimageindex` (meta robots `nosnippet` and `noimageindex` are now read; both default to `false`).
- Host checks: opt-in `scope.hostChecks` (default empty, nothing sent). `soft_404` makes one request to a random
  path that no page links to on the seed origin and records the status class: a 2xx answer is `soft_404`, 404
  and 410 are `not_soft_404`, every other status and a missing answer are `inconclusive`. The path is
  derived from the run seed and the origin, so a run repeated under the same seed asks the same question. The
  request is admitted like any other fetch (authorization, scope, `robots.txt`, the egress policy and the origin
  governor, so `Crawl-delay` and the politeness limits apply); a refusal sends nothing and is recorded as
  `inconclusive` with its reason. The result is a `host_check` event, a `host_checks` list in the run report
  (`report.json`) and an `events` report class. It records a fact, never a finding or a score.

### Fixed

- Isolated parser helper: pages between 1 MiB and the 8 MiB response cap no longer fail with a varying
  `extract_failed` (issue #71). Root cause: the helper is the `crawlx` executable, whose allocator reserves
  1 GiB of address space (`MAP_NORESERVE`, almost none of it touched; a helper parsing 8 MiB peaks near
  190 MiB resident) and `RLIMIT_AS` counts the reservation, so the 512 MiB default left no room for any
  page: it was not CPU, wall time or the page's content. The default
  `CRAWLX_PARSER_HELPER_ADDRESS_SPACE_BYTES` is now
  2 GiB (at most two concurrent helpers on the default 4 GiB parse budget) and every helper run adds
  64 bytes of address space per input byte and one CPU second and one wall-clock second per MiB of input.
  The `rlimit` isolation is unchanged. A page that still exceeds a helper limit fails as
  `parser_limit_exceeded` with `inputBytes` in the failure event, the same way every time. The page's links and
  metadata are still recovered (see the metadata-only link scan under Added).
- Browser plane (`dynamic` and `hybrid`): one failed page no longer ends the run with `fatal_error`
  (issue #70). An egress denial on a navigation or redirect target, a network error page
  (`chrome-error://`), a navigation timeout and an extraction failure of a page's output now fail only that
  page: it is counted in `states.failed` (metric `crawlx.urls.failed{plane="states"}` with the reason
  `egress_denied`, `navigation_failed`, `navigation_timeout` or `extract_failed`), announced as a
  `state_failed` run event, and the session carries on with the rest of the frontier. A denied action is
  journaled `failed`, keeps its `policy_blocked` count and is never retried; the control that led to an
  unobservable page is not exercised again, and the session goes back to the page it came from. A seed that
  cannot be loaded gives way to the next start page. `fatal_error` stays for a crashed browser, a lost
  authorization and configuration errors, and a run that loses every page (`states.failed > 0`, no state or
  URL ever succeeded) still ends `fatal_error`, so `crawlx crawl` exits non-zero. New in the scripted
  browser (`crawlx-browser::fake`): `FakeScript::deny_egress` and `FakePage::unobservable`.
- Sitemaps: the file-extension filter (the default deny list and `scope.extensionMatch` / `extensionFilter`)
  selects crawl pages only. A sitemap document (a child of a sitemap index, a `Sitemap:` URL declared in
  `robots.txt`, or the default `/sitemap.xml`) is no longer dropped because of its extension, so a
  `.xml.gz` sitemap is fetched and decoded under the default filter (crawlx#72). Host, path, URL, robots and
  authorization-record rules still apply to every sitemap document, and the URLs a sitemap lists still meet
  the extension filter. An explicit seed URL such as `/sitemap.xml.gz` is a crawl page candidate and keeps
  meeting the filter. Behaviour change: a crawl that set `scope.extensionMatch` to an allow list no longer
  needs to include `xml` or `gz` for its sitemaps to be read.
- Documentation accuracy: the compatibility endpoint table no longer lists the health probes under the
  `/compat` prefix (`GET /v0/health/readiness` and `/v0/health/liveness` are served at the API root, without
  a key); the `AuthorizationRecord.id` documentation says an id names one immutable record and an amendment
  needs a new id; the walkthrough generates the authorization window from the current UTC date instead of
  fixed dates that expire.

### Changed

- `chrono` and `chrono-tz` are no longer dependencies of any CrawlX crate (#69; RUSTSEC-2026-0543 and
  RUSTSEC-2026-0555 mark them unmaintained). Timestamps, durations and calendar dates go through one
  facade, `crawlx_core::time` (`Timestamp`, `Duration`, `NaiveDate`, `FixedDateTime`, built on `time`, which
  sqlx 0.9 supports natively for PostgreSQL `TIMESTAMPTZ` and MariaDB `TIMESTAMP`/`DATETIME(6)`); IANA zones
  (monitor schedules, `extract.content.dateTimezone`) and the five-field cron evaluation run on `jiff` with
  its bundled zone database, and `croner` 5 with its `jiff` backend. Wire formats are unchanged: JSON and
  RFC 3339 text, `Display`, the SQLite microsecond columns and the MariaDB `DATETIME(6)` binds are
  byte-identical, pinned by `crates/crawlx-core/tests/time_golden.rs` (tables generated from chrono before it
  was removed), and the RFC 3339, RFC 2822 and strptime-style readers accept and reject the same texts as
  before (checked against chrono on several hundred thousand mutated inputs). Two behaviour notes: a
  leap-second `:60` reads as the first instant of the next minute (chrono kept it as a second of
  `1_000_000_000+` nanoseconds), and zone names must be spelled as the IANA database spells them (as
  with `chrono-tz`). `deny.toml` drops both exceptions (cargo-deny checks unmaintained advisories for
  workspace dependencies only, `unmaintained = "workspace"`).
- Dependencies: `chrono` is gone from `Cargo.lock` as well (RUSTSEC-2026-0543; OpenSSF Scorecard and OSV read
  the lockfile, not the dependency graph of a build). `rskafka` 0.6.0, the newest release, takes a
  `chrono::DateTime<Utc>` for record and offset timestamps; `vendor/rskafka` is that release with
  `Record::timestamp` and `OffsetAt::Timestamp` taking a `std::time::SystemTime` (Kafka keeps milliseconds; the
  `chrono` re-export is removed), public `unix_millis` and `from_unix_millis` helpers (floor toward negative
  infinity), a per-record `timestamp_delta` of floor(ms) minus floor(first ms) (upstream truncated the difference;
  at most 1 ms apart for sub-millisecond inputs), `dead_code` allowed (CI builds with `-D warnings`) and four
  reworded comments; the header of `vendor/rskafka/Cargo.toml` lists every change. `Cargo.toml` patches
  `rskafka` to it. The `croner` dependency enables only its
  `jiff` feature, because its `std` feature lists the unused optional `chrono` and made Cargo write it into the
  lockfile. Drop the `rskafka` patch once a release without `chrono` exists.
- Dependencies: `sqlx` 0.9.0 to 0.9.1 (it accepts `libsqlite3-sys` up to 0.40) and `libsqlite3-sys` 0.30.1 to
  0.40.0, which bundles the SQLite release that fixes RUSTSEC-2026-0459 (a crafted database plus WAL file). The
  `deny.toml` ignore for it is removed; `cargo deny` and `cargo audit` report no vulnerability.
- Dependencies: the remaining advisory findings of `Cargo.lock` (OpenSSF Scorecard and OSV match crates by
  name and version, so a patched path crate keeps its version and is still reported) are gone.
  - `serde_yaml_ng` (on the archived `unsafe-libyaml`, RUSTSEC-2024-0449) is replaced by `serde-saphyr` 2, a
    safe-Rust YAML parser, for `--config`, `--custom-field-config` and `-fc` files. The reader options keep the
    scalar typing of `serde_yaml_ng` (only `true` and `false` are booleans, so `page-content-similar-mode: off`
    stays the mode; `0440`, `0612345678` and `1_000` stay strings) and errors carry no source snippet, because
    a config file can hold credentials. Documents are read into `serde_json::Value`, so keys come out in sorted
    order (which only decides which of several errors is reported first) and a YAML tag is dropped; merge keys
    (`<<`) are now applied, `.inf` and `.nan` are refused, depth and node limits are stricter, and error texts
    for malformed YAML differ. `fuzz/Cargo.toml` no longer patches the removed `vendor/lru`.
  - `tokenizers` 0.23.2 (optional `onnx` feature of `crawlx-model`) uses `paste` (RUSTSEC-2024-0436, archived);
    `vendor/tokenizers` is that release with `pastey`, the drop-in fork, in its two macros.
  - `console-subscriber` 0.5.0 (opt-in `runtime-diagnostics` proof of `crawlx-bench`) uses `humantime`
    (RUSTSEC-2026-0542, unmaintained); `vendor/console-subscriber` parses its duration variables with `jiff`.
  - `wreq` 0.15.3 (synthetic ClientHello profiles) needs `lru` 0.13, and the `vendor/lru` backport of the
    `IterMut` fix kept that version (RUSTSEC-2026-0002, RUSTSEC-2026-0253 still matched). `vendor/wreq` is that
    release with `lru` 0.18, and `vendor/lru` is removed. wreq 0.16 would use `lru` 0.19 but needs Rust 1.98.
- Dependencies: `ort` is pinned back to 2.0.0-rc.13 (with `ort-sys`). The dependabot bump to rc.15 replaced
  `ort::init_from(..).commit()` and `Session::builder()` with an explicit `Environment`, which `crawlx-model` does
  not use, so `cargo build --features onnx` (the `docs/ops` binary and the article-language image) failed with
  E0599 and E0061. The `lint` job now runs `cargo check -p crawlx-model --features onnx --all-targets`; move both
  call sites to one shared `Environment` before raising the pin.
- Politeness: back-off after `429`/`503` no longer turns one throttling answer into minutes of slow
  crawling (#76). With the new default profile, `politeness.backoffProfile = "balanced"`, the first
  throttling answer after a success sets the origin's spacing to `max(Retry-After, 2 × floor)` (floor =
  `max(delayMs, Crawl-delay)`); the spacing doubles, with the existing ±20 % seeded jitter, only on
  *consecutive* throttling answers; and it halves after every 3 consecutive `200` answers instead of 10
  (`politeness.decayAfter`). The spacing never drops below the floor and a `Retry-After` is never
  shortened. A single `Retry-After: 2` on the default 250 ms floor now costs about 17 s over the next 30
  requests instead of about 36 s. To get the
  previous curve, set `politeness.backoffProfile` to `"conservative"` (or pass `--backoff-profile
  conservative`): every throttling answer doubles the spacing and 10 successes halve it. The change
  affects only pacing after throttling answers; base spacing, in-flight caps, rate buckets and
  `Crawl-delay` are untouched.
- `politeness.maxDelayMs` (default 60 000, clamped to 50..=3 600 000) is now configurable and exposed as
  `crawlx crawl --max-delay-ms`; it was a fixed 60 s. `politeness.decayAfter` (at least 1; default 3 for
  `balanced`, 10 for `conservative`) sets the success streak that halves the spacing. All three fields stay
  off the serialized request while they hold their defaults, so configuration digests of existing requests
  do not change.

### Security

- `calamine` 0.38.0 to 0.39.0 (RUSTSEC-2026-0628). The binary readers (`.xls`, `.xlsb`) trusted offsets,
  lengths and counts read from the file, so a crafted spreadsheet could panic the parser or drive an unbounded
  allocation; `POST /compat/v2/parse` and `crawlx-extract` parse untrusted spreadsheets. The panic was
  contained as an `Internal` parse error, the allocation was not. The workspace requirement is now `0.39`, with no
  API change for CrawlX. `crates/crawlx-extract/tests/parse.rs` (`xls_sheet_offset_past_the_stream_is_a_typed_refusal`)
  feeds an `.xls` whose BoundSheet8 offset lies past the workbook stream and fails with 0.38.0.
- `serde_json` 1.0.154 to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659) and `pin-project-lite`
  0.2.17 to 0.2.19 (0.2.17 is yanked). No CrawlX crate asks for `serde_json`'s `raw_value` feature, which the first
  two findings need, but `axum` and `sqlx` enable it for the whole build, and CrawlX parses JSON from fetched pages
  into `serde_json::Value` (JSON-LD blocks, response bodies): the input RUSTSEC-2026-0650 describes, a stack
  overflow. No CrawlX code deserializes a `RawValue` (RUSTSEC-2026-0649). The lockfile no longer reports any of
  them, and `cargo deny --locked check` passes without an ignore.
- `url` 2.5.8 to 2.5.9 (RUSTSEC-2026-0592, GHSA-hrj5-67jp-wqp9); the workspace requirement is now `2.5.9`. `Url::origin()` on a `blob:` URL recursed once per `blob:` prefix, so a URL such as `blob:blob:...https://example.com/` with 10 000 prefixes (it parses) overflowed the stack and aborted the process; CrawlX calls `origin()` on URLs taken from fetched pages. 2.5.9 returns an opaque origin for any inner scheme other than `http`, `https` and `file`. `crates/crawlx-url/tests/url_origin_blob.rs` calls `origin()` on such a URL in a 256 KiB thread and fails (SIGABRT) with 2.5.8. A `cargo deny` or `cargo audit` run with an advisory database from 2026-11-22 or later reports the older release. 2.5.9 also percent-encodes `^` in paths (`https://h/a^b` serialises as `https://h/a%5Eb`), so a canonical URL or frontier key that contains `^` changes; no URL in this repository's tests has one.
- `tests/sdk` pins `zod` 4.6.7 through an npm `overrides` entry. The official Node SDK under test asks
  for `zod` 3.x, and every 3.x release is affected by GHSA-mrhx-c7xc-m3w5 (memory exhaustion on oversized
  constrained collections; fixed in 4.6.6). The package is test-only and never ships; `npm audit` is clean.
- Removed the unused upstream `Cargo.lock` from `vendor/pdf-loader/lopdf-0.46.0`. Cargo ignores the
  lockfile of a path dependency, so the build never used it, but it reported RUSTSEC-2026-0204, -0173,
  -0486, -0386 and a yanked `chacha20` against the repository. The vendored crate resolves through the
  workspace `Cargo.lock`, which `cargo deny` already checks.

## [0.2.0] - 2026-11-14

Second source release. Distribution is unchanged: the GitHub repository and the tagged source
archive, with a CycloneDX SBOM and `SHA256SUMS`; no binaries, container images or crates.io packages
are published. Production qualification is still in progress: the release-gate checklist in
`docs/ops/release-gates.md` has not been measured for this release (no soak, flake window,
restore drill, severity-classified findings or model calibration was run for it), so do not treat it
as qualified for production use.

### Highlights

- AI-native features, off by default and advisory only: a model-egress policy, natural-language crawl
  specifications, a plan-first research agent, schema extraction with exact field evidence, passive
  surface triage and grounded summaries (`docs/ai.md`).
- A native, capability-scoped MCP surface with scoped API keys and a hash-chained audit log
  (`docs/mcp.md`).
- Shared-instance backends: namespacing for PostgreSQL, the object store and Valkey/Redis, delivery to
  OpenSearch, Elasticsearch, ClickHouse, Kafka and RabbitMQ, and a guard against two deployments
  deleting each other's artifacts (`docs/ops/backends.md`).
- A local key-encryption-key file for browser checkpoints, so durable deployments need no cloud key
  service.
- CI runs on self-hosted runners for code owners only, and no update bot is configured.

### Added

- Local key-encryption-key file for browser checkpoints (`CRAWLX_CHECKPOINT_KEK_FILE`): durable
  API and worker deployments without a cloud service can run `dynamic` and `hybrid` crawls on
  PostgreSQL, MariaDB or SQLite with any artifact store. One `<key-id>:<64 hex>` per line, mode `0600`/`0400`
  (or `0440` with a group of the process, as a Kubernetes secret volume under `fsGroup` presents it;
  other modes and foreign groups are refused with the mode and gid named), first key primary, older keys
  still unwrap for rotation. Exclusive with `CRAWLX_CHECKPOINT_KMS_KEY_ID`; checked by `crawlx config check`.
  Deployable as an optional secret file: `docker/compose.checkpoint-kek.yml` and Helm
  `capabilities.checkpointEncryption.kekFileSecret` (the chart refuses both providers). See
  `docs/design/data-and-secrets.md` and `docs/ops/README.md`.
  The provider is tested end to end on SQLite and MariaDB, each with filesystem and S3-compatible
  artifact stores (`crates/crawlx-worker/tests/checkpoint_kek_durable.rs`).
- Backends guide (`docs/ops/backends.md`): support matrix, per-family namespacing and shared-instance
  setup.
  - Delivery destinations for OpenSearch and Elasticsearch (`opensearch`, `elasticsearch`: engine
    and version detection, a versioned index template, stable document ids), ClickHouse
    (`clickhouse`: versioned migrations, insert deduplication), Kafka (`kafka`: topic creation,
    SASL/PLAIN, TLS, keyed records) and RabbitMQ (`amqp`: publisher confirms, mandatory publish,
    `message_id`). Pure-Rust clients, no native libraries. Kafka is at-least-once: the client has no
    idempotent producer, so consumers deduplicate on the record key.
  - Namespacing for shared instances: `database.schema` (PostgreSQL schema, validated, refused for
    other engines), `CRAWLX_S3_PREFIX` (object-store key prefix) and `CRAWLX_REDIS_KEY_PREFIX`
    (Valkey/Redis key prefix, default `crawlx:` so existing keys are unchanged), plus the index,
    database and topic/exchange prefixes of the new destinations. `crawlx config check` validates them.
  - `ci/backend-services.sh` starts throwaway search, analytics, broker and self-hosted S3 containers
    for the real-service tests; the `self-hosted` object-store profile is verified against RustFS and
    MinIO.
- AI-native features, off by default and advisory only (see `docs/ai.md`):
  - A uniform untrusted-content and model-egress policy (`intel.policy`): an operator switch for
    external processing, approved providers per purpose with a retention capability, typed input and
    output envelopes, projection of secrets out of every prompt and reply, bounded schemas without
    remote references, finite per-call and per-run budgets, tenant- and revision-keyed caching, and
    digest-only audit rows. `GET /v1/capabilities/ai` reports the policy in force.
  - Natural-language specifications compiled to native configurations: `POST /v1/crawl-specs/validate`,
    `/compile`, `GET /v1/crawl-specs/{id}`, operator approval (`/approve`) and creation from an
    approved spec (`/create`), with a deterministic narrowing-only compiler, diff, unsupported-intent
    reporting, native admission and a single-use digest-bound approval token.
  - Plan-first research agent: `POST /v1/agent-plans`, approval, cancel and `/execute`. Plans are
    validated deterministically, approved by an operator and executed confined to the plan's tools and
    URLs; deviations are recorded on the job result and the plan.
  - Schema extraction with exact field evidence (`POST /v1/crawls/{id}/extractions`): byte spans
    computed by CrawlX, observed, inferred, conflicting, rejected and unknown field states, and no
    ungrounded value in the result.
  - Passive endpoint and vulnerability-surface triage (`POST|GET /v1/crawls/{id}/triage`) from retained
    pages, static forms and traffic, with evidence ids, name-only hypotheses and an optional cited
    explanation.
  - Grounded run and findings summaries (`POST|GET /v1/crawls/{id}/summaries`) with a deterministic
    fallback, claim validation against the evidence, and operator-reviewed findings
    (`PUT|GET /v1/crawls/{id}/findings`) as the only source of confirmed status.
- A native, capability-scoped MCP surface (`crawlx mcp --surface native`) with read-only inspection by
  default, explicit control, create, export, interact, erase and operator capabilities, structured
  results, untrusted-content labelling, resources and operator-granted upload handles; see `docs/mcp.md`.
- Scoped bootstrap API keys: `crawlx serve --api-key TENANT=KEY:SCOPES` limits a key to the `agent`
  preset (read and create runs, read authorization records; no `approvals:decide`,
  `authorizations:write`, sensitive artifacts or metrics), the `operator` preset (all scopes) or a
  comma-separated scope list. The plain `TENANT=KEY` form still holds every scope. Unknown or empty
  scope lists are refused at startup. This makes the least-privilege agent key of `docs/mcp.md`
  creatable.
- `crawlx mcp --audit-log PATH` (`CRAWLX_MCP_AUDIT_LOG`): an append-only, hash-chained JSON Lines audit
  log of every MCP tool call and resource read (intent before, result after; digests and sizes only,
  refusals recorded). The server refuses to start, and refuses a call, when the log cannot be written.
  `crawlx mcp audit-verify PATH` checks the chain; see `docs/mcp.md`.

### Changed

- Dependency and base-image updates are made by maintainers by hand: `.github/dependabot.yml` is removed, and the base-image digest comments in the Dockerfiles say so. Advisories for the locked Rust dependencies are checked by `cargo deny` in the CI workflow, and the self-hosted `security` workflow reviews dependency changes in pull requests (`dependency-review`) and runs the OpenSSF Scorecard.
- `ci/lint-runners.sh` (run by the `workflow-lint` job, with a self-test) fails when a job's `runs-on` lacks the `self-hosted` label or an update bot configuration exists, so no job can fall back to a hosted runner.
- Cleaned for the newest stable toolchain: iterator forms in the XPath axis walks, removal of unused dependencies, and explicit handling of the exit codes tests ignored.

### Fixed

- The object-store prefix claim retries a transport failure of its marker requests a bounded number of times before refusing the write, and the profile tests assert the claim's request shape (no checksum where the profile forbids it, a checksum where object lock requires it).
- Every command now selects its configuration file like `crawlx config check`: `CRAWLX_CONFIG`, else
  `./crawlx.toml`. Before, `migrate`, `crawl`, `worker`, `serve`, `export`, `replay` and the operator
  commands read only `./crawlx.toml`, so `database.schema` was ignored (a URL from the environment migrated
  into `public`) and `database.url_file` was not read. A `CRAWLX_CONFIG` that names a missing or invalid file
  is an error, also for the `[ocr]` table. `export`, `replay` and `crawl` also read `database.url_file` and
  apply the `[database]` pool, timeout and schema settings.
- `crawlx config check` accepts `CRAWLX_ZDR_REDIS_URL_FILE` (file must be readable and not empty; refused
  together with `CRAWLX_ZDR_REDIS_URL`) and reports the object-store bucket and prefix from
  `CRAWLX_S3_BUCKET` and `CRAWLX_S3_PREFIX` instead of an empty bucket.
- `docs/ops/object-storage.md` no longer says `CRAWLX_S3_BUCKET` is ignored by `serve`, `worker` and
  `crawl`: with a database they write through the bucket; only the in-memory `serve` and `crawl` without
  `--database-url` use the filesystem.
- `crawlx serve` now reads `[intel.policy]` from `crawlx.toml` (camelCase keys, unknown keys and inline
  credentials refused), so the native AI endpoints can be enabled; before, no way to set the policy
  existed and they always answered `403 external_processing_disabled`. `crawlx config check` validates
  and reports it without secrets (`docs/ai.md`).
- The browser DevTools URL, a bearer token, no longer has to travel on the command line:
  `--cdp-ws-url-file` (`0600` regular file), `CRAWLX_CDP_WS_URL_FILE` and `CRAWLX_CDP_WS_URL` for
  `crawl` and `worker`; one source only. `--cdp-ws-url` still works with a deprecation warning, and the
  URL no longer appears in `Debug` output.
- A run the worker refuses over its configuration (for example a browser run without a checkpoint
  key provider) now says why: `GET /v1/crawls/{id}` carries `failure: {code, message}`
  (`checkpoint_keys_required`, `config_refused`) next to `terminalReason: fatal_error`, recorded as a
  `run.refused` event, and the worker logs the reason.
- ClickHouse delivery no longer drops batches of another run or deployment that share a table: the
  `insert_deduplication_token` was the batch key (`request.<page>.<feed>`), which repeats across runs
  and across deployments (request ids restart in every database), so the second batch was deduplicated
  away while the outbox said `delivered`. The token, the Kafka record key and the RabbitMQ `message_id`
  are now a hash of tenant id, run id and batch key (the plain key stays in the `batch_key` column and
  the `crawlx-batch` header); a retry of one batch still deduplicates. A batch retried across the
  upgrade can be stored once more. See `docs/ops/backends.md`.
- Two deployments under one object-store prefix no longer delete each other's live artifacts as
  orphans: the first write claims the prefix with the marker object `<prefix>.crawlx-deployment`
  (conditional put; the id is kept in `cluster_settings` under `deployment.id`), and any write, delete
  or orphan sweep by another deployment is refused with a message naming the prefix. Reads and
  `verify-artifacts` are not refused; the marker is never listed or swept. Operator override:
  `CRAWLX_S3_ALLOW_SHARED_PREFIX=1` (unsafe). See `docs/ops/object-storage.md`.

### Upgrade notes

- A ClickHouse, Kafka or RabbitMQ delivery batch that was retried across the upgrade can be stored
  once more, because the deduplication token, record key and `message_id` changed (see *Fixed*).
- Deployments that already share one object-store prefix: the first to write after the upgrade claims
  the prefix and the others are refused until each uses its own prefix (or
  `CRAWLX_S3_ALLOW_SHARED_PREFIX=1` is set, which is unsafe). A single deployment is unaffected.
- `--cdp-ws-url` still works but logs a deprecation warning; use `--cdp-ws-url-file` or
  `CRAWLX_CDP_WS_URL_FILE`.
- The plain `--api-key TENANT=KEY` form still holds every scope; use `agent`, `operator` or a scope
  list to narrow a key.

## [0.1.0] - 2026-11-12

First public source release. Distribution is the GitHub repository and the tagged
source archive; no binaries, container images or crates.io packages are published.
Production qualification is still in progress: the release-gate checklist in
`docs/ops/release-gates.md` has not been measured for this release, so do not treat it as
qualified for production use.

### Highlights

- A 21-crate Rust workspace with public design documentation (`docs/design/`) and
  enforced crate layering (`ci/layering.toml`).
- URL and content plane: scope and robots admission, URL canonicalization and
  query-parameter classification, static fetching with bounded acquisition (attempts,
  requests, bytes, deadline), content extraction to Markdown, metadata and links, and
  compatibility-API scrape, crawl, map, search, extract and parse behavior under
  `/compat/v2`.
- Bounded source discovery: HTML, RSS/Atom/JSON Feed, sitemaps, category pages and
  opt-in conventional paths and external providers, with offline development replay.
- Surface-discovery crawl options: scope fields, strategies, similarity filters, rate
  limits, custom field extraction, secret detection, JavaScript endpoint mining
  (`off|regex|ast|both`) and templated, JSONL and wordlist output.
- Native response cache modes (`read_write`, `bypass`, `disabled`, `read_only`,
  `write_only`), validator checks, and `crawlx replay-response`.
- Scoped adaptive extraction descriptors with tenant isolation and ZDR-aware retention.
- Browser plane on a pinned Chromium (CDP): accessibility-tree discovery, versioned
  semantic element identity, observation epochs, reversible state clustering, a
  probabilistic enablement graph, interaction strategies, form handling, and an action
  intent journal with unknown-outcome reconciliation after crashes.
- Independent hard safety kernel with the `read_only`, `test_environment` and
  `authorized_security_test` profiles, SSRF and egress controls, and authorization
  records with a create, verify, revoke and offline-sign lifecycle.
- Zero-data-retention mode and secret boundaries, including redaction in
  logs, traffic metadata and exports, and operator-controlled captcha solver key
  references.
- Persistence on PostgreSQL (tenant row-level security), MariaDB or SQLite, held to one
  conformance suite, and filesystem or S3 artifact storage with standard, compatible, edge and
  self-hosted object-store profiles.
- Encrypted artifact custody: retained Content and Sensitive artifacts are
  sealed under per-artifact data keys wrapped by cloud KMS (`CRAWLX_ARTIFACT_KMS_KEY_ID`) or
  an operator key file (`CRAWLX_ARTIFACT_KEY_FILE`), and published only after an
  epoch-checked recheck against the run-wide secret registry. CAPTCHA tokens are
  registered run-wide before delivery to the page.
- Process-wide HTML parse-memory budget (`CRAWLX_PARSE_MEMORY_BYTES`, default 4 GiB for the
  worker): every parse charges `input bytes x 500` without waiting; the factor is the
  measured worst case (364 bytes per input byte) plus margin, enforced by
  `crawlx-extract/tests/parse_memory_ceiling.rs`. Worker and API containers carry explicit
  memory limits.
- Scheduler and worker processes with leases, session actors, checkpoints and
  `crawlx worker --recover`; REST/SSE API with OpenAPI schemas and API-key scopes.
- `crawlx` command-line interface: `crawl`, `serve`, `worker`, `migrate`, `inspect`,
  `replay`, `replay-response`, `extract`, `authz`, `mcp` (MCP tools over
  stdio), `healthcheck` and configuration checks.
- Optional ONNX ranker support (`crawlx-model`, `onnx` feature), a typed-decision HTTP
  adapter for an external decision service, language identification, and
  OpenTelemetry/Prometheus telemetry.
- Test and benchmark infrastructure: CrawlerGym fixtures, chaos and fault-injection
  suites, fuzz targets, an upstream differential harness, a reference-driver
  actionability oracle, and milestone gates.
- Docker, Docker Compose, Helm, Kubernetes and systemd deployment files, alert rules
  and operations runbooks.

### Security

- Dependencies patched for seven RustSec advisories without suppressions (calamine,
  ctutils, Hickory DNS, quick-xml, rustls-webpki, webpki-roots); Hickory is minimally
  vendored to keep negative-response failover behavior.

### Known limitations

- Strategies gated by milestone gate G1 (`state_novelty`, `enablement`) and
  `dynamic.system1Mode` values above `shadow` (G3) are disabled unless the operator
  provisions gate keys (`CRAWLX_GATE_KEYS_FILE`) and signed gate files. The gates are
  unchanged and fail closed. The default `dynamic.strategies` is `interaction_bfs` and
  `event_driven`, so a dynamic crawl runs without gate keys; a request that lists a
  G1-gated strategy without G1 is rejected at admission (`profile_conflict`, before a run
  is created), not mid-run.
- HTML parsing memory is bounded by a measured per-input-byte ceiling (500 bytes charged
  per input byte) and a process parse budget, not by fully fallible allocation. At the
  default 4 GiB budget (`CRAWLX_PARSE_MEMORY_BYTES`) the largest HTML a worker parses is
  about 8 MiB; larger pages fail terminally. Raise the budget together with the container
  memory limit.
- Encrypted artifact custody: every Content and
  Sensitive artifact a worker retains is sealed before it reaches the object store and is
  published only if the run's secret registry did not change since the bytes were checked, so
  a CAPTCHA token registered while an upload is in flight can never be published or read
  back. The cutover fails closed where it is not yet fenced. Raw presigned object-store URLs
  are refused for sealed artifacts (the API serves decrypted bytes instead), retained browser
  profiles are unavailable, and the run-wide secret authority lives at most 24 hours per run
  with no mid-run renewal: after it expires, durable content writes of that run fail closed.
  The registry holds at most 256 values and 1 MiB per run; exceeding it fails CAPTCHA
  delivery closed. PostgreSQL workers need `CRAWLX_ARTIFACT_KMS_KEY_ID` or
  `CRAWLX_ARTIFACT_KEY_FILE` plus `CRAWLX_SECRET_REDIS_URL` (a persistence-free Redis); the
  API needs only the key provider. Secrets known at run start (request controls, role
  credentials, the solver key) keep their existing per-producer scans and are not registered
  run-wide. A local in-process `crawlx crawl` seals its artifacts under a process-lifetime key:
  its `pages/*.md`, `metadata.json` and `report.json` are the readable output, and the sealed
  objects under `artifacts/` are not readable after the process exits.
- Browser background traffic: the stock pinned Chromium (Chrome-for-Testing
  155.0.8059.84) attempts unsolicited browser-vendor background-service requests
  (account, component-update, autofill and device-service hosts). Where the run's egress policy excludes them (a bounded scope
  or an operator blocklist entry) the egress proxy denies each one before any connection and
  logs it, so no foreign host is dialed, but the attempts are not prevented.
  Zero-attempt isolation needs a patched, self-hosted Chromium (post-release; the source
  build exists under `ci/build-chromium.py`). See
  [data and secrets](docs/design/data-and-secrets.md#chromium-background-traffic).

### Detailed changes

Work completed after the 2026-11-07 release candidate, which was never tagged. Entries that
say *changed* describe differences from that candidate.

#### Fixed: extract `urlTrace` entries carry the required `timing` object

Every `urlTrace` entry of `GET /v2/extract/{id}` now has `timing`, which the compatibility
wire type declares required: `discoveredAt` (the URL joined the job's page list through
glob expansion or web search), `scrapedAt` (the scrape returned the page; absent on failed
pages) and `completedAt` (the job finished with its page list). Clients that read
`timing.discoveredAt` no longer find it undefined. The stamps come from the API clock; the
order of the entries still does not depend on them.

#### Security: backported the cache iterator aliasing fix to the pinned TLS-profile client

The pinned TLS-profile HTTP client requires `lru` 0.13, whose `IterMut` created a mutable
reference to every key that the cache's own index still pointed at (GHSA-rhfx-m35p-ff5j). The
client's idle-connection sweep walks that iterator, so the undefined behavior was reachable.
The fixed `lru` releases need a newer toolchain than the workspace pins, so `vendor/lru` carries
the upstream two-line fix on 0.13.0 and the workspace and fuzz builds select it through
`[patch.crates-io]`. A Miri run reports undefined behavior on the unpatched iterator and none on
the vendored one.

#### Fixed: runtime proof RSS gate counted database pool growth

The ten-minute RSS proof compared a baseline taken while the shared PostgreSQL pool held four
connections with a window in which it had grown to eight (sixteen at most). The heap did not
leak: live allocations stayed near 3 MiB, and RSS rose by about 130 KiB for each connection
the pool opened on a latency spike, because every connection keeps its own prepared-statement
cache and protocol buffers. The proof now saturates the pool before the baseline, asserts that
it holds every configured connection, and asserts that its size does not change during the
measured window. The 2 MiB first-window/last-window gate is unchanged, and the proof log now
prints the RSS series as 30-second means.

#### Fixed: origin admission waits instead of timing out under contention

Origin admission on PostgreSQL and MariaDB no longer fails a queued caller with a pool timeout.
Callers beyond the private pool bound wait without a connection or a deadline and leave by
dropping the request; the pool timeout now applies only to reaching the database, so an
unreachable server still fails. On MariaDB, a waiter for a held slot no longer parks a
metadata connection, so the holder's own pacing start cannot starve.

#### Fixed: word segmentation of combining marks, contractions and unspaced scripts

`unicode_rules_v1` keeps Devanagari vowel signs, virama, nukta, Thai tone marks and other
combining marks inside their word, keeps letter-apostrophe-letter contractions as one word,
no longer reports the katakana middle dot as a word, and cuts Thai, Lao, Khmer and Myanmar
runs into dictionary words with the offline segmenter. Keyword output and `Document.word_count`
change for those scripts. Rules segmentation on the language corpus moves from macro F1 0.936
to 1.000, and its floors are raised.

#### Added: URL-plane transport controls

`fetch.clientCertificate` presents a TLS client certificate by credential reference under one
shared deadline; the key never appears in logs, errors or results. `fetch.realmCredentials`
answers `Basic` and `Digest` challenges only for the exact origin and realm, and the
credential is never sent across a cross-origin redirect or an `https` to `http` downgrade.
`fetch.proxyRules` adds ordered, named per-host proxy rules with stable first-match selection
and no direct fallback. `source-import` converts ordered proxy rules; an unsafe rule is
reported `restricted` and nothing is applied. The native crawl schema documents the three keys.

#### Added: adaptive crawling, recorded seeding and typed hops

`dynamic.adaptive` adds a seeded static/browser probe, paid from the request's effect budget,
with a recorded draw and predictor version that replay deterministically. `adaptive` is a
query-driven stop policy (page limit, saturation and confidence target) with versioned export
and import; it never reports exhaustive coverage. `scope.seeding` takes candidate URLs from
recorded archive-index, certificate-transparency, sitemap, robots, feed and homepage files:
every candidate passes scope, robots and the budget, and an optional HEAD live check runs
through the checked fetcher and governor. `scope.hops` and `scope.queueCost` type every hop
(link, embed, prerequisite, redirect), record it per page, end calendar traps with hop-chain
and repeated-segment limits, and order the queue by a stable cost. Endpoint discovery follows
the same hop kinds: an iframe, script or stylesheet that `scope.hops` declines is no longer
fetched as a link.

#### Added: blocked-resource provenance and recrawl completeness

`dynamic.blockRules` blocks browser-plane requests by URL pattern, child-frame document
pattern, URL text or an allow-only list. Every blocked resource is listed in the archive
manifest as an omission naming its rule kind and approved target. A revisit now reports
completeness: an unchanged document with a changed, added, skipped or unmeasured subresource
is `incomplete` and lists those resources (scheduling metadata and archive omissions), and a
revisit with no known subresources is `document_only`. A browser render under
`orchestration.recrawl` measures the page's images, stylesheets, scripts and fonts (a bounded
digest of each response, never the bytes) so a fully measured, unchanged revisit reports
`complete`.

#### Added: URL-plane referrer policy, URL length cap and run stop criteria

The static plane sends an outbound `Referer` under `fetch.referrerPolicy` (default
`no-referrer`) with credentials, fragment and secret query parameters removed, and judges the
policy again on every redirect hop. A link longer than `scope.maxUrlLength` (default 8192) is
refused as policy-blocked `url_too_long` and never fetched. New run stop criteria
`limits.items`, `limits.errors`, `limits.idleSeconds` and `limits.diskPressurePermille` end the
run when the first one holds and seal its producers; the idle criterion reads the run clock. The
`completed` event, the run report and the `summary` report carry `terminalDetail`
(`urls_limit`, `items_limit`, `errors_limit`, `idle_timeout`, `deadline`, `disk_pressure`,
`seed_error`, `content_validation_failed`, `byte_limit`, `retries_exhausted`). Discovery order is
the seed, the seed page's links, sitemap entries, then `robots.txt` paths, so a `limits.urls`
crawl keeps the seed's neighbours deterministically.

#### Added: batch append, extract URL trace and bounded actor scripts

Batch scrape accepts `appendToId`: the URLs join the unfinished batch's own queue under its
concurrency ceiling, repeating a request adds nothing, and an unknown, foreign or finished
batch answers 404 or 409. The batch status `total` counts appended URLs. Extract jobs report
`urlTrace` (opt-in), listing every attempted page, failed ones included, in a stable order.
Extension recipes accept a bounded `actorScript` (variables, a capped `REPEAT`, a compile-time
`IF`) that compiles to the existing actor actions. `EVAL`, direct `SET`, runtime conditions,
loops over the cap and unbound variables are refused before any run; the result still needs
registry approval and passes action admission per step.

#### Added: regex and sentence chunking, embedding clusters, image pipeline and a wider corpus

Chunking can cut the final privacy-projected text at a regular expression or at Unicode
sentence boundaries. Patterns are admitted in linear time: backreferences, look-around and
over-large patterns are refused. The scrape option `clusters` groups those chunks by embedding
similarity with a deterministic seeded k-means: it needs `contentPolicy.chunks` and the
operator's embedding model (`intel.embeddings`), caps the vector count before any call, returns
source-only ranges in `data.clusters`, and answers `503 embeddings_not_configured` (or fails the
page as `llm_not_configured`) when no model is configured. Images have a per-scope pipeline:
scoped frontier re-entry, full-decode validation, checksum, store-once dedupe, CPU and byte
quotas, and optional thumbnails. The extraction corpus now holds the minimum fixture sets for
the article, focus, comments, metadata, language, sentence, selector and feed families, with a
gate per family; article selection improved on layout tables, recommendation strips and legal
notices.

#### Changed: fallible HTML tree construction

Parsing builds its tree through a metering sink that charges every allocation it sees to the
parse-memory reservation before it happens, reserves node storage fallibly, and returns the
typed parse-memory error (dropping the partial tree) instead of allocating past the
reservation. An allocation the process itself refuses is a terminal refusal, not transient
pressure. The ceiling test checks that the model never undercounts the measured peak. A
vendored tree crate adds the fallible node-storage reservation. The tokenizer's and tree
builder's own buffers stay covered by the measured allowance.

#### Added: FTP credentials, bounded recursion and passive-address checks

Native FTP can log in with credentials resolved by reference at registry load
(`credentialRefs`); secrets never appear in configuration, URLs, results, errors or logs, and a
credentialed origin never falls back to anonymous access. A registration with `recursion`
(`maxDepth`, `maxEntries`) admits directory targets, discovered with `MLSD` and bounded by
depth, entries, bytes and the shared request allowance; routes declare `ftp_credential_login`
and `ftp_bounded_recursion`. A passive reply naming any address other than the control peer is
refused before a data socket opens.

#### Fixed: compatibility-key serve test port race

The compatibility-key serve test retries on a fresh port only when another process took its
port between selection and bind.

#### Added: write requests with retained bodies

Native request append now accepts admitted `POST`, `PUT`, `PATCH` and `DELETE` requests with
retained bodies (text, JSON or base64, up to 1 MiB). Bodies are credential-bearing artifacts
referenced by a tenant-keyed digest; request identity covers method, body, media type and
principal. The worker decides each write with the safety profile, `safety.destructiveActions`
and the authorization record (`read_only` refuses `write_read_only`; reviewer approval is
carried per request and accepted only from a key with `approvals:decide`), journals a
`request.write_intent` event before sending, charges one non-refundable effect against
`attempts.maxTotalEffects`, and sends exactly once: no retry, no redirect, no replay. A row an
earlier holder journaled is never re-sent after a crash and ends `write_outcome_unknown`;
missing or altered bodies refuse.

#### Added: archive wire facts and completion callbacks

Archives record the observed protocol (for example h2), the true response status and the TLS
facts of the request's own connection. Natively fetched pages get a separate normalized HTTP
response record, labelled as not original wire bytes. Journal events get separate
request-header and protocol records with credential headers dropped. The fetch plane can export
the observed leaf certificate (capped DER and PEM) from the request's own connection, with no
extra socket. The archive completion callback references only a committed export, by package
hash and size, and is idempotent on retry. `crawlx archive remove`, `cancel` and `commit` map
each failure to a distinct exit code: 20 not found, 21 expired, 22 still recording, 23 export
failed, 24 already committed, 25 dependents present, 26 receipt unavailable.

#### Added: browser page options and a measured device matrix

Browser renders accept `deviceScaleFactor`, `location.geolocation`, `resourceBlocking`
(font, media and image types and named hosts) and `flatten` (open shadow roots and readable
iframes folded into the extraction text with per-frame origin provenance; the live DOM and
action identity are untouched). Results carry `browserPage` metadata: block-list version and
completeness (with gap codes), requested versus measured device pixel ratio and geolocation,
and frame provenance. The worker's startup probe measures a desktop, phone and tablet device
matrix on its own browser build and publishes it with its browser capability
(`backends[].deviceMatrix`). The capabilities endpoint reports the device preset catalogue and
how many fresh workers measured the matrix and found it coherent. The matrix makes no stealth
claim.

#### Added: report route keys, calibration drift monitor and IP admission

Report facts now carry an opaque route key, and a failed attempt records a redacted,
retention-bounded failure snapshot (stage, reason code, status, bounded detail). The repository
stamps the route from the request. Per-route counters are read from committed rows, and the
report APIs gain a `routeKey` filter. Adds migration 0092 for all three engines. A new
rolling-window calibration drift monitor for decision models publishes the gauges
`crawlx.model.calibration.ece`, `crawlx.model.calibration.samples` and
`crawlx.model.abstention.rate`, and the alert `CrawlxModelCalibrationDrift` (ECE above 0.05 for
15 minutes); see `docs/ops/model-calibration.md`. Deployment origin admission now also charges
one slot per checked physical IP (`ip:` key), so host aliases of one address cannot exceed the
cap across workers.

#### Added: operator tooling, CI coverage and importers

`crawlx config check` lists `NUM_WORKERS_PER_QUEUE`, `MAX_CONCURRENT_JOBS`,
`BROWSER_POOL_SIZE` and `CRAWL_CONCURRENT_REQUESTS` as unmapped, naming `worker.max_sessions`
and `politeness.maxConcurrency`. The Helm chart and `deploy/k8s` gain a daily audit-export
CronJob (object-lock bucket, dedicated database login), and `deploy/object-store/lifecycle.json`
adds per-prefix expiry with `audit/` exempt. CI runs `browser_robots` in the blocking Chromium
job; the next-Chromium job and the upgrade report include the `replay_chromium` suite, and a
missing or failed log reports unmeasured or fail. Importers: a struct-tag manifest translates
to a versioned item loader and an unsupported type blocks conversion;
`crawlx cache-import inspect` screens an exported response cache, and screened entries can be
stored as pages of a retaining run of the same tenant. The output DSL condition language has
44 pure, bounded functions checked against a pinned reference; a function it lacks is refused
at parse time with its byte position and reason.

#### Fixed: same-seed action sequence depended on measured action latency

`same_seed_same_action_sequence` failed on a loaded host. The driver fed each action's
wall-clock duration into the ledger's per-kind latency average (the arbiter's `latency_cost`
utility term) and into the enablement graph's edge latency (path cost). A slow `click` could
outweigh the `click` over `keyboard_activate` ranking of the same control, so two runs with one
seed performed different actions. The utility function no longer has a latency term, the
exploration driver records no live latency on graph edges, and `ActionOutcome` no longer
carries a latency. The `crawlx-graph` `TransitionObservation::latency_ms` is now optional.

#### Fixed: terminal feed custody, cancelled-run admission and TEI validation deadline

Terminal feed batches are sealed artifacts that are written after the last session or URL
lease has ended, so finalization failed with `artifact custody producer lease required`.
Each run row now carries a fenced finalizer claim (migration 0090). A worker claims it,
renews it while it publishes, and releases it on failure; an expired claim is taken over
with a higher fence, and completing the finalization ends it. The claim is the sealed
writes' only producer authority, it survives a cancellation request or a reached
deadline, and purge, expiry or a lost authorization record still revoke it. A worker whose
session lease is fenced or cancelled while it admits a run now skips that lease and
releases the run's egress proxy instead of exiting with `lease lost or fenced`. The TEI
validator's per-document deadline is 60 seconds: every `xmllint` run first compiles the
full pinned schema (8 to 9 seconds on an idle host), which a loaded host pushed past the
previous 10-second cap.
The worker's `delivery recovery deferred` warning now carries the delivery error code, so a
receipt that stays pending (for example `provider_egress_policy_denied`) is diagnosable.


#### Fixed: extraction items and feed capability admission

Unchanged item fields now survive the extractor's privacy projection, while changed
values remain redacted. Offline extract configuration rejects positional arrays.
Missing offline inputs name their path, and stdin dataset export refusals identify
the one-based input row. Feed admission requires explicit compressed-byte support
on the same worker as its destination and retention capabilities, preventing an
unsupported compressed feed from terminating a worker.

#### Fixed: crawl discovery and local operator feedback

Inline URL lists now enter worker discovery through the same scope and robots admission
as feed candidates. A run deadline reached during child discovery now ends normally,
without converting an expected stopping limit into an access-denied failure.
JSON `--config` bodies can supply `seedUrl` without a redundant positional URL.
Parser-helper resource refusals identify the operator limits instead of displaying
synthetic maximum-integer budget values. Documentation clarifies dynamic Markdown
output, seed-path scope, local resume, acquisition controls and crawl-maze scoring.
Configuration validation now accepts the documented `CRAWLX_PARSE_MEMORY_BYTES` and
`CRAWLX_PARSER_*` parser-helper overrides instead of rejecting them as unknown keys.
Explicit HTTP protocol routes keep seeds, links, redirects and popups off the browser
plane, and an enabled LLM planner without an endpoint is refused rather than ignored.

#### Fixed: failed session startup isolation

Rejected local authorization and session-context admission now finalize the affected run
instead of leaving executable queued work. Workers isolate run-specific configuration
failures instead of exiting before unrelated work can proceed, and failed context startup
releases its run-owned proxy.

#### Fixed: authorization setup and approval review

Operator-signature verification now identifies missing API operator-key configuration.
Approval reviewer summaries no longer mislabel a principal role as an observed element role.
The local walkthrough names artifact custody and browser checkpoint prerequisites; authorization
documentation explains evidence upload and immutable record amendments.

#### Fixed: interstitial challenge responses stored as pages

A challenge page that arrives with a success status (a structural interstitial or an
authoritative challenge header) is now refused as `content_validation_failed` (crawl) or
`unsupported_content` (scrape) under the default `report` mismatch action too, instead of being
written as a successful page. `report` still keeps other rejected content as compatibility
documents.

#### Fixed: API deployment and operator surfaces

Restricted PostgreSQL API logins can read tenant-owned state membership without exposing
another tenant's rows. Database startup errors retain their source chains. Secret environment values and malformed bootstrap key
arguments no longer appear in help or validation errors.

Multipart parse options remain optional in OpenAPI without an invalid null default.
Configuration parse errors identify a line and column without echoing secret-bearing
source text. Operator help documents tenant-shared API rate limits, and in-memory API
startup warns that queued work cannot be executed by a separate worker.

#### Fixed: operational report joins and browser memory

Host identities now agree between DNS observations, host/frontier report rows and
URL-attempt facts, so a returned `hostKey` filters measured history consistently;
index and completion pipeline checkpoints now carry the attempt's host and URL keys.
Browser RSS sums live browser trees instead of showing the last sampled browser
forever after shutdown. Operations documentation explains separate process metrics
listeners, sampling and profiling limits. Dropped (stale) proposals no longer advance the
seeded decision stream, the `d1` gym ticker is seed-deterministic (`/d1/?live=1` keeps the
wall-clock variant), and `g1-report` logs the stale-dropped proposal count after each run.

#### Fixed: archive replay and operator diagnostics

Offline replay keeps the first representation at an equal capture timestamp, so an
adjacent Markdown rendition cannot replace its retained HTML entry point. Archive
downloads include a format-specific filename. Empty archive exports expose their
omission reasons and sealed-artifact requirements; missing output directories are
named before staging or browser launch. QA difference images require a baseline.
Replay reports count refusals of browser-owned background requests separately
(`browser_background_denials`), and archive QA compares only the remaining refusals,
so a launch-dependent background host no longer fails an otherwise identical replay.
The reference now documents retained-run export/import and the shared-process
requirement for interactive suppression streams.

#### Added: storage backend foundation

`crawlx-storage` opens PostgreSQL, MariaDB or SQLite from one `Database::open(url, cfg)` chosen by URL scheme, with typed startup refusals, per-engine SQL dialect fragments and concurrency strategies, and a conformance suite that runs on every engine. PostgreSQL behaviour is unchanged; MariaDB and SQLite repositories land in later changes and refuse unimplemented features with a typed error.

#### Added: core repositories and tenant isolation on every engine

The run, page, state, edge, ledger, safety, event, checkpoint, identity-alias and model-decision repositories, and the request surface (API keys, idempotency, approvals, transitions, webhooks, authorization records, intel jobs and monitors, trusted corpus, trail and inspect reads), run on PostgreSQL, MariaDB and SQLite from one generic implementation. The Rust side replaces the PostgreSQL triggers MariaDB and SQLite lack: terminal, cancelled and purged runs and revoked authorization records revoke credential-bearing artifacts, checkpoints and session bindings in the same transaction, and the confidential content of zero-data-retention runs is projected away before it is bound, on every engine (safety evidence included).

Engines without row-level security isolate tenants with an application predicate and a fail-closed request handle: a statement of the request surface runs only through `ScopedQuery`, which a resolved `Scope` (a request handle with a tenant scope) hands out, and a request without a tenant scope, also in a spawned task, is refused with `AccessDenied`. The crate's `clippy.toml` disallows the raw `sqlx` query functions and the execution methods of the unscoped statement type, the request-surface modules deny that lint, and a source gate and a mutation case (`unscoped-for-test`, a compile error in release builds) prove the guard. A MariaDB statement larger than the server's `max_allowed_packet` is refused before it is sent with a non-retryable typed error. `Database::tenant_count_excluding` counts tenants for the single-tenant SQLite refusal.

#### Added: MariaDB and SQLite deployments

`crawlx migrate`, `crawl --database-url`, `serve`, `worker`, `inspect`, `admin`, `archive export`, `profiles`, `replay-response` and `reparse` run on PostgreSQL, MariaDB and SQLite; the engine is chosen by the scheme of the database URL (`postgres:`, `mysql:`/`mariadb:`, `sqlite:`). The worker, the API and the CLI hold one engine-neutral store handle instead of a PostgreSQL pool, and `crawlx archive export`, `profiles`, `replay-response` and `reparse` no longer refuse MariaDB and SQLite. `database.pool_max` and `database.statement_timeout_ms` reach every engine (`max_statement_time` on MariaDB; SQLite refuses a non-default timeout instead of ignoring it); `crawlx migrate` runs without the statement timeout, and commands that open a database read only the `CRAWLX_DATABASE__*` overrides, so development variables such as `CRAWLX_FAILPOINTS` never stop them. Startup refusals print as `refused: <code>: <message>`: `sqlite_second_worker`, `sqlite_not_local`, `sqlite_no_roles`, `sqlite_multi_tenant` (staging and production, unless `CRAWLX_SQLITE_ALLOW_MULTI_TENANT=1`), `sqlite_safety_auditor`, the `mariadb_*` server checks, `scheme` and `custody_missing`. The S3-compatible artifact store (`CRAWLX_S3_BUCKET`, profiles `standard`, `compatible`, `edge`, `self-hosted`) is used by `crawl --database-url`, `serve` and `worker` on every engine.

Deployment: `docker/compose.mariadb.yml` and `docker/compose.sqlite.yml` overlay the PostgreSQL stack (`docker/init-compose.sh --engine mariadb|sqlite` writes the engine's secrets); the Helm chart selects the engine with `storage.engine`, renders the database network policy from `networkPolicy.databaseSelector` (renamed from `postgresSelector`) and `storage.port`, and refuses combinations an engine cannot serve (several SQLite workers or API replicas, the safety auditor off PostgreSQL). `docs/ops/storage-backends.md` lists engines, URLs, the statement timeout, refusals and the object-store profiles. The PostgreSQL-named configuration alias is gone: callers use `StoreConfig`.

#### Fixed: page capture expiry on SQLite and MariaDB

SQLite and MariaDB: retained page captures now carry the source run's expiry. SQLite crawls failed with "page capture expiry must equal the source run expiry", and MariaDB stored captures with no expiry, so retention never purged them.

#### Fixed: database errors in CLI output

CLI errors print the full cause chain (for example `crawl failed: ...: error returned from database: ...`) instead of only "database operation failed"; this covers `crawl`, `serve`, `worker`, `migrate`, `inspect` and `admin`, so a refusal such as `refused: sqlite_multi_tenant: ...` reaches the operator. `CRAWLX_TEST_MARIADB_URL` and `CRAWLX_SQLITE_ALLOW_MULTI_TENANT` are accepted by the configuration check like the other documented environment variables.

#### Fixed: restoring a retained browser profile

A retained profile created by a run could not be restored by the next: its expiry kept sub-microsecond precision the catalog drops, so the authenticated header never matched the stored row, and the restoring session's own end-of-run commit then failed its binding check. A restore-and-save run now completes and advances the generation.

#### Fixed: replay link harvest through the isolated parser

Replay parses the rendered HTML of each recorded observation through the same bounded, byte-admitted isolated parser pipeline as every other path, instead of a direct in-process link extraction. The static crawl-maze baseline now measures all 66 static-plane targets, including the five formerly unmeasured promotions.

#### Fixed: byte admission for retained browser captures

MHTML snapshots and rendered text are metered against the shared byte budget before they are allocated and move into their artifact without a copy. An MHTML above 1 MiB is retained up to its configured limit; one over the limit or the budget is refused with the typed memory error. Redaction of retained text and response bodies is bounded and charged stage by stage.

#### Added: offline extract options and regex built-ins in `scrape`

`crawlx extract`, `corpus` and `protocol` take `--extract-config FILE` with the request's `outputs`, `decode` and `markup`; `crawlx scrape` and `shell` accept regex built-in names (`--regex-builtin NAME`, `builtin NAME`, `{"type":"builtin"}`).

#### Added: bounded lifecycle execution and immutable recipes

Reviewed native extensions execute typed header, response, item, error, terminal,
checkpoint and browser lifecycle stages with bounded ordered receipts. Header
rejection stops body consumption. Immutable recipe pins cover start requests,
allowlisted actor actions and ordered HTML/sitemap discovery; every proposal retains
native authorization, scope, robots and budget admission. Result streams retain
committed item references under backpressure and close on cancellation.

#### Added: safe single-page scraping and stored-page shell

`crawlx scrape` supports explicit GET/HEAD, output formats and bounded declarative
extraction. `crawlx shell` acquires one admitted page, then evaluates only stored-page
CSS, XPath, regex and item recipes. Commands cannot execute code, spawn processes or
perform further network requests. Strict immutable configuration layers reject
unknown fields and JSON output without extraction.

#### Added: scoped operational history and offline migration contracts

Measured processor, DNS and wire facts remain distinct from unavailable observations.
Tenant-scoped URL graphs, bounded advisory queue fairness and adaptive revisit
policies preserve the existing governor and fenced frontier. Delivery completion
requires actual outbox acknowledgement. Offline neutral exports and pinned contract
fixtures report unsupported settings and unavailable external references explicitly.

#### Added: renewable custody and local interactive profile control

Renewable fenced use windows preserve the original absolute secret-retention ceiling;
Redis secret TTLs never extend. Structured encrypted profile custody checks owner,
generation, build and retention. Local authenticated control shares the exact worker
registry; unproven screencast frames are suppressed before capture. Namespace
launchers fail closed without verified isolation; privileged deployment proof remains
an operator requirement.
Encrypted artifact custody covers worker producers and terminal archives; authenticated operator
inputs remain in custody mode `ReadOnly`, with `SecretFree`, retention-gated plaintext writes and
catalog-mediated sealed reads. No API producer leases are introduced.

#### Added: shared parser admission and bounded model content strategies

Decoded input, parser admission and transient output share one byte budget, with
permits retained through blocking work and sink I/O. Text-only parsing avoids DOM
allocation. Bounded nested source traversal and static embedded-link discovery never
execute source content. Optional model table/content extraction enforces per-call
token and response-byte limits, privacy projection and explicit external-processing
consent; native defaults remain deterministic.

#### Added: acquisition service and digest-bound identity profiles

Registered acquisition adapters validate scoped attestations and finite response
budgets. Coherent identity selections bind the pinned Chromium build, profile digest
and session generation; provenance records artifact and transitive-notice hashes.
No exact wire equivalence, external-service acceptance or distribution approval is
claimed without the corresponding evidence.

#### Fixed: sensitive provider errors

Malformed decision responses expose a fixed schema-error category rather than
provider values in error display, debug output or source chains.


#### Fixed: browser observation and URL-work isolation

Dynamic page output records already-settled browser documents without adding navigation
proposals for rendered controls. Trusted interactions, planner recovery and opt-in page-hook
navigation retain their existing authority and traversal order.
Observed publication rows remain visible in frontier audit listings, but URL workers never
lease them and URL counters, queue status and resume statistics exclude them. Rendered
pages and append-only revisits remain available without a second document fetch.
Feed evidence chains preserve trusted artifact references after redacting source content.
Sessions now persist an explicit browser or HTTP-coordinator kind. Local reports expose
browser actors under `sessions` and HTTP custody coordinators under `http_coordinators`;
static runs retain their coordinator lease without reporting a browser session.
Context construction keeps large futures on the heap, and local orchestration uses an
owned task boundary with inherited tenant and producer custody and abort-on-drop cleanup.
Popup attachment failures leave graph cleanup to target-destruction events, preserving
browser-closed download evidence until its diagnostic close is journaled.

#### Fixed: interaction counters at browser publication failures

The worker counts returned action outcomes before publishing their settled browser pages.
A deadline, cancellation or publication error after the journal commit no longer leaves
`interactions.succeeded` one below the stored actions. Trail checks remain unchanged.

#### Fixed: terminal feed replay and canonical JSON Lines approval

Terminal feed recovery reuses validated staged manifests instead of minting new sealed-artifact identities.
JSON Lines approval checks every complete record with canonical article lineage and privacy rules while preserving exact bytes and full-stream registered-secret scanning.
Terminal JSON Lines batching supplies record separators even when direct generic fragments have no trailing newline.
The XZ codec produces valid empty-stream framing, reports correct codec memory accounting and reduces encoder stack use.

#### Added: crawl order aliases

Crawl strategies accept `bfs` / `dfs` and hyphenated or underscored long names
in CLI flags and native request/configuration files without changing canonical
serialization. Breadth-first remains the native default; the explicit
compatibility-defaults preset retains depth-first.
Browser discovery queues now honor the selected order in active, observe-only
and hybrid execution, using actual link depth rather than a fixed depth.

#### Added: anonymous archive staging and recoverable publication

Archive members, index spills, packages and sensitive artifact sources stage through anonymous file descriptors, without named plaintext scratch files. Native bundle publication writes fixity manifests last, refuses incomplete bundles on every read path, and uses a private per-user journal for deterministic rollback or verified roll-forward after a crash. Single-file packages retain atomic publication.

#### Added: committed payload revisits and sensitive archive custody

Opt-in collection or tenant archival deduplication preserves chronological captures while referencing only committed payloads in an exact security, representation and retention domain. Sensitive screenshot archives retain source-bound expiry and sensitive read scope across packages, shards, indexes and manifests. Revocation blocks publication and content access, and bounded retention cleanup erases invalid dependent exports. Portable migrations maintain deadline narrowing and the publication lookup index.

#### Added: signed native recipes and checked encrypted DNS

Offline flow inspection/conversion reports every source step and refuses unsupported behavior. Operator-signed, digest-pinned recipes bind tenant approval and timing, then execute through the existing safety-checked action journal. Zero-data-retention refuses recipe provenance. Deployment configuration can select a bounded HTTPS DNS adapter with approved bootstrap pins, checked peer/address policy and no unchecked fallback.

#### Added: strict named sessions and generation-bound transport pins

Named HTTP sessions lazily reuse only their owned cookies and connections under a real
scheduler fence. Strict URL requests retain native scope, robots and shared budgets.
Usage reservations survive cancellation, learned cookie secrets join run redaction, and
lost jars cannot silently restart empty. ProxyX HTTP/browser generations share an observed
pin with a durable route-keyed commitment; migration `0047` supplies all three SQL schemas.

#### Added: checked physical-target admission and runtime resource observations

Checked host aliases, ports and proxy routes share a process-wide physical-address cap
inside the existing origin authority. DNS TTL and seeded jitter decisions remain visible.
Adaptive dispatch now measures async timer lag, and bounded task records distinguish
elapsed time and observed process RSS from allocation attribution.

#### Fixed: confirmed session retirement and bounded final traffic drain

Browser count, age and inactivity retirement drains active actors before owned shutdown.
Explicit anonymous generation replacement requires cleanup, reconciled writes and the
admitted finite rotation budget without extending expiry. Attached uncertain resources
remain charged. Run teardown no longer waits on an unbounded flush before the exporter's
configured drain deadline.

#### Added: resumable data-plane imports and scoped source memory

`crawlx feed-import` streams bounded CSV/XML URL rows into authenticated frontier batches with a pinned durable cursor. `crawlx dataset-import` inspects safe exported JSON offline or applies it through an existing authorized request fence and typed artifact sink. Tenant/run/source/role/policy-scoped article memo and representation-bound category caching support explicit reset, exact worker-clock expiry and shared volatile zero-retention state.

#### Added: declarative feed selection and bounded terminal delivery

Feeds support bounded scalar filters, CSV column order, JSON indentation, explicit terminal batching and empty-feed emission. Terminal source manifests remain distinct from accepted item ranges; source sealing, stable staging and atomic terminal status preserve crash-safe retry identity. Fixed gzip, bzip2 and xz codecs run after plaintext approval on the shared bounded CPU pool. Local/stdout/S3 and approved HTTP-family delivery keep their existing destination authority and duplicate semantics.

#### Added: ordered item processor evidence

Versioned item loaders distinguish ordered input processors from output transforms. Field outcomes retain bounded value-free selector and processor evidence through privacy projection, including default, cardinality, transform and schema rejection outcomes.

#### Added: checked protocol acquisition and operational report pages

Operator-registered anonymous passive FTP reads validate independent control and data peers, reject passive-address bounce, and enforce byte, reply and cancellation bounds. `crawlx protocol --probe` reports local configured capabilities without claiming live attestation. Authenticated crawl report inventory and bounded JSON/JSONL search project retained frontier, capture and event facts; absent instrumentation is explicitly distinguished from withheld sensitive content.

#### Added: metadata-only requests and bounded WACZ rollover

Native request append/import accepts anonymous bodyless HEAD requests on static and hybrid HTTP queues without producing GET pages or items. Fenced receipts preserve volatile references without renewing their custody. Optional `rolloverBytes` and `--rollover-bytes` cap each encoded WARC file inside WACZ, never split a record, and preserve actual indexed ranges and package fixity.

#### Added: bounded browser evidence and retained capture

Opt-in `capture.browser` exposes URL-filtered response projections, bounded network and console diagnostics, policy-retained MHTML/PDF, and separate initial/final text and screenshot evidence. Explicit downloads use bounded in-memory interception, validated filenames and typed artifact storage without exposing host paths. Zero-data-retention and source privacy checks fail closed.

#### Fixed: browser metric fixtures and exchange fidelity

Real Chromium regressions exercise renderer crashes, connection loss and unmatched proxy-flow metrics. Capture conformance test names now match the browser CI selector. Exported exchanges label reconstructed representations and distinguish unavailable, omitted and truncated evidence instead of implying original wire fidelity.

#### Added: shared worker parser and extraction controls

Worker page extraction, settled browser input, retained-body replay and uploaded parsing use the versioned parser pipeline. Native fetch controls expose bounded HEAD preflight, response declarations and oversize refusal. URL admission applies extraction URL exclusions before robots or target requests, retains bounded unresolved endpoint outcomes, and scopes content dedupe to the tenant and run. Scrape requests can select content outputs, decoding diagnostics and retained markup; parser-produced previews remain subject to worker admission and acquisition budgets.

#### Added: retained archive QA differences and bounded range replay

Offline archive QA accepts `--diff-images` and retains bounded decoded-channel difference PNGs through the sensitive, tenant-scoped expiring artifact store. Missing evidence remains unevaluated. The isolated replay listener now serves authenticated single byte ranges with exact response digests, explicit unsatisfiable responses and no live-network fallback.

#### Added: streaming generic item export

`crawlx dataset-export` streams bounded JSONL objects through the shared explicit-options serializers. JSON, JSONL, single-header CSV and single-root XML preserve declared field order and safe formula/control-character policies without retaining the full input. Article exports keep their existing contracts.

#### Fixed: strict key-value content types

Versioned KV writes now validate HTTP media-type tokens and quoted parameters before committing content references. Malformed type/subtype or parameter values fail without mutating the current CAS version.

#### Fixed: consistent API coverage and fixture recall

Run resources and cancellation events now use the same trusted-reachability coverage rows and key classifier as `/coverage`, instead of counting raw trusted executions. A trusted server-side `FixtureGroundTruthSource` can supply fixture-manifest controls and independent exercise evidence; the API computes deduplicated ground-truth recall for `/coverage` and the run summary. Ordinary runs retain `null` ground truth. Deterministic regressions cover the 19-discovered/17-trusted case, fixture eligibility, profile filtering and equality with the benchmark's server-ledger calculation.

#### Added: Chromium upgrade reports and release evidence transfer

The candidate-browser CI job now generates an upgrade report from suite logs, golden differences, observed builds and artifact hashes, with explicit measurement gaps. Release checklists collect producer artifacts, mutation outcomes and raw flake histories; release tags also run the blocking checklist. Missing runtime, operational and paired-comparison evidence remains unmeasured and blocking.

#### Added: explicit compatibility defaults and offline curl conversion

`crawlx serve --compat-mode strict|native_defaults` selects compatibility defaults; the flag wins over `CRAWLX_COMPAT_MODE`, including an explicit `strict`. `crawlx convert curl '<command>'` admits a single-URL GET request without network access and prints a redacted review template. Unsupported flags, command substitution, file-backed arguments and methods requiring a journal are refused. Interactive shell and viewer execution remain unavailable pending a product decision.

#### Fixed: contact classification and obfuscated labels

Contact/message semantics now outrank incidental search words in submit labels or form metadata, preserving the sink requirement. Zero-width label characters are stripped instead of splitting words. Unit and adversarial benchmark regressions cover both behaviors.

#### Fixed: retention operations documentation and scheduled database regression

Retention documentation now describes `crawlx admin sweep-retention --every`; the operations index and runbooks link the object-storage guide. A paused-clock PostgreSQL regression checks immediate and periodic sweep-loop mutations and cancellation with one isolated table.

#### Fixed: bounded static-fetch futures and compatibility responses

Static fetches now isolate transport and decoder state behind one heap allocation per fetch. URL dispatch also isolates each acquisition backend, so unused scrape and protocol state machines do not inflate static execution. These boundaries keep nested robots and page acquisition off the executor stack without increasing thread stack limits, with future-size regression tests. Static and hybrid URL-plane tasks retain their crawl tracing span. Compatibility crawl status returns a `next` link only when more stored results exist; clients poll the status route itself for new results. Change tracking also blanks iframe source values in truncated tags and handles quoted tag delimiters without changing unrelated attributes.

Local URL-plane execution uses a structured child task so its polling stack does not nest inside local orchestration. Dropping the parent aborts the child, and crawl tracing plus producer custody follow the child.

Session actors also isolate command and recovery futures, preventing unused command variants from inflating every actor poll under a constrained executor stack.

Artifact admission, retention checks and in-memory artifact ownership checks now use the existing compact run metadata projection rather than cloning operational crawl configuration. Tenant ownership, terminal-credential refusal, expiry, custody and privacy checks remain unchanged.

Gym event reports and form submissions now reach the server ledger in handler order instead of racing independent requests. This keeps same-seed G24 ledgers deterministic while ordinary fixture API requests remain concurrent.

#### Fixed: PostgreSQL rejected actions finished with scripted-scroll fidelity

The `action_fidelity` enum lacked `scripted_scroll`, so finishing an action whose receipt reported a forced scroll failed on PostgreSQL (migration `0046`). A property test now stores random action kinds and receipt fidelities through the journal and requires `lane`/`fidelity` to be present and consistent on every stored row, on the in-memory store and on PostgreSQL.

#### Fixed: `lane_chromium` no longer ends on a 20 s wall clock

The link-fixture lane regression ran into its harness deadline on slower hosts, so whether the `url_plane` fallback navigations appeared depended on machine speed. The run now ends on its interaction budget and the test states the contract: every non-`url_plane` action is on the trusted lane and every `url_plane` navigation follows a trusted click on the same route and element.

#### Added: release-gate checklist computed by CI

`release-gate` (`crawlx_bench::release_gate`, `ci/release-gate.sh`) evaluates the release-gate checklist from evidence files with per-item `pass | fail | unmeasured | waived | not_applicable`, writes a JSON and markdown report and exits 1 unless every applicable item passes. Only performance rows accept an expiring waiver with an owner and reason; `release-gate record` captures suite results. The `release-checklist` CI job runs it on demand and weekly. See `docs/ops/release-gates.md`.

#### Added: flake rerun and quarantine tooling

`.config/nextest.toml` (profiles `ci`, `nightly`) reruns a failing test once to classify it. `flake-report` (`crawlx_bench::flake`) records flaky tests from the junit output, quarantines a test to the nightly-only suite after 3 flake events in 14 days (`ci/quarantine.toml`), fails the check when a quarantine outlives 14 days, and writes the 30-day flake rate to `bench/out/flake-report.json` for the release gate. See `docs/ops/flaky-tests.md`.

#### Added: network-fault schedules for load and chaos runs

`netfault` is a standard tool: a `FaultSchedule` text spec (`latency=50ms@0s..10s,blackhole@12s..15s,reset@20s,refuse@25s..27s`) with seeded generation, `Proxy::run_schedule`, the `netfault` binary, and `load --fault`, `--fault-seed` and `--allow-errors-during-fault`, which split per-route results into in-fault and out-of-fault windows. Latency-only schedules keep the p99 gate and zero errors; connection kills may only fail requests inside their windows.

#### Added: storage Criterion benches

`action_journal_insert`, `transition_write_batch` (in-memory and PostgreSQL) and `artifact_key_derive` are registered in `ci/bench-gate.sh` with committed baselines; a registry test keeps every `crawlx-storage` bench in the gate.

#### Added: browser-plane throughput in crawl-bench

`crawl-bench` has `hybrid` and `browser-only` profiles (Chromium required; skipped with a message without it), new `interactions` and `pps` columns, and a table of each profile's pages per second relative to `static` on the same target.

#### Added: test coverage for recorded audit gaps

Mid-transaction PostgreSQL statement failures recovered through `unknown` and reconcile, and a cancelled outcome transaction; CDP-versus-proxy capture parity on per-epoch and background views; Standard-versus-Stealth discovery parity over G01–G30 within 1 pp; named oracle-comparator tests; HTTP 422 `profile_conflict` for stealth under `read_only`; crawl-level OTLP exporter failure (unreachable and silent collector); the V2 and dual identity checks pinned by a registry test and run by name in CI; `crawlx_bench::query_identity` with a session-value artifact grep gate and the G12 gate metrics; API coverage against an offline recount; run-twice determinism of the G24 value partitions; an adversarial-label fixture; a browser-free G25 `wrong_element_actions` gate; the production arbiter over the production safety kernel; recorded `deferred_reason` for every deferred crawl-maze target with the second-click reveals, hash router and denied destructive click guarded in the manifest and both runs.

#### Added: object-storage profiles

`CRAWLX_S3_PROFILE` (`standard`, `compatible`, `edge`, `self-hosted`; default `standard`, the previous behavior) selects per-service defaults and capabilities for the S3 backend: endpoint requirement, signing region (`auto` on `edge`), addressing style, plain-`http` policy, server-side encryption, object lock and checksum mode. `CRAWLX_S3_CHECKSUM`, `CRAWLX_S3_OBJECT_LOCK`, `CRAWLX_S3_ALLOW_HTTP` and `CRAWLX_S3_ALLOW_KMS` are new; the existing `CRAWLX_S3_*` variables override profile defaults. A configuration the profile cannot serve (encryption or object lock on `edge`, `kms` on `compatible` without the opt-in, a missing endpoint, plain `http` to an untrusted host, `when_supported` checksums outside `standard`) is a typed `S3ConfigError` when the configuration is built, never a silent downgrade. Uploads larger than one `PutObject` (5 GiB) are refused with a typed error. See [docs/ops/object-storage.md](docs/ops/object-storage.md).

#### Changed: S3 configuration is validated and stricter

`S3Blobs::new` and `S3Blobs::with_credentials` return `Result<_, S3ConfigError>` and validate the configuration. `S3Config` gains `profile`, `checksum`, `object_lock`, `allow_http` and `allow_kms`; `S3Config::from_lookup`, `from_lookup_for_bucket` and `from_env_for_bucket` build a validated configuration from an environment lookup. `CRAWLX_S3_PATH_STYLE` and the other boolean variables now reject an unrecognized value instead of reading it as false, and `CRAWLX_S3_KMS_KEY_ID` without `CRAWLX_S3_SSE=kms` is an error instead of being ignored.

#### Added: streaming feed rows with a durable cursor

`crawlx_url::feed_stream::FeedRowStream` streams XML item rows and CSV records through a fixed buffer with declarative templates (namespaced elements and attributes, CSV quoting, header mapping), typed per-row outcomes and a resumable `StreamCursor` (byte offset, row index, prefix digest). `DOCTYPE` and entity declarations are never expanded. See [docs/reference.md](docs/reference.md#feed-rows-exporters-storefront-recipes-and-link-options).

#### Added: exact-byte item exporters with explicit CSV and XML policies

`crawlx_extract::item_export::write_item_with` fixes field order for JSON, JSONL, CSV and XML items and makes the CSV formula policy (`PrefixEscape` or `Reject`), forbidden XML scalar policy (`Reject` or `Replace`) and XML text mode (`Escaped` or `Cdata`) explicit, with explicit CSV columns for missing fields.

#### Added: declarative storefront recipe

`crawlx_extract::recipe::StorefrontRecipeV1` emits one item per variant from locally supplied collection JSON with decimal-string prices (floating point prices are a typed fault), source ids and pagination as a `DiscoveryIntentV1` that the extractor never fetches.

#### Added: link extractor options

`crawlx_extract::link_options::LinkOptions` adds allow/deny regexes, allow/deny domains, tag and attribute lists, CSS/XPath restriction, canonical form, unique and nofollow handling to link extraction; deny always wins over allow.

#### Added: one parser pipeline for markup and documents

`ParserPipelineV1` (ordered `detect`, `decode_input`, `parse`, `select`, `metadata`, `quality`, `transform`, `project` stages, explicit per-format routes, input/node/depth/operation/child/output limits) is executed by `crawlx_extract::pipeline::ParserPipeline::run`, the single entry that routes HTML to the page extractor and PDF, Office, EPUB, text and CSV to the document parser and returns one `PipelineOutput` with per-stage counts. Limits refuse instead of truncating, an unrouted format is refused, and the pipeline digest is part of the output record version (`parser_pipeline_v1/<digest>`). See [docs/reference.md](docs/reference.md#parser-pipeline).

#### Added: list discovery, URL substring filters and a ranking-only language hint

`scope.sources: ["url_list"]` with `scope.discovery.urlList` crawls an inline list of up to 10000 credential-free HTTP(S) URLs: bounded count and bytes, fragments dropped, duplicates removed in stable order, one `listed_url` intent per URL, no file path and no network in the core type, every URL still scope-, robots- and egress-checked. `scope.discovery.urlLanguageHint` orders candidates by URL language markers (`language_rank`) and never admits, denies or labels content. The settings importer translates the precision-text `--url-filter` to escaped literal `scope.urlInclude` patterns (explicit scope denies still win, the filter only narrows, the seed is exempt), accepts an inline manifest `urlList`, and reports every option without a native mapping with its pinned inventory rows in `features` (`input-file`, `urls-from-file` and `urls-from-stdin` are `external_required`).

#### Added: authored extraction corpus with gold spans and measured per-family floors

`crates/crawlx-extract/tests/corpus/` holds 18 original pages in four families (article body, boilerplate, metadata, link discovery) with UTF-8 byte-span gold files and a `manifest.json` (license `authored-for-this-repo`, SHA-256 per file). `cargo test -p crawlx-extract --test corpus` verifies the digests and spans, runs the real extractor, computes token-level precision, recall and F1 per family and fails below floors set from the measured values.

#### Added: CSS pseudo-element projections, nested item groups and typed transforms

CSS selectors accept a trailing `::text` or `::attr(name)` on each comma-separated selector; any other pseudo-element fails admission as `unsupported selector syntax` instead of matching nothing. Item recipes gain a `group` projection with nested `fields` evaluated relative to each base element, `next_sibling`/`previous_sibling` sources, per-instance outcomes (`groups`, defaults marked `defaulted`) and recursive privacy projection, plus the `attributes` projection and the `clean`, `regex`, `builtin`, `json_parse` and `limit` transforms. `crawlx_extract::handlers` exposes the same operations as typed text and attribute handlers with identical output. See [docs/reference](docs/reference.md#static-selectors-item-recipes-handlers-and-regex-extraction).

#### Added: versioned built-in regex patterns and one regex admission gate

`crawlx_extract::regex_builtins` provides versioned built-in pattern names (`email.v1`, `url.v1`, `uuid.v1`, and others) and custom patterns on the linear-time engine. Backreferences and look-around are rejected at admission with typed errors (also for `extract.customFields`), and compiled size, capture groups, input bytes and match counts are bounded.

#### Added: bounded element search, similarity and selector generation

`crawlx_extract::find` adds tag/attribute/text/regex search, ancestor and sibling traversal, deterministic `find_similar` ranking, generated CSS/XPath paths and abstaining outcomes for ambiguous answers, all under the shared selector operation budget.

#### Added: byte decoding with diagnostics and a comment/CDATA-aware text view

`crawlx_extract::decode::decode` selects an encoding by byte-order mark, declared charset or early `meta`, and records the choice and the first 64 malformed sequences. `markup_text` separates cleaned text from collected comments and CDATA payloads and reports the digest of the decoded source. `ExtractOptions::decode` makes `Extractor::extract_bytes` use it (declared charset or the `Content-Type` charset) and report `Document::decode`; `ExtractOptions::markup` keeps comments and/or CDATA payloads in `Document::markup` without changing the cleaned text. Both are absent by default and leave the document and its serialized form unchanged.

#### Added: `selectors.readMoreBase`

An optional policy field chooses whether relative read-more targets resolve against the document base (default) or the acquired page URL. Omission leaves the serialized policy and its digest unchanged; the extractor still issues no request.

#### Added: opt-in content outputs (variants, fit content, citations, tables, link and media scores)

`ExtractOptions::outputs` adds `Document::outputs` without changing any existing field. It returns the raw input, the cleaned whole page, fit HTML/Markdown from two deterministic, versioned, budgeted filters (`pruning_v1` from text density, link density, tag and class hints; `bm25_v1` against a caller query with fixed-point arithmetic) and citation-style Markdown whose `⟨n⟩` markers resolve to retained references and `Document::links` positions. `targetElements` narrows text, Markdown and HTML while links and assets keep the declared `discoveryScope` (whole page by default). `tables` reports each table as data, layout or ambiguous with its score components and, for data tables, exact normalized rows with spans repeated and merged headers joined. `linkMedia` scores links, images and audio/video with intrinsic and contextual components kept apart, classifies links as internal, subdomain or external, and creates preview intents (`PreviewIntentV1`, refused for private, loopback, link-local, local and credentialed targets at creation) for a worker to fulfil; `link_media::project_head` projects fetched head bytes under the intent's byte budget. The extractor never fetches. See [docs/reference.md](docs/reference.md#content-outputs-variants-fit-content-tables-and-link-scores).

#### Added: certificate evidence, independent body limits and per-request response controls in the fetch plane

Every live `Fetcher` response carries `FetchEvidence` (`FetchResponse::evidence()`): the leaf certificate fingerprint (SHA-256), validity period and self-issued flag read from the request's own TLS connection under a 32 KiB bound (`certificateEvidence: observed`), or the reason none was observed (`not_tls`, `not_reported`, `too_large`, `malformed`); absence is never reported as a successful check, and observation is separate from the verification mode. Tested on loopback TLS in both transports, with no second socket. Body reading is now bounded three independent ways: decoded bytes (default 8 MiB), wire bytes (`FetchConfig::max_wire_bytes`, `FetchOptions::max_wire_bytes`) and a decoded-per-wire expansion ratio (`FetchConfig::max_expansion_ratio`, default 250, never disabled) that refuses a decompression bomb with `FetchError::BodyLimit`; `0` is a zero-byte cap, never unlimited, and no cap exceeds 64 MiB. `gzip`, `deflate` and `br` are decoded by `crawlx_fetch::codec` (also `decode_bytes` for bytes already in memory), the original wire bytes keep a blake3 digest in the evidence, a corrupt or truncated stream is `FetchError::BodyDecode`, and `FetchOptions::oversize = Reject` refuses a response whose `Content-Length` exceeds the cap before reading its body. `FetchResponse::text()` decodes strictly in the selected encoding (override, byte-order mark, `Content-Type` charset, `<meta>`/XML declaration, UTF-8) and records where it came from; invalid bytes are an error unless `text_lossy()` is asked for. `FetchOptions::declaration` maps a declared MIME type, text encoding and allowed or denied HTTP error statuses onto the request: an allowed `429` is delivered and not retried but still reaches the governor, so it never bypasses a cooldown. `FetchOptions::preflight` adds a `HEAD` before the `GET` that passes the same egress check, admission and request allowance on every hop. `FetchConfig::read_timeout` adds an idle body timeout separate from the connect and whole-request timeouts. `CachedValidators` binds ETag/Last-Modified to a cache scope (never offered to another tenant or principal, withheld for `no-store`, `Vary: *` and zero-data-retention content) and `interpret_revalidation` accepts a `304` only when it agrees with the validator that was sent.

#### Added: robots decision on every media, feed and read-more hop; private networks only through authorized scope

`RobotsCache::evaluate_hop(HopKind, &Url)` gives media, feed, read-more and redirect hops the same verdict as a page (an unknown origin asks for its `robots.txt` and is never allowed). `EgressPolicy::with_authorized_private_networks` is the only way admission grants private access: exactly the record's authorized networks, and an empty list grants nothing.

#### Fixed: a `429`/`503` cooldown is demonstrated to hold back every worker on the origin

`crates/crawlx-fetch/tests/cooldown_pg.rs` runs two governors over one PostgreSQL origin admission store (skipped without `CRAWLX_TEST_DATABASE_URL`): a cooldown published by one worker is visible to the other before it leases work, delays its next start on that origin only, does not occupy run-global capacity while waiting, and expires.

#### Added: scheduled retention sweeper

`crawlx admin sweep-retention --every <duration>` keeps the retention sweeper running: one pass at start, then one per interval (at least one second), until SIGINT or SIGTERM. Passes never overlap and missed ticks are not replayed, a pass in flight is dropped on cancellation (a sweep is resumable) and one longer than an hour counts as a failure, a failed pass is logged (error text only), counted in `crawlx.retention.sweep.failures` and retried on the next tick. `--passes <n>` bounds the run. The loop is `crawlx_storage::retention::run_sweep_loop` (also `RetentionSweeper::run_loop`), tested with a paused clock and with cancellation. See [docs/ops](docs/ops/README.md#scheduled-retention-sweeper).

#### Added: CLI list, configuration and diagnostics rows

`--resolvers` accepts files of resolvers with commas, white space, `#` comments and repeats (at most 8 distinct, entries validated with the flag named). `--known-files` accepts `all`, `robotstxt` and `sitemapxml` and visits each file once. `crawl --cache-mode` sets the response-cache mode; `crawl --print-config` prints every seed's admitted, redacted request with a configuration digest and exits without crawling. The pprof listener serves `/debug/pprof/` and a text form of the memory summary (`/debug/pprof/heap?debug=1`). `crawlx extract --list` prints discovery only; `--backup-dir` writes exclusive owner-only copies outside the source tree and `--zero-retention` refuses every disk sink. `source-import` of a Go-collector-style manifest accepts an exported `env`, reports every supported variable with its effective source, refuses unsafe or unlimited values with a complete report, and returns a `configDigest` for convertible imports. Exit codes, stream separation and the update policy are documented in [docs/ops](docs/ops/README.md#exit-codes-streams-and-diagnostics).

`crawlx config features` prints a versioned feature manifest for the `crawl` flag set: per baseline row the flags, compatibility spellings, policy (including intentional security deviations) and exercising tests, kept honest by a test that fails on a missing flag, spelling or test.

#### Added: extracted-content dedupe and pre-acquisition URL exclusion

`extract.content.dedupe` removes repeated normalized blocks from the selected output (first occurrence kept, repeats retained when opted out), records distinct raw, page, main and comment digests with their normalization and a similarity fingerprint, and adds a `duplicate_main` quality stage over the normalized title and body (SHA-256) that rejects ingestion of the same content at a second URL while keeping both acquisitions and their exact origins. A bounded, caller-scoped hash cache (tenant, run namespace, role, extractor/policy/normalization versions; deterministic eviction; no clock or global state) backs both stages. `extract.content.excludedUrls` drops URLs by substring or pattern before any request, with the reason code `url_excluded` distinct from `author_excluded`. Challenge validation is covered by tests that keep keyword-only pages and articles about interstitials valid while a structural 200 challenge is excluded with its signals.

#### Added: markdown normalization metrics in the differential scorer

`bench/differential/sdk_shape_diff.py` reports the block-level F1 and the ordered-subsequence ratio of
the normalized markdown of every page both systems returned (new `markdown_metrics.py`, standard library
only, with offline tests). `docs/design/crawl-model.md` lists the test files that exercise each acceptance
case (shared 429 cooldown, login expiry, trust failure, DNS rebind, at-most-once actions, cancellation
lease release) and the one known gap.

#### Added: pool gateway upstream for the proxy tiers

- Optional [ProxyX](https://github.com/noxred-research/proxyx) pool gateway as the upstream of the
  `basic` and `enhanced` proxy tiers (`[fetch.proxyx]`, `--fetch-proxyx-*`, `CRAWLX_FETCH_PROXYX_*`):
  a typed, locally validated username (kind, country, city, provider, ttl, rotation), one sticky
  exit identity per run (`sid` derived from the run id, separate per tier, `rotation = each` for a
  fresh identity per tunnel), `CONNECT`-only transport that tunnels plain `http://` targets too on
  both the fetch plane and the browser plane, the pool session id and exit IP recorded as connection
  evidence (`connection.proxyRoute = "proxyx_pool"`, `poolSession`, `poolExitIp`), typed gateway
  refusals (`proxy_refused` for terminal causes, `unreachable` for transient ones) and bounded,
  asynchronous block feedback to the control API (`429`, challenges, repeated `403`, resets; honors
  `Retry-After`; never blocks a fetch). The org key is an `env://` or `file://` reference or a
  literal, redacted everywhere; the gateway and control hosts stay under the egress policy. New
  metrics `crawlx.proxyx.block_signals` and `crawlx.proxyx.tunnel_refusals`.

#### Changed: neutral names (breaking)

Features, identifiers, files, configuration and documentation now use neutral names. Every
integration keeps working; only exact strings that existing clients or services send or expect
(headers, the `fc-` key prefix, route shapes, MCP tool names, provider API fields) are unchanged.
Rename these in deployments and scripts:

| Area | Old | New |
|---|---|---|
| API mount | `/compat/<name>/v2` | `/compat/v2` |
| Prefixed keys | `compat.<name>Keys`, `--<name>-keys`, `CRAWLX_COMPAT_<NAME>_KEYS` | `compat.prefixedKeys`, `--compat-keys`, `CRAWLX_COMPAT_KEYS` |
| Tenant engine | `crawlx admin engine --set <name>` | `--set upstream` (migration `0045` rewrites stored rows) |
| LLM settings | the provider-named `*_BASE_URL` and `*_API_KEY` variables, `MODEL_NAME`, `MODEL_EMBEDDING_NAME`, the local model server's `*_BASE_URL` | `CRAWLX_LLM_BASE_URL`, `CRAWLX_LLM_API_KEY`, `CRAWLX_LLM_MODEL`, `CRAWLX_EMBEDDING_MODEL`, `CRAWLX_LOCAL_LLM_BASE_URL` |
| Transcription | the provider-named `*_TRANSCRIBE_ENDPOINT`, `TRANSCRIBE_MODEL_NAME` | `CRAWLX_TRANSCRIBE_ENDPOINT`, `CRAWLX_TRANSCRIBE_MODEL` |
| Search | provider values for the metasearch and hosted search backends; their `*_ENDPOINT`/`*_ENGINES`/`*_CATEGORIES`/`*_API_KEY`/`*_ENGINE` variables | `metasearch`, `serp`; `CRAWLX_SEARCH_ENDPOINT`, `CRAWLX_SEARCH_ENGINES`, `CRAWLX_SEARCH_CATEGORIES`, `CRAWLX_SEARCH_API_KEY`, `CRAWLX_SEARCH_API_ENGINE` |
| Captcha | provider value for the task-based solver | `task-api` |
| Compatibility flags | `--<name>-defaults` / config key | `--compat-defaults` / `compat-defaults`; default wordlist directory `field_wordlists` |
| Source import | product-named `source` ids | input-format ids: `python-spider`, `js-actor`, `py-actor`, `go-collector`, `compat-api`, `adaptive-py`, `llm-py`, `seedlist-batch`, `topology-stream`, `bean-config`, `browser-yaml`, `text-precision`, `news-article`, `surface-flags`; inventory row ids `TP-`, `NA-`, `SR-` |
| Request identity / pacing dialects | product-named values | `js_actor_3_18`, `py_actor_1_11`, `python_spider_2_19`, `go_collector_2_2`; `latency-target-v1`, `adaptive-concurrency-v1` |
| NLP capability | `punkt_model` | `sentence_model` |
| Discovery connectors | provider-named values | `news_search`, `trends_search`, `web_archive_index` |
| Delivery sinks | product-named `kind` values | `search_update`, `search_index`, `stream_rest_v2`, `queue_http_v1`, `object_json_upload` |
| Secrets | `aws-sm://` references | `cloud-sm://` |
| Object store | `CRAWLX_S3_SSE=aws_kms` | `cloud_kms` (`kms` and the S3 wire label stay accepted) |
| Differential harness | product-named flags, env variables and files | `--upstream`, `--upstream-origin`, `UPSTREAM_*`, `CRAWLX_UPSTREAM_URL`, `bench/differential/*upstream*` |

The extraction-import report no longer carries a `sourceUrl`. `ci/lint-public.sh` fails on
third-party product names outside the documented exceptions.

#### Added

- Compatibility API shape residuals: the crawl status carries a `warning` string (pages the site's
  robots.txt disallowed, pointing at the `robotsBlocked` list; a stopped crawl that found at most
  one page) and, while the crawl runs, `expiresAt` and a `next` link; `POST /compat/v2/map`
  answers the `id` of its run and lists URLs without the trailing slash of non-root paths; the
  `html` format is a document (`<!DOCTYPE html><html lang="…">`, body); compat routes answer
  cross-origin preflights and carry `Access-Control-Allow-Origin`, `ETag` (a matching
  `If-None-Match` answers `304`) and `X-Response-Time`; a compat `409` echoes the caller's
  `x-request-id`; `changeTracking` ignores the `src` of `<iframe>` tags when it compares markdown.
- `compat.mode` (`strict`, the default, or `native_defaults`; environment variable
  `CRAWLX_COMPAT_MODE`): `strict` keeps every query string of a compat crawl that leaves
  `ignoreQueryParameters` unset and signs native webhook deliveries twice (`Crawlx-Signature` and
  the compat signature header); `native_defaults` uses the native query policy and
  `Crawlx-Signature` only.
- A compat crawl or scrape produces `admission` (API) and, per page, `fetch`, `extract` and
  `persist` (worker) spans carrying `crawl_id`.
- Compat WebSocket watchers close a client that does not accept a frame within
  `Settings::ws_send_timeout` (30 s, code 1008) and document their frame contract.
- Golden construct matrix for header and HTML endpoint discovery (one fixture per construct with
  the exact expected output; `cargo test -p crawlx-extract --test endpoint_matrix`) and
  behavioral vectors for the JavaScript miner (`--test endpoint_js_vectors`). They pinned and fixed:
  every URL of a `ping` list is an endpoint, `applet archive` is split on commas, a `Link` header
  target may contain commas, `Refresh` and `meta refresh` accept a bare target (`0; /next`),
  `data-hx-*` attributes are read like `hx-*`, `<form method=dialog>` and `formmethod=dialog`
  produce no endpoint, a button's `formmethod` is honored (non-GET stays metadata only), a relative
  `<base href>` resolves against the page instead of against itself, regex-mined text in an HTML
  page resolves against its `<base>`, and JSON/JavaScript slash escapes (`\/`, `\u002f`) are decoded
  before regex mining while a match that keeps another backslash is dropped (a `\\host\x` string
  used to switch the host).
- `endpoints::discover_report` and `discover_html_report` return a `DiscoveryReport`: the endpoints
  plus a typed `UnresolvedEndpoint` (matcher, method, kind `variable|call|member|expression`, byte
  span, script origin, `partial`) for each URL expression of a request site that the AST pass cannot
  resolve statically, instead of dropping the site or guessing silently. The list is bounded by
  `DiscoveryOptions::max_unresolved` (default 1000) with an overflow count; scripts are still never
  executed. Case conversions (`toLowerCase`) are no longer treated as transparent.
- The JavaScript AST pass no longer aborts the process (stack overflow) on a hostile script with a
  million nested brackets, prefix operators, `x=x=…`, `?:` or `=>` chains or a very long `a+a+…`
  chain: it refuses scripts that exceed a lexical nesting bound and stops its own traversal at a
  fixed depth; regex mining still runs in `both` mode.
- Unit tests for the browser crash-loop alerts (`deploy/alerts/crawlx-rules.test.yaml`, run with
  `promtool test rules`): the per-worker rule fires above 0.2 crashes/min for ten minutes, the
  fleet-wide rule pages above 25 % of workers, and an occasional crash alerts on neither. The
  telemetry catalog tests now pin the name, type, bounded labels and exported name of the
  measurement metrics (identity, key coverage, traffic capture, revalidation, round-robin roles,
  form partitions, trusted corpus) and assert that each moves in the registry.

#### Changed

- `EgressConfig::proxy_for` is replaced by `route_for` (a `TierRoute`: direct, URL or pool);
  `build_fetcher`, `build_fetcher_with_capture` and `serve_proxy` take the run id that keys the sticky
  identity; `ProxyRoutes` gains the `basic_pool` and `enhanced_pool` fields.

- Dependencies moved to rand 0.10 / rand_chacha 0.10, sqlx 0.9, redis 1.8, quick-xml 0.42,
  sha1/sha2 0.11 with hmac 0.13, html5ever 0.40 / scraper 0.29, oxc 0.156 and criterion 0.8.
- Seeded sampling changed with rand 0.10: for the same `--seed`, retry and backoff jitter, scheduler
  and frontier shuffle order, and the synthetic TLS ClientHello ordering differ from the release
  candidate. Runs stay deterministic per seed within this version; a seed recorded with the
  candidate does not reproduce the same
  sampled values. Journaled actions and recorded-path replay are unaffected.
- Container base images are pinned by digest.
- `robots.txt` `Crawl-delay` (capped at 10 seconds) now paces the origin for runs that obey robots:
  once the robots.txt answer is recorded and on every allowed URL, the run's `OriginGovernor` keeps
  spacing at or above `max(politeness.delayMs, Crawl-delay)` for HTTP and browser effects, across
  back-off and decay. Only an explicit value (including `0`) changes the floor; a refetch that drops
  the directive keeps the earlier one. A run that overrides robots does not apply it itself, and
  other workers are only held back on the start that directly follows a floored start (process-wide
  cap, deployment admission). Known limitation: the URL plane waits on the floor in process (up to
  10 s), so rows behind it in the leased batch wait too (a `429` cooldown instead defers later rows
  of that origin), and the acquisition budget counts the wait.
  ([#35](https://github.com/noxred-research/crawlx/issues/35), contributed in
  [#37](https://github.com/noxred-research/crawlx/pull/37))

#### Security

- CI only runs for code owners; a `required` aggregate check fails for pull requests the workflow
  gate refuses. Secrets moved into environments (`gate-keys` deploys from `main` only and needs a
  code owner's approval). Private-rule hits of the public-tree lint no longer print rule names or
  matching text.
- Every SQL string built at runtime is audited and marked for sqlx 0.9's injection check; values stay
  bound parameters.

#### Documentation

- Positioning and intended use: the README, docs index, `SECURITY.md`, `CONTRIBUTING.md` and
  `CODE_OF_CONDUCT.md` now state that crawlx is for security research and authorized testing only, and
  describe the optional AI/LLM features and their guardrails.
- README redesign with banner, animated terminal demo, install options, quick starts, output examples and
  an architecture diagram; reference material moved to `docs/reference.md`, with a local-run
  `docs/walkthrough.md` and a `docs/roadmap.md`.
- `SECURITY.md` gains response-time targets, safe-harbor terms, scope lists and release verification;
  new `CODE_OF_CONDUCT.md`; YAML issue forms for bugs, feature requests and questions.

[Unreleased]: https://github.com/noxred-research/crawlx/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/noxred-research/crawlx/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/noxred-research/crawlx/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/noxred-research/crawlx/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/noxred-research/crawlx/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/noxred-research/crawlx/releases/tag/v0.1.0
