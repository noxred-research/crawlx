# Verifying a release

`ci/verify-release.py` checks a published CrawlX source release against the public repository. It
is read-only: it downloads the release files into a private directory, hashes them, lists the
source archive without extracting it, and asks `gh attestation verify` about each file. It installs
nothing, runs nothing it downloaded and changes nothing on GitHub.

CrawlX releases are source-only: the source archive, a CycloneDX SBOM and `SHA256SUMS`. No
binaries, container images or crates are published, so there is nothing else to verify.

## Run it

Requirements: Python 3.11 or newer, and the [GitHub CLI](https://cli.github.com/) (`gh`), signed in
with read access to the repository (`gh auth status`).

```sh
ci/verify-release.py v0.4.0
ci/verify-release.py v0.3.1 v0.4.0 --receipt-dir ./receipts
ci/verify-release.py v0.4.0 --repo OWNER/REPO --dir ./kept-downloads
```

| Option | Meaning |
|---|---|
| `TAG...` | One or more `vX.Y.Z` tags. Each is verified on its own. |
| `--repo OWNER/REPO` | Repository to verify against. Default `noxred-research/crawlx`. Use it for a fork or mirror; its releases carry that repository's attestations, not this one's. |
| `--dir DIR` | Keep the downloads in `DIR/<tag>`. `DIR` must not exist or must be empty. Without it the files live in a temporary directory that is removed. |
| `--receipt-dir DIR` | Write `crawlx-<tag>.verification.json` for each tag. An existing file is never overwritten. |

Exit status:

| Status | Meaning |
|---|---|
| 0 | Every tag verified. |
| 1 | At least one check failed. |
| 2 | Bad arguments, or `gh` is not on `PATH`. |
| 3 | No check failed, but at least one tag has no attestation. |

A failure outranks a missing attestation: the exit status is 1 if any tag failed.

## What is checked

For each tag the script resolves the tag to its commit (following an annotated tag), then checks:

| Check | Passes when |
|---|---|
| `release` | The release is published (not a draft), is named for the tag, and holds exactly `crawlx-<version>-source.tar.gz`, `crawlx-<version>-source.cdx.json` and `SHA256SUMS`: nothing missing, nothing extra, no duplicate names, every size sensible. |
| `file:<name>` | The downloaded size and sha256 equal the release metadata. A release that carries no digest field is noted (`INFO`), and the file is then held to `SHA256SUMS` and the attestations only. |
| `sha256sums` | `SHA256SUMS` is well formed (`<64 hex>  <name>` lines, no repeats), lists exactly the archive and the SBOM, and both digests equal the downloads. |
| `sbom` | The SBOM is a CycloneDX JSON document with components, whose `metadata.component` is `crawlx` at the tag's version. |
| `archive` | Every member sits under `crawlx-<version>/` (no absolute or `..` paths), `Cargo.toml` holds the workspace version of the tag, and the commit recorded in the archive is the commit of the tag. |
| `attestation:provenance:<name>` | `gh attestation verify` accepts a build-provenance attestation for the archive, the SBOM and `SHA256SUMS`. |
| `attestation:sbom:<name>` | The same for the SBOM attestation (`https://cyclonedx.org/bom`) of the archive. |

`gh` is told to enforce the repository, the `release.yml` signer workflow, `refs/tags/<tag>` and the
tag's commit. The script then reads the verified certificate again and requires, for every returned
attestation: the source repository, the tag reference, the commit, the signer workflow and the
GitHub Actions token issuer to match; a signed timestamp to be present; and the statement to name
the sha256 of the file it was verified for and the expected predicate type. The predicate body, which the build
workflow controls, plays no part in the decision.

Text that comes from the network (asset names, tool messages) is printed with control characters
replaced and a length limit.

## Results

| Result | Meaning |
|---|---|
| `PASS` | The check held. |
| `FAIL` | The check did not hold, or could not run for a reason other than a missing attestation. The tag is `failed`. |
| `NO ATTESTATION` | `gh` found no attestation for the file. The tag is `no-attestation`, never `verified`. |
| `SKIP` | A file the check needs failed an earlier check. |
| `INFO` | A fact worth knowing that decides nothing. |

### No attestation

`release.yml` attests the release files only while the repository is not private at tag time
(`github.event.repository.private == false`). A release built from a private repository therefore
has checksums and an SBOM but no attestation, and `ci/verify-release.py` prints `NO ATTESTATION` for
each file and exits 3. It cannot tell that case from a skipped or failed attestation step, and it
does not guess. Without an attestation, a file is tied to the release only by `SHA256SUMS`, which
travels with the file and so proves integrity against corruption, not origin.

## What a pass does and does not show

A `verified` tag shows that the files are the ones the repository's `release.yml` run for that tag
produced, from the tagged commit, and that the files agree with each other. It does not show that the
code is free of defects, that the dependencies in the SBOM have no known vulnerabilities, or that
the repository's settings were sound when the tag was cut. The SBOM attestation says the SBOM
describes the archive; it makes no claim about the SBOM's completeness. The script prints no
statement beyond its checks.

A release built by running `release.yml` by hand (`workflow_dispatch`) is signed by the workflow
as it stood on the branch, not on the tag, so its attestation names the branch and that branch's
commit. The script reports that as a failed tag binding: the archive's recorded commit can still
agree with the tag, and the output says which check did not hold.

## Recorded results

Run on 2026-12-19 (UTC) against `noxred-research/crawlx`, with `gh` 2.107.0. All five releases are
published, hold exactly the three expected files, and have matching sizes, sha256 values,
`SHA256SUMS`, SBOM and archive checks. Attestations were signed on `self-hosted` runners in a
public repository.

| Tag | Commit | Archive sha256 | Result |
|---|---|---|---|
| `v0.1.0` | `7f6f27bd5c25e9219dcec047d9c7007617da3bc4` | `d2d215f6a1c75a903fa51a2131dd9a44a9c6f28ed4f0035cb6fe07dec76bb121` | **failed**: all four attestations name `refs/heads/main` at `881f7cb84f89c09c34f78e8f045f3482ec27574f` (a `workflow_dispatch` run), not the tag. Every other check passed, including the archive's recorded commit equal to the tag's. |
| `v0.2.0` | `e0b2e9a2dd35231d5b79a43ffca07fba5f30e5c9` | `7b393a5e39c0889fef2136ea0678f9eb11bbb6fc7d5b45e485535ed06ae5463e` | verified |
| `v0.3.0` | `1ad6851369e829c373305696f43e7a4f61f024f6` | `722c740f415e2e9dc2149d9f17d6843c41195f468a776afecbe0468519c10712` | verified |
| `v0.3.1` | `14ccdeece179c42f05c6ea09428d802f45412c39` | `942560ee92cd672410a0cda6cb966192aeea9a4500a9cf0e01bdffda0648b749` | verified |
| `v0.4.0` | `2faf5ffc3972302624156efba81134a5b8c37d8e` | `5b8fe55e0db897dfb17a4182c4316634927b82f3d55a11c169c333c656d78bbb` | verified |

The SBOM digests are in each release's `SHA256SUMS`. To repeat a result, run the script on the tag;
add `--receipt-dir` to keep the full per-check record.

## Tests

`ci/test_verify_release_reports.py` drives the script with a fake `gh` and generated archives, so it
needs no network, no `gh` and no repository access:

```sh
python3 -B -m unittest discover -s ci -p 'test_verify_release_reports.py'
```

It covers a complete release and the failure of each check: a missing, extra, duplicate or draft
asset; a download that differs from the listed digest; malformed, short, repeating or mismatched
`SHA256SUMS`; a malformed or wrong SBOM; an archive of the wrong version, commit or layout; and
attestations that are missing, unreadable, empty or bound to another repository, tag, commit,
workflow, issuer, file or predicate type.
