#!/usr/bin/env python3
"""Read-only verification of published CrawlX source releases.

For each tag the script checks, against the repository's public release:

* the release is published (not a draft) and carries exactly the files
  `release.yml` builds: `crawlx-<version>-source.tar.gz`,
  `crawlx-<version>-source.cdx.json` and `SHA256SUMS`;
* the downloaded size and sha256 of every file match the release metadata and
  `SHA256SUMS`, and `SHA256SUMS` lists exactly the archive and the SBOM;
* the SBOM is a CycloneDX document that names this project and version and
  lists components;
* the source archive holds one `crawlx-<version>/` tree, whose `Cargo.toml`
  workspace version matches the tag, and whose recorded commit is the commit
  the tag points to;
* `gh attestation verify` accepts a build-provenance attestation for each file
  and an SBOM attestation for the archive, bound to this repository, to the
  `release.yml` workflow, to `refs/tags/<tag>` and to the tag's commit. The
  attestation fields are checked again here and are never taken from the
  statement body, which a workflow controls.

A release without any attestation is reported as `NO ATTESTATION`, never as
verified: `release.yml` attests only while the repository is not private at tag
time, and this script cannot tell that case from a skipped step.

Nothing is installed, extracted, executed or changed. Archive members are listed
and `Cargo.toml` is read in memory; downloads stay in a private directory that
is removed afterwards unless `--dir` is given. Only `gh` read calls are made.

Exit status: 0 every tag verified, 1 any check failed, 2 usage or missing `gh`,
3 no check failed but a tag has no attestation.

Standard library plus the `gh` CLI (authenticated, read access to the repository).
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

SCHEMA = "crawlx.release-verification/1"
DEFAULT_REPO = "noxred-research/crawlx"
WORKFLOW_PATH = ".github/workflows/release.yml"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
PROVENANCE = "https://slsa.dev/provenance/v1"
CYCLONEDX = "https://cyclonedx.org/bom"

TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")
SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
SUMS_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)")

MAX_SIZE = {"archive": 256 << 20, "sbom": 64 << 20, "sums": 64 << 10}
MAX_ARCHIVE_MEMBERS = 200_000
MAX_CARGO_TOML = 1 << 20
CHUNK = 1 << 20

PASS, FAIL, NO_ATTESTATION, SKIPPED, INFO = "pass", "fail", "no-attestation", "skipped", "info"
EXIT = {"verified": 0, "failed": 1, "no-attestation": 3}


class Stop(Exception):
    """A precondition failed; later checks cannot run."""


def clean(text, limit=200):
    """Printable, bounded text: remote metadata and tool output never reach a terminal raw."""
    text = "".join(c if c.isprintable() else "?" for c in str(text)).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def run_gh(args, timeout=120):
    """Run `gh` with prompts and update notices off. Returns (status, stdout, stderr)."""
    env = dict(os.environ, GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1", NO_COLOR="1")
    try:
        done = subprocess.run(
            ["gh", *args], capture_output=True, text=True, timeout=timeout, env=env,
            stdin=subprocess.DEVNULL, check=False,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"gh {args[0]} timed out after {timeout}s"
    return done.returncode, done.stdout, done.stderr


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


class Report:
    def __init__(self, tag, repo):
        self.tag, self.repo = tag, repo
        self.checks = []
        self.commit = None
        self.files = {}
        self.attestations = []

    def add(self, check, status, detail):
        self.checks.append({"check": check, "status": status, "detail": clean(detail, 400)})

    def status(self):
        states = {c["status"] for c in self.checks}
        if FAIL in states:
            return "failed"
        return "no-attestation" if NO_ATTESTATION in states else "verified"

    def receipt(self, now):
        return {
            "schema": SCHEMA,
            "repository": self.repo,
            "tag": self.tag,
            "commit": self.commit,
            "verifiedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "result": self.status(),
            "files": self.files,
            "attestations": self.attestations,
            "checks": self.checks,
        }


def gh_json(gh, args, what, timeout=120):
    status, out, err = gh(args, timeout)
    if status != 0:
        raise Stop(f"{what}: gh exited {status}: {clean(err.splitlines()[0] if err.strip() else 'no message')}")
    try:
        return json.loads(out)
    except ValueError as exc:
        raise Stop(f"{what}: gh output is not JSON: {clean(exc)}")


def resolve_tag_commit(gh, repo, tag):
    ref = gh_json(gh, ["api", f"repos/{repo}/git/ref/tags/{tag}"], "tag lookup")
    for _ in range(3):
        obj = ref.get("object") if isinstance(ref, dict) else None
        if not isinstance(obj, dict) or not isinstance(obj.get("sha"), str):
            raise Stop("tag lookup: response has no object")
        if obj.get("type") == "commit":
            if not COMMIT.fullmatch(obj["sha"]):
                raise Stop("tag lookup: commit id is malformed")
            return obj["sha"]
        if obj.get("type") != "tag" or not COMMIT.fullmatch(obj["sha"]):
            raise Stop(f"tag lookup: unexpected object type {clean(obj.get('type'))}")
        ref = gh_json(gh, ["api", f"repos/{repo}/git/tags/{obj['sha']}"], "annotated tag lookup")
    raise Stop("tag lookup: annotated tag nesting is too deep")


def expected_names(version):
    return {
        "archive": f"crawlx-{version}-source.tar.gz",
        "sbom": f"crawlx-{version}-source.cdx.json",
        "sums": "SHA256SUMS",
    }


def check_release_metadata(report, release, names):
    """Returns {kind: api asset} for the expected names; records every deviation."""
    if release.get("tagName") != report.tag:
        report.add("release", FAIL, f"release is tagged {clean(release.get('tagName'))}, not {report.tag}")
        raise Stop("release metadata names another tag")
    if release.get("isDraft") is not False:
        report.add("release", FAIL, "release is a draft or has no draft flag: it is not published")
        raise Stop("release not published")
    assets = release.get("assets")
    if not isinstance(assets, list):
        report.add("release", FAIL, "release metadata has no asset list")
        raise Stop("no asset list")
    by_name, problems = {}, []
    for asset in assets:
        name = asset.get("name") if isinstance(asset, dict) else None
        if not isinstance(name, str):
            problems.append("an asset has no name")
        elif name in by_name:
            problems.append(f"duplicate asset {clean(name)}")
        else:
            by_name[name] = asset
    wanted = set(names.values())
    problems += [f"missing asset {name}" for name in sorted(wanted - by_name.keys())]
    problems += [f"unexpected asset {clean(name)!r}" for name in sorted(by_name.keys() - wanted)]
    found = {}
    for kind, name in names.items():
        asset = by_name.get(name)
        if asset is None:
            continue
        size = asset.get("size")
        if asset.get("state", "uploaded") != "uploaded":
            problems.append(f"{name} is in state {clean(asset.get('state'))}")
        elif not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= MAX_SIZE[kind]:
            problems.append(f"{name} has unusable size {clean(size)}")
        else:
            found[kind] = asset
    if problems:
        report.add("release", FAIL, "; ".join(problems))
    else:
        report.add("release", PASS, f"published, exactly {len(wanted)} files: {', '.join(sorted(wanted))}")
    return found


def parse_digest(asset):
    """sha256 hex from the API `digest` field, None when absent; ValueError when malformed."""
    value = asset.get("digest")
    if value in (None, ""):
        return None
    if isinstance(value, str) and value.startswith("sha256:") and SHA256.fullmatch(value[7:]):
        return value[7:]
    raise ValueError(f"malformed digest {clean(value)!r}")


def download(report, gh, tag, repo, found, names, directory):
    """Downloads the found files; returns {kind: Path} for files that passed size and digest checks."""
    args = ["release", "download", tag, "-R", repo, "-D", str(directory)]
    for kind in found:
        args += ["--pattern", names[kind]]
    status, _, err = gh(args, 600)
    if status != 0:
        report.add("download", FAIL, f"gh release download exited {status}: {clean(err.splitlines()[0] if err.strip() else '')}")
        raise Stop("download failed")
    local = {}
    for kind, asset in found.items():
        name = names[kind]
        path = directory / name
        problems = []
        if path.is_symlink() or not path.is_file():
            report.add(f"file:{name}", FAIL, "not downloaded as a regular file")
            continue
        size, digest = path.stat().st_size, sha256_file(path)
        report.files[name] = {"sha256": digest, "size": size}
        if size != asset["size"]:
            problems.append(f"size {size} differs from release metadata {asset['size']}")
        try:
            api = parse_digest(asset)
        except ValueError as exc:
            problems.append(str(exc))
            api = None
        else:
            if api is None:
                report.add(f"file:{name}", INFO, "release metadata carries no digest; sha256 is checked against SHA256SUMS only")
            elif api != digest:
                problems.append(f"sha256 {digest} differs from release metadata {api}")
        if problems:
            report.add(f"file:{name}", FAIL, "; ".join(problems))
        else:
            if api is not None:
                report.add(f"file:{name}", PASS, f"size {size}, sha256 {digest} match release metadata")
            local[kind] = path
    return local


def parse_sums(text):
    """{name: sha256} from sha256sum text-mode output; ValueError when anything is off the format."""
    sums = {}
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise ValueError("SHA256SUMS is empty")
    for number, line in enumerate(lines, 1):
        match = SUMS_LINE.fullmatch(line)
        if not match:
            raise ValueError(f"line {number} is not '<sha256>  <name>'")
        digest, name = match.groups()
        if name in sums:
            raise ValueError(f"line {number} repeats {name}")
        sums[name] = digest
    return sums


def check_sums(report, local, names):
    path = local.get("sums")
    if path is None:
        report.add("sha256sums", SKIPPED, "SHA256SUMS was not available")
        return
    try:
        sums = parse_sums(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        report.add("sha256sums", FAIL, f"malformed: {exc}")
        return
    problems = []
    covered = {names["archive"], names["sbom"]}
    problems += [f"does not list {name}" for name in sorted(covered - sums.keys())]
    problems += [f"lists unexpected file {clean(name)!r}" for name in sorted(sums.keys() - covered)]
    for kind in ("archive", "sbom"):
        name = names[kind]
        actual = report.files.get(name, {}).get("sha256")
        if name in sums and actual is None:
            problems.append(f"{name} was not downloaded, so its listed digest cannot be compared")
        elif name in sums and sums[name] != actual:
            problems.append(f"{name}: listed {sums[name]}, downloaded {actual}")
    if problems:
        report.add("sha256sums", FAIL, "; ".join(problems))
    else:
        report.add("sha256sums", PASS, "lists exactly the archive and the SBOM; both digests match the downloads")


def check_sbom(report, local, version):
    path = local.get("sbom")
    if path is None:
        report.add("sbom", SKIPPED, "the SBOM was not available")
        return
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        report.add("sbom", FAIL, f"not JSON: {exc}")
        return
    problems = []
    if not isinstance(doc, dict):
        problems.append("top level is not an object")
    else:
        if doc.get("bomFormat") != "CycloneDX":
            problems.append(f"bomFormat is {clean(doc.get('bomFormat'))!r}, not CycloneDX")
        if not isinstance(doc.get("specVersion"), str):
            problems.append("specVersion is missing")
        components = doc.get("components")
        if not isinstance(components, list) or not components:
            problems.append("no components listed")
        meta = doc.get("metadata")
        subject = meta.get("component") if isinstance(meta, dict) else None
        if not isinstance(subject, dict):
            problems.append("metadata.component is missing")
        elif (subject.get("name"), subject.get("version")) != ("crawlx", version):
            problems.append(
                f"metadata.component is {clean(subject.get('name'))} {clean(subject.get('version'))}, not crawlx {version}"
            )
    if problems:
        report.add("sbom", FAIL, "; ".join(problems))
    else:
        report.add("sbom", PASS, f"CycloneDX {doc['specVersion']}, crawlx {version}, {len(doc['components'])} components")


def check_archive(report, local, version, commit):
    path = local.get("archive")
    if path is None:
        report.add("archive", SKIPPED, "the source archive was not available")
        return
    prefix = f"crawlx-{version}"
    cargo = f"{prefix}/Cargo.toml"
    problems, cargo_bytes, count = [], None, 0
    try:
        with tarfile.open(path, "r:gz") as tar:
            for member in tar:
                count += 1
                if count > MAX_ARCHIVE_MEMBERS:
                    problems.append(f"more than {MAX_ARCHIVE_MEMBERS} members")
                    break
                name = member.name
                parts = name.split("/")
                if name.startswith("/") or ".." in parts or (parts[0] != prefix):
                    problems.append(f"member outside {prefix}/: {clean(name)!r}")
                    if len(problems) > 5:
                        break
                    continue
                if name == cargo and member.isfile():
                    if member.size > MAX_CARGO_TOML:
                        problems.append("Cargo.toml is unreasonably large")
                    else:
                        cargo_bytes = tar.extractfile(member).read()
            comment = tar.pax_headers.get("comment")
    except (tarfile.TarError, OSError, EOFError) as exc:
        report.add("archive", FAIL, f"not a readable tar.gz: {clean(exc)}")
        return
    if count == 0:
        problems.append("archive is empty")
    if cargo_bytes is None:
        problems.append(f"{cargo} is missing")
    else:
        try:
            found = tomllib.loads(cargo_bytes.decode("utf-8"))["workspace"]["package"]["version"]
        except (UnicodeDecodeError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
            problems.append(f"Cargo.toml has no readable workspace version: {clean(exc)}")
        else:
            if found != version:
                problems.append(f"Cargo.toml workspace version is {clean(found)}, not {version}")
    if comment != commit:
        problems.append(f"archive records commit {clean(comment)!r}, tag points to {commit}")
    if problems:
        report.add("archive", FAIL, "; ".join(problems))
    else:
        report.add("archive", PASS, f"{count} members under {prefix}/, Cargo.toml version {version}, built from {commit}")


def attestation_problems(entries, repo, tag, commit, predicate, digest):
    if not isinstance(entries, list) or not entries:
        return ["gh returned no verified attestation"]
    base = f"https://github.com/{repo}".lower()
    exact = {
        "sourceRepositoryRef": f"refs/tags/{tag}",
        "sourceRepositoryDigest": commit,
        "issuer": OIDC_ISSUER,
    }
    folded = {
        "sourceRepositoryURI": base,
        "buildSignerURI": f"{base}/{WORKFLOW_PATH}@refs/tags/{tag}".lower(),
    }
    problems = []
    for index, entry in enumerate(entries):
        try:
            result = entry["verificationResult"]
            cert = result["signature"]["certificate"]
            statement = result["statement"]
            stamps = result["verifiedTimestamps"]
            subjects = statement["subject"]
        except (KeyError, TypeError):
            problems.append(f"entry {index} is malformed")
            continue
        for key, want in exact.items():
            if cert.get(key) != want:
                problems.append(f"entry {index}: {key} is {clean(cert.get(key))!r}, expected {want!r}")
        for key, want in folded.items():
            if not isinstance(cert.get(key), str) or cert[key].lower() != want:
                problems.append(f"entry {index}: {key} is {clean(cert.get(key))!r}, expected {want!r}")
        if statement.get("predicateType") != predicate:
            problems.append(f"entry {index}: predicate type is {clean(statement.get('predicateType'))!r}")
        if not isinstance(stamps, list) or not stamps:
            problems.append(f"entry {index}: no signed timestamp")
        if not isinstance(subjects, list) or not any(
            isinstance(s, dict) and isinstance(s.get("digest"), dict) and s["digest"].get("sha256") == digest
            for s in subjects
        ):
            problems.append(f"entry {index}: statement does not name sha256 {digest}")
    return problems


def check_attestation(report, gh, path, name, predicate, label, commit):
    check = f"attestation:{label}:{name}"
    digest = report.files[name]["sha256"]
    args = [
        "attestation", "verify", str(path), "--repo", report.repo,
        "--signer-workflow", f"{report.repo}/{WORKFLOW_PATH}",
        "--source-ref", f"refs/tags/{report.tag}", "--source-digest", commit,
        "--predicate-type", predicate, "--format", "json",
    ]
    status, out, err = gh(args, 180)
    if status != 0:
        first = clean(err.strip().splitlines()[0]) if err.strip() else "no message"
        if "HTTP 404" in err or "no attestations found" in err.lower():
            report.add(
                check, NO_ATTESTATION,
                f"no attestation for {name} ({label}) in {report.repo}: {first}. "
                "release.yml attests only while the repository is not private at tag time; "
                "nothing here verifies this file's origin beyond its checksums",
            )
        else:
            report.add(check, FAIL, f"gh attestation verify exited {status}: {first}")
        return
    try:
        entries = json.loads(out)
    except ValueError as exc:
        report.add(check, FAIL, f"gh output is not JSON: {clean(exc)}")
        return
    problems = attestation_problems(entries, report.repo, report.tag, commit, predicate, digest)
    if problems:
        report.add(check, FAIL, "; ".join(problems[:5]))
        return
    cert = entries[0]["verificationResult"]["signature"]["certificate"]
    report.attestations.append({
        "file": name,
        "predicateType": predicate,
        "entries": len(entries),
        "runInvocationURI": cert.get("runInvocationURI"),
        "runnerEnvironment": cert.get("runnerEnvironment"),
        "repositoryVisibilityAtSigning": cert.get("sourceRepositoryVisibilityAtSigning"),
    })
    report.add(
        check, PASS,
        f"{label} attestation for sha256 {digest}, signed by {WORKFLOW_PATH}@refs/tags/{report.tag} of {report.repo}, commit {commit}",
    )


def verify_release(tag, repo, directory, gh=run_gh):
    """Runs every check for one tag into `directory` (empty, private) and returns the Report."""
    report = Report(tag, repo)
    version = tag[1:]
    names = expected_names(version)
    try:
        visibility = gh_json(gh, ["repo", "view", repo, "--json", "visibility,isPrivate"], "repository lookup")
        report.add(
            "repository", INFO,
            f"{repo} is {clean(visibility.get('visibility'))} now; visibility at tag time is read from the attestation, if any",
        )
        report.commit = resolve_tag_commit(gh, repo, tag)
        report.add("tag", PASS, f"{tag} points to commit {report.commit}")
        release = gh_json(gh, ["release", "view", tag, "-R", repo, "--json", "tagName,isDraft,assets"], "release lookup")
        if not isinstance(release, dict):
            raise Stop("release lookup: response is not an object")
        found = check_release_metadata(report, release, names)
        local = download(report, gh, tag, repo, found, names, directory) if found else {}
        check_sums(report, local, names)
        check_sbom(report, local, version)
        check_archive(report, local, version, report.commit)
        for kind, predicate, label in (
            ("archive", PROVENANCE, "provenance"), ("sbom", PROVENANCE, "provenance"),
            ("sums", PROVENANCE, "provenance"), ("archive", CYCLONEDX, "sbom"),
        ):
            name = names[kind]
            if kind in local:
                check_attestation(report, gh, local[kind], name, predicate, label, report.commit)
            else:
                report.add(f"attestation:{label}:{name}", SKIPPED, "the file was not verified as downloaded")
    except Stop as stop:
        report.add("stopped", FAIL, str(stop))
    return report


def render(report):
    lines = [f"== {report.repo} {report.tag}" + (f" ({report.commit})" if report.commit else "")]
    marks = {PASS: "PASS", FAIL: "FAIL", NO_ATTESTATION: "NO ATTESTATION", SKIPPED: "SKIP", INFO: "INFO"}
    for check in report.checks:
        lines.append(f"{marks[check['status']]:<14} {check['check']}: {check['detail']}")
    lines.append(f"RESULT {report.tag}: {report.status()}")
    return "\n".join(lines)


def prepare_directory(path):
    path = Path(path)
    if path.exists() and (not path.is_dir() or any(path.iterdir())):
        raise SystemExit(f"error: {path} exists and is not an empty directory")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def write_receipt(receipt_dir, report, now):
    receipt_dir.mkdir(parents=True, exist_ok=True)
    target = receipt_dir / f"crawlx-{report.tag}.verification.json"
    with open(target, "x", encoding="utf-8") as handle:
        json.dump(report.receipt(now), handle, indent=2, sort_keys=True)
        handle.write("\n")
    return target


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Verify published CrawlX source releases (read-only; nothing is installed or run).",
    )
    parser.add_argument("tags", nargs="+", metavar="TAG", help="release tag such as v0.4.0")
    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"OWNER/REPO (default {DEFAULT_REPO})")
    parser.add_argument("--dir", help="keep downloads in DIR/<tag>; DIR must not exist or be empty (default: temporary, removed)")
    parser.add_argument("--receipt-dir", help="write one crawlx-<tag>.verification.json per tag here; existing files are never overwritten")
    args = parser.parse_args(argv)
    if not REPO.fullmatch(args.repo):
        parser.error(f"--repo {args.repo!r} is not OWNER/REPO")
    for tag in args.tags:
        if not TAG.fullmatch(tag):
            parser.error(f"{tag!r} is not a vX.Y.Z tag")
    if len(set(args.tags)) != len(args.tags):
        parser.error("a tag is listed twice")
    return args


def main(argv=None, gh=run_gh):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if gh is run_gh and shutil.which("gh") is None:
        print("error: the gh CLI is not on PATH", file=sys.stderr)
        return 2
    keep = prepare_directory(args.dir) if args.dir else None
    now = datetime.datetime.now(datetime.timezone.utc)
    results = []
    for tag in args.tags:
        with tempfile.TemporaryDirectory(prefix="crawlx-verify-") as scratch:
            directory = prepare_directory(keep / tag) if keep else Path(scratch)
            report = verify_release(tag, args.repo, directory, gh)
        print(render(report))
        if args.receipt_dir:
            print(f"receipt: {write_receipt(Path(args.receipt_dir), report, now)}")
        results.append(report.status())
    worst = "failed" if "failed" in results else "no-attestation" if "no-attestation" in results else "verified"
    return EXIT[worst]


if __name__ == "__main__":
    sys.exit(main())
