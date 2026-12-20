"""Offline regressions for ci/verify-release.py: a fake `gh` stands in for GitHub, nothing is fetched."""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("verify_release", HERE / "verify-release.py")
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)

REPO = "example-org/crawlx"
TAG = "v1.2.3"
VERSION = "1.2.3"
COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40
TAG_OBJECT = "c" * 40
ARCHIVE = f"crawlx-{VERSION}-source.tar.gz"
SBOM = f"crawlx-{VERSION}-source.cdx.json"
SUMS = "SHA256SUMS"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def make_archive(version=VERSION, commit=COMMIT, cargo_version=None, extra=(), root=None, cargo=True):
    root = root or f"crawlx-{version}"
    buffer = io.BytesIO()
    headers = {"comment": commit} if commit else {}
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers=headers) as tar:
        members = list(extra)
        if cargo:
            text = f'[workspace.package]\nversion = "{cargo_version or version}"\n'
            members.append((f"{root}/Cargo.toml", text.encode()))
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def make_sbom(version=VERSION, **changes):
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "file", "name": "crawlx", "version": version}},
        "components": [{"type": "library", "name": "serde", "version": "1.0.0"}],
    }
    doc.update(changes)
    return json.dumps(doc).encode()


def make_sums(files):
    return "".join(f"{sha(files[name])}  {name}\n" for name in (ARCHIVE, SBOM)).encode()


class FakeGh:
    """Answers the gh calls verify-release.py makes. Attributes are the scenario's knobs."""

    def __init__(self):
        self.files = {ARCHIVE: make_archive(), SBOM: make_sbom()}
        self.files[SUMS] = make_sums(self.files)
        self.listed = dict(self.files)  # what the release metadata describes
        self.draft = False
        self.tag_name = TAG
        self.annotated = False
        self.tag_error = None
        self.repo_error = None
        self.asset_overrides = {}  # name -> dict merged into the API asset
        self.extra_assets = []
        self.drop_assets = set()
        self.attest = {}  # (name, predicate) -> "none" | "error" | "garbage" | "empty"
        self.cert = {}  # certificate overrides
        self.statement = {}  # statement overrides
        self.subject_digest = None
        self.calls = []

    def assets(self):
        out = []
        for name, data in self.listed.items():
            if name in self.drop_assets:
                continue
            asset = {"name": name, "size": len(data), "digest": f"sha256:{sha(data)}", "state": "uploaded"}
            asset.update(self.asset_overrides.get(name, {}))
            out.append(asset)
        return out + self.extra_assets

    def entry(self, path, predicate):
        digest = self.subject_digest or sha(Path(path).read_bytes())
        cert = {
            "sourceRepositoryURI": f"https://github.com/{REPO}",
            "sourceRepositoryRef": f"refs/tags/{TAG}",
            "sourceRepositoryDigest": COMMIT,
            "issuer": TOOL.OIDC_ISSUER,
            "buildSignerURI": f"https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/{TAG}",
            "runInvocationURI": f"https://github.com/{REPO}/actions/runs/1/attempts/1",
            "runnerEnvironment": "self-hosted",
            "sourceRepositoryVisibilityAtSigning": "public",
        }
        cert.update(self.cert)
        statement = {"predicateType": predicate, "subject": [{"name": "x", "digest": {"sha256": digest}}]}
        statement.update(self.statement)
        return {
            "attestation": {},
            "verificationResult": {
                "signature": {"certificate": cert},
                "verifiedTimestamps": [{"type": "Tlog"}],
                "statement": statement,
            },
        }

    def __call__(self, args, timeout=120):
        self.calls.append(list(args))
        head = args[0]
        if head == "repo":
            if self.repo_error:
                return 1, "", self.repo_error
            return 0, json.dumps({"visibility": "PUBLIC", "isPrivate": False}), ""
        if head == "api" and "/git/ref/tags/" in args[1]:
            if self.tag_error:
                return 1, "", self.tag_error
            if self.annotated:
                return 0, json.dumps({"object": {"type": "tag", "sha": TAG_OBJECT}}), ""
            return 0, json.dumps({"object": {"type": "commit", "sha": COMMIT}}), ""
        if head == "api" and "/git/tags/" in args[1]:
            return 0, json.dumps({"object": {"type": "commit", "sha": COMMIT}}), ""
        if head == "release" and args[1] == "view":
            return 0, json.dumps({"tagName": self.tag_name, "isDraft": self.draft, "assets": self.assets()}), ""
        if head == "release" and args[1] == "download":
            directory = Path(args[args.index("-D") + 1])
            patterns = [args[i + 1] for i, a in enumerate(args) if a == "--pattern"]
            for name in patterns:
                if name in self.files:
                    (directory / name).write_bytes(self.files[name])
            return 0, "", ""
        if head == "attestation":
            path = args[2]
            name = Path(path).name
            predicate = args[args.index("--predicate-type") + 1]
            mode = self.attest.get((name, predicate))
            if mode == "none":
                return 1, "", f"Error: HTTP 404: Not Found (https://api.github.com/repos/{REPO}/attestations/sha256:00)"
            if mode == "error":
                return 1, "", "Error: verifying with issuer \"sigstore.dev\""
            if mode == "garbage":
                return 0, "not json", ""
            if mode == "empty":
                return 0, "[]", ""
            return 0, json.dumps([self.entry(path, predicate)]), ""
        raise AssertionError(f"unexpected gh call {args}")


def run(fake):
    with tempfile.TemporaryDirectory() as tmp:
        return TOOL.verify_release(TAG, REPO, Path(tmp), fake)


def statuses(report):
    return {c["check"]: c["status"] for c in report.checks}


class VerifiedReleaseTests(unittest.TestCase):
    def test_complete_release_verifies_every_file_and_binds_attestations(self):
        fake = FakeGh()
        report = run(fake)
        self.assertEqual(report.status(), "verified", report.checks)
        states = statuses(report)
        for name in (ARCHIVE, SBOM, SUMS):
            self.assertEqual(states[f"attestation:provenance:{name}"], "pass")
        self.assertEqual(states[f"attestation:sbom:{ARCHIVE}"], "pass")
        self.assertEqual(report.commit, COMMIT)
        self.assertEqual(report.files[ARCHIVE]["sha256"], sha(fake.files[ARCHIVE]))
        # gh itself is asked to enforce repository, workflow, tag and commit.
        verify = [c for c in fake.calls if c[0] == "attestation"][0]
        self.assertEqual(verify[verify.index("--repo") + 1], REPO)
        self.assertEqual(verify[verify.index("--source-ref") + 1], f"refs/tags/{TAG}")
        self.assertEqual(verify[verify.index("--source-digest") + 1], COMMIT)
        self.assertEqual(verify[verify.index("--signer-workflow") + 1], f"{REPO}/.github/workflows/release.yml")
        self.assertEqual({a["repositoryVisibilityAtSigning"] for a in report.attestations}, {"public"})

    def test_annotated_tag_resolves_to_its_commit(self):
        fake = FakeGh()
        fake.annotated = True
        report = run(fake)
        self.assertEqual(report.commit, COMMIT)
        self.assertEqual(report.status(), "verified")

    def test_receipt_records_result_and_digests(self):
        report = run(FakeGh())
        receipt = report.receipt(TOOL.datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=TOOL.datetime.timezone.utc))
        self.assertEqual(receipt["schema"], TOOL.SCHEMA)
        self.assertEqual((receipt["tag"], receipt["commit"], receipt["result"]), (TAG, COMMIT, "verified"))
        self.assertEqual(receipt["verifiedAt"], "2026-01-02T03:04:05Z")
        self.assertEqual(set(receipt["files"]), {ARCHIVE, SBOM, SUMS})


class ReleaseMetadataTests(unittest.TestCase):
    def assert_fails(self, fake, check, fragment):
        report = run(fake)
        self.assertEqual(report.status(), "failed")
        failing = [c for c in report.checks if c["status"] == "fail" and c["check"] == check]
        self.assertTrue(failing, report.checks)
        self.assertIn(fragment, " ".join(c["detail"] for c in failing))
        return report

    def test_missing_sbom_asset_fails_and_is_not_attested(self):
        fake = FakeGh()
        fake.drop_assets = {SBOM}
        report = self.assert_fails(fake, "release", f"missing asset {SBOM}")
        self.assertEqual(statuses(report)[f"attestation:provenance:{SBOM}"], "skipped")

    def test_unexpected_extra_asset_fails(self):
        fake = FakeGh()
        fake.extra_assets = [{"name": "crawlx-linux-x86_64", "size": 5, "digest": f"sha256:{'0' * 64}", "state": "uploaded"}]
        self.assert_fails(fake, "release", "unexpected asset 'crawlx-linux-x86_64'")

    def test_duplicate_asset_name_fails(self):
        fake = FakeGh()
        fake.extra_assets = [dict(fake.assets()[0])]
        self.assert_fails(fake, "release", "duplicate asset")

    def test_draft_release_is_not_verified(self):
        fake = FakeGh()
        fake.draft = True
        report = self.assert_fails(fake, "release", "draft")
        self.assertFalse(any(c[0] == "release" and c[1] == "download" for c in fake.calls))
        self.assertEqual(report.files, {})

    def test_release_for_another_tag_fails(self):
        fake = FakeGh()
        fake.tag_name = "v9.9.9"
        self.assert_fails(fake, "release", "not v1.2.3")

    def test_zero_size_or_unfinished_asset_fails(self):
        for override, fragment in (({"size": 0}, "unusable size"), ({"state": "starter"}, "state starter")):
            with self.subTest(override=override):
                fake = FakeGh()
                fake.asset_overrides = {ARCHIVE: override}
                self.assert_fails(fake, "release", fragment)

    def test_unknown_tag_stops_before_any_download(self):
        fake = FakeGh()
        fake.tag_error = "Error: HTTP 404: Not Found"
        report = run(fake)
        self.assertEqual(report.status(), "failed")
        self.assertIn("tag lookup", report.checks[-1]["detail"])
        self.assertFalse(any(c[0] == "release" for c in fake.calls))

    def test_unreadable_repository_stops(self):
        fake = FakeGh()
        fake.repo_error = "error connecting to api.github.com"
        report = run(fake)
        self.assertEqual(report.status(), "failed")
        self.assertEqual(len(fake.calls), 1)


class DownloadIntegrityTests(unittest.TestCase):
    def test_download_that_differs_from_listed_digest_fails(self):
        fake = FakeGh()
        fake.files[ARCHIVE] = fake.files[ARCHIVE] + b"x"
        report = run(fake)
        self.assertEqual(report.status(), "failed")
        detail = {c["check"]: c["detail"] for c in report.checks}[f"file:{ARCHIVE}"]
        self.assertIn("differs from release metadata", detail)
        self.assertEqual(statuses(report)[f"attestation:provenance:{ARCHIVE}"], "skipped")

    def test_malformed_or_absent_api_digest(self):
        fake = FakeGh()
        fake.asset_overrides = {SBOM: {"digest": "md5:abc"}}
        report = run(fake)
        self.assertEqual(statuses(report)[f"file:{SBOM}"], "fail")
        fake = FakeGh()
        fake.asset_overrides = {SBOM: {"digest": None}}
        report = run(fake)
        # No API digest is noted, never failed: SHA256SUMS and the attestations still bind the file.
        self.assertEqual(statuses(report)[f"file:{SBOM}"], "info")
        self.assertEqual(report.status(), "verified")

    def test_file_missing_after_download_fails(self):
        fake = FakeGh()
        del fake.files[SBOM]
        report = run(fake)
        self.assertEqual(statuses(report)[f"file:{SBOM}"], "fail")
        self.assertEqual(report.status(), "failed")


class ChecksumFileTests(unittest.TestCase):
    def sums_fail(self, text):
        fake = FakeGh()
        fake.files[SUMS] = text
        fake.listed[SUMS] = text
        report = run(fake)
        self.assertEqual(statuses(report)["sha256sums"], "fail", report.checks)
        return {c["check"]: c["detail"] for c in report.checks}["sha256sums"]

    def good_lines(self):
        files = FakeGh().files
        return [f"{sha(files[n])}  {n}" for n in (ARCHIVE, SBOM)]

    def test_malformed_lines(self):
        archive_line, sbom_line = self.good_lines()
        cases = {
            b"nonsense\n": "not '<sha256>  <name>'",
            (archive_line + "\n" + sbom_line.replace("  ", " ") + "\n").encode(): "line 2",
            (archive_line + "\n" + sbom_line.upper() + "\n").encode(): "line 2",
            (archive_line + "\n" + archive_line + "\n" + sbom_line + "\n").encode(): "repeats",
            (archive_line + "\n" + sbom_line.replace(SBOM, "../" + SBOM) + "\n").encode(): "line 2",
            b"\xff\xfe": "",
        }
        for text, fragment in cases.items():
            with self.subTest(text=text[:40]):
                self.assertIn(fragment, self.sums_fail(text))

    def test_missing_or_extra_entry(self):
        archive_line, sbom_line = self.good_lines()
        self.assertIn(f"does not list {SBOM}", self.sums_fail((archive_line + "\n").encode()))
        extra = f"{'0' * 64}  other.bin"
        self.assertIn("unexpected file 'other.bin'", self.sums_fail("\n".join([archive_line, sbom_line, extra]).encode() + b"\n"))

    def test_listed_digest_that_differs_from_download(self):
        archive_line, sbom_line = self.good_lines()
        bad = archive_line.replace(archive_line[:64], "0" * 64)
        detail = self.sums_fail((bad + "\n" + sbom_line + "\n").encode())
        self.assertIn(f"{ARCHIVE}: listed {'0' * 64}", detail)

    def test_empty_checksum_file_is_refused(self):
        with self.assertRaises(ValueError):
            TOOL.parse_sums("")
        fake = FakeGh()
        fake.files[SUMS] = fake.listed[SUMS] = b""
        report = run(fake)
        self.assertEqual(statuses(report)["release"], "fail")
        self.assertEqual(report.status(), "failed")

    def test_parse_sums_accepts_missing_final_newline(self):
        self.assertEqual(TOOL.parse_sums(f"{'1' * 64}  a.txt"), {"a.txt": "1" * 64})


class SbomTests(unittest.TestCase):
    def sbom_status(self, data):
        fake = FakeGh()
        fake.files[SBOM] = data
        fake.listed[SBOM] = data
        fake.files[SUMS] = make_sums(fake.files)
        fake.listed[SUMS] = fake.files[SUMS]
        report = run(fake)
        return statuses(report)["sbom"], {c["check"]: c["detail"] for c in report.checks}["sbom"]

    def test_rejected_documents(self):
        cases = {
            b"not json": "not JSON",
            b"[]": "not an object",
            make_sbom(bomFormat="SPDX"): "not CycloneDX",
            make_sbom(components=[]): "no components",
            make_sbom(components="x"): "no components",
            make_sbom(version="0.0.1"): "not crawlx 1.2.3",
            make_sbom(metadata={}): "metadata.component is missing",
            make_sbom(specVersion=None): "specVersion",
        }
        for data, fragment in cases.items():
            with self.subTest(data=data[:50]):
                status, detail = self.sbom_status(data)
                self.assertEqual(status, "fail")
                self.assertIn(fragment, detail)

    def test_valid_document(self):
        self.assertEqual(self.sbom_status(make_sbom())[0], "pass")


class ArchiveTests(unittest.TestCase):
    def archive_result(self, data):
        fake = FakeGh()
        fake.files[ARCHIVE] = data
        fake.listed[ARCHIVE] = data
        fake.files[SUMS] = make_sums(fake.files)
        fake.listed[SUMS] = fake.files[SUMS]
        report = run(fake)
        return statuses(report)["archive"], {c["check"]: c["detail"] for c in report.checks}["archive"]

    def test_rejected_archives(self):
        cases = {
            b"plain bytes": "not a readable tar.gz",
            make_archive(commit=OTHER_COMMIT): f"tag points to {COMMIT}",
            make_archive(commit=None): "archive records commit 'None'",
            make_archive(cargo_version="9.9.9"): "workspace version is 9.9.9",
            make_archive(cargo=False, extra=[("crawlx-1.2.3/README", b"x")]): "Cargo.toml is missing",
            make_archive(root="crawlx-9.9.9"): "member outside crawlx-1.2.3/",
            make_archive(extra=[("crawlx-1.2.3/../escape", b"x")]): "member outside",
            make_archive(extra=[("/etc/passwd", b"x")]): "member outside",
            make_archive(extra=[("other/file", b"x")]): "member outside",
        }
        for data, fragment in cases.items():
            with self.subTest(fragment=fragment, size=len(data)):
                status, detail = self.archive_result(data)
                self.assertEqual(status, "fail")
                self.assertIn(fragment, detail)

    def test_unreadable_cargo_toml(self):
        data = make_archive(cargo=False, extra=[("crawlx-1.2.3/Cargo.toml", b"[workspace")])
        status, detail = self.archive_result(data)
        self.assertEqual(status, "fail")
        self.assertIn("no readable workspace version", detail)

    def test_valid_archive_is_listed_not_extracted(self):
        status, detail = self.archive_result(make_archive(extra=[("crawlx-1.2.3/src/lib.rs", b"fn main() {}")]))
        self.assertEqual(status, "pass", detail)


class AttestationTests(unittest.TestCase):
    def only_attestation_state(self, fake, name=ARCHIVE, label="provenance"):
        report = run(fake)
        return report, statuses(report)[f"attestation:{label}:{name}"]

    def test_no_attestation_is_explicit_and_not_verified(self):
        fake = FakeGh()
        for name in (ARCHIVE, SBOM, SUMS):
            fake.attest[(name, TOOL.PROVENANCE)] = "none"
        fake.attest[(ARCHIVE, TOOL.CYCLONEDX)] = "none"
        report = run(fake)
        self.assertEqual(report.status(), "no-attestation")
        text = TOOL.render(report)
        self.assertIn("NO ATTESTATION", text)
        self.assertIn("not private at tag time", text)
        self.assertNotIn("PASS           attestation", text)
        self.assertEqual(report.attestations, [])

    def test_missing_attestation_does_not_hide_a_failed_checksum(self):
        fake = FakeGh()
        fake.attest[(ARCHIVE, TOOL.PROVENANCE)] = "none"
        fake.files[ARCHIVE] += b"x"
        self.assertEqual(run(fake).status(), "failed")

    def test_only_sbom_attestation_missing(self):
        fake = FakeGh()
        fake.attest[(ARCHIVE, TOOL.CYCLONEDX)] = "none"
        report = run(fake)
        self.assertEqual(report.status(), "no-attestation")
        self.assertEqual(statuses(report)[f"attestation:provenance:{ARCHIVE}"], "pass")

    def test_gh_failures_that_are_not_404_fail(self):
        fake = FakeGh()
        fake.attest[(ARCHIVE, TOOL.PROVENANCE)] = "error"
        report, state = self.only_attestation_state(fake)
        self.assertEqual((state, report.status()), ("fail", "failed"))

    def test_unusable_gh_output_fails(self):
        for mode in ("garbage", "empty"):
            with self.subTest(mode=mode):
                fake = FakeGh()
                fake.attest[(ARCHIVE, TOOL.PROVENANCE)] = mode
                self.assertEqual(self.only_attestation_state(fake)[1], "fail")

    def test_certificate_must_match_repository_tag_and_commit(self):
        cases = {
            "sourceRepositoryURI": "https://github.com/someone-else/crawlx",
            "sourceRepositoryRef": "refs/tags/v9.9.9",
            "sourceRepositoryDigest": OTHER_COMMIT,
            "issuer": "https://accounts.example.invalid",
            "buildSignerURI": f"https://github.com/{REPO}/.github/workflows/other.yml@refs/tags/{TAG}",
        }
        for key, value in cases.items():
            with self.subTest(key=key):
                fake = FakeGh()
                fake.cert = {key: value}
                report, state = self.only_attestation_state(fake)
                self.assertEqual(state, "fail")
                self.assertIn(key, {c["check"]: c["detail"] for c in report.checks}[f"attestation:provenance:{ARCHIVE}"])

    def test_branch_bound_attestation_is_not_tag_bound(self):
        fake = FakeGh()
        fake.cert = {
            "sourceRepositoryRef": "refs/heads/main",
            "buildSignerURI": f"https://github.com/{REPO}/.github/workflows/release.yml@refs/heads/main",
        }
        self.assertEqual(self.only_attestation_state(fake)[1], "fail")

    def test_repository_case_is_not_significant(self):
        fake = FakeGh()
        fake.cert = {"sourceRepositoryURI": f"https://github.com/{REPO.upper()}"}
        self.assertEqual(self.only_attestation_state(fake)[1], "pass")

    def test_statement_must_name_the_downloaded_digest_and_predicate(self):
        fake = FakeGh()
        fake.subject_digest = "0" * 64
        self.assertEqual(self.only_attestation_state(fake)[1], "fail")
        fake = FakeGh()
        fake.statement = {"predicateType": "https://example.invalid/other"}
        self.assertEqual(self.only_attestation_state(fake)[1], "fail")
        fake = FakeGh()
        fake.statement = {"subject": "not a list"}
        self.assertEqual(self.only_attestation_state(fake)[1], "fail")

    def test_one_bad_entry_among_good_ones_fails(self):
        fake = FakeGh()
        path = self.write(fake, ARCHIVE)
        good = fake.entry(path, TOOL.PROVENANCE)
        bad = copy.deepcopy(good)
        bad["verificationResult"]["signature"]["certificate"]["sourceRepositoryRef"] = "refs/tags/v0.0.1"
        problems = TOOL.attestation_problems([good, bad], REPO, TAG, COMMIT, TOOL.PROVENANCE, sha(fake.files[ARCHIVE]))
        self.assertTrue(any("entry 1" in p for p in problems) and not any("entry 0" in p for p in problems), problems)

    def write(self, fake, name):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [p.unlink() for p in directory.iterdir()] or directory.rmdir())
        path = directory / name
        path.write_bytes(fake.files[name])
        return path


class CommandLineTests(unittest.TestCase):
    def main(self, *argv, gh=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = TOOL.main(list(argv), gh=gh or FakeGh())
        return code, out.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.main(TAG, "--repo", REPO)[0], 0)
        fake = FakeGh()
        fake.draft = True
        self.assertEqual(self.main(TAG, "--repo", REPO, gh=fake)[0], 1)
        fake = FakeGh()
        for name in (ARCHIVE, SBOM, SUMS):
            fake.attest[(name, TOOL.PROVENANCE)] = "none"
        fake.attest[(ARCHIVE, TOOL.CYCLONEDX)] = "none"
        code, text = self.main(TAG, "--repo", REPO, gh=fake)
        self.assertEqual(code, 3)
        self.assertIn(f"RESULT {TAG}: no-attestation", text)

    def test_argument_validation(self):
        for argv in (["1.2.3"], ["v1.2"], ["v1.2.3-rc1"], [TAG, "--repo", "no-slash"], [TAG, "--repo", "a/b/c"], [TAG, TAG]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    TOOL.parse_args(argv)
                self.assertEqual(raised.exception.code, 2)

    def test_receipt_is_written_once_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.main(TAG, "--repo", REPO, "--receipt-dir", tmp)[0], 0)
            receipt = json.loads((Path(tmp) / f"crawlx-{TAG}.verification.json").read_text())
            self.assertEqual(receipt["result"], "verified")
            with self.assertRaises(FileExistsError):
                self.main(TAG, "--repo", REPO, "--receipt-dir", tmp)

    def test_kept_download_directory_must_be_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "leftover").write_text("x")
            with self.assertRaises(SystemExit):
                self.main(TAG, "--repo", REPO, "--dir", tmp)
            fresh = Path(tmp) / "fresh"
            self.assertEqual(self.main(TAG, "--repo", REPO, "--dir", str(fresh))[0], 0)
            self.assertTrue((fresh / TAG / ARCHIVE).is_file())

    def test_worst_result_across_tags_wins(self):
        calls = []

        class Mixed(FakeGh):
            def __call__(self, args, timeout=120):
                calls.append(args)
                if args[:2] == ["release", "view"] and args[2] == "v1.2.4":
                    return 1, "", "release not found"
                return super().__call__(args, timeout)

        code, text = self.main(TAG, "v1.2.4", "--repo", REPO, gh=Mixed())
        self.assertEqual(code, 1)
        self.assertIn(f"RESULT {TAG}:", text)
        self.assertIn("RESULT v1.2.4: failed", text)

    def test_remote_text_never_reaches_the_terminal_raw(self):
        fake = FakeGh()
        fake.extra_assets = [{"name": "evil\x1b[31m\nname", "size": 1, "digest": None, "state": "uploaded"}]
        _, text = self.main(TAG, "--repo", REPO, gh=fake)
        self.assertNotIn("\x1b", text)
        self.assertEqual(TOOL.clean("a\x1bb\nc"), "a?b?c")
        self.assertLessEqual(len(TOOL.clean("x" * 1000)), 200)


if __name__ == "__main__":
    unittest.main()
