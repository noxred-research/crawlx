#!/usr/bin/env python3
"""Write the release-gate evidence files that need a real input, or refuse and write nothing.

  release-base      bench/baselines/release-base.json from the Chromium pin committed at the previous tag
  restore-drill     bench/out/restore-drill.json from a drill record whose every required check passed
  findings          bench/out/findings.json from a complete security-tracker export
  run-to-run        bench/out/run-to-run.json from two matching scorecard sets (previous / candidate)
  coverage-paired   bench/out/coverage-paired.json from the same kind of sets, paired per seed

Exit status: 0 the file was written, 1 the input was refused (nothing is written, an existing
output file is left as it was), 2 usage error. A refusal is not a failing measurement: the
release-gate item simply stays `unmeasured`. The tool never invents a value, never relaxes a
gate threshold and never reads the clock except for the default of --today.
See docs/ops/release-gates.md, "Producing the evidence inputs".
"""

import argparse
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import tomllib


MAX_INPUT_BYTES = 16 * 1024 * 1024
RELEASE_TAG = re.compile(r'v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?')
SHA256 = re.compile(r'[0-9a-f]{64}')
DATE = re.compile(r'\d{4}-\d{2}-\d{2}')

# crawlx_bench::stats::{DEFAULT_RESAMPLES, DEFAULT_LEVEL}; fixed so a report is comparable across releases.
RESAMPLES = 10_000
LEVEL = 0.95
# crawlx_bench::scorecard::SCHEMA_VERSION
SCORECARD_SCHEMA = 1
PROFILES = ('read_only', 'test_environment', 'authorized_security_test')

# Required checks of a restore drill: the point-in-time restore of docs/ops/runbooks.md, "Backup and restore".
DRILL_CHECKS = (
    'base_backup_wal_restored',      # step 2: base backup plus WAL replay into a new cluster
    'migrate_no_pending',            # step 3: `crawlx migrate` reports nothing pending
    'artifacts_reconciled',          # step 4: `crawlx admin verify-artifacts`
    'unknown_actions_reconciled',    # step 5: RB-02 over sessions whose last action was `intended`
    'deletions_replayed',            # step 6: operations log replayed, `crawlx admin sweep-retention`
)
DRILL_SCALE = 'production_shaped'
DRILL_CHECK_KEYS = {'id', 'outcome', 'completed_on', 'artifact', 'sha256'}

FINDINGS_SCHEMA = 'crawlx.findings-export/1'
SEVERITIES = ('S1', 'S2', 'S3', 'S4')
OPEN_STATUSES = ('open', 'triaged', 'in_progress')
CLOSED_STATUSES = ('resolved', 'closed', 'false_positive', 'duplicate')
DEFAULT_EXPORT_MAX_AGE_DAYS = 7


class Refused(Exception):
    """The input does not establish the evidence; nothing is written."""


# ---------------------------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------------------------

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_bytes(path, what):
    """Bounded read of a regular file; a symbolic link is refused, never followed."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise Refused(f'{what} {path} is not a regular file')
    with path.open('rb') as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise Refused(f'{what} {path} exceeds {MAX_INPUT_BYTES} bytes')
    return data


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON member')
        result[key] = value
    return result


def read_json(path, what):
    data = read_bytes(path, what)
    try:
        return json.loads(data, object_pairs_hook=unique_object), sha256_bytes(data)
    except (ValueError, RecursionError) as error:
        raise Refused(f'{what} {path} is not valid JSON: {error}') from None


def parse_date(text, what):
    if not isinstance(text, str) or not DATE.fullmatch(text):
        raise Refused(f'{what} must be YYYY-MM-DD, got {text!r}')
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        raise Refused(f'{what} is not a calendar date: {text!r}') from None


def today(args):
    if args.today:
        return parse_date(args.today, '--today')
    return datetime.datetime.now(datetime.timezone.utc).date()


def write_json(path, value):
    """Atomic replace: a failed run never leaves a half-written evidence file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix='.release-input-')
    try:
        with os.fdopen(handle, 'w') as stream:
            stream.write(json.dumps(value, indent=2) + '\n')
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def is_object(value):
    return isinstance(value, dict)


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value):
    return is_int(value) or (isinstance(value, float) and math.isfinite(value))


def release_label(text):
    if not RELEASE_TAG.fullmatch(text):
        raise argparse.ArgumentTypeError(f'{text!r} is not a release tag like v1.2.3')
    return text


# ---------------------------------------------------------------------------------------------
# release-base
# ---------------------------------------------------------------------------------------------

def git(repo, *args):
    done = subprocess.run(['git', '-C', str(repo), *args], capture_output=True, text=True, check=False)
    return done.returncode, done.stdout.strip()


def commit_of(repo, ref, what):
    code, out = git(repo, 'rev-parse', '--verify', '--quiet', f'{ref}^{{commit}}')
    if code != 0 or not re.fullmatch(r'[0-9a-f]{40,64}', out):
        raise Refused(f'{what} {ref} does not resolve to a commit')
    return out


def is_ancestor(repo, ancestor, descendant):
    code, _ = git(repo, 'merge-base', '--is-ancestor', ancestor, descendant)
    if code not in (0, 1):
        raise Refused('git merge-base failed')
    return code == 0


def previous_pin(pin_text, tag):
    try:
        chromium = tomllib.loads(pin_text)['chromium']
        version, digest = chromium['version'], chromium['sha256']
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as error:
        raise Refused(f'chromium-pin.toml at {tag} has no [chromium] version and sha256: {error!r}') from None
    if not isinstance(version, str) or not version or version != version.strip():
        raise Refused(f'chromium-pin.toml at {tag}: version is empty or padded')
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise Refused(f'chromium-pin.toml at {tag}: sha256 is not 64 lowercase hex digits')
    return {'version': version, 'sha256': digest}


def release_base(repo, tag, head='HEAD'):
    commit = commit_of(repo, f'refs/tags/{tag}', 'tag')
    head_commit = commit_of(repo, head, 'candidate')
    if commit == head_commit:
        raise Refused(f'{tag} is the candidate commit itself: the current pin cannot be its own baseline')
    if not is_ancestor(repo, commit, head_commit):
        raise Refused(f'{tag} is not an ancestor of the candidate: it is not a previous release of this line')
    code, listing = git(repo, 'tag', '--list', 'v*', '--merged', head_commit)
    for other in listing.splitlines():
        if other == tag or not RELEASE_TAG.fullmatch(other):
            continue
        other_commit = commit_of(repo, f'refs/tags/{other}', 'tag')
        if other_commit not in (commit, head_commit) and is_ancestor(repo, commit, other_commit):
            raise Refused(f'{other} is a newer release between {tag} and the candidate; {tag} is not the previous release')
    code, text = git(repo, 'show', f'{commit}:chromium-pin.toml')
    if code != 0:
        raise Refused(f'{tag} has no chromium-pin.toml')
    return {'release': tag, 'commit': commit, 'chromium_pin': previous_pin(text, tag)}


# ---------------------------------------------------------------------------------------------
# restore-drill
# ---------------------------------------------------------------------------------------------

def artifact_digest(base, name, check):
    relative = Path(name) if isinstance(name, str) and name else None
    if relative is None or relative.is_absolute() or '..' in relative.parts:
        raise Refused(f'check {check}: artifact must be a relative path inside the drill directory')
    path = base / relative
    if path.is_symlink():
        raise Refused(f'check {check}: artifact {name} is a symbolic link')
    if base.resolve() not in path.resolve().parents:
        raise Refused(f'check {check}: artifact {name} leaves the drill directory')
    return sha256_bytes(read_bytes(path, f'check {check} artifact'))


def restore_drill(record_path, now):
    record, record_digest = read_json(record_path, 'drill record')
    if not is_object(record) or set(record) != {'version', 'kind', 'scale', 'checks'}:
        raise Refused('drill record must be an object with exactly version, kind, scale and checks')
    if record['version'] != 1 or record['kind'] != 'restore_drill':
        raise Refused('drill record is not version 1 of kind restore_drill')
    if record['scale'] != DRILL_SCALE:
        raise Refused(f'drill scale must be {DRILL_SCALE!r}, got {record["scale"]!r}')
    checks = record['checks']
    if not isinstance(checks, list) or not all(is_object(row) for row in checks):
        raise Refused('checks must be a list of objects')
    seen, rows, dates = set(), [], []
    base = Path(record_path).parent
    for row in checks:
        if set(row) != DRILL_CHECK_KEYS:
            raise Refused(f'every check needs exactly {sorted(DRILL_CHECK_KEYS)}')
        name = row['id']
        if name not in DRILL_CHECKS:
            raise Refused(f'unknown check id {name!r}')
        if name in seen:
            raise Refused(f'check {name} is listed twice')
        seen.add(name)
        if row['outcome'] != 'pass':
            raise Refused(f'check {name} outcome is {row["outcome"]!r}, not pass: the drill is not completed')
        done = parse_date(row['completed_on'], f'check {name} completed_on')
        if done > now:
            raise Refused(f'check {name} is dated {done}, after {now}')
        if not isinstance(row['sha256'], str) or not SHA256.fullmatch(row['sha256']):
            raise Refused(f'check {name}: sha256 is not 64 lowercase hex digits')
        if artifact_digest(base, row['artifact'], name) != row['sha256']:
            raise Refused(f'check {name}: artifact digest differs from the recorded sha256')
        dates.append(done)
        rows.append({'id': name, 'completed_on': done.isoformat(), 'sha256': row['sha256']})
    missing = [name for name in DRILL_CHECKS if name not in seen]
    if missing:
        raise Refused(f'drill is not completed: no passed record of {", ".join(missing)}')
    rows.sort(key=lambda row: DRILL_CHECKS.index(row['id']))
    return {'completed_on': max(dates).isoformat(), 'scale': DRILL_SCALE, 'checks': rows,
            'record_sha256': record_digest}


# ---------------------------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------------------------

def import_findings(export_path, now, max_age_days):
    export, export_digest = read_json(export_path, 'tracker export')
    if not is_object(export) or export.get('schema') != FINDINGS_SCHEMA:
        raise Refused(f'tracker export must be an object with schema {FINDINGS_SCHEMA!r}')
    tracker = export.get('tracker')
    if not isinstance(tracker, str) or not tracker.strip():
        raise Refused('tracker export names no tracker')
    exported = parse_date(export.get('exported_on'), 'exported_on')
    if exported > now:
        raise Refused(f'export is dated {exported}, after {now}')
    if (now - exported).days > max_age_days:
        raise Refused(f'export is {(now - exported).days} days old (limit {max_age_days}): export again')
    if export.get('complete') is not True:
        raise Refused('export does not declare complete = true: a partial or paged export hides findings')
    findings = export.get('findings')
    if not isinstance(findings, list) or not is_int(export.get('total')) or export['total'] != len(findings):
        raise Refused('export total does not equal the number of findings it carries')
    seen, open_count = set(), dict.fromkeys(SEVERITIES, 0)
    for row in findings:
        if not is_object(row):
            raise Refused('every finding must be an object')
        ident, severity, status = row.get('id'), row.get('severity'), row.get('status')
        if not isinstance(ident, str) or not ident:
            raise Refused('a finding has no id')
        if ident in seen:
            raise Refused(f'finding {ident} is listed twice')
        seen.add(ident)
        if severity not in SEVERITIES:
            raise Refused(f'finding {ident}: severity {severity!r} is not one of {", ".join(SEVERITIES)}')
        if status in OPEN_STATUSES:
            open_count[severity] += 1
        elif status not in CLOSED_STATUSES:
            raise Refused(f'finding {ident}: status {status!r} is not classified as open or closed; '
                          'a status such as accepted risk needs a human decision first')
    return {'open_s1': open_count['S1'], 'open_s2': open_count['S2'], 'tracker': tracker,
            'exported_on': exported.isoformat(), 'findings': len(findings), 'export_sha256': export_digest}


# ---------------------------------------------------------------------------------------------
# scorecard sets
# ---------------------------------------------------------------------------------------------

def scorecard_set(directory, variant, profile):
    """Strictly parse the top-level *.json scorecards of one set, keeping those of the variant."""
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise Refused(f'scorecard set {directory} is not a directory')
    cards, files = {}, []
    for path in sorted(directory.glob('*.json')):
        value, digest = read_json(path, 'scorecard')
        if not is_object(value) or not is_int(value.get('schema_version')) or value['schema_version'] != SCORECARD_SCHEMA:
            raise Refused(f'{path.name}: not a version {SCORECARD_SCHEMA} scorecard')
        fixture, seed, name, card_profile = (value.get(key) for key in ('fixture', 'seed', 'variant', 'profile'))
        if not isinstance(fixture, str) or not fixture.strip() or not is_int(seed) or not 0 <= seed < 2**64 \
                or not isinstance(name, str) or not name.strip() or card_profile not in PROFILES:
            raise Refused(f'{path.name}: fixture, seed, variant or profile is invalid')
        coverage = value.get('coverage')
        exercised = coverage.get('exercised') if is_object(coverage) else None
        trusted = coverage.get('trusted') if is_object(coverage) else None
        if not isinstance(exercised, list) or not all(isinstance(item, str) for item in exercised) \
                or not is_number(trusted) or not 0.0 <= trusted <= 1.0:
            raise Refused(f'{path.name}: coverage.exercised or coverage.trusted is missing or invalid')
        if name != variant or (profile and card_profile != profile):
            continue
        files.append((path.name, digest))
        key = (fixture, name, card_profile, seed)
        if key in cards:
            raise Refused(f'{path.name}: duplicate scorecard for fixture {fixture}, seed {seed}, '
                          f'variant {name}, profile {card_profile}')
        cards[key] = {'exercised': frozenset(exercised), 'trusted': float(trusted)}
    if not cards:
        raise Refused(f'{directory} holds no scorecard of variant {variant}'
                      + (f' and profile {profile}' if profile else ''))
    return {'cards': cards, 'files': files}


def set_digest(files):
    return sha256_bytes(''.join(f'{name} {digest}\n' for name, digest in files).encode())


def require_matching(previous, candidate):
    if sorted(digest for _, digest in previous['files']) == sorted(digest for _, digest in candidate['files']):
        raise Refused('previous and candidate sets are byte-identical: a copied set is not a comparison')
    if previous['cards'].keys() != candidate['cards'].keys():
        only_previous = sorted(previous['cards'].keys() - candidate['cards'].keys())
        only_candidate = sorted(candidate['cards'].keys() - previous['cards'].keys())
        raise Refused(f'sets do not match: {len(only_previous)} runs only in the previous set '
                      f'(first {only_previous[:3]}), {len(only_candidate)} only in the candidate '
                      f'(first {only_candidate[:3]})')


def jaccard(a, b):
    union = len(a | b)
    return len(a & b) / union if union else 1.0


def different_seed_jaccard(cards):
    """Mean over (fixture, variant, profile) groups of the mean Jaccard of exercised sets over seed pairs."""
    groups = {}
    for (fixture, name, profile, seed), card in cards.items():
        groups.setdefault((fixture, name, profile), []).append((seed, card['exercised']))
    means, pairs = [], 0
    for runs in groups.values():
        runs.sort(key=lambda run: run[0])
        count = len(runs) * (len(runs) - 1) // 2
        if count:
            values = (jaccard(runs[i][1], runs[j][1]) for i in range(len(runs)) for j in range(i + 1, len(runs)))
            means.append(math.fsum(values) / count)
            pairs += count
    if not means:
        raise Refused('no group has two different seeds: a different-seed Jaccard cannot be measured')
    return math.fsum(means) / len(means), len(means), pairs


def run_to_run(previous, candidate, previous_release, variant):
    require_matching(previous, candidate)
    before, groups, pairs = different_seed_jaccard(previous['cards'])
    after, _, _ = different_seed_jaccard(candidate['cards'])
    return {'different_seed_jaccard': after, 'previous_release_different_seed_jaccard': before,
            'previous_release': previous_release, 'variant': variant, 'groups': groups,
            'seed_pairs_per_set': pairs, 'previous_set_sha256': set_digest(previous['files']),
            'candidate_set_sha256': set_digest(candidate['files'])}


# ---------------------------------------------------------------------------------------------
# coverage-paired
# ---------------------------------------------------------------------------------------------

def per_seed_coverage(cards):
    """Mean coverage.trusted per seed over the matrix; refused unless every seed has every group."""
    groups = {key[:3] for key in cards}
    seeds = sorted({key[3] for key in cards})
    if len(cards) != len(groups) * len(seeds):
        raise Refused('the set is not a full fixture x seed matrix: some seed lacks some fixture or profile')
    return seeds, [math.fsum(card['trusted'] for key, card in cards.items() if key[3] == seed)
                   / len(groups) for seed in seeds]


def quantile(ordered, q):
    # nearest rank, half away from zero, as crawlx_bench::stats::sorted_quantile
    return ordered[min(math.floor(q * (len(ordered) - 1) + 0.5), len(ordered) - 1)]


def bootstrap(diffs, seed):
    rng, n = random.Random(seed), len(diffs)
    means = sorted(math.fsum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(RESAMPLES))
    alpha = 1.0 - LEVEL
    return {'pairs': n, 'mean_diff': math.fsum(diffs) / n, 'lo': quantile(means, alpha / 2.0),
            'hi': quantile(means, 1.0 - alpha / 2.0), 'level': LEVEL, 'resamples': RESAMPLES}


def coverage_paired(previous, candidate, previous_release, variant):
    require_matching(previous, candidate)
    seeds, before = per_seed_coverage(previous['cards'])
    _, after = per_seed_coverage(candidate['cards'])
    if len(seeds) < 2:
        raise Refused('a paired interval needs at least two seeds')
    diffs = [c - b for b, c in zip(before, after)]
    return {'metric': 'coverage.trusted', 'seeds': seeds, 'baseline': before, 'candidate': after,
            'direction': 'higher_is_better', 'bootstrap': bootstrap(diffs, seeds[0]),
            'provenance': {'previous_release': previous_release, 'variant': variant,
                           'previous_set_sha256': set_digest(previous['files']),
                           'candidate_set_sha256': set_digest(candidate['files']),
                           'pairing': 'operator-declared restored-snapshot protocol; '
                                      'scorecards do not carry the snapshot digest',
                           'interval': 'Python percentile bootstrap seeded with the first seed; reproducible '
                                       'from this file, not bit-identical to crawlx_bench::stats',
                           'wilcoxon': 'not computed; release-gate does not read it'}}


# ---------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)

    base = commands.add_parser('release-base', help='previous release Chromium pin baseline')
    base.add_argument('--tag', required=True, type=release_label, help='the previous release tag, e.g. v0.4.0')
    base.add_argument('--repo', type=Path, default=Path('.'))
    base.add_argument('--candidate', default='HEAD', help='candidate revision (default HEAD)')
    base.add_argument('--out', type=Path, default=Path('bench/baselines/release-base.json'))

    drill = commands.add_parser('restore-drill', help='restore drill completion date')
    drill.add_argument('--record', type=Path, required=True, help='drill record JSON; artifacts sit beside it')
    drill.add_argument('--today')
    drill.add_argument('--out', type=Path, default=Path('bench/out/restore-drill.json'))

    findings = commands.add_parser('findings', help='open S1/S2 counts from a tracker export')
    findings.add_argument('--export', type=Path, required=True)
    findings.add_argument('--today')
    findings.add_argument('--max-age-days', type=int, default=DEFAULT_EXPORT_MAX_AGE_DAYS)
    findings.add_argument('--out', type=Path, default=Path('bench/out/findings.json'))

    for name, text, out in (('run-to-run', 'different-seed Jaccard of previous and candidate',
                             'bench/out/run-to-run.json'),
                            ('coverage-paired', 'paired coverage comparison previous vs candidate',
                             'bench/out/coverage-paired.json')):
        sets = commands.add_parser(name, help=text)
        sets.add_argument('--previous', type=Path, required=True, help='directory of the previous release scorecards')
        sets.add_argument('--candidate', type=Path, required=True, help='directory of the candidate scorecards')
        sets.add_argument('--previous-release', type=release_label, required=True)
        sets.add_argument('--variant', required=True, help='ablation variant of the compared configuration')
        sets.add_argument('--profile', choices=PROFILES, help='restrict both sets to one safety profile')
        sets.add_argument('--out', type=Path, default=Path(out))
        if name == 'coverage-paired':
            sets.add_argument('--paired-snapshot-protocol', action='store_true', required=True,
                              help='declare that both sets were produced by paired runs on restored snapshots')
    return parser


def run(args):
    if args.command == 'release-base':
        return release_base(args.repo, args.tag, args.candidate)
    if args.command == 'restore-drill':
        return restore_drill(args.record, today(args))
    if args.command == 'findings':
        if args.max_age_days < 0:
            raise Refused('--max-age-days must not be negative')
        return import_findings(args.export, today(args), args.max_age_days)
    previous = scorecard_set(args.previous, args.variant, args.profile)
    candidate = scorecard_set(args.candidate, args.variant, args.profile)
    build = run_to_run if args.command == 'run-to-run' else coverage_paired
    return build(previous, candidate, args.previous_release, args.variant)


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        value = run(args)
        write_json(args.out, value)
    except (Refused, OSError) as error:
        print(f'refused ({args.command}): {error}; {args.out} not written', file=sys.stderr)
        return 1
    print(f'wrote {args.out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
