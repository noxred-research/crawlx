"""Offline regressions for ci/release-inputs.py: generated inputs only, no repository history, no network."""

import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('release_inputs', HERE / 'release-inputs.py')
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)

TODAY = '2026-12-20'
SHA = 'a' * 64
OTHER_SHA = 'b' * 64


def pin_text(version='155.0.8059.84', digest=SHA):
    return f'[chromium]\nversion = "{version}"\nsha256 = "{digest}"\ncdp_revision = "1.3"\n'


class Workspace(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def invoke(self, *argv):
        """Run main() in-process; returns (exit code, stderr)."""
        error = io.StringIO()
        with contextlib.redirect_stderr(error), contextlib.redirect_stdout(io.StringIO()):
            code = TOOL.main([str(item) for item in argv])
        return code, error.getvalue()

    def load(self, path):
        return json.loads(Path(path).read_text())


class ReleaseBaseTests(Workspace):
    def setUp(self):
        super().setUp()
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.out = self.root / 'release-base.json'
        self.env = {**os.environ, 'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.invalid',
                    'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.invalid',
                    'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_SYSTEM': os.devnull}
        self.git('init', '-q')

    def git(self, *args):
        done = subprocess.run(['git', '-C', str(self.repo), '-c', 'commit.gpgsign=false',
                               '-c', 'tag.gpgsign=false', *args],
                              capture_output=True, text=True, check=True, env=self.env)
        return done.stdout.strip()

    def commit(self, text, message='c'):
        (self.repo / 'chromium-pin.toml').write_text(text)
        self.git('add', 'chromium-pin.toml')
        self.git('commit', '-q', '--allow-empty', '-m', message)

    def run_tool(self, tag, *extra):
        return self.invoke('release-base', '--repo', self.repo, '--tag', tag, '--out', self.out, *extra)

    def test_baseline_is_the_pin_committed_at_the_tag_not_the_current_one(self):
        self.commit(pin_text('1.0.0.0', SHA))
        self.git('tag', 'v1.0.0')
        self.commit(pin_text('2.0.0.0', OTHER_SHA))
        code, _ = self.run_tool('v1.0.0')
        self.assertEqual(code, 0)
        value = self.load(self.out)
        self.assertEqual(value['release'], 'v1.0.0')
        self.assertEqual(value['commit'], self.git('rev-parse', 'v1.0.0^{commit}'))
        self.assertEqual(value['chromium_pin'], {'version': '1.0.0.0', 'sha256': SHA})

    def test_annotated_tag_resolves_to_its_commit(self):
        self.commit(pin_text())
        self.git('tag', '-a', 'v1.0.0', '-m', 'release')
        self.commit(pin_text(), 'next')
        self.assertEqual(self.run_tool('v1.0.0')[0], 0)
        self.assertEqual(self.load(self.out)['commit'], self.git('rev-parse', 'v1.0.0^{commit}'))

    def test_the_candidate_commit_is_never_its_own_baseline(self):
        self.commit(pin_text())
        self.git('tag', 'v1.0.0')
        code, message = self.run_tool('v1.0.0')
        self.assertEqual(code, 1)
        self.assertIn('candidate commit itself', message)
        self.assertFalse(self.out.exists())

    def test_unknown_unreachable_or_malformed_tags_are_refused(self):
        self.commit(pin_text())
        self.git('checkout', '-q', '-b', 'side')
        self.commit(pin_text('3.0.0.0'), 'side')
        self.git('tag', 'v9.9.9')
        self.git('checkout', '-q', '-')
        self.commit(pin_text(), 'main')
        self.assertEqual(self.run_tool('v1.2.3')[0], 1)
        code, message = self.run_tool('v9.9.9')
        self.assertEqual((code, 'not an ancestor' in message), (1, True))
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                self.run_tool('--output=x')
        self.assertFalse(self.out.exists())

    def test_an_older_tag_is_refused_when_a_newer_release_lies_between(self):
        self.commit(pin_text('1.0.0.0'))
        self.git('tag', 'v1.0.0')
        self.commit(pin_text('1.0.0.0'), 'between')
        self.git('tag', 'v1.1.0')
        self.commit(pin_text('1.0.0.0'), 'candidate')
        code, message = self.run_tool('v1.0.0')
        self.assertEqual(code, 1)
        self.assertIn('v1.1.0 is a newer release', message)
        self.assertEqual(self.run_tool('v1.1.0')[0], 0)

    def test_a_missing_or_incomplete_pin_never_becomes_a_baseline(self):
        cases = (None, '[chromium]\nversion = "1.0"\n', pin_text(digest='abc'), pin_text(version=' '),
                 pin_text(digest=SHA.upper()))
        for index, text in enumerate(cases):
            with self.subTest(text=text):
                self.repo = self.root / f'case-{index}'
                self.repo.mkdir()
                self.git('init', '-q')
                if text is None:
                    (self.repo / 'other').write_text('x')
                    self.git('add', 'other')
                    self.git('commit', '-q', '-m', 'c')
                else:
                    self.commit(text)
                self.git('tag', 'v1.0.0')
                (self.repo / 'other').write_text('y')
                self.git('add', 'other')
                self.git('commit', '-q', '-m', 'd')
                self.assertEqual(self.run_tool('v1.0.0')[0], 1)
                self.assertFalse(self.out.exists())


class RestoreDrillTests(Workspace):
    def setUp(self):
        super().setUp()
        self.drill = self.root / 'drill'
        self.drill.mkdir()
        self.out = self.root / 'restore-drill.json'
        self.record = {'version': 1, 'kind': 'restore_drill', 'scale': 'production_shaped', 'checks': []}
        for index, name in enumerate(TOOL.DRILL_CHECKS):
            artifact = self.drill / f'{name}.log'
            artifact.write_text(f'actual log {name}\n')
            self.record['checks'].append({
                'id': name, 'outcome': 'pass', 'completed_on': f'2026-12-{10 + index:02d}',
                'artifact': artifact.name, 'sha256': TOOL.sha256_bytes(artifact.read_bytes())})

    def run_tool(self, today=TODAY):
        (self.drill / 'drill.json').write_text(json.dumps(self.record))
        return self.invoke('restore-drill', '--record', self.drill / 'drill.json', '--today', today,
                           '--out', self.out)

    def refused(self, fragment):
        code, message = self.run_tool()
        self.assertEqual(code, 1)
        self.assertIn(fragment, message)
        self.assertFalse(self.out.exists())

    def test_completion_is_the_last_passed_check_and_every_artifact_is_pinned(self):
        self.assertEqual(self.run_tool()[0], 0)
        value = self.load(self.out)
        self.assertEqual(value['completed_on'], '2026-12-14')
        self.assertEqual([row['id'] for row in value['checks']], list(TOOL.DRILL_CHECKS))
        self.assertEqual(len(value['record_sha256']), 64)

    def test_the_gate_schema_field_is_a_plain_date(self):
        self.run_tool()
        self.assertRegex(self.load(self.out)['completed_on'], r'^\d{4}-\d{2}-\d{2}$')

    def test_a_missing_failed_skipped_or_duplicate_check_is_not_a_completed_drill(self):
        self.record['checks'].pop()
        self.refused('not completed')
        for outcome in ('fail', 'skipped', 'PASS', True):
            with self.subTest(outcome=outcome):
                self.setUp()
                self.record['checks'][2]['outcome'] = outcome
                self.refused('not pass')
        self.setUp()
        self.record['checks'].append(copy.deepcopy(self.record['checks'][0]))
        self.refused('listed twice')

    def test_unknown_checks_extra_keys_and_wrong_scale_are_refused(self):
        self.record['checks'][0]['id'] = 'looks_fine'
        self.refused('unknown check id')
        self.setUp()
        self.record['checks'][0]['note'] = 'x'
        self.refused('exactly')
        self.setUp()
        self.record['scale'] = 'laptop'
        self.refused('scale')
        self.setUp()
        self.record['completed_on'] = '2026-12-19'
        self.refused('exactly version, kind, scale and checks')

    def test_a_changed_missing_or_escaping_artifact_is_refused(self):
        (self.drill / f'{TOOL.DRILL_CHECKS[0]}.log').write_text('edited later\n')
        self.refused('digest differs')
        self.setUp()
        (self.drill / f'{TOOL.DRILL_CHECKS[1]}.log').unlink()
        self.refused('not a regular file')
        self.setUp()
        self.record['checks'][0]['artifact'] = '../outside.log'
        self.refused('relative path')
        self.setUp()
        link = self.drill / 'link.log'
        link.symlink_to(self.drill / f'{TOOL.DRILL_CHECKS[0]}.log')
        self.record['checks'][0]['artifact'] = 'link.log'
        self.refused('symbolic link')

    def test_dates_must_be_real_and_not_in_the_future(self):
        self.record['checks'][0]['completed_on'] = '2026-02-30'
        self.refused('not a calendar date')
        self.setUp()
        self.record['checks'][0]['completed_on'] = '2026-12-21'
        self.refused('after 2026-12-20')
        self.setUp()
        self.record['checks'][0]['completed_on'] = '20261210'
        self.refused('YYYY-MM-DD')

    def test_a_refusal_leaves_an_earlier_output_untouched(self):
        self.assertEqual(self.run_tool()[0], 0)
        before = self.out.read_bytes()
        self.record['checks'][0]['outcome'] = 'fail'
        self.assertEqual(self.run_tool()[0], 1)
        self.assertEqual(self.out.read_bytes(), before)

    def test_an_old_drill_is_still_written_for_the_gate_to_judge(self):
        self.assertEqual(self.run_tool(today='2027-06-01')[0], 0)
        self.assertEqual(self.load(self.out)['completed_on'], '2026-12-14')


class FindingsTests(Workspace):
    def setUp(self):
        super().setUp()
        self.out = self.root / 'findings.json'
        self.export = {
            'schema': 'crawlx.findings-export/1', 'tracker': 'internal-tracker', 'exported_on': '2026-12-19',
            'complete': True, 'total': 5,
            'findings': [{'id': 'F-1', 'severity': 'S1', 'status': 'closed'},
                         {'id': 'F-2', 'severity': 'S2', 'status': 'open', 'title': 'extra keys are fine'},
                         {'id': 'F-3', 'severity': 'S2', 'status': 'in_progress'},
                         {'id': 'F-4', 'severity': 'S3', 'status': 'open'},
                         {'id': 'F-5', 'severity': 'S1', 'status': 'false_positive'}]}

    def run_tool(self, *extra):
        path = self.root / 'export.json'
        path.write_text(json.dumps(self.export))
        return self.invoke('findings', '--export', path, '--today', TODAY, '--out', self.out, *extra)

    def refused(self, fragment, *extra):
        code, message = self.run_tool(*extra)
        self.assertEqual(code, 1)
        self.assertIn(fragment, message)
        self.assertFalse(self.out.exists())

    def test_duplicate_status_cannot_hide_an_open_finding(self):
        path = self.root / 'ambiguous.json'
        path.write_text(json.dumps(self.export).replace('"status": "open"', '"status": "open", "status": "closed"'))
        code, message = self.invoke('findings', '--export', path, '--today', TODAY, '--out', self.out)
        self.assertEqual(code, 1)
        self.assertIn('duplicate JSON member', message)
        self.assertFalse(self.out.exists())

    def test_counts_open_s1_and_s2_only(self):
        self.assertEqual(self.run_tool()[0], 0)
        value = self.load(self.out)
        self.assertEqual((value['open_s1'], value['open_s2']), (0, 2))
        self.assertEqual(value['findings'], 5)
        self.assertEqual(len(value['export_sha256']), 64)

    def test_a_clean_tracker_is_zero_and_open_s1_is_recorded_not_hidden(self):
        self.export.update(total=0, findings=[])
        self.assertEqual(self.run_tool()[0], 0)
        value = self.load(self.out)
        self.assertEqual((value['open_s1'], value['open_s2']), (0, 0))
        self.setUp()
        self.export['findings'][0]['status'] = 'open'
        self.assertEqual(self.run_tool()[0], 0)
        self.assertEqual(self.load(self.out)['open_s1'], 1)

    def test_a_partial_or_miscounted_export_is_refused(self):
        self.export['complete'] = False
        self.refused('complete = true')
        self.setUp()
        del self.export['complete']
        self.refused('complete = true')
        self.setUp()
        self.export['total'] = 6
        self.refused('total')
        self.setUp()
        self.export['total'] = '5'
        self.refused('total')

    def test_unknown_severity_status_or_schema_is_refused_not_guessed(self):
        self.export['findings'][3]['severity'] = 'critical'
        self.refused('severity')
        self.setUp()
        self.export['findings'][1]['status'] = 'accepted_risk'
        self.refused('human decision')
        self.setUp()
        self.export['schema'] = 'crawlx.findings-export/2'
        self.refused('schema')
        self.setUp()
        self.export['findings'][1]['id'] = 'F-1'
        self.refused('listed twice')

    def test_stale_future_or_malformed_dated_exports_are_refused(self):
        self.export['exported_on'] = '2026-12-01'
        self.refused('days old')
        self.assertEqual(self.run_tool('--max-age-days', '30')[0], 0)
        self.out.unlink()
        self.export['exported_on'] = '2026-12-21'
        self.refused('after 2026-12-20')
        self.setUp()
        self.export['exported_on'] = 'yesterday'
        self.refused('YYYY-MM-DD')


def scorecard(fixture, run_number, exercised, coverage_ratio, variant='A9', profile='read_only'):
    """A public benchmark fixture: the seed is a small deterministic run number."""
    return {'schema_version': 1, 'fixture': fixture, 'seed': run_number, 'variant': variant,
            'profile': profile, 'coverage': {'exercised': sorted(exercised), 'trusted': coverage_ratio}}


class ScorecardSetTests(Workspace):
    SEEDS = (1, 2, 3, 5, 8)

    def setUp(self):
        super().setUp()
        self.previous = self.root / 'previous'
        self.candidate = self.root / 'candidate'

    def put(self, directory, scorecards):
        directory.mkdir(exist_ok=True)
        for index, row in enumerate(scorecards):
            self.assertLessEqual(row.keys(), {'schema_version', 'fixture', 'seed', 'variant', 'profile', 'coverage'})
            self.assertLessEqual(row.get('coverage', {}).keys(), {'trusted', 'exercised'})
            (directory / f'scorecard-{index:03}.json').write_text(json.dumps(row))

    def matrix(self, shift, fixtures=('g02', 'g06'), variant='A9'):
        """Each seed exercises controls c0..c3 plus one seed-specific control; coverage rises by `shift`."""
        return [scorecard(fixture, run, {'c0', 'c1', 'c2', 'c3', f'seed-{run}'}, 0.5 + 0.01 * run + shift,
                          variant=variant)
                for fixture in fixtures for run in self.SEEDS]

    def tool(self, command, *extra):
        return self.invoke(command, '--previous', self.previous, '--candidate', self.candidate,
                           '--previous-release', 'v0.4.0', '--variant', 'A9', '--out', self.root / 'out.json',
                           *extra)

    def paired(self):
        return self.tool('coverage-paired', '--paired-snapshot-protocol')

    @property
    def out(self):
        return self.root / 'out.json'

    def test_run_to_run_is_the_mean_pairwise_jaccard_over_different_seeds(self):
        self.put(self.previous, self.matrix(0.0))
        candidate = self.matrix(0.0)
        for card in candidate:  # drop one shared control from every candidate run
            card['coverage']['exercised'].remove('c3')
        self.put(self.candidate, candidate)
        self.assertEqual(self.tool('run-to-run')[0], 0)
        value = self.load(self.out)
        # five seeds, each pair shares c0..c3 and differs in two seed-specific controls: 4 / 6
        self.assertAlmostEqual(value['previous_release_different_seed_jaccard'], 4 / 6)
        self.assertAlmostEqual(value['different_seed_jaccard'], 3 / 5)
        self.assertEqual((value['groups'], value['seed_pairs_per_set']), (2, 20))
        self.assertEqual(value['previous_release'], 'v0.4.0')

    def test_run_to_run_needs_two_seeds_in_some_group(self):
        self.put(self.previous, [scorecard('g02', 1, {'a'}, 0.5)])
        self.put(self.candidate, [scorecard('g02', 1, {'a', 'b'}, 0.6)])
        code, message = self.tool('run-to-run')
        self.assertEqual(code, 1)
        self.assertIn('two different seeds', message)
        self.assertFalse(self.out.exists())

    def test_mismatched_sets_are_refused_for_both_reports(self):
        self.put(self.previous, self.matrix(0.0))
        candidate = self.matrix(0.1)
        self.put(self.candidate, candidate[:-1])
        for command in (['run-to-run'], ['coverage-paired', '--paired-snapshot-protocol']):
            with self.subTest(command=command):
                code, message = self.tool(*command)
                self.assertEqual(code, 1)
                self.assertIn('sets do not match', message)
        self.assertFalse(self.out.exists())

    def test_a_copied_set_is_not_a_comparison(self):
        cards = self.matrix(0.0)
        self.put(self.previous, cards)
        self.put(self.candidate, cards)
        for command in (['run-to-run'], ['coverage-paired', '--paired-snapshot-protocol']):
            with self.subTest(command=command):
                code, message = self.tool(*command)
                self.assertEqual(code, 1)
                self.assertIn('byte-identical', message)
        self.assertFalse(self.out.exists())

    def test_unrelated_variant_cannot_turn_a_copy_into_a_comparison(self):
        cards = self.matrix(0.0)
        self.put(self.previous, cards + self.matrix(0.1, variant='A0'))
        self.put(self.candidate, cards + self.matrix(0.2, variant='A0'))
        for code, message in [self.paired(), self.tool('run-to-run')]:
            self.assertEqual(code, 1)
            self.assertIn('byte-identical', message)
        self.assertFalse(self.out.exists())

    def test_the_paired_snapshot_declaration_is_required(self):
        self.put(self.previous, self.matrix(0.0))
        self.put(self.candidate, self.matrix(0.1))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.tool('coverage-paired')
        self.assertFalse(self.out.exists())

    def test_coverage_paired_has_the_consumer_shape_and_a_correct_interval(self):
        self.put(self.previous, self.matrix(0.0))
        self.put(self.candidate, self.matrix(0.02))
        self.assertEqual(self.paired()[0], 0)
        value = self.load(self.out)
        self.assertEqual(value['metric'], 'coverage.trusted')
        self.assertEqual(value['direction'], 'higher_is_better')
        self.assertEqual(value['seeds'], list(self.SEEDS))
        boot = value['bootstrap']
        self.assertEqual((boot['pairs'], boot['resamples'], boot['level']), (5, 10_000, 0.95))
        self.assertAlmostEqual(boot['mean_diff'], 0.02)
        # every paired difference is the constant 0.02, so every resample mean is 0.02
        self.assertAlmostEqual(boot['lo'], 0.02)
        self.assertAlmostEqual(boot['hi'], 0.02)
        self.assertGreaterEqual(boot['lo'], 0.0)
        self.assertEqual([round(b - a, 9) for a, b in zip(value['baseline'], value['candidate'])], [0.02] * 5)
        self.assertEqual(len(value['provenance']['candidate_set_sha256']), 64)

    def test_a_coverage_decrease_gives_an_interval_below_zero(self):
        self.put(self.previous, self.matrix(0.0))
        self.put(self.candidate, self.matrix(-0.05))
        self.assertEqual(self.paired()[0], 0)
        boot = self.load(self.out)['bootstrap']
        self.assertLess(boot['lo'], 0.0)
        self.assertLess(boot['hi'], 0.0)

    def test_the_interval_is_reproducible_and_spans_noisy_differences(self):
        self.put(self.previous, self.matrix(0.0, fixtures=('g02',)))
        candidate = self.matrix(0.0, fixtures=('g02',))
        for card, delta in zip(candidate, (-0.05, 0.03, 0.01, -0.02, 0.04)):
            card['coverage']['trusted'] += delta
        self.put(self.candidate, candidate)
        self.paired()
        first = self.out.read_bytes()
        self.paired()
        self.assertEqual(first, self.out.read_bytes())
        boot = json.loads(first)['bootstrap']
        self.assertLessEqual(boot['lo'], boot['mean_diff'])
        self.assertLessEqual(boot['mean_diff'], boot['hi'])
        self.assertGreaterEqual(boot['lo'], -0.05)
        self.assertLessEqual(boot['hi'], 0.04)

    def test_coverage_paired_needs_two_seeds_and_a_full_matrix(self):
        self.put(self.previous, [scorecard('g02', 1, {'a'}, 0.5)])
        self.put(self.candidate, [scorecard('g02', 1, {'a'}, 0.6)])
        code, message = self.paired()
        self.assertEqual((code, 'at least two seeds' in message), (1, True))
        # matching key sets but a hole in the matrix: g06 lacks seed 3 in both
        for directory, shift in ((self.previous, 0.0), (self.candidate, 0.1)):
            cards = [card for card in self.matrix(shift) if not (card['fixture'] == 'g06' and card['seed'] == 3)]
            self.put(directory, cards)
        code, message = self.paired()
        self.assertEqual((code, 'full fixture x seed matrix' in message), (1, True))
        self.assertFalse(self.out.exists())

    def test_only_the_requested_variant_and_profile_are_compared(self):
        self.put(self.previous, self.matrix(0.0) + self.matrix(0.3, variant='A0'))
        self.put(self.candidate, self.matrix(0.02) + self.matrix(-0.3, variant='A0'))
        self.assertEqual(self.paired()[0], 0)
        self.assertAlmostEqual(self.load(self.out)['bootstrap']['mean_diff'], 0.02)
        code, message = self.invoke('coverage-paired', '--previous', self.previous, '--candidate', self.candidate,
                                    '--previous-release', 'v0.4.0', '--variant', 'A9', '--profile', 'test_environment',
                                    '--paired-snapshot-protocol', '--out', self.out)
        self.assertEqual((code, 'no scorecard of variant A9 and profile' in message), (1, True))

    def test_malformed_or_duplicate_scorecards_refuse_the_whole_set(self):
        good = self.matrix(0.0)
        self.put(self.candidate, self.matrix(0.1))
        broken = [
            lambda c: c.update(schema_version=2),
            lambda c: c.update(schema_version=True),
            lambda c: c.update(seed=2**64),
            lambda c: c['coverage'].update(trusted=10**400),
            lambda c: c['coverage'].update(trusted=1.5),
            lambda c: c['coverage'].update(trusted=float('nan')),
            lambda c: c['coverage'].update(exercised=['a', 1]),
            lambda c: c.update(seed=True),
            lambda c: c.update(profile='root'),
            lambda c: c.pop('coverage'),
        ]
        for index, change in enumerate(broken):
            with self.subTest(index=index):
                cards = copy.deepcopy(good)
                change(cards[0])
                self.put(self.previous, cards)
                code, message = self.tool('run-to-run')
                self.assertEqual(code, 1)
                self.assertFalse(self.out.exists())
        # duplicate fixture/seed/variant/profile under two file names is ambiguous, not deduplicated
        self.put(self.previous, good + [good[0]])
        code, message = self.tool('run-to-run')
        self.assertEqual((code, 'duplicate scorecard' in message), (1, True))
        shutil.rmtree(self.previous)
        self.put(self.previous, good)
        (self.previous / 'zz.json').write_text('not json')
        code, message = self.tool('run-to-run')
        self.assertEqual((code, 'not valid JSON' in message), (1, True))

    def test_empty_directories_and_links_are_not_sets(self):
        self.previous.mkdir()
        self.put(self.candidate, self.matrix(0.1))
        code, message = self.tool('run-to-run')
        self.assertEqual((code, 'holds no scorecard' in message), (1, True))
        link = self.root / 'linked'
        link.symlink_to(self.candidate)
        code, message = self.invoke('run-to-run', '--previous', link, '--candidate', self.candidate,
                                    '--previous-release', 'v0.4.0', '--variant', 'A9', '--out', self.out)
        self.assertEqual((code, 'not a directory' in message), (1, True))

    def test_the_previous_release_label_must_be_a_release_tag(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.invoke('run-to-run', '--previous', self.previous, '--candidate', self.candidate,
                        '--previous-release', 'main', '--variant', 'A9')


class CommandLineTests(Workspace):
    def test_a_refusal_exits_one_and_writes_nothing(self):
        out = self.root / 'findings.json'
        done = subprocess.run([sys.executable, '-B', str(HERE / 'release-inputs.py'), 'findings',
                               '--export', str(self.root / 'absent.json'), '--out', str(out)],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 1)
        self.assertIn('refused (findings)', done.stderr)
        self.assertFalse(out.exists())

    def test_a_missing_subcommand_is_a_usage_error(self):
        done = subprocess.run([sys.executable, '-B', str(HERE / 'release-inputs.py')],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)

    def test_defaults_name_the_files_release_gate_reads(self):
        parser = TOOL.build_parser()
        names = {
            'release-base': (['--tag', 'v1.0.0'], 'bench/baselines/release-base.json'),
            'restore-drill': (['--record', 'r'], 'bench/out/restore-drill.json'),
            'findings': (['--export', 'e'], 'bench/out/findings.json'),
            'run-to-run': (['--previous', 'a', '--candidate', 'b', '--previous-release', 'v1.0.0',
                            '--variant', 'A9'], 'bench/out/run-to-run.json'),
            'coverage-paired': (['--previous', 'a', '--candidate', 'b', '--previous-release', 'v1.0.0',
                                 '--variant', 'A9', '--paired-snapshot-protocol'], 'bench/out/coverage-paired.json'),
        }
        for command, (argv, out) in names.items():
            with self.subTest(command=command):
                self.assertEqual(str(parser.parse_args([command, *argv]).out), out)


if __name__ == '__main__':
    unittest.main()
