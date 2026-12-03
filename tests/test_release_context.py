import unittest
from tools.check_release_context import validate_run


class ReleaseContextTests(unittest.TestCase):
    def run_metadata(self):
        return dict(head_branch='main', head_sha='a' * 40, event='push',
                    status='completed', conclusion='success', path='.github/workflows/ci.yml')

    def test_only_exact_main_builds_are_accepted(self):
        original = self.run_metadata()
        validate_run(original, 'a' * 40)
        for field, value in [('head_branch', 'feature'), ('head_sha', 'b' * 40),
                             ('event', 'pull_request'), ('status', 'in_progress'),
                             ('conclusion', 'failure'), ('path', '.github/workflows/other.yml')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_run(dict(original, **{field: value}), 'a' * 40)

    def test_release_upload_failure_can_reuse_checked_artifacts(self):
        original = dict(self.run_metadata(), path='.github/workflows/release.yml', conclusion='failure')
        validate_run(original, 'a' * 40)
        for conclusion in ('cancelled', 'timed_out', None):
            with self.subTest(conclusion=conclusion), self.assertRaises(ValueError):
                validate_run(dict(original, conclusion=conclusion), 'a' * 40)
