from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from feeds import FeedError
from fix_tracker import main
from inventory import Package


class FixTrackerTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.inventory = self.directory / "inventory.json"
        self.inventory.write_text(json.dumps({"packages": [
            {"ecosystem": "PyPI", "name": "test-package", "version": "1.2.3"},
            {"ecosystem": "npm", "name": "other-package", "version": "2.3.4"},
        ]}), encoding="utf-8")
        self.args = ["--repository", "example/project", "--inventory", str(self.inventory)]

    def test_dependency_filter_and_activity_report(self):
        advisory_id = "TEST-ADVISORY-123"
        findings = [{
            "id": advisory_id, "aliases": ["CVE-2025-1234"], "ecosystem": "PyPI",
            "name": "test-package", "version": "1.2.3", "fixed_versions": ["1.2.4"],
            "url": f"https://osv.dev/vulnerability/{advisory_id}",
        }]
        activity = {
            "commits_checked": 2, "pull_requests_checked": 1, "limit_per_kind": 100,
            "commits": [{
                "id": "a" * 40, "url": f"https://github.com/example/project/commit/{'a' * 40}",
                "advisory_ids": [advisory_id],
            }],
            "pull_requests": [{
                "id": 12, "url": "https://github.com/example/project/pull/12", "advisory_ids": [advisory_id],
            }],
        }
        report = self.directory / "report.json"
        markdown = self.directory / "report.md"
        args = self.args + ["--dependency", "Test_Package", "--lookback-days", "7", "--report", str(report),
                            "--markdown", str(markdown)]
        with patch("fix_tracker.get_findings", return_value=findings) as scan:
            with patch("fix_tracker.get_matching_activity", return_value=activity) as search, redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
        scan.assert_called_once_with([Package("PyPI", "test-package", "1.2.3")])
        data = json.loads(report.read_text(encoding="utf-8"))
        search.assert_called_once_with("example/project", data["since"], findings)
        checked = datetime.fromisoformat(data["checked_at"].replace("Z", "+00:00"))
        since = datetime.fromisoformat(data["since"].replace("Z", "+00:00"))
        self.assertEqual(checked - since, timedelta(days=7))
        self.assertEqual(data["activity"], activity)
        contents = markdown.read_text(encoding="utf-8")
        self.assertIn("[PR #12](https://github.com/example/project/pull/12)", contents)
        self.assertIn("1.2.4", contents)
        self.assertIn("References identify work to review", contents)

    def test_missing_dependency_produces_a_report_without_network_requests(self):
        with patch("feeds._request_json") as request, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(self.args + ["--dependency", "absent-package"]), 0)
        request.assert_not_called()
        self.assertIn("matched zero package versions", out.getvalue())

    def test_invalid_lookback_and_feed_errors_are_failures(self):
        with patch("fix_tracker.get_findings") as scan, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(self.args + ["--lookback-days", "91"]), 2)
        scan.assert_not_called()
        self.assertIn("between 1 and 90 days", err.getvalue())

        with patch("fix_tracker.get_matching_activity", side_effect=FeedError("GitHub returned HTTP 403.")):
            with patch("fix_tracker.get_findings", return_value=[]), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(self.args), 2)
        self.assertIn("GitHub returned HTTP 403", err.getvalue())


if __name__ == "__main__":
    unittest.main()
