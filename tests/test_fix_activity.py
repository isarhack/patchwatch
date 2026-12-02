import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from feeds import FeedError, validate_repository
from fix_activity import get_matching_activity


REPOSITORY = "owner/project"
SINCE = "2026-11-02T12:00:00Z"
ADVISORY = "GHSA-aaaa-bbbb-cccc"
FINDINGS = [{"id": ADVISORY, "aliases": ["CVE-2025-1234"]}]


class FixActivityTest(unittest.TestCase):
    def test_scans_known_ids_in_one_page_of_each_activity_type(self):
        commit_sha = "a" * 40
        commits = [
            {"sha": commit_sha, "commit": {"message": "Review [cve-2025-1234]."}},
            {"sha": "b" * 40, "commit": {"message": "CVE-2025-12345 or prefix-CVE-2025-1234"}},
            {"sha": "c" * 40, "commit": {"message": "CVE-2025-1234.extra or an unrelated security fix"}},
        ]
        pulls = [
            {"number": 4, "title": "Dependency update", "body": f"References {ADVISORY}. Also (CVE-2025-1234)."},
            {"number": 3, "title": "CVE-2025-5555", "body": None},
        ]
        with patch("feeds._request_json", side_effect=[commits, pulls]) as request:
            report = get_matching_activity(REPOSITORY, SINCE, FINDINGS)

        self.assertEqual(report, {
            "commits_checked": 3,
            "pull_requests_checked": 2,
            "limit_per_kind": 100,
            "commits": [{
                "id": commit_sha,
                "url": f"https://github.com/{REPOSITORY}/commit/{commit_sha}",
                "advisory_ids": [ADVISORY],
            }],
            "pull_requests": [{
                "id": 4,
                "url": f"https://github.com/{REPOSITORY}/pull/4",
                "advisory_ids": [ADVISORY],
            }],
        })
        commit_request, pull_request = request.call_args_list
        for call, endpoint, query in (
            (commit_request, "commits", {"since": [SINCE], "per_page": ["100"]}),
            (pull_request, "pulls", {"state": ["open"], "sort": ["updated"], "direction": ["desc"], "per_page": ["100"]}),
        ):
            url = urlsplit(call.args[0])
            self.assertEqual((url.scheme, url.netloc, url.path), ("https", "api.github.com", f"/repos/{REPOSITORY}/{endpoint}"))
            self.assertEqual(parse_qs(url.query), query)
            self.assertEqual(call.kwargs, {"expected_type": list})

    def test_skips_activity_without_findings(self):
        with patch("feeds._request_json") as request:
            report = get_matching_activity(REPOSITORY, SINCE, [])
        self.assertEqual(report, {
            "commits_checked": 0,
            "pull_requests_checked": 0,
            "limit_per_kind": 100,
            "commits": [],
            "pull_requests": [],
        })
        request.assert_not_called()

    def test_invalid_repository_and_incomplete_api_responses_fail(self):
        for invalid in ("https://github.com/owner/project", "owner/..", "owner/project?x=1"):
            with self.subTest(repository=invalid), self.assertRaises(ValueError):
                validate_repository(invalid)
        with patch("feeds._request_json", return_value={"commits": []}):
            with self.assertRaisesRegex(FeedError, "invalid commits metadata"):
                get_matching_activity(REPOSITORY, SINCE, FINDINGS)
        with patch("feeds._request_json", side_effect=[[], [{"number": True, "title": ADVISORY, "body": None}]]):
            with self.assertRaisesRegex(FeedError, "invalid pull request metadata"):
                get_matching_activity(REPOSITORY, SINCE, FINDINGS)


if __name__ == "__main__":
    unittest.main()
