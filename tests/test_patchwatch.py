import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from feeds import FeedError, OSV_API, get_findings, load_watchlist
from inventory import InventoryError, load_inventory
from patchwatch import main


class PatchwatchTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def write_json(self, filename, data):
        path = self.directory / filename
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def deployment(self):
        return self.write_json("deployment.json", {
            "target": "https://example.com",
            "packages": [
                {"ecosystem": "npm", "name": "lodash", "version": "4.17.20"},
                {"ecosystem": "npm", "name": "lodash", "version": "4.17.20"},
            ],
        })

    def test_npm_aliases_transitive_packages_and_production_filter(self):
        lockfile = self.write_json("package-lock.json", {
            "name": "workspace",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "workspace", "version": "1.0.0"},
                "apps/site": {"name": "site", "version": "1.0.0"},
                "node_modules/site": {"resolved": "apps/site", "link": True},
                "node_modules/short-name": {
                    "name": "@upstream/library", "version": "1.2.3",
                    "resolved": "https://registry.npmjs.org/@upstream/library/-/library-1.2.3.tgz",
                },
                "node_modules/short-name/node_modules/lodash": {"version": "4.17.20"},
                "node_modules/@scope/dev": {"version": "2.0.1", "dev": True},
            },
        })
        _, packages = load_inventory(lockfile)
        self.assertEqual({package.name for package in packages}, {"@upstream/library", "lodash", "@scope/dev"})
        _, packages = load_inventory(lockfile, production_only=True)
        self.assertEqual({package.name for package in packages}, {"@upstream/library", "lodash"})

    def test_rejects_empty_or_unpinned_inventory(self):
        for entries in ([], [{"ecosystem": "npm", "name": "lodash", "version": "^4.17.20"}]):
            with self.subTest(entries=entries):
                path = self.write_json("invalid.json", {"packages": entries})
                with self.assertRaises(InventoryError):
                    load_inventory(path)

    def test_empty_production_lockfile_reports_zero_coverage(self):
        path = self.write_json("package-lock.json", {
            "lockfileVersion": 3,
            "packages": {"": {}, "node_modules/dev-tool": {"version": "1.2.3", "dev": True}},
        })
        with patch("feeds._request_json") as request, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--inventory", str(path), "--production-only"]), 0)
            self.assertIn("no package versions to check", out.getvalue())
        request.assert_not_called()

    def test_end_to_end_reports_findings_and_releases(self):
        deployment = self.deployment()
        watchlist = self.write_json("watchlist.json", {"repositories": ["lodash/lodash", "example/no-releases"]})
        report_path = self.directory / "report.json"
        markdown_path = self.directory / "report.md"
        advisory_id = "GHSA-TEST-ADVISORY"
        advisory = {
            "id": advisory_id,
            "aliases": ["CVE-2021-23337"],
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "lodash"},
                    "ranges": [
                        {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]},
                        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "74b7deadbeef"}]},
                    ],
                },
                {
                    "package": {"ecosystem": "npm", "name": "another-package"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.9.9"}]}],
                },
            ],
        }
        responses = [
            {"results": [{"vulns": [{"id": advisory_id}]}]},
            advisory,
            {"tag_name": "4.17.21", "published_at": "2021-02-20T12:00:00Z"},
            None,
        ]
        argv = [
            "--inventory", str(deployment), "--watchlist", str(watchlist),
            "--report", str(report_path), "--markdown", str(markdown_path), "--fail-on-findings",
        ]
        with patch("feeds._request_json", side_effect=responses) as request, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(argv), 1)

        urls = [call.args[0] for call in request.call_args_list]
        self.assertEqual(urls, [f"{OSV_API}/querybatch", f"{OSV_API}/vulns/{advisory_id}",
                                "https://api.github.com/repos/lodash/lodash/releases/latest",
                                "https://api.github.com/repos/example/no-releases/releases/latest"])
        payload = request.call_args_list[0].kwargs["payload"]
        self.assertEqual(payload, {"queries": [{"package": {"name": "lodash", "ecosystem": "npm"},
                                                 "version": "4.17.20"}]})
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["target"], "https://example.com")
        self.assertEqual(report["packages_checked"], 1)
        self.assertEqual(report["findings"][0]["fixed_versions"], ["4.17.21"])
        self.assertEqual([release["status"] for release in report["releases"]], ["available", "unavailable"])
        markdown = markdown_path.read_text(encoding="utf-8")
        self.assertIn(f"https://osv.dev/vulnerability/{advisory_id}", markdown)
        self.assertIn("4.17.21", markdown)
        self.assertIn("Unavailable", markdown)

    def test_no_matches_is_distinct_from_feed_failure(self):
        argv = ["--inventory", str(self.deployment()), "--fail-on-findings"]
        with patch("feeds._request_json", return_value={"results": [{}]}), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(argv), 0)
            self.assertIn("OSV returned no known vulnerabilities", out.getvalue())
        with patch("feeds._request_json", side_effect=FeedError("OSV returned HTTP 503.")):
            with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(argv), 2)
                self.assertIn("503", err.getvalue())
                self.assertEqual(out.getvalue(), "")

    def test_osv_pagination_and_withdrawn_advisories(self):
        _, packages = load_inventory(self.deployment())
        responses = [
            {"results": [{"next_page_token": "next", "vulns": [{"id": "GHSA-WITHDRAWN"}]}]},
            {"results": [{"vulns": [{"id": "GHSA-CURRENT"}]}]},
            {"id": "GHSA-CURRENT"},
            {"id": "GHSA-WITHDRAWN", "withdrawn": "2025-01-01T00:00:00Z"},
        ]
        with patch("feeds._request_json", side_effect=responses) as request:
            self.assertEqual([finding["id"] for finding in get_findings(packages)], ["GHSA-CURRENT"])
        self.assertEqual(request.call_args_list[1].kwargs["payload"]["queries"][0]["page_token"], "next")

    def test_watchlist_rejects_urls(self):
        path = self.write_json("watchlist.json", {"repositories": ["https://example.com/project"]})
        with self.assertRaises(ValueError):
            load_watchlist(path)

    def test_release_only_reports_watchlist_without_querying_osv(self):
        watchlist = self.write_json("watchlist.json", {"repositories": ["php/php-src"]})
        report_path = self.directory / "report.json"
        release = {"tag_name": "php-8.5.0", "published_at": "2025-11-20T12:00:00Z"}
        args = ["--releases-only", "--watchlist", str(watchlist), "--report", str(report_path)]
        with patch("feeds._request_json", return_value=release) as request, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args), 0)
            self.assertIn("Upstream releases only", out.getvalue())
            self.assertNotIn("Known dependency vulnerabilities", out.getvalue())
        request.assert_called_once_with("https://api.github.com/repos/php/php-src/releases/latest", allow_missing=True)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertIsNone(report["inventory"])
        self.assertEqual(report["packages_checked"], 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["releases"][0]["tag"], "php-8.5.0")

    def test_release_only_requires_upstreams_and_rejects_strict_mode(self):
        watchlist = self.write_json("watchlist.json", {"repositories": ["php/php-src"]})
        cases = (
            (["--releases-only"], "requires a watchlist"),
            (["--releases-only", "--watchlist", str(watchlist), "--fail-on-findings"], "require an inventory scan"),
        )
        for args, message in cases:
            with self.subTest(args=args):
                with patch("feeds._request_json") as request, contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(main(args), 2)
                    self.assertIn(message, err.getvalue())
                request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
