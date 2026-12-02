#!/usr/bin/env python3
"""Find repository activity that references published dependency advisories."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

from feeds import FeedError, get_findings, validate_repository
from fix_activity import get_matching_activity
from inventory import load_inventory, normalize_name
from patchwatch import markdown_text, render_dependencies, write_report


def render_markdown(report: dict) -> str:
    activity = report["activity"]
    lines = ["# Patchwatch Fix Tracker", "", f"**Repository** {markdown_text(report['repository'])}", ""]
    if report["dependency"]:
        lines += [f"**Dependency filter** {markdown_text(report['dependency'])}", ""]
    if report["dependency"] and not report["packages_checked"]:
        lines += [
            f"**Inventory** {markdown_text(report['inventory'])}",
            "",
            "The filter matched zero package versions in the inventory.",
        ]
    else:
        lines.extend(render_dependencies(report))

    lines += ["", "## Repository activity", ""]
    if not report["findings"]:
        lines.append("GitHub activity is checked when the inventory matches a published advisory.")
        return "\n".join(lines) + "\n"

    lines += [
        f"Reviewed {activity['commits_checked']} default-branch commit messages from the last "
        f"{report['lookback_days']} days and {activity['pull_requests_checked']} open pull request titles and descriptions.",
        "",
        f"Coverage is limited to the first {activity['limit_per_kind']} results of each kind returned by GitHub.",
        "",
    ]
    if activity["commits"] or activity["pull_requests"]:
        lines += [
            "References identify work to review. Confirm the proposed version against the linked advisory before closing a finding.",
            "",
            "| Repository activity | Published advisory IDs |",
            "| --- | --- |",
        ]
        for commit in activity["commits"]:
            advisories = ", ".join(map(markdown_text, commit["advisory_ids"]))
            lines.append(f"| [Commit {commit['id'][:12]}]({commit['url']}) | {advisories} |")
        for pull_request in activity["pull_requests"]:
            advisories = ", ".join(map(markdown_text, pull_request["advisory_ids"]))
            lines.append(f"| [PR #{pull_request['id']}]({pull_request['url']}) | {advisories} |")
    else:
        lines.append("The activity reviewed contained zero references to the matched advisories.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, help="GitHub repository in owner/name form")
    parser.add_argument("--inventory", type=Path, required=True, help="npm lockfile or exact-version inventory JSON")
    parser.add_argument("--dependency", help="limit the scan to this exact inventory package name")
    parser.add_argument("--lookback-days", type=int, default=30, metavar="DAYS", help="commit history window (1–90 days)")
    parser.add_argument("--report", type=Path, help="write a JSON report")
    parser.add_argument("--markdown", type=Path, help="write the Markdown report to a file instead of stdout")
    args = parser.parse_args(argv)

    try:
        repository = validate_repository(args.repository)
        if not 1 <= args.lookback_days <= 90:
            raise ValueError("Commit lookback must be between 1 and 90 days")
        dependency = args.dependency.strip() if args.dependency is not None else None
        if dependency is not None and (not dependency or not dependency.isprintable() or len(dependency) > 256):
            raise ValueError("Dependency must be a nonempty inventory package name")

        output_paths = [path.resolve() for path in (args.report, args.markdown) if path is not None]
        if args.inventory.resolve() in output_paths or len(output_paths) != len(set(output_paths)):
            raise ValueError("Report paths must be different from each other and from the inventory")

        _, packages = load_inventory(args.inventory)
        if dependency is not None:
            packages = [package for package in packages if package.name == normalize_name(package.ecosystem, dependency)]

        now = datetime.now(timezone.utc).replace(microsecond=0)
        since = (now - timedelta(days=args.lookback_days)).isoformat().replace("+00:00", "Z")
        findings = get_findings(packages)
        activity = get_matching_activity(repository, since, findings)
        report = {
            "schema_version": 1,
            "repository": repository,
            "inventory": args.inventory.name,
            "dependency": dependency,
            "lookback_days": args.lookback_days,
            "checked_at": now.isoformat().replace("+00:00", "Z"),
            "since": since,
            "packages_checked": len(packages),
            "findings": findings,
            "activity": activity,
        }
        markdown = render_markdown(report)
        if args.report:
            write_report(args.report, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        if args.markdown:
            write_report(args.markdown, markdown)
            matches = len(activity["commits"]) + len(activity["pull_requests"])
            print(f"Checked {len(packages)} package versions, found {len(findings)} advisory matches and {matches} activity references.")
        else:
            print(markdown, end="")
    except (FeedError, OSError, ValueError) as error:
        print(f"Fix Tracker failed. {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
