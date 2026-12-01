#!/usr/bin/env python3
"""Check a dependency inventory against public advisories and release feeds."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile

from feeds import FeedError, get_findings, get_releases, load_watchlist
from inventory import load_inventory


def markdown_text(value: str) -> str:
    single_line = " ".join(value.split())
    return re.sub(r"([\\`*_{}\[\]()|~!])", r"\\\1", escape(single_line, quote=False))


def render_dependencies(report: dict) -> list[str]:
    findings = report["findings"]
    lines = [
        f"**Inventory** {markdown_text(report['inventory'])}",
        "",
        f"Checked {report['packages_checked']} unique package versions at {report['checked_at']}.",
        "",
        "## Known dependency vulnerabilities",
        "",
    ]
    if findings:
        lines += [
            f"Found {len(findings)} package/advisory matches.",
            "",
            "| Package | Installed | Advisory | Fixed versions listed by OSV |",
            "| --- | --- | --- | --- |",
        ]
        for finding in findings:
            identifier = finding["id"]
            advisory = f"[{markdown_text(identifier)}]({finding['url']})"
            aliases = ", ".join(map(markdown_text, finding["aliases"]))
            if aliases:
                advisory += f" ({aliases})"
            name = markdown_text(f"{finding['name']} ({finding['ecosystem']})")
            installed = markdown_text(finding["version"])
            fixed = ", ".join(map(markdown_text, finding["fixed_versions"])) or "None listed"
            lines.append(f"| {name} | {installed} | {advisory} | {fixed} |")
        lines += ["", "Fixed versions may apply to different release lines. Check the advisory before upgrading."]
    elif report["packages_checked"]:
        lines.append("OSV returned no known vulnerabilities for these package versions.")
    else:
        lines.append("The inventory contained no package versions to check.")
    return lines


def render_markdown(report: dict) -> str:
    releases = report["releases"]
    lines = ["# Patchwatch", ""]
    if report["target"]:
        lines += [f"**Target** {markdown_text(report['target'])}", ""]
    if report["inventory"] is None:
        lines.append("**Coverage** Upstream releases only")
    else:
        lines.extend(render_dependencies(report))

    if releases:
        lines += [
            "",
            "## Upstream releases",
            "",
            "| Repository | Latest stable GitHub release | Published (UTC) |",
            "| --- | --- | --- |",
        ]
        for release in releases:
            label = markdown_text(release["repository"])
            if release["status"] == "available":
                link = f"[{markdown_text(release['tag'])}]({release['url']})"
                published = markdown_text(release["published_at"])
                lines.append(f"| {label} | {link} | {published} |")
            else:
                lines.append(f"| {label} | Unavailable | — |")
    return "\n".join(lines) + "\n"


def write_report(path: Path, contents: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    output = NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary_path = Path(output.name)
    try:
        with output:
            output.write(contents)
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inventory", type=Path, help="npm lockfile or deployment inventory JSON")
    mode.add_argument("--releases-only", action="store_true", help="track releases for the configured watchlist")
    parser.add_argument("--production-only", action="store_true", help="exclude npm development-only dependencies")
    parser.add_argument("--watchlist", type=Path, help="JSON list of upstream GitHub repositories to watch")
    parser.add_argument("--report", type=Path, help="write a JSON report")
    parser.add_argument("--markdown", type=Path, help="write the Markdown report to a file instead of stdout")
    parser.add_argument("--fail-on-findings", action="store_true", help="exit with status 1 when advisories match")
    args = parser.parse_args(argv)

    try:
        input_paths = {path.resolve() for path in (args.inventory, args.watchlist) if path is not None}
        output_paths = [path.resolve() for path in (args.report, args.markdown) if path is not None]
        if input_paths.intersection(output_paths) or len(output_paths) != len(set(output_paths)):
            raise ValueError("Report paths must be different from each other and from input files")

        repositories = load_watchlist(args.watchlist) if args.watchlist else []
        if args.releases_only:
            if not repositories:
                raise ValueError("Release-only mode requires a watchlist with at least one repository")
            if args.production_only or args.fail_on_findings:
                raise ValueError("--production-only and --fail-on-findings require an inventory scan")
            target, packages, findings = None, [], []
        else:
            target, packages = load_inventory(args.inventory, production_only=args.production_only)
            findings = get_findings(packages)
        report = {
            "schema_version": 1,
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "target": target,
            "inventory": args.inventory.name if args.inventory else None,
            "production_only": args.production_only,
            "packages_checked": len(packages),
            "findings": findings,
            "releases": get_releases(repositories),
        }
        markdown = render_markdown(report)
        if args.report:
            write_report(args.report, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        if args.markdown:
            write_report(args.markdown, markdown)
            if args.releases_only:
                print(f"Checked releases for {len(repositories)} upstream repositories.")
            else:
                print(f"Checked {len(packages)} package versions and found {len(findings)} package/advisory matches.")
        else:
            print(markdown, end="")
    except (FeedError, OSError, ValueError) as error:
        print(f"Patchwatch failed. {error}", file=sys.stderr)
        return 2

    return int(bool(findings) and args.fail_on_findings)


if __name__ == "__main__":
    sys.exit(main())
