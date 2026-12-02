"""Read package advisories and release metadata from fixed public APIs."""

from __future__ import annotations

import json
import os
import re
from http.client import HTTPException
from itertools import islice
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from inventory import Package, normalize_name


OSV_API = "https://api.osv.dev/v1"
GITHUB_API = "https://api.github.com"
QUERY_BATCH_SIZE = 100
MAX_PAGE_REQUESTS = 30
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_WATCHLIST_BYTES = 64 * 1024
REPOSITORY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}")


class FeedError(RuntimeError):
    """The upstream API could not provide a complete, usable response."""


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _request_json(
    url: str, *, payload: dict | None = None, allow_missing: bool = False, expected_type: type = dict
) -> dict | list | None:
    headers = {"User-Agent": "Patchwatch/1.0", "Accept": "application/json"}
    source = "OSV"
    if url.startswith(f"{GITHUB_API}/"):
        source = "GitHub"
        headers["Accept"] = "application/vnd.github+json"
        headers["X-GitHub-Api-Version"] = "2026-03-10"
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"

    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = Request(url, data=data, headers=headers)

    try:
        with build_opener(_RejectRedirects()).open(request, timeout=30) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        exc.close()
        if allow_missing and exc.code == 404:
            return None
        if 300 <= exc.code < 400:
            raise FeedError(f"{source} redirected the request. Check the upstream project name.") from exc
        raise FeedError(f"{source} returned HTTP {exc.code}.") from exc
    except (OSError, HTTPException) as exc:
        raise FeedError(f"Could not reach {source}.") from exc

    if len(raw) > MAX_RESPONSE_BYTES:
        raise FeedError(f"{source} response exceeded the size limit.")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise FeedError(f"{source} returned malformed JSON.") from exc
    if not isinstance(body, expected_type):
        raise FeedError(f"{source} returned an unexpected response.")
    return body


def _get_advisory_ids(packages: list[Package]) -> dict[Package, set[str]]:
    results: dict[Package, set[str]] = {}
    iterator = iter(sorted(set(packages)))
    while batch := list(islice(iterator, QUERY_BATCH_SIZE)):
        pending = {package: {} for package in batch}
        seen_tokens: dict[Package, set[str]] = {package: set() for package in batch}
        for _ in range(MAX_PAGE_REQUESTS):
            queries = [
                {
                    "package": {"name": package.name, "ecosystem": package.ecosystem},
                    "version": package.version,
                    **page,
                }
                for package, page in pending.items()
            ]
            response = _request_json(f"{OSV_API}/querybatch", payload={"queries": queries})
            entries = response.get("results") if response is not None else None
            if not isinstance(entries, list) or len(entries) != len(pending):
                raise FeedError("OSV returned an unexpected number of package results.")

            next_page = {}
            for package, entry in zip(pending, entries):
                if not isinstance(entry, dict) or not isinstance(entry.get("vulns", []), list):
                    raise FeedError("OSV returned an invalid package result.")
                for advisory in entry.get("vulns", []):
                    identifier = advisory.get("id") if isinstance(advisory, dict) else None
                    if not isinstance(identifier, str) or not ADVISORY_ID.fullmatch(identifier):
                        raise FeedError("OSV returned an invalid advisory identifier.")
                    results.setdefault(package, set()).add(identifier)

                token = entry.get("next_page_token", "")
                if not isinstance(token, str) or token in seen_tokens[package]:
                    raise FeedError("OSV returned an invalid pagination token.")
                if token:
                    next_page[package] = {"page_token": token}
                    seen_tokens[package].add(token)

            if not next_page:
                break
            pending = next_page
        else:
            raise FeedError("OSV pagination exceeded the request limit.")
    return results


def _objects(record: dict, key: str) -> list[dict]:
    values = record.get(key, [])
    if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
        raise FeedError(f"OSV returned an invalid {key} field.")
    return values


def _fixed_versions(advisory: dict, package: Package) -> list[str]:
    versions = set()
    package_name = normalize_name(package.ecosystem, package.name)
    for affected in _objects(advisory, "affected"):
        identity = affected.get("package")
        if not isinstance(identity, dict) or identity.get("ecosystem") != package.ecosystem:
            continue
        name = identity.get("name")
        if not isinstance(name, str) or normalize_name(package.ecosystem, name) != package_name:
            continue
        for interval in _objects(affected, "ranges"):
            if interval.get("type") not in {"ECOSYSTEM", "SEMVER"}:
                continue
            for event in _objects(interval, "events"):
                fixed_version = event.get("fixed")
                if isinstance(fixed_version, str) and fixed_version:
                    versions.add(fixed_version)
    return sorted(versions)


def _optional_text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def get_findings(packages: list[Package]) -> list[dict]:
    """Check locked versions. Listed fixes can span multiple release lines."""
    package_matches = _get_advisory_ids(packages)
    identifiers = sorted(set().union(*package_matches.values()))
    advisories = {}
    for identifier in identifiers:
        advisory = _request_json(f"{OSV_API}/vulns/{identifier}")
        if advisory is None or advisory.get("id") != identifier:
            raise FeedError("OSV returned a mismatched advisory identifier.")
        advisories[identifier] = advisory

    findings = []
    for package, matches in package_matches.items():
        for identifier in sorted(matches):
            advisory = advisories[identifier]
            if advisory.get("withdrawn"):
                continue
            aliases = advisory.get("aliases", [])
            if not isinstance(aliases, list) or any(not isinstance(alias, str) for alias in aliases):
                raise FeedError("OSV returned an invalid aliases field.")
            findings.append({
                "ecosystem": package.ecosystem,
                "name": package.name,
                "version": package.version,
                "id": identifier,
                "aliases": sorted(set(aliases)),
                "fixed_versions": _fixed_versions(advisory, package),
                "summary": _optional_text(advisory.get("summary")),
                "modified": _optional_text(advisory.get("modified")),
                "url": f"https://osv.dev/vulnerability/{identifier}",
            })
    return findings


def validate_repository(name: str, *, label: str = "Repository") -> str:
    """Validate a repository name before using it as a GitHub URL path."""
    if not isinstance(name, str) or not REPOSITORY_NAME.fullmatch(name):
        raise ValueError(f"{label} must be a GitHub owner/repository name.")
    repository = name.split("/", 1)[1]
    if repository in {".", ".."} or repository.lower().endswith(".git"):
        raise ValueError(f"{label} must be a GitHub owner/repository name.")
    return name


def _validated_repositories(repositories: object) -> list[str]:
    if not isinstance(repositories, list):
        raise ValueError("The watchlist repositories field must be an array of owner/repository names.")
    unique_names = {}
    for index, name in enumerate(repositories, start=1):
        name = validate_repository(name, label=f"Watchlist entry {index}")
        unique_names.setdefault(name.lower(), name)
    return list(unique_names.values())


def load_watchlist(path: Path) -> list[str]:
    """Read an optional project list in GitHub owner/repository form."""
    try:
        with path.open("rb") as file:
            raw = file.read(MAX_WATCHLIST_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"Could not read the watchlist at {path}: {exc.strerror}.") from exc
    if len(raw) > MAX_WATCHLIST_BYTES:
        raise ValueError("The watchlist exceeds 64 KiB.")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"The watchlist at {path} is not valid JSON.") from exc
    if not isinstance(body, dict) or "repositories" not in body:
        raise ValueError("The watchlist must be a JSON object with a repositories field.")
    return _validated_repositories(body["repositories"])


def get_releases(repositories: list[str]) -> list[dict]:
    """Return GitHub's latest full release for each explicitly watched project."""
    results = []
    for repository in _validated_repositories(repositories):
        release = _request_json(f"{GITHUB_API}/repos/{repository}/releases/latest", allow_missing=True)
        if release is None:
            results.append({
                "repository": repository,
                "tag": None,
                "published_at": None,
                "url": None,
                "status": "unavailable",
            })
            continue
        tag = release.get("tag_name")
        published = release.get("published_at")
        if not isinstance(tag, str) or not tag or not isinstance(published, str) or not published:
            raise FeedError(f"GitHub returned an incomplete release for {repository}.")
        results.append({
            "repository": repository,
            "tag": tag,
            "published_at": published,
            "url": f"https://github.com/{repository}/releases/tag/{quote(tag, safe='')}",
            "status": "available",
        })
    return results
