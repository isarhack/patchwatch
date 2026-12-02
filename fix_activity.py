"""Find mentions of published dependency advisories in GitHub activity."""

from __future__ import annotations

import re
from urllib.parse import urlencode

import feeds
from feeds import ADVISORY_ID, FeedError, validate_repository


ACTIVITY_LIMIT = 100
COMMIT_SHA = re.compile(r"(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})")


def _activity_page(repository: str, kind: str, parameters: dict) -> list[dict]:
    query = urlencode({**parameters, "per_page": ACTIVITY_LIMIT})
    url = f"{feeds.GITHUB_API}/repos/{repository}/{kind}?{query}"
    response = feeds._request_json(url, expected_type=list)
    if (
        not isinstance(response, list)
        or len(response) > ACTIVITY_LIMIT
        or any(not isinstance(entry, dict) for entry in response)
    ):
        raise FeedError(f"GitHub returned invalid {kind} metadata.")
    return response


def _matching_ids(message: str, pattern: re.Pattern, aliases: dict[str, set[str]]) -> list[str]:
    return sorted({
        advisory_id
        for mention in pattern.finditer(message)
        for advisory_id in aliases[mention.group().lower()]
    })


def get_matching_activity(repository: str, since: str, findings: list[dict]) -> dict:
    """Check one page each of default-branch commits and open pull requests."""
    repository = validate_repository(repository)
    result = {
        "commits_checked": 0,
        "pull_requests_checked": 0,
        "limit_per_kind": ACTIVITY_LIMIT,
        "commits": [],
        "pull_requests": [],
    }
    if not findings:
        return result

    aliases: dict[str, set[str]] = {}
    for finding in findings:
        advisory_id = finding["id"]
        for name in (advisory_id, *finding["aliases"]):
            if ADVISORY_ID.fullmatch(name):
                aliases.setdefault(name.lower(), set()).add(advisory_id)
    if not aliases:
        raise FeedError("The published advisories have no valid identifiers.")
    terms = "|".join(re.escape(alias) for alias in sorted(aliases))
    # A trailing sentence period is a delimiter, but a dot inside another ID is not.
    pattern = re.compile(rf"(?<![\w-])(?<![\w-]\.)(?:{terms})(?![\w-]|\.[\w-])", re.ASCII | re.IGNORECASE)

    commits = _activity_page(repository, "commits", {"since": since})
    result["commits_checked"] = len(commits)
    for entry in commits:
        sha = entry.get("sha")
        commit = entry.get("commit")
        message = commit.get("message") if isinstance(commit, dict) else None
        if not isinstance(sha, str) or not COMMIT_SHA.fullmatch(sha) or not isinstance(message, str):
            raise FeedError("GitHub returned invalid commit metadata.")
        advisory_ids = _matching_ids(message, pattern, aliases)
        if advisory_ids:
            result["commits"].append({
                "id": sha,
                "url": f"https://github.com/{repository}/commit/{sha}",
                "advisory_ids": advisory_ids,
            })

    pull_requests = _activity_page(repository, "pulls", {"state": "open", "sort": "updated", "direction": "desc"})
    result["pull_requests_checked"] = len(pull_requests)
    for entry in pull_requests:
        number = entry.get("number")
        title = entry.get("title")
        body = entry.get("body")
        if type(number) is not int or number < 1 or not isinstance(title, str) or (
            body is not None and not isinstance(body, str)
        ):
            raise FeedError("GitHub returned invalid pull request metadata.")
        advisory_ids = _matching_ids(f"{title}\n{body or ''}", pattern, aliases)
        if advisory_ids:
            result["pull_requests"].append({
                "id": number,
                "url": f"https://github.com/{repository}/pull/{number}",
                "advisory_ids": advisory_ids,
            })
    return result
