"""Read exact package versions from a local inventory."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class InventoryError(ValueError):
    """The inventory could not be read or contains unsupported entries."""


@dataclass(frozen=True, order=True)
class Package:
    ecosystem: str
    name: str
    version: str


_NPM_FILENAMES = {"package-lock.json", "npm-shrinkwrap.json", ".package-lock.json"}
_SIMPLE_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_NPM_PART = r"[A-Za-z0-9][A-Za-z0-9._~-]*"
_PACKAGE_NAMES = {
    "npm": rf"(?:@{_NPM_PART}/)?{_NPM_PART}",
    "PyPI": r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?",
    "Go": rf"{_SIMPLE_NAME}(?:/{_SIMPLE_NAME})*",
    "crates.io": _SIMPLE_NAME,
    "RubyGems": _SIMPLE_NAME,
    "Maven": rf"{_SIMPLE_NAME}:{_SIMPLE_NAME}",
    "NuGet": _SIMPLE_NAME,
    "Packagist": rf"{_SIMPLE_NAME}/{_SIMPLE_NAME}",
    "Hex": _SIMPLE_NAME,
    "Pub": _SIMPLE_NAME,
}
_SEMVER_NUMBER = r"(?:0|[1-9][0-9]*)"
_SEMVER_SUFFIX = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_SEMVER = re.compile(
    rf"{_SEMVER_NUMBER}\.{_SEMVER_NUMBER}\.{_SEMVER_NUMBER}"
    rf"(?:-{_SEMVER_SUFFIX})?(?:\+{_SEMVER_SUFFIX})?"
)
_EXACT_VERSION = re.compile(r"[vV]?[0-9][A-Za-z0-9._+!~\-]*")
_VERSION_WILDCARD = re.compile(r"\.[xX](?:$|[.-])")


def normalize_name(ecosystem: str, name: str) -> str:
    """Normalize names that OSV compares without regard to exact spelling."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "NuGet":
        return name.lower()
    if ecosystem == "crates.io":
        return name.lower().replace("_", "-")
    return name


def _package(ecosystem: object, name: object, version: object, location: str) -> Package:
    if not isinstance(ecosystem, str) or ecosystem not in _PACKAGE_NAMES:
        supported = ", ".join(sorted(_PACKAGE_NAMES))
        raise InventoryError(f"{location} requires a supported ecosystem ({supported})")
    if (
        not isinstance(name, str)
        or len(name) > 256
        or not re.fullmatch(_PACKAGE_NAMES[ecosystem], name)
    ):
        raise InventoryError(f"{location} requires a valid {ecosystem} package name")
    if not isinstance(version, str) or len(version) > 256:
        raise InventoryError(f"{location} requires an exact installed version")
    if ecosystem in {"npm", "crates.io", "Hex", "Pub"}:
        exact_version = _SEMVER.fullmatch(version)
    else:
        exact_version = _EXACT_VERSION.fullmatch(version) and not _VERSION_WILDCARD.search(version)
    if not exact_version:
        raise InventoryError(f"{location} requires an exact installed version")
    return Package(ecosystem, normalize_name(ecosystem, name), version)


def _object_from_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise InventoryError(f"Inventory contains a duplicate JSON key {key[:100]!r}")
        result[key] = value
    return result


def _is_local_link(resolved: object, entries: dict) -> bool:
    if not isinstance(resolved, str) or not resolved:
        return False
    path = PurePosixPath(resolved)
    if (
        path.is_absolute()
        or not path.parts
        or ".." in path.parts
        or "node_modules" in path.parts
    ):
        return False
    return isinstance(entries.get(path.as_posix()), dict)


def _npm_packages(data: dict, production_only: bool) -> list[Package]:
    version = data.get("lockfileVersion")
    if type(version) is not int or version not in {2, 3}:
        raise InventoryError("npm lockfiles must use lockfileVersion 2 or 3")
    entries = data.get("packages")
    if not isinstance(entries, dict):
        raise InventoryError("npm lockfile must contain a packages object")

    packages = set()
    for location, entry in entries.items():
        if not isinstance(entry, dict):
            raise InventoryError(f"invalid npm lockfile entry {location[:120]!r}")
        _, separator, installed_name = f"/{location}".rpartition("/node_modules/")
        if not separator:
            continue
        label = f"npm lockfile entry {location[:120]!r}"
        if production_only and entry.get("dev") is True and entry.get("devOptional") is not True:
            continue
        resolved = entry.get("resolved")
        if entry.get("link") is True:
            if not _is_local_link(resolved, entries):
                raise InventoryError(f"{label} links outside this lockfile. Use a deployment inventory")
            # Local source has no registry identity. Its registry dependencies have their own entries.
            continue
        if resolved is not None and (
            not isinstance(resolved, str) or not resolved.startswith(("https://", "http://"))
        ):
            raise InventoryError(f"{label} uses a non-registry source. Use a deployment inventory")
        packages.add(_package("npm", entry.get("name", installed_name), entry.get("version"), label))
    return sorted(packages)


def _deployment_packages(data: dict) -> tuple[str | None, list[Package]]:
    target = data.get("target")
    if target is not None and (
        not isinstance(target, str) or not target.strip() or len(target) > 300 or not target.isprintable()
    ):
        raise InventoryError("deployment target must be a short, single-line display label")
    entries = data.get("packages")
    if not isinstance(entries, list) or not entries:
        raise InventoryError("deployment inventory must contain a non-empty packages array")

    packages = set()
    for index, entry in enumerate(entries):
        label = f"deployment inventory packages[{index}]"
        if not isinstance(entry, dict):
            raise InventoryError(f"{label} must be an object")
        packages.add(_package(entry.get("ecosystem"), entry.get("name"), entry.get("version"), label))
    return target.strip() if target is not None else None, sorted(packages)


def load_inventory(path: Path, *, production_only: bool = False) -> tuple[str | None, list[Package]]:
    """Read an npm v2/v3 lockfile or an explicit deployment JSON inventory."""
    path = Path(path)
    try:
        with path.open(encoding="utf-8-sig") as file:
            data = json.load(file, object_pairs_hook=_object_from_pairs)
    except InventoryError:
        raise
    except (OSError, ValueError, RecursionError) as error:
        raise InventoryError(f"Could not read inventory {str(path)!r} ({error})") from error
    if not isinstance(data, dict):
        raise InventoryError("inventory must be a JSON object")
    if path.name in _NPM_FILENAMES or "lockfileVersion" in data:
        return None, _npm_packages(data, production_only)
    if production_only:
        raise InventoryError("--production-only applies to npm lockfiles")
    return _deployment_packages(data)
