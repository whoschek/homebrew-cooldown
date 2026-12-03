#!/usr/bin/env python3

# Copyright 2026 Wolfgang Hoschek AT mac DOT com
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Prints the name of Homebrew packages that can be upgraded without pulling in transitive dependencies with age < N days.

This can help to reduce the risk of supply chain attacks or teething issues around critical releases, similar to uv's
`exclude-newer-than` and pip's `--uploaded-prior-to` and dependabot's `cooldown`. For some background see
https://nesbitt.io/2026/03/04/package-managers-need-to-cool-down.html

Package age loosely corresponds to how many days ago a package version was released.
More precisely, package age is determined by the most recent git commit touching the local Homebrew tap definition file. If
that timestamp cannot be determined, the age is reported as unknown.
`--ignore-age=package1,package2` bypasses those packages' age checks, retaining their real ages in the output. Their
dependencies are still checked. A leading section shows matching packages from the loaded metadata; unknown names are skipped.

Output section `Proposed upgrade command for leaf formulae and casks (not executed)`:
- Lists the subset of `brew outdated` formulae that are either in `brew leaves` or installed leaf casks.
- A leaf formula is an installed formula that no other installed formula or cask depends on.
- A leaf cask is an installed cask that no other installed cask depends on.
- Except an item is included only if:
1. the formula age is known and is at least `--min-age-days` (which is an integer that defaults to 7, 0 is also valid);
2. every transitive Homebrew dependency age is known; and
3. if transitive Homebrew dependencies exist, the newest dependency age is also at least `--min-age-days`.
If a formula has no transitive runtime dependencies, or a cask has no Homebrew cask or formula dependencies, only its own age is
checked.
For formulae, dependency checks include the current candidate formula's required dependencies, including dependencies that
Homebrew would newly install during `brew upgrade`.

Output sections:
- Output section `Leaf and non-leaf packages`: lists every outdated entry reported by `brew outdated`.
  With `--upstream-links`, each row includes GitHub advisory and release links or the package homepage.
- Output section `Leaf and non-leaf packages that are vulnerable and have a fix available`: lists outdated formulae with an
  open OSV.dev vulnerability at or above `--vulnerable-severity` (`unknown|low|medium|high|critical|none`, default: `low`)
  for which a fix has been released. The outdated formulae are scanned together with `brew vulns --fix-available --json`.
  Use 'unknown' to include both rated and unrated advisories, or 'none' to skip the vulnerability scan and omit its
  corresponding output section.
- Output section `Leaf formulae and casks`: lists the subset of `brew outdated`
  formulae that are either in `brew leaves` or installed leaf casks.
- Each package line starts with Homebrew's verbose outdated line when available, otherwise a synthesized verbose-style line,
  and then shows the package age, for example `11 days ago`, or `unknown age` if the tap timestamp cannot be determined.
- If the newest transitive Homebrew dependency is newer than the package itself, the line also shows
  `dependency-name X days ago`.
- The reported number of days is a rounded down integer, for example 23h ago prints '0 days ago', 24h ago prints '1 day ago'.

Example output:
Leaf and non-leaf packages:
harfbuzz (13.2.1) < 14.0.0 (1 day ago)
iterm2 (3.5.0) != 3.5.1 (9 days ago)
jpeg-turbo (3.1.4) < 3.1.4.1 (5 days ago)
ocrmypdf (17.4.0) < 17.4.0_1 (11 days ago, harfbuzz 1 day ago)
uv (0.11.2) < 0.11.3 (7 days ago)

Leaf and non-leaf packages that are vulnerable and have a fix available [severity >= low]:
##### Warning: Vulnerability scans do not scan casks: iterm2
##### Vulnerability Scan Summary: 0 matches, 4 formulae checked, 0 skipped, 1 cask out of scope

Leaf formulae and casks:
iterm2 (3.5.0) != 3.5.1 (9 days ago)
ocrmypdf (17.4.0) < 17.4.0_1 (11 days ago, harfbuzz 1 day ago)
uv (0.11.2) < 0.11.3 (7 days ago)

Proposed upgrade command for leaf formulae and casks (not executed): brew upgrade --dry-run iterm2 uv
"""

from __future__ import (
    annotations,
)
import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from concurrent.futures import (
    as_completed,
)
from concurrent.futures.thread import (
    ThreadPoolExecutor,
)
from datetime import (
    datetime,
    timezone,
)
from functools import (
    cache,
)
from typing import (
    Any,
    TypedDict,
    cast,
)

SOURCE_TAP_GIT = "TAP"

MIN_PYTHON_VERSION = (3, 9)
if sys.version_info < MIN_PYTHON_VERSION:
    print(f"ERROR: This program requires Python version >= {'.'.join(map(str, MIN_PYTHON_VERSION))}!")
    sys.exit(3)


def main() -> int:
    """Render the outdated package report and proposed upgrade command.

    Assumes Homebrew is installed and reachable in PATH. All sections share computed ages. Ignored packages retain their
    real ages for display while bypassing age checks; their transitive dependencies are still checked.
    """

    brew = shutil.which("brew")
    if not brew:
        print("brew not found in PATH", file=sys.stderr)
        return 1

    cli_args = _parse_cli_args(sys.argv[1:])
    min_age_days = cli_args["min_age_days"]
    ignore_age = cli_args["ignore_age"]
    outdated = _run_brew_json(brew, ["outdated", "--json=v2"])
    verbose_output = _run_brew(brew, ["outdated", "--verbose"]).strip()
    leaves_output = _run_brew(brew, ["leaves"])
    leaf_formula_tokens = frozenset(line.strip() for line in leaves_output.splitlines() if line.strip())
    lines = verbose_output.splitlines() if verbose_output else _fallback_verbose_lines(outdated)
    if not lines:
        return 0

    formula_names = [entry["name"] for entry in outdated.get("formulae", [])]
    formula_by_name, cask_by_token = _load_root_metadata(brew, formula_names)
    info_by_token = _load_outdated_info(brew, formula_by_name, cask_by_token)
    ignore_age = ignore_age.intersection(info_by_token)
    ignored_tokens = ignore_age.union(
        token for token, info in info_by_token.items() if not ignore_age.isdisjoint(_formula_identity_tokens(info))
    )
    age_by_token = _build_age_by_token(outdated, info_by_token, ignored_tokens)
    if cli_args["ignore_age"]:
        print("# Ignored packages and their real ages:")
        for token in sorted(ignore_age):
            age = age_by_token[token]
            label = _age_info_label(age["days"], source=age["source"])["label"]
            print(f"{_package_version_line(token, info_by_token[token])} ({label})")
        print()

    leaf_cask_tokens = _leaf_cask_tokens(info_by_token)
    selected_tokens = _preferred_upgrade_tokens(
        outdated,
        leaf_formula_tokens=leaf_formula_tokens,
        leaf_cask_tokens=leaf_cask_tokens,
    )
    rendered_lines = _rendered_report_lines(lines, age_by_token)
    upgrade_candidates: list[str] = []
    formula_rows: list[tuple[str, list[str]]] = []

    print("# Leaf and non-leaf packages:")
    for index, line in enumerate(rendered_lines):
        token = _extract_token(line)
        age_info = age_by_token.get(token)
        # Homebrew uses "<" for formulae and "!=" for casks. The JSON fallback lists formulae first.
        is_formula = " < " in line if verbose_output else index < len(formula_names)
        if is_formula:
            # Homebrew groups installed kegs by full name, e.g. "jq (1.5, 1.6), user/tools/jq (1.7) < 1.8".
            installed = line.partition(" < ")[0]
            names = [_extract_token(group) for group in installed.split("), ")]
            formula_rows.append((line, names))
            metadata = formula_by_name
        else:
            names = [token]
            metadata = cask_by_token
        if cli_args["upstream_links"]:
            urls = [url for name in names for url in _upstream_links(metadata.get(name, {}))]
            line += f" ({' '.join(dict.fromkeys(urls)) or 'upstream URL unavailable'})"
        print(line)
        if (
            age_info is not None
            and token in selected_tokens
            and _is_upgrade_candidate(age_info, min_age_days=min_age_days, ignore_age=token in ignored_tokens)
        ):
            upgrade_candidates.append(token)

    vulnerable_severity = cli_args["vulnerable_severity"]
    if vulnerable_severity != "none":
        print()
        print(
            f"# Leaf and non-leaf packages that are vulnerable and have a fix available [severity >= {vulnerable_severity}]:"
        )
        matches, unassessed = _find_vulnerable_formulae(brew, formula_names, vulnerable_severity)
        for line, names in formula_rows:
            if not matches.isdisjoint(names):
                print(line)
        if unassessed:
            print(f"##### Warning: Vulnerability scan incomplete for: {', '.join(sorted(unassessed))}")
        checked = len(set(formula_names) - unassessed)
        casks = outdated.get("casks", [])
        cask_names = sorted(name for entry in casks if (name := entry.get("name") or entry.get("token")))
        if cask_names:
            print(f"##### Warning: Vulnerability scans do not scan casks: {', '.join(cask_names)}")
        print(
            f"##### Vulnerability Scan Summary: {len(matches)} {'match' if len(matches) == 1 else 'matches'}, "
            f"{checked} {'formula' if checked == 1 else 'formulae'} checked, "
            f"{len(unassessed)} skipped, {len(casks)} {'cask' if len(casks) == 1 else 'casks'} out of scope"
        )

    print()
    print("# Leaf formulae and casks:")
    for line in rendered_lines:
        token = _extract_token(line)
        if token in selected_tokens:
            print(line)

    print()
    if upgrade_candidates:
        upgrade_cmd = "brew upgrade --dry-run " + " ".join(shlex.quote(token) for token in upgrade_candidates)
    else:
        upgrade_cmd = "<None>"
    print(f"# Proposed upgrade command for leaf formulae and casks (not executed): {upgrade_cmd}")
    return 0


class RuntimeDependencyStatus(TypedDict):
    """Describe newest-runtime-dependency metadata for upgrade gating.

    Assumes the script computes release ages separately from graph traversal. Keeping these fields typed makes the fail-
    closed candidate decision explicit and checkable.
    """

    has_runtime_dependencies: bool
    has_unknown_runtime_dependency_age: bool
    newest_runtime_dependency_days: int | None
    label_dependency: tuple[str, int, str] | None


class AgeInfo(TypedDict):
    """Describe one rendered age plus provenance and gating metadata.

    Assumes every known age comes from exactly one metadata source. Keeping the rendered label and raw fields together lets
    package and dependency output stay consistent while upgrade gating remains explicit.
    """

    days: int | None
    label: str
    source: str | None
    has_runtime_dependencies: bool
    has_unknown_runtime_dependency_age: bool
    newest_runtime_dependency_days: int | None


class ParsedCliArgs(TypedDict):
    min_age_days: int
    ignore_age: frozenset[str]
    vulnerable_severity: str
    upstream_links: bool


def _parse_cli_args(args: list[str]) -> ParsedCliArgs:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--min-age-days",
        type=_parse_nonnegative_int,
        default=7,
        help="Minimum age in days required for proposed upgrades. Default: 7.",
    )
    parser.add_argument(
        "--ignore-age",
        type=lambda value: frozenset(package.strip() for package in value.strip().split(",")).difference({""}),
        default=frozenset(),
        metavar="PACKAGES",
        help="Comma-separated package names to ignore when calculating the proposed upgrade command. "
        "Their transitive dependencies are still checked independently. Default: ''.",
    )
    parser.add_argument(
        "--vulnerable-severity",
        choices=("unknown", "low", "medium", "high", "critical", "none"),
        default="low",
        help="Minimum severity to report for open OSV.dev vulnerabilities with a released fix (default: %(default)s). "
        "Use 'unknown' to include both rated and unrated advisories, or 'none' to skip the vulnerability scan and omit its "
        "corresponding output section.",
    )
    parser.add_argument(
        "--upstream-links",
        action="store_true",
        help="Append upstream links in parentheses to each row in the 'Leaf and non-leaf packages' section.",
    )
    namespace = parser.parse_args(args)
    return {
        "min_age_days": namespace.min_age_days,
        "ignore_age": namespace.ignore_age,
        "vulnerable_severity": namespace.vulnerable_severity,
        "upstream_links": namespace.upstream_links,
    }


def _parse_nonnegative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return parsed


def _preferred_upgrade_tokens(
    outdated: dict[str, Any],
    leaf_formula_tokens: frozenset[str],
    leaf_cask_tokens: frozenset[str],
) -> frozenset[str]:
    """Return the filtered set shown in the second section and upgrade proposal.

    Assumes formula leaves come from `brew leaves`, while cask leaves are derived from the installed cask dependency
    closure. Only outdated installed leaf casks are eligible top-level cask proposals.
    """

    tokens = set(leaf_formula_tokens)
    for entry in outdated.get("casks", []):
        token = entry.get("name") or entry.get("token")
        if isinstance(token, str) and token in leaf_cask_tokens:
            tokens.add(token)
    return frozenset(tokens)


def _rendered_report_lines(
    lines: list[str],
    age_by_token: dict[str, AgeInfo],
) -> list[str]:
    """Return report lines with age labels appended when known.

    Assumes each verbose Homebrew line starts with the package token. Rendering the labels once keeps ages consistent
    across report sections.
    """

    rendered_lines: list[str] = []
    for line in lines:
        token = _extract_token(line)
        age_info = age_by_token.get(token)
        age_label = age_info["label"] if age_info else None
        if age_label:
            rendered_lines.append(f"{line} ({age_label})")
        else:
            rendered_lines.append(line)
    return rendered_lines


def _run_brew_json(brew: str, args: list[str]) -> dict[str, Any]:
    """Run a Homebrew command and parse its stdout as a JSON object.

    Assumes the invoked subcommand emits JSON when the passed arguments request it. Rejecting non-object payloads keeps the
    downstream field access predictable.
    """

    stdout = _run_brew(brew, args)
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        print(f"failed to parse JSON from: brew {' '.join(args)}", file=sys.stderr)
        raise SystemExit(1) from exc
    if not isinstance(payload, dict):
        print(f"expected JSON object from: brew {' '.join(args)}", file=sys.stderr)
        raise SystemExit(1)
    return cast(dict[str, Any], payload)


def _run_brew(brew: str, args: list[str]) -> str:
    """Return stdout for a Homebrew metadata query, inheriting stderr and propagating a nonzero exit status."""

    proc = _brew_result(brew, args)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)
    return proc.stdout


def _brew_result(brew: str, args: list[str], *, stderr: int | None = None) -> subprocess.CompletedProcess[str]:
    """Run a Homebrew metadata query with auto-update disabled."""
    env = os.environ.copy()
    env["HOMEBREW_NO_AUTO_UPDATE"] = "1"
    env["HOMEBREW_NO_COLOR"] = "1"
    return subprocess.run(
        [brew, *args],
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=stderr,
        text=True,
        env=env,
    )


def _find_vulnerable_formulae(brew: str, tokens: list[str], severity: str) -> tuple[set[str], set[str]]:
    """Scan named outdated formulae once for open advisories with released fixes and report any unassessed names.

    Homebrew can exit 1 for findings or an incomplete scan. Its JSON coverage identifies findings based on stale recipes.
    """
    if not tokens:
        return set(), set()  # Without names, brew vulns would scan every installed formula.
    names = set(tokens)
    severity_args = [] if severity == "unknown" else [f"--severity={severity}"]
    proc = _brew_result(brew, ["vulns", "--fix-available", "--json", *severity_args, *tokens])
    if proc.returncode not in (0, 1):
        return set(), names
    try:
        report = json.loads(proc.stdout)
        findings = report["findings"]
        complete = report["complete"]
        if not isinstance(findings, list) or not isinstance(complete, bool):
            return set(), names
        fixable: set[str] = set()
        for finding in findings:
            name, advisories = finding["formula"], finding["vulnerabilities"]
            if not isinstance(name, str) or not isinstance(advisories, list):
                return set(), names
            if advisories:  # Findings with only patched advisories have no open vulnerability.
                fixable.add(name)
        unassessed: set[str] = set()
        if not complete:
            unassessed = set(report["skipped_formulae"]).union(report["outdated_without_sbom"], report["unscanned_formulae"])
            if not unassessed or not unassessed.issubset(names):
                return set(), names
    except (json.JSONDecodeError, KeyError, TypeError):
        return set(), names
    if proc.returncode == 1 and not (fixable or unassessed):
        return set(), names
    return names.intersection(fixable).difference(unassessed), unassessed


def _load_root_metadata(brew: str, formula_names: list[str]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Index outdated formulae by full name and installed casks by token so same-named packages stay distinct."""
    formula_info = _run_brew_json(brew, ["info", "--json=v2", "--formula", *formula_names]) if formula_names else {}
    cask_info = _run_brew_json(brew, ["info", "--json=v2", "--installed", "--cask"])
    formulae = {f.get("full_name") or f["name"]: f for f in formula_info.get("formulae", [])}
    casks = {c["token"]: c for c in cask_info.get("casks", [])}
    return formulae, casks


def _load_outdated_info(
    brew: str, formulae: dict[str, dict[str, Any]], casks: dict[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Load detailed Homebrew metadata for outdated roots and their runtime dependencies.

    Assumes formula payloads expose runtime formula dependencies while installed casks expose direct cask and formula
    prerequisites. The helper expands the initial outdated roots and installed casks to the dependency closure so later
    age resolution and leaf-cask selection can inspect every referenced Homebrew package.
    """

    info_by_token: dict[str, dict[str, Any]] = {}

    for entry in formulae.values():
        _index_formula_info(info_by_token, entry)
    info_by_token.update(casks)

    attempted_formula_tokens: set[str] = set()
    attempted_cask_tokens: set[str] = set()
    pending_formula_tokens, pending_cask_tokens = _collect_missing_runtime_dependency_tokens(info_by_token)
    while pending_formula_tokens or pending_cask_tokens:
        pending_formula_tokens = [token for token in pending_formula_tokens if token not in attempted_formula_tokens]
        pending_cask_tokens = [token for token in pending_cask_tokens if token not in attempted_cask_tokens]
        if not pending_formula_tokens and not pending_cask_tokens:
            break
        if pending_formula_tokens:
            attempted_formula_tokens.update(pending_formula_tokens)
            dependency_info = _run_brew_json(brew, ["info", "--json=v2", *pending_formula_tokens])
            for entry in dependency_info.get("formulae", []):
                _index_formula_info(info_by_token, entry)
        if pending_cask_tokens:
            attempted_cask_tokens.update(pending_cask_tokens)
            dependency_info = _run_brew_json(brew, ["info", "--json=v2", "--cask", *pending_cask_tokens])
            for entry in dependency_info.get("casks", []):
                info_by_token[entry["token"]] = entry
        pending_formula_tokens, pending_cask_tokens = _collect_missing_runtime_dependency_tokens(info_by_token)

    return info_by_token


def _index_formula_info(
    info_by_token: dict[str, dict[str, Any]],
    entry: dict[str, Any],
) -> None:
    """Index one formula under every token Homebrew may report for it.

    Assumes dependency metadata can contain stale aliases after a formula rename.
    Mapping aliases and old names to the canonical payload lets dependency
    closure expansion converge while preserving one source of package metadata.
    """

    for token in _formula_identity_tokens(entry):
        info_by_token[token] = entry


def _formula_identity_tokens(entry: dict[str, Any]) -> tuple[str, ...]:
    """Return canonical and alias tokens for one Homebrew formula payload.

    Assumes `name` is the canonical token and `aliases`/`oldnames` are optional
    token lists. Keeping insertion order stable makes the canonical name first
    while removing duplicate aliases defensively.
    """

    tokens: list[str] = []
    seen: set[str] = set()
    values: list[Any] = [entry.get("name")]
    for key in ("aliases", "oldnames"):
        aliases = entry.get(key)
        if isinstance(aliases, str):
            values.append(aliases)
        elif isinstance(aliases, list):
            values.extend(aliases)

    for value in values:
        if isinstance(value, str) and value and value not in seen:
            tokens.append(value)
            seen.add(value)
    return tuple(tokens)


def _package_version_line(token: str, info: dict[str, Any]) -> str:
    """Format installed and available versions using Homebrew's outdated status.

    Assumes formula metadata stores stable versions and revisions separately, while cask versions are opaque strings.
    Using Homebrew's status avoids comparing version strings with incompatible version schemes.
    """
    if _is_cask_info(info):
        installed = info.get("installed") or "not installed"
        current = info.get("version") or "unknown"
    else:
        installed = ", ".join(entry["version"] for entry in info.get("installed", []) if entry.get("version")) or (
            "not installed" if "installed" in info else "unknown"
        )
        versions = info.get("versions") or {}
        current = versions.get("stable") or versions.get("head") or "unknown"
        revision = info.get("revision", 0)
        if versions.get("stable") and revision:
            current = f"{current}_{revision}"
    separator = "<" if info.get("outdated") else "="
    return f"{token} ({installed}) {separator} {current}"


def _build_age_by_token(
    outdated: dict[str, Any],
    info_by_token: dict[str, dict[str, Any]],
    ignore_age: frozenset[str] = frozenset(),
) -> dict[str, AgeInfo]:
    """Resolve rounded-down release ages and source labels for each token.

    Assumes each token can be processed independently from its package metadata. A second pass decorates each outdated
    formula or cask with the newest non-ignored dependency. Real ages remain unchanged, including unknown ages; dependency
    checks are retained so an ignored package with unknown age cannot bypass checks of its dependencies.
    """

    now = datetime.now(timezone.utc)
    age_by_token: dict[str, AgeInfo] = {}

    jobs: list[tuple[str, dict[str, Any]]] = []
    for entry in outdated.get("formulae", []):
        token = entry["name"]
        info = info_by_token.get(token, {})
        jobs.append((token, info))

    for entry in outdated.get("casks", []):
        token = entry.get("name") or entry.get("token")
        if not token:
            continue
        info = info_by_token.get(token, {})
        jobs.append((token, info))

    root_tokens = {token for token, _info in jobs}
    for token, info in info_by_token.items():
        if token in root_tokens:
            continue
        jobs.append((token, info))

    with ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as executor:
        future_map = {executor.submit(_resolve_age_label, info, now): token for token, info in jobs}
        for future in as_completed(future_map):
            token = future_map[future]
            try:
                age_by_token[token] = future.result()
            except Exception:
                age_by_token[token] = _age_info_label(None)

    for entry in outdated.get("formulae", []):
        token = entry["name"]
        age_info = age_by_token.get(token)
        age_days = age_info["days"] if age_info else None
        age_source = age_info["source"] if age_info else None
        dependency_status = _newest_runtime_dependency_status(token, info_by_token, age_by_token, ignore_age)
        age_by_token[token] = _age_info_label(
            age_days,
            source=age_source,
            newest_dependency=dependency_status["label_dependency"],
            has_runtime_dependencies=dependency_status["has_runtime_dependencies"],
            has_unknown_runtime_dependency_age=dependency_status["has_unknown_runtime_dependency_age"],
            newest_runtime_dependency_days=dependency_status["newest_runtime_dependency_days"],
        )

    for entry in outdated.get("casks", []):
        token = entry.get("name") or entry.get("token")
        if not token:
            continue
        age_info = age_by_token.get(token)
        age_days = age_info["days"] if age_info else None
        age_source = age_info["source"] if age_info else None
        dependency_status = _newest_runtime_dependency_status(token, info_by_token, age_by_token, ignore_age)
        age_by_token[token] = _age_info_label(
            age_days,
            source=age_source,
            newest_dependency=dependency_status["label_dependency"],
            has_runtime_dependencies=dependency_status["has_runtime_dependencies"],
            has_unknown_runtime_dependency_age=dependency_status["has_unknown_runtime_dependency_age"],
            newest_runtime_dependency_days=dependency_status["newest_runtime_dependency_days"],
        )

    return age_by_token


def _resolve_age_label(info: dict[str, Any], now: datetime) -> AgeInfo:
    """Build the display label and provenance for one outdated package version.

    Assumes the Homebrew tap file is the source of truth for package availability on this machine. Dependency suffixes are
    resolved separately once all package ages are known.
    """

    released_at, source = _resolve_release_timestamp(info)
    if released_at is None or source is None:
        return _age_info_label(None)

    if released_at.tzinfo is None:
        released_at = released_at.replace(tzinfo=timezone.utc)

    age_days = max(0, int((now - released_at).total_seconds() // 86400))
    return _age_info_label(age_days, source=source)


def _age_info_label(
    age_days: int | None,
    source: str | None = None,
    newest_dependency: tuple[str, int, str] | None = None,
    has_runtime_dependencies: bool = False,
    has_unknown_runtime_dependency_age: bool = False,
    newest_runtime_dependency_days: int | None = None,
) -> AgeInfo:
    """Format release age text for one package line.

    Assumes callers already rounded day counts down to integers. TAP provenance stays implicit in the visible label while
    remaining available internally, and dependency text is appended only when a transitive dependency is strictly newer than
    the package itself.
    """

    if age_days is None:
        return {
            "days": None,
            "label": "unknown age",
            "source": None,
            "has_runtime_dependencies": has_runtime_dependencies,
            "has_unknown_runtime_dependency_age": has_unknown_runtime_dependency_age,
            "newest_runtime_dependency_days": newest_runtime_dependency_days,
        }

    if not isinstance(source, str) or not source:
        raise ValueError("known ages require a source label")

    label = _format_days_with_source(age_days, source)
    if newest_dependency is not None:
        dependency_name, dependency_age_days, dependency_source = newest_dependency
        if dependency_age_days < age_days:
            label = f"{label}, {dependency_name} {_format_days_with_source(dependency_age_days, dependency_source)}"
    return {
        "days": age_days,
        "label": label,
        "source": source,
        "has_runtime_dependencies": has_runtime_dependencies,
        "has_unknown_runtime_dependency_age": has_unknown_runtime_dependency_age,
        "newest_runtime_dependency_days": newest_runtime_dependency_days,
    }


def _is_upgrade_candidate(age_info: AgeInfo, min_age_days: int = 7, ignore_age: bool = False) -> bool:
    """Check the package and its non-ignored dependencies against the cooldown.

    Assumes dependency metadata already excludes ignored ages. Bypassing the package's age check is equivalent to assigning
    max(365, min_age_days + 1) days, which always passes. Unknown non-ignored ages still fail closed.
    """

    age_days = age_info.get("days")
    if not ignore_age and (not isinstance(age_days, int) or age_days < min_age_days):
        return False

    has_runtime_dependencies = age_info.get("has_runtime_dependencies")
    has_unknown_runtime_dependency_age = age_info.get("has_unknown_runtime_dependency_age")
    newest_runtime_dependency_days = age_info.get("newest_runtime_dependency_days")
    if has_runtime_dependencies is False:
        return True
    if has_unknown_runtime_dependency_age is True:
        return False
    if not isinstance(newest_runtime_dependency_days, int):
        return False
    return newest_runtime_dependency_days >= min_age_days


def _format_days_with_source(age_days: int, source: str) -> str:
    unit = "day" if age_days == 1 else "days"
    s = f"{age_days} {unit} ago"
    if source == SOURCE_TAP_GIT:
        return s
    return f"{s} [{source}]"


def _resolve_release_timestamp(info: dict[str, Any]) -> tuple[datetime | None, str | None]:
    """Resolve the package release timestamp and source from metadata.

    Assumes Homebrew tap history is the source of truth for installed formula and cask availability, including Homebrew-only
    revision bumps. If the tap timestamp cannot be determined, the caller treats the age as unknown.
    """

    tap_timestamp = _tap_file_release_timestamp(info)
    if tap_timestamp is not None:
        return tap_timestamp, SOURCE_TAP_GIT
    return None, None


def _newest_runtime_dependency_status(
    token: str,
    info_by_token: dict[str, dict[str, Any]],
    age_by_token: dict[str, AgeInfo],
    ignore_age: frozenset[str] = frozenset(),
) -> RuntimeDependencyStatus:
    """Return age metadata for dependencies whose ages are not ignored.

    Assumes metadata contains the known dependency graph. Filter after traversing the entire graph so ignoring a package
    does not hide its dependencies. Unknown ages of remaining dependencies fail closed.
    """

    dependency_tokens = tuple(
        name for name in _transitive_runtime_dependency_tokens(token, info_by_token) if name not in ignore_age
    )
    if len(dependency_tokens) == 0:
        return {
            "has_runtime_dependencies": False,
            "has_unknown_runtime_dependency_age": False,
            "newest_runtime_dependency_days": None,
            "label_dependency": None,
        }

    has_unknown_runtime_dependency_age = False
    newest_runtime_dependency_days: int | None = None
    label_dependency: tuple[str, int, str] | None = None
    for dependency_name in dependency_tokens:
        if dependency_name == token:
            continue
        dependency_age_info = age_by_token.get(dependency_name)
        dependency_age_days = dependency_age_info["days"] if dependency_age_info else None
        dependency_age_source = dependency_age_info["source"] if dependency_age_info else None
        if not isinstance(dependency_age_days, int) or not isinstance(dependency_age_source, str):
            has_unknown_runtime_dependency_age = True
            continue
        if newest_runtime_dependency_days is None or dependency_age_days < newest_runtime_dependency_days:
            newest_runtime_dependency_days = dependency_age_days
            label_dependency = (
                dependency_name,
                dependency_age_days,
                dependency_age_source,
            )
    return {
        "has_runtime_dependencies": True,
        "has_unknown_runtime_dependency_age": has_unknown_runtime_dependency_age,
        "newest_runtime_dependency_days": newest_runtime_dependency_days,
        "label_dependency": label_dependency,
    }


def _runtime_dependency_tokens(info: dict[str, Any]) -> tuple[str, ...]:
    """Return dependency tokens exposed directly by a Homebrew package payload.

    Assumes formula `dependencies` describe the upgrade candidate, while installed runtime metadata describes the current
    install. Merging both keeps upgrade gating conservative when a new formula version adds required dependencies.
    """

    if _is_cask_info(info):
        return _cask_dependency_tokens(info)

    tokens = list(_declared_formula_dependency_tokens(info))
    seen = set(tokens)
    installed = info.get("installed")
    if not isinstance(installed, list) or len(installed) == 0:
        return tuple(tokens)

    latest_install = installed[0]
    if not isinstance(latest_install, dict):
        return tuple(tokens)
    runtime_dependencies = latest_install.get("runtime_dependencies")
    if not isinstance(runtime_dependencies, list):
        return tuple(tokens)
    for dependency in runtime_dependencies:
        if not isinstance(dependency, dict):
            continue
        full_name = dependency.get("full_name")
        if isinstance(full_name, str) and full_name and full_name not in seen:
            tokens.append(full_name)
            seen.add(full_name)
    return tuple(tokens)


def _declared_formula_dependency_tokens(info: dict[str, Any]) -> tuple[str, ...]:
    """Return direct required dependencies from current formula metadata.

    Assumes Homebrew's JSON `dependencies` field excludes build-only and test-only dependencies. These tokens describe
    the candidate formula after `brew update`, including dependencies that are not installed yet.
    """

    dependencies = info.get("dependencies")
    if not isinstance(dependencies, list):
        return ()
    return tuple(token for token in dependencies if isinstance(token, str) and token)


def _transitive_runtime_dependency_tokens(
    token: str,
    info_by_token: dict[str, dict[str, Any]],
) -> tuple[str, ...]:
    """Return the transitive Homebrew dependency closure for one package.

    Assumes formula payloads may mix candidate direct dependencies with installed runtime dependencies. Expanding through
    `info_by_token` includes not-yet-installed dependencies before proposing an upgrade.
    """

    root_info = info_by_token.get(token, {})
    pending = list(_runtime_dependency_tokens(root_info))
    seen: set[str] = set()
    ordered_tokens: list[str] = []

    while pending:
        dependency_token = pending.pop()
        if dependency_token == token or dependency_token in seen:
            continue
        seen.add(dependency_token)
        ordered_tokens.append(dependency_token)
        dependency_info = info_by_token.get(dependency_token)
        if dependency_info is None:
            continue
        pending.extend(_runtime_dependency_tokens(dependency_info))

    return tuple(ordered_tokens)


def _cask_dependency_tokens(info: dict[str, Any]) -> tuple[str, ...]:
    """Return direct Homebrew cask and formula dependencies declared by a cask.

    Assumes casks may list direct prerequisites under `depends_on.cask` and `depends_on.formula`. Returning both kinds
    lets the caller treat casks as first-class nodes in the dependency closure.
    """

    depends_on = info.get("depends_on")
    if not isinstance(depends_on, dict):
        return ()
    tokens: list[str] = []
    for dependency_key in ("cask", "formula"):
        dependencies = depends_on.get(dependency_key)
        if isinstance(dependencies, str) and dependencies:
            tokens.append(dependencies)
            continue
        if not isinstance(dependencies, list):
            continue
        tokens.extend(token for token in dependencies if isinstance(token, str) and token)
    return tuple(tokens)


def _collect_missing_runtime_dependency_tokens(
    info_by_token: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str]]:
    """Return dependency tokens that still need Homebrew info metadata.

    Assumes the current `info_by_token` map may already contain a subset of the dependency graph. Separating formula and
    cask tokens keeps follow-up `brew info` calls typed correctly while avoiding repeated metadata requests.
    """

    missing_formula_tokens: set[str] = set()
    missing_cask_tokens: set[str] = set()
    for info in info_by_token.values():
        if _is_cask_info(info):
            depends_on = info.get("depends_on")
            if not isinstance(depends_on, dict):
                continue
            for dependency_token in _dependency_value_tokens(depends_on.get("formula")):
                if dependency_token not in info_by_token:
                    missing_formula_tokens.add(dependency_token)
            for dependency_token in _dependency_value_tokens(depends_on.get("cask")):
                if dependency_token not in info_by_token:
                    missing_cask_tokens.add(dependency_token)
            continue
        for dependency_token in _runtime_dependency_tokens(info):
            if dependency_token not in info_by_token:
                missing_formula_tokens.add(dependency_token)
    return sorted(missing_formula_tokens), sorted(missing_cask_tokens)


def _dependency_value_tokens(value: Any) -> tuple[str, ...]:
    """Return dependency tokens from one Homebrew `depends_on` value.

    Assumes dependency values are either a token string or a list of token strings. Filtering here keeps cask dependency
    collection strict and reusable.
    """

    if isinstance(value, str) and value:
        return (value,)
    if not isinstance(value, list):
        return ()
    return tuple(token for token in value if isinstance(token, str) and token)


def _is_cask_info(info: dict[str, Any]) -> bool:
    """Return True when a metadata payload describes a Homebrew cask.

    Assumes cask payloads always include a `token`, while formula payloads use `name`. Using the payload shape avoids
    external type tags when traversing mixed dependency graphs.
    """

    token = info.get("token")
    return isinstance(token, str) and bool(token)


def _is_installed_cask_info(info: dict[str, Any]) -> bool:
    """Return True when a cask metadata payload represents an installed cask.

    Assumes `brew info --json=v2 --installed --cask` records the installed version string in `installed`, while
    non-installed casks report `null`. This lets leaf-cask selection stay scoped to installed casks only.
    """

    if not _is_cask_info(info):
        return False
    installed = info.get("installed")
    return isinstance(installed, str) and bool(installed)


def _leaf_cask_tokens(info_by_token: dict[str, dict[str, Any]]) -> frozenset[str]:
    """Return installed casks that no other installed cask depends on transitively.

    Assumes every installed cask closure can be expanded from direct cask and formula edges in `info_by_token`.
    Deriving leaves from those closures avoids a separate reverse-graph traversal while keeping the cask proposal set
    conservative.
    """

    installed_cask_tokens = {token for token, info in info_by_token.items() if _is_installed_cask_info(info)}
    non_leaf_cask_tokens: set[str] = set()
    for token in installed_cask_tokens:
        for dependency_token in _transitive_runtime_dependency_tokens(token, info_by_token):
            if dependency_token in installed_cask_tokens:
                non_leaf_cask_tokens.add(dependency_token)
    return frozenset(installed_cask_tokens.difference(non_leaf_cask_tokens))


@cache
def _tap_repo_path(tap: str) -> str | None:
    """Return the local repository path for a Homebrew tap.

    Assumes `brew --repo <tap>` is the canonical way to locate an installed tap checkout. Caching avoids repeated subprocess
    calls when many packages come from the same tap.
    """

    brew = shutil.which("brew")
    if brew is None:
        return None
    proc = _brew_result(brew, ["--repo", tap])
    if proc.returncode != 0:
        return None
    path = proc.stdout.strip()
    return path or None


def _tap_file_release_timestamp(info: dict[str, Any]) -> datetime | None:
    """Return the latest git commit timestamp for the package definition file.

    Assumes installed package availability is defined by the tap file revision, including Homebrew-only revision bumps. Using
    the latest commit touching that file covers the installed formulae and casks on this machine more accurately than remote
    artifact timestamps.
    """

    tap = info.get("tap")
    ruby_source_path = info.get("ruby_source_path")
    if not isinstance(tap, str) or not tap or not isinstance(ruby_source_path, str) or not ruby_source_path:
        return None

    repo_path = _tap_repo_path(tap)
    if repo_path is None:
        return None

    git = shutil.which("git")
    if git is None:
        return None
    proc = subprocess.run(
        [
            git,
            "--no-optional-locks",
            "-C",
            repo_path,
            "log",
            "-1",
            "--follow",
            "--format=%cI",
            "--",
            ruby_source_path,
        ],
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    value = proc.stdout.strip()
    if not value:
        return None
    try:
        return _parse_iso8601(value)
    except ValueError:
        return None


def _parse_iso8601(value: str) -> datetime:
    """Parse a git ISO 8601 timestamp into a `datetime`.

    Assumes a trailing `Z` denotes UTC. Replacing it with an explicit offset keeps parsing compatible with
    `datetime.fromisoformat`.
    """

    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _upstream_links(info: dict[str, Any]) -> list[str]:
    """Derive review links from Homebrew's upstream URLs, falling back to its homepage when no repository is recognizable."""
    urls: dict[str, dict[str, Any] | None] = info.get("urls") or {}
    head_url: str | None = (urls.get("head") or {}).get("url")
    stable_url: str | None = (urls.get("stable") or {}).get("url")
    homepage: str | None = info.get("homepage")
    for url in [head_url, stable_url, info.get("url"), homepage]:
        if isinstance(url, str):
            match = re.match(
                r"https://(github\.com|www\.github\.com|raw\.githubusercontent\.com)/([\w-]+/[\w.-]+)([/?#]|$)",
                url,
                re.ASCII,
            )
            if match:
                repo = "https://github.com/" + match[2].removesuffix(".git")
                return [f"{repo}/security/advisories", f"{repo}/releases"]
    return [homepage] if homepage else []


def _fallback_verbose_lines(outdated: dict[str, Any]) -> list[str]:
    """Synthesize verbose-style output when Homebrew emits no text lines.

    Assumes the JSON outdated payload remains authoritative for installed and candidate versions. Matching Homebrew's text
    shape keeps downstream token extraction unchanged.
    """

    lines: list[str] = []
    for entry in outdated.get("formulae", []):
        installed = ", ".join(entry.get("installed_versions") or [])
        current = entry.get("current_version") or "unknown"
        lines.append(f"{entry['name']} ({installed}) < {current}")

    for entry in outdated.get("casks", []):
        token = entry.get("name") or entry.get("token")
        if not token:
            continue
        installed = ", ".join(entry.get("installed_versions") or [])
        current = entry.get("current_version") or "unknown"
        lines.append(f"{token} ({installed}) < {current}")

    return lines


def _extract_token(line: str) -> str:
    """Extract the package token from one verbose output line.

    Assumes the token precedes either the first parenthesized version block or the first whitespace separator. This keeps
    lookups aligned with Homebrew's text output variants.
    """

    stripped = line.strip()
    if " (" in stripped:
        return stripped.split(" (", 1)[0]
    return stripped.split(maxsplit=1)[0]


if __name__ == "__main__":
    raise SystemExit(main())
