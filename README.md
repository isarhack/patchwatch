# Patchwatch

Patchwatch checks the versions in a repository lockfile or deployment inventory against public vulnerability advisories. It shows the installed version, advisory IDs, and published fixes, and can watch upstream GitHub releases for projects you choose.

## Language support

Patchwatch reads npm v2 and v3 lockfiles directly. Every ecosystem below also accepts a JSON inventory of exact resolved package versions. Include transitive dependencies in the inventory to check them alongside direct dependencies.

| Project | JSON `ecosystem` value |
| --- | --- |
| Java, Kotlin, and other JVM projects | `Maven` |
| JavaScript and TypeScript | `npm` |
| Python | `PyPI` |
| Go | `Go` |
| Rust | `crates.io` |
| Ruby | `RubyGems` |
| .NET projects, including C# and F# | `NuGet` |
| PHP projects using Composer | `Packagist` |
| Elixir and Erlang | `Hex` |
| Dart and Flutter | `Pub` |

### Java with Maven or Gradle

Resolve the dependencies for your build and write their exact versions to a Patchwatch JSON inventory. Maven's dependency tree can export JSON for conversion. For Gradle, use the resolved dependencies for the configuration you want to check. Both use `Maven` and `groupId:artifactId` in the inventory. [Maven dependency tree formats](https://maven.apache.org/components/plugins/maven-dependency-plugin/examples/tree-mojo.html)

```json
{
  "packages": [
    {"ecosystem": "Maven", "name": "org.springframework:spring-core", "version": "6.1.13"}
  ]
}
```

Point the action at the generated inventory.

```yaml
- uses: isarhack/patchwatch@v1
  with:
    inventory: patchwatch-inventory.json
```

## Use in a GitHub Actions workflow

Run Patchwatch after checking out your repository.

```yaml
- name: Scan dependencies
  uses: isarhack/patchwatch@v1
```

Use `isarhack/patchwatch@v1.2.0` to select an exact release. The action requires Bash and Python 3.9 or later, both available on GitHub-hosted Ubuntu runners.

For a complete setup, add the [example workflow](examples/github-workflow.yml) to your repository as `.github/workflows/patchwatch.yml`. It runs daily at 06:23 UTC, on pushes to `main`, and on demand from the Actions tab. Adjust its push filter if you use a different default branch.

| Input | Default | Description |
| --- | --- | --- |
| `inventory` | `package-lock.json` | Path to an npm lockfile or deployment inventory in your checkout |
| `watchlist` | Empty | Path to a JSON list of upstream GitHub repositories to follow |
| `releases-only` | `false` | Track upstream releases using the watchlist as the only input |
| `production-only` | `false` | Exclude npm development-only dependencies |
| `fail-on-findings` | `false` | Fail the check when the inventory matches an advisory |

Advisory matches appear as warnings by default. A passing badge means the check completed. Scan errors fail the check. To opt in to a strict check in the example workflow, select **Fail this run if advisories match** when starting a manual run.

The action writes a GitHub job summary. The example workflow uploads JSON and Markdown artifacts from its `report` and `markdown` outputs, including when a strict check fails on findings. To track upstream releases, commit a [watchlist](examples/watchlist.json), set its path as the `watchlist` input, and provide `${{ github.token }}` as `GITHUB_TOKEN` to the scan step. Patchwatch uses this token only for the GitHub API.

For projects that have an upstream watchlist and no pinned package inventory, set `releases-only: 'true'` and `watchlist` to the path of a nonempty watchlist. The reports label the coverage as upstream releases. The `production-only` and `fail-on-findings` options apply to inventory scans.

To show the workflow status in your README, substitute your `OWNER`, `REPO`, and branch in this badge. [GitHub badge documentation](https://docs.github.com/en/actions/how-tos/monitor-workflows/add-a-status-badge)

```markdown
[![Patchwatch scan status](https://github.com/OWNER/REPO/actions/workflows/patchwatch.yml/badge.svg?branch=main)](https://github.com/OWNER/REPO/actions/workflows/patchwatch.yml)
```

## Fix Tracker

Fix Tracker checks exact dependency versions against published OSV advisories. For matched advisories, it looks for their IDs or aliases in recent default-branch commit messages and in the titles or descriptions of open pull requests. The report links to matching activity so you can review whether a change addresses an advisory.

Give the workflow `contents: read` and `pull-requests: read` permissions. Run this step after checkout and pass the token to the step. The example workflow also uploads the `report` and `markdown` outputs as artifacts. [Fix Tracker example workflow](examples/github-workflow-fix-tracker.yml)

```yaml
- name: Track advisory references
  uses: isarhack/patchwatch/fix-tracker@v1.2.0
  env:
    GITHUB_TOKEN: ${{ github.token }}
```

| Input | Default | Description |
| --- | --- | --- |
| `inventory` | `package-lock.json` | Path to an npm lockfile or JSON inventory in your checkout |
| `dependency` | Empty | Check only the package with this exact name, such as `lodash` or `org.springframework:spring-core` |
| `lookback-days` | `30` | Commit lookback, from 1 to 90 days |

When the inventory matches an advisory, Fix Tracker checks up to 100 commits in the lookback window and 100 open pull requests, ordered by most recent update.

Run the tracker locally with the same inventory and a token that can read the repository.

```bash
python3 fix_tracker.py \
  --repository owner/repo \
  --inventory /path/to/repository/package-lock.json \
  --dependency lodash \
  --lookback-days 30 \
  --report patchwatch-report/fix-tracker.json \
  --markdown patchwatch-report/fix-tracker.md
```

## Run locally

Python 3.9 or later is required. From this directory, check a repository's npm lockfile with:

```bash
python3 patchwatch.py --inventory /path/to/repository/package-lock.json
```

For upstream release monitoring, run `python3 patchwatch.py --releases-only --watchlist examples/watchlist.json`.

npm lockfile versions 2 and 3 include transitive dependencies. Add `--production-only` to exclude development-only dependencies. For Git-sourced or external local dependencies, supply a deployment inventory with the exact upstream package versions you can identify.

For a website, export the versions from the deployed build and set `target` to the site's URL or name. See [the deployment inventory example](examples/deployment.json). Patchwatch uses `target` as a report label.

```bash
python3 patchwatch.py \
  --inventory examples/deployment.json \
  --watchlist examples/watchlist.json \
  --report patchwatch-report/patchwatch.json \
  --markdown patchwatch-report/patchwatch.md
```

The optional watchlist accepts GitHub `owner/repository` names and reports each project's latest stable GitHub release. Public release queries work anonymously. The CLI uses `GITHUB_TOKEN` for GitHub if you set it. [Example watchlist](examples/watchlist.json)

The advisory check sends package names, ecosystems, and versions to OSV. Fixed versions shown in the report can cover different release lines. Check the linked advisory to choose the fix that applies to your installed version. [OSV API](https://google.github.io/osv.dev/post-v1-querybatch/)

The CLI exits `0` for a completed scan by default, `1` for advisory matches when `--fail-on-findings` is set, and `2` for input, feed, or report errors.

## Run tests

```bash
python3 -m unittest discover -s tests -v
```
