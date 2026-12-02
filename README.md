# autopatch

[![CI](https://github.com/noobhacker02/autopatch/actions/workflows/ci.yml/badge.svg)](https://github.com/noobhacker02/autopatch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Node](https://img.shields.io/badge/node-%E2%89%A520-brightgreen)

**Security updates for your npm app, staged on a copy, checked by your own tests, and shipped only when you say so.**

autopatch reads security advisories for the dependencies you actually use. For each one it picks the smallest
fix, inspects the new release for backdoor-style changes, applies it to a throwaway **staging copy**, and runs your
checks. Nothing touches your real project until you pass `--promote`; then the changes land on a **new git branch**
for you to review and open as a PR.

An AI model (Claude Code, headless) is used in only two cases, and only on the staging copy:

- **repair**: the update broke your own code, and the model fixes your code until your checks pass;
- **hotfix**: no fixed version exists, and the model adds a narrow guard in your own code.

Everything else (matching advisories, choosing a version, release inspection, staging, checks, promotion) is plain
code. `--no-ai` runs the whole tool with no model at all.

> Status: v0.2, early. The `npm` adapter is the tested, cross-platform part. See [Limitations](#limitations).

## Why

Updating a vulnerable dependency can break your app, and a "fixed" release can itself be malicious. autopatch
tries to make the safe path the easy one: stage first, verify with real checks, hold anything suspicious, and keep
a human in the loop for the final step.

## Install

Needs **Node.js 20 or newer**, plus `git`, `npm` and `curl` on your PATH (`curl` ships with Windows 10+ and macOS).

```bash
git clone <this repo>
cd autopatch
npm ci
node bin/autopatch.mjs help
```

Optionally `npm link` to get an `autopatch` command. Examples below use `autopatch`; substitute
`node /path/to/autopatch/bin/autopatch.mjs` if you did not link it.

## Quick start (2 minutes)

In an npm project that has a `package-lock.json` and is a git repo with a clean working tree:

```bash
cd your-project
autopatch init --adapter npm       # writes autopatch.config.json; edit ownedPaths and checks
autopatch scan                     # lists advisories that affect you; changes nothing
autopatch fix --no-ai              # stages and verifies fixes on a copy; prints a report
autopatch fix --no-ai --promote    # applies what passed to a new branch autopatch/<timestamp>
```

`scan` exits 2 if it found anything and 0 if not. `fix` exits 3 if an urgent finding could not be staged, and 4 if `--promote` failed (the repo is restored to your original branch).
The report path is printed at the end (it lives in your OS temp folder).

Example, from a throwaway project with `lodash@4.17.15` and `minimist@1.2.0` (run on Windows 11, Node 22):

```
- minimist 1.2.0 GHSA-xvch-5gv4-984h [urgent]
  minimist GHSA-xvch-5gv4-984h: STAGED: update to 1.2.6
- lodash 4.17.15 GHSA-r5fr-rjxr-66jc [urgent]
  lodash GHSA-r5fr-rjxr-66jc: STAGED: update to 4.18.0
...
Applied: committed on new branch autopatch/2026-12-02-07-25; open a PR from it
```

## What happens to each advisory

| Situation | What autopatch does |
|---|---|
| Safe update, checks pass | **STAGED**; applied with `--promote` |
| Update breaks your code | AI **repair** on staging, limited to `ownedPaths`; if checks then pass: STAGED |
| No fixed version exists | AI **hotfix**: a guard in your own code (needs AI enabled; otherwise NEEDS HUMAN) |
| The fix release adds install scripts, or download-and-run code | **HELD**, never installed |
| Major upgrade, or the AI touched keys, secrets, env, users/roles, eval or remote calls | **NEEDS HUMAN APPROVAL** (`--approve <id>:<token>`; the report prints the exact value) |
| Routine fix released less than `cooldownDays` ago | **HELD** until it ages |
| Checks still failing | **NOT STAGED**; still vulnerable; reported |

The **urgent** lane (skips the cooldown) is for known-exploited (CISA KEV), no-login-needed at high/critical
severity, or critical severity.

## Safety model

- **Staging copy first.** Fixes are applied and tested in a temp directory. `scan` never changes your project, and
  `fix` without `--promote` doesn't either (checked: after a staged run, `package.json` and git state were
  unchanged).
- **Promote means a new git branch.** `--promote` refuses to run if your working tree is dirty. It creates
  `autopatch/<timestamp>-<id>`, copies the `package.json` and lockfile that the gate tested (then `npm ci`, with
  scripts off), re-runs your checks, then commits. If any git step, install or check fails, your original branch is
  restored, the autopatch branch is deleted and the exit code is 4. If the project is not a git repo it applies in
  place with a backup, and restores the backup if checks fail.
- **Baseline first.** Checks that already fail before the change don't block it; only new failures do.
- **Release inspection.** Before installing a fix, the old and new package tarballs are diffed for new
  install scripts and for code-execution-next-to-remote-fetch patterns.
- **Integrity checks.** The dependency set and `package.json` scripts must not change except versions.
- **AI is fenced.** It may only edit files matching `ownedPaths`, never `protectedPaths`, and advisory/changelog
  text is passed as untrusted data. Anything touching secrets, keys, users/roles, eval or remote calls needs human
  approval.
- **Humans decide.** autopatch never pushes, never opens PRs, and never merges.

Network use: advisory lookups go to `npm audit` (the registry), `storage.googleapis.com` (OSV records) and
`raw.githubusercontent.com` (CISA KEV list), the latter two via `curl`. Package contents come from the npm
registry. If a lookup fails you may lose detail (CVE aliases, the KEV flag, release age), but the `npm audit`
result is still used.

## Configuration

`autopatch.config.json` in the project root (templates in `templates/`). Every key is optional.

| Key | Default | Meaning |
|---|---|---|
| `adapter` | `"npm"` | `npm`, `nextjs` (Linux only) or `wordpress` (Linux/macOS only) |
| `ownedPaths` | `["src/**"]` | The only files the AI may create or edit |
| `protectedPaths` | `package.json`, lockfile, `test/**`, `**/*.test.*`, `**/*.spec.*`, `**/__tests__/**`, `.github/**`, `**/.env*` | Never editable by the AI. Your list is ADDED to these defaults, never a replacement |
| `ai.enabled` | `true` | Set `false` (or pass `--no-ai`) to run with no model |
| `ai.model` | `"haiku"` | Model alias passed to `claude -p --model` (the `--model` flag overrides) |
| `ai.maxTurns` | `40` | Turn limit for each AI session |
| `policy.cooldownDays` | `3` | Routine fixes younger than this wait; urgent ones skip it |
| `policy.allowInstallScripts` | `false` | Staging and promote installs run with `--ignore-scripts`, so a dependency's install hooks never run on your machine. Set `true` to opt back in if a package needs its build step (the release check still HOLDs changed install scripts) |
| `checks.test` | `npm test` if defined | Test command run in staging |
| `checks.restartCheck` | `true` | For server adapters: restart and re-check |
| `checks.pages`, `flows`, `probes` | `[]` | HTTP checks and exploit probes (server adapters). A probe runs `node <script> <baseUrl>`: exit `0` = still vulnerable, exit **`42`** = blocked; any other exit code (a crash exits 1) is a probe error and FAILS the check |
| `sensitive.extraPatterns` | `[]` | Extra regexes that force human approval for AI changes |
| `feeds.local` | `[]` | Local OSV JSON files, for private packages |

`--approve` is bound to what you reviewed: the token is a hash of the finding, the target version, the staged AI diff, the tested `package.json` + lockfile
(and the WordPress fix zip). If the diff is too long for the report, the full diff is written to a `.diff` file next to it and
the report says so.
A bare id no longer approves, and if a rerun fetches a different release or the AI writes a different patch, the token
changes and the item waits for review again.

CLI flags: `--project <dir>`, `--model <alias>`, `--no-ai`, `--approve <id>:<token>,...`, `--promote`, `--work <dir>`,
`--verbose`.

## Limitations

- **The AI sandbox is not proven.** The gate check script lives outside the staging copy, is read-only and hash-checked
  afterwards, and the pipeline always runs its own gate. But what the `claude -p` agent can reach outside the staging
  directory depends on Claude Code's own permission policy, which this repo has not verified with a live run. Treat the
  AI steps as running with your user's file access.
- **Tested adapter: npm only.** Verified end to end on Windows 11 (see Quick start); CI runs the unit tests on
  Linux, macOS and Windows. The `nextjs` adapter relies on `/proc`, `cp -a` and process groups and refuses to run
  outside Linux. The `wordpress` adapter needs PHP, WP-CLI, `bash`, `unzip` and `pkill`, and refuses to run on
  Windows. Neither was run end to end for this release.
- **AI repair and hotfix need Claude Code.** They call `claude -p` (headless Claude Code, which must be installed
  and on your PATH), and the check script uses `bash` (Git Bash on Windows). For **unattended** use (CI, servers,
  anything serving other people) run it with an **Anthropic API key** (`ANTHROPIC_API_KEY`), not a personal
  subscription login. Without Claude Code, use `--no-ai`: you still get scan, staging, release inspection,
  checks and promotion, but no repair or hotfix.
- **AI repair and hotfix were not exercised when this repo was packaged.** The unit tests cover the safety rules;
  the `lab/` results below are the evidence for the AI paths.
- **Needs a lockfile.** Without `package-lock.json`, `npm audit` has nothing to read.
- **Only fixes what a published version fixes** (or a local advisory file lists). Where no version on your major
  clears every advisory, it picks the one that clears the most and reports the remainder.
- **Not a replacement for review.** Read the branch diff and let your CI run before merging.
- Live Wordfence feeds need network access; WordPress `mysql-export` staging is a stub; EPSS is unused.

## Lab results (from the original experiments)

The [`lab/`](lab/README.md) directory contains the evidence the design is based on: three test apps with hidden
graders, run once in 2026-11 with Claude Sonnet and Haiku. Headline numbers **from those lab runs, not from this
repo's CI**: the pipeline plus one AI session scored 9/9 (npm library lab), 29/29 (WordPress lab) and 45/46
(Next.js shop lab); without the pipeline the same AI broke live sites or installed a backdoored release in some
runs. In a side experiment, AI-written exploit probes caught 18/18 incomplete fixes after one prompt change. The
labs are archival: the harness needs PHP/WP-CLI on Linux, and absolute paths inside transcripts were rewritten to
`<repo>`.

## Troubleshooting

- **`npm audit produced no JSON`**: no `package-lock.json`, or no network. Run `npm install` once, then retry.
- **`working tree has uncommitted changes`**: commit or stash before `--promote`.
- **`npm ci failed in staging`**: the project doesn't install cleanly on its own; fix that first.
- **Spawn errors on Windows** (`ENOENT`, `EINVAL`): make sure `npm`, `git`, `curl` and, for AI, `claude` are on
  PATH in the same shell. autopatch resolves `npm.cmd` and `claude.cmd` itself.
- **AI step errors out**: run `claude -p "hi"` yourself to confirm Claude Code works headlessly and is logged in or
  has `ANTHROPIC_API_KEY` set.
- **"HELD: ... cooldown"**: expected for young non-urgent releases; wait, or raise/lower `policy.cooldownDays`.
- **Missing CVE aliases or release age**: a lookup failed (offline or proxy). Retry; OSV/KEV results are cached
  in the temp folder.
- Use `--verbose` for debug output.

## Development

`npm test` runs the unit tests (no network). See [CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/ADAPTERS.md](docs/ADAPTERS.md).

## License

MIT, see [LICENSE](LICENSE).
