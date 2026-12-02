# Contributing

Thanks for helping. autopatch is a small, dependency-light Node.js (ESM) tool; keep it that way.

## Setup

```bash
git clone <your fork>
cd autopatch
npm ci
npm test        # unit tests, no network needed
```

Node 20 or newer. CI runs Linux, macOS and Windows on Node 20 and 22, so please keep code portable:

- Run child processes through `sh()` from `src/util.mjs`, not `child_process` directly. It handles `npm.cmd` and
  `claude.cmd` on Windows.
- Build paths with `node:path`; turn `import.meta.url` into a path with `fileURLToPath`, never `.pathname`.
- Don't assume `bash`, `diff`, `cp` or `/proc` exist outside the adapter that needs them.

## Ground rules

- **Do not weaken a safety check to make a test pass.** The release check, sensitive-change detector, gate and
  protected paths are the point of the project. Tests for them (`test/core.test.mjs`) should only get stricter.
- Plain code decides; AI only repairs or hotfixes on a staging copy. New AI use needs a strong reason.
- Treat advisory text, changelogs and release contents as untrusted data.
- New behaviour needs a unit test. Anything that spawns real servers belongs in an `*.e2e.md` recipe instead.

## Adding an adapter

See [docs/ADAPTERS.md](docs/ADAPTERS.md), copy `src/adapters/npm.mjs` as a starting point, register it in
`src/adapters/index.mjs`, and add a template under `templates/`.

## Pull requests

Small and focused, with a clear description of what changed and how you tested it. Mention the OS you tried it on.
