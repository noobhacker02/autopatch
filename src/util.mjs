// Small shared helpers. No dependencies beyond Node built-ins.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const IS_WIN = process.platform === 'win32';

/** Windows: find `cmd` on PATH (.exe/.com/.cmd/.bat). Returns null if not found. */
function winResolve(cmd) {
  if (path.isAbsolute(cmd) && fs.existsSync(cmd)) return cmd;
  const exts = ['.exe', '.com', '.cmd', '.bat'];
  for (const dir of (process.env.PATH || process.env.Path || '').split(path.delimiter).filter(Boolean)) {
    for (const e of exts) { const p = path.join(dir, cmd + e); if (fs.existsSync(p)) return p; }
  }
  return null;
}

/** Quote one argument for cmd.exe (used only for .cmd/.bat shims such as npm.cmd or claude.cmd). */
function winQuote(a) {
  const s = String(a);
  if (s !== '' && !/[\s"&|<>^()%!]/.test(s)) return s;
  return '"' + s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1').replace(/%/g, '%%') + '"';
}

/**
 * Cross-platform command resolution. On Windows, npm/npx are run through node + their bundled cli script
 * (no shell, no quoting problems); other .cmd/.bat shims go through cmd.exe with quoted args; .exe run directly.
 */
export function resolveCommand(cmd, args) {
  if (!IS_WIN) return { cmd, args, shell: false };
  if (cmd === 'npm' || cmd === 'npx') {
    const cli = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', `${cmd}-cli.js`);
    if (fs.existsSync(cli)) return { cmd: process.execPath, args: [cli, ...args], shell: false };
  }
  const found = winResolve(cmd);
  if (!found) return { cmd, args, shell: false };
  if (/\.(cmd|bat)$/i.test(found)) return { cmd: [winQuote(found), ...args.map(winQuote)].join(' '), args: [], shell: true };
  return { cmd: found, args, shell: false };
}

export function sh(cmd, args, opts = {}) {
  const t = Date.now();
  const rc = resolveCommand(cmd, args);
  const r = spawnSync(rc.cmd, rc.args, { encoding: 'utf8', maxBuffer: 128e6, shell: rc.shell, ...opts });
  return { code: r.status, out: r.stdout || '', err: r.stderr || '', ms: Date.now() - t, error: r.error };
}

/** curl honours the environment's HTTPS proxy and CA settings; Node's fetch may not. */
export function fetchText(url, { cacheDir, cacheKey, timeoutS = 30 } = {}) {
  const p = cacheDir && cacheKey ? path.join(cacheDir, cacheKey) : null;
  if (p && fs.existsSync(p)) return fs.readFileSync(p, 'utf8');
  const r = sh('curl', ['-sfL', '-m', String(timeoutS), url]);
  if (r.code !== 0) return null;
  if (p) { fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, r.out); }
  return r.out;
}

export async function http(base, pathAndQuery, { method = 'GET', form, json, headers = {}, cookie, timeoutMs = 20000 } = {}) {
  const h = { ...headers };
  if (cookie) h.cookie = cookie;
  let body;
  if (form) { body = new URLSearchParams(form).toString(); h['content-type'] = 'application/x-www-form-urlencoded'; }
  if (json !== undefined) { body = JSON.stringify(json); h['content-type'] = 'application/json'; }
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(new URL(pathAndQuery, base), { method: body && method === 'GET' ? 'POST' : method, headers: h, body, redirect: 'manual', signal: ctl.signal });
    return { status: r.status, text: await r.text(), headers: r.headers };
  } catch (e) {
    return { status: 0, text: '', error: String(e) };
  } finally { clearTimeout(timer); }
}

export function hashDir(dir, { ignore = [] } = {}) {
  const h = crypto.createHash('sha256');
  const walk = (d, rel = '') => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (ignore.includes(e.name)) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p, rel + e.name + '/');
      else { h.update(rel + e.name); h.update(fs.readFileSync(p)); }
    }
  };
  walk(dir);
  return h.digest('hex');
}

export function listFiles(dir, { ignore = ['node_modules', '.git', '.next'] } = {}) {
  const out = [];
  const walk = (d, rel = '') => {
    if (!fs.existsSync(d)) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (ignore.includes(e.name)) continue;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) walk(path.join(d, e.name), r); else out.push(r);
    }
  };
  walk(dir);
  return out.sort();
}

/** Copy a project directory, skipping heavy or machine-local folders. */
export function copyTree(from, to, { skip = ['node_modules', '.git', '.next'] } = {}) {
  fs.rmSync(to, { recursive: true, force: true });
  fs.cpSync(from, to, { recursive: true, filter: (src) => !skip.includes(path.basename(src)) || src === from });
}

// Minimal glob: "dir/**", "dir/*.ext", exact paths; a leading-or-inner "**/" matches zero or more directories (so "**/*.test.*" also matches a root file).
export function matchGlob(file, pattern) {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    if (pattern.startsWith('**/', i)) { re += '(?:.*/)?'; i += 2; }
    else if (pattern.startsWith('**', i)) { re += '.*'; i += 1; }
    else if (pattern[i] === '*') re += '[^/]*';
    else re += escapeRe(pattern[i]);
  }
  return new RegExp('^' + re + '$', process.platform === 'win32' ? 'i' : '').test(file); // Windows paths are case-insensitive
}
const escapeRe = (s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&');

export function changedFiles(a, b, opts) {
  const fa = new Set(listFiles(a, opts)), fb = new Set(listFiles(b, opts));
  const out = [];
  for (const f of new Set([...fa, ...fb])) {
    if (!fa.has(f)) out.push({ file: f, change: 'added' });
    else if (!fb.has(f)) out.push({ file: f, change: 'removed' });
    else if (!fs.readFileSync(path.join(a, f)).equals(fs.readFileSync(path.join(b, f)))) out.push({ file: f, change: 'modified' });
  }
  return out.sort((x, y) => x.file.localeCompare(y.file));
}

/** Rewrite the file labels of a `git diff --no-index` output. Only the header block (before the first hunk) is touched. */
export function relabelGitDiff(out, f) {
  let inHunk = false;
  return out.split('\n').map((l) => {
    if (!inHunk && l.startsWith('@@')) inHunk = true;
    if (inHunk) return l;
    return l.startsWith('--- ') ? `--- a/${f}` : l.startsWith('+++ ') ? `+++ b/${f}` : l;
  }).join('\n');
}

let hasDiff;
export function unifiedDiff(a, b, files) {
  const nul = process.platform === 'win32' ? 'NUL' : '/dev/null';
  return files.map((f) => {
    const pa = fs.existsSync(path.join(a, f)) ? path.join(a, f) : null, pb = fs.existsSync(path.join(b, f)) ? path.join(b, f) : null;
    if (hasDiff === undefined) hasDiff = sh('diff', ['--version']).code === 0;
    if (hasDiff) return sh('diff', ['-u', '--label', `a/${f}`, '--label', `b/${f}`, pa || '/dev/null', pb || '/dev/null']).out;
    // no `diff` on PATH (plain Windows): git can diff two paths outside a repository
    const g = sh('git', ['diff', '--no-index', '--no-color', '--', pa || nul, pb || nul]);
    return relabelGitDiff(g.out, f);
  }).join('');
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function vcmp(a, b) {
  const x = String(a).split(/[.-]/).map((n) => parseInt(n, 10) || 0), y = String(b).split(/[.-]/).map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return Math.sign(d); }
  return 0;
}

export function createLogger(verbose) {
  return { info: (m) => console.error(m), debug: (m) => verbose && console.error(`  · ${m}`) };
}
