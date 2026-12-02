// Cross-platform helpers: command spawning (npm/claude shims on Windows), diffs, tarball-free sanity.
import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sh, resolveCommand, unifiedDiff, changedFiles } from '../src/util.mjs';

test('sh runs npm (on Windows this must work despite npm.cmd)', () => {
  const r = sh('npm', ['--version']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out.trim(), /^\d+\.\d+\.\d+/);
});

test('sh passes arguments with spaces and parentheses through unchanged', () => {
  const arg = 'Bash(bash .autopatch/check.sh)';
  const r = sh(process.execPath, ['-e', 'process.stdout.write(process.argv[1])', arg]);
  assert.equal(r.out, arg);
});

test('resolveCommand leaves unknown commands alone', () => {
  assert.equal(resolveCommand('definitely-not-a-command', ['x']).cmd, 'definitely-not-a-command');
});

test('unifiedDiff shows added, modified and removed files', () => {
  const mk = (files) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-diff-')); for (const [f, c] of Object.entries(files)) fs.writeFileSync(path.join(d, f), c); return d; };
  const a = mk({ 'x.txt': 'one\n', 'gone.txt': 'bye\n' });
  const b = mk({ 'x.txt': 'two\n', 'new.txt': 'hi\n' });
  const files = changedFiles(a, b);
  assert.deepEqual(files.map((f) => f.change + ':' + f.file), ['removed:gone.txt', 'added:new.txt', 'modified:x.txt']);
  const d = unifiedDiff(a, b, files.map((f) => f.file));
  assert.match(d, /-one/);
  assert.match(d, /\+two/);
  assert.match(d, /\+hi/);
  assert.match(d, /-bye/);
});
