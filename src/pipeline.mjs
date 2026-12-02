// The loop: findings -> lane -> release check -> staging -> baseline -> apply -> gate (+restart re-check)
//   -> [AI repair | AI hotfix, on staging, owned files only] -> gate -> sensitive-change review -> staged result
//   -> (only with --promote) replay accepted actions on the real project.
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { decideLane, sevRank } from './policy.mjs';
import { checkRelease } from './release-check.mjs';
import { assessChanges } from './sensitive.mjs';
import { runGate, baseline } from './gate.mjs';
import { runAgent, repairPrompt, hotfixPrompt } from './ai.mjs';
import { changedFiles, unifiedDiff, matchGlob, copyTree } from './util.mjs';

const DIFF_IGNORE = ['node_modules', '.git', '.next', '.autopatch', 'debug.log'];

// --approve takes <id|pkg>:<token>. The token hashes the finding, target version and the staged AI diff, so an approval only
// covers what the reviewer saw (a rerun that fetches another release or regenerates a different patch needs a new approval).
// It also covers the hashes of the tested package.json + lockfile and (WordPress) the fix zip, so a different resolution needs a new approval.
export function approvalToken(f) {
  return sha256(JSON.stringify([f.id, f.pkg, f.fix?.version ?? null, f.fix?.tarball ?? null, f.aiDiff || '', f.artifacts?.manifest ?? null, f.artifacts?.lock ?? null, f.artifacts?.zip ?? null])).slice(0, 12);
}

const fileHash = (p) => { try { return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'); } catch { return null; } };
export function stagedArtifactHashes(dir, f) {
  return { manifest: fileHash(path.join(dir, 'package.json')), lock: fileHash(path.join(dir, 'package-lock.json')), zip: f.fix?.zip ? fileHash(f.fix.zip) : null };
}
export const isApproved = (f, approve) => approve.some((a) => a === `${f.id}:${approvalToken(f)}` || a === `${f.pkg}:${approvalToken(f)}`);

export function findingKeys(f) { return [...new Set([f.id, ...(f.ids || []), f.pkg, ...(f.aliases || [])].filter(Boolean))]; }

function allowed(cfg, file) {
  return cfg.ownedPaths.some((g) => matchGlob(file, g)) && !cfg.protectedPaths.some((g) => matchGlob(file, g));
}

// Single-quote one string for bash: nothing inside is ever expanded.
export const shq = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
const fwd = (p) => String(p).replace(/\\/g, '/');

// The check script and its known-failures file live in <workDir>/checks, OUTSIDE the staging copy the AI can write to,
// are made read-only, and are hashed so the pipeline can prove the AI did not change them (verifyCheckScript).
export function writeCheckScript(ctx, dir, f, known, { bin } = {}) {
  const checksDir = path.join(ctx.workDir, 'checks');
  fs.mkdirSync(checksDir, { recursive: true });
  const stem = `${path.basename(dir)}-${crypto.randomBytes(4).toString('hex')}`;
  const knownFile = path.join(checksDir, `${stem}.known.json`);
  fs.writeFileSync(knownFile, JSON.stringify(known));
  bin ||= path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'autopatch.mjs');
  const file = path.join(checksDir, `${stem}.sh`);
  const body = `#!/bin/bash
# Runs this staging copy's checks (pages, flows, tests, exploit probes, integrity).
exec node ${shq(fwd(bin))} check --project ${shq(fwd(ctx.cfg.projectDir))} --dir ${shq(fwd(dir))} --finding ${shq(f.id)} --known ${shq(fwd(knownFile))}
`;
  fs.writeFileSync(file, body);
  fs.chmodSync(file, 0o444);
  fs.chmodSync(knownFile, 0o444);
  return { cmd: `bash ${shq(fwd(file))}`, file, sha: sha256(body), knownFile, knownSha: sha256(JSON.stringify(known)) };
}

const sha256 = (t) => crypto.createHash('sha256').update(t).digest('hex');

/** True only if the script and known-failures file are byte-identical to what the pipeline wrote. */
export function verifyCheckScript(cs) {
  try { return sha256(fs.readFileSync(cs.file, 'utf8')) === cs.sha && sha256(fs.readFileSync(cs.knownFile, 'utf8')) === cs.knownSha; } catch { return false; }
}

export async function run({ cfg, adapter, mode = 'scan', approve = [], workDir, log }) {
  const ctx = { cfg, workDir, log };
  fs.mkdirSync(workDir, { recursive: true });
  log.info(`autopatch: ${adapter.name} adapter, project ${cfg.projectDir}`);
  const findings = await adapter.findings(ctx);
  for (const f of findings) f.policy = decideLane(f, cfg);
  findings.sort((a, b) => (a.policy.lane === b.policy.lane ? sevRank(b) - sevRank(a) : a.policy.lane === 'urgent' ? -1 : 1));
  log.info(`found ${findings.length} applicable advisories (${findings.filter((f) => f.policy.lane === 'urgent').length} urgent)`);
  if (mode === 'scan' || !findings.length) return { mode, findings, accepted: [] };

  let cur = path.join(workDir, 'staging-0');
  await adapter.prepareStaging(ctx, cfg.projectDir, cur);
  const accepted = [];
  let k = 0;
  try {
    for (const f of findings) {
      const t0 = Date.now();
      const done = (outcome, extra = {}) => { Object.assign(f, { outcome, seconds: Math.round((Date.now() - t0) / 1000) }, extra); log.info(`  ${f.pkg} ${f.id}: ${outcome}`); };
      log.info(`- ${f.pkg} ${f.installed} ${f.id} [${f.policy.lane}]`);
      let notes = '';
      if (f.fix) {
        const rel = await adapter.fetchRelease(ctx, f);
        notes = rel.notes || '';
        f.releaseCheck = checkRelease(rel); // fails closed: a release we could not inspect is held
        if (f.releaseCheck.suspicious) { done(`HELD: fix release looks malicious or could not be inspected; human alerted (${f.releaseCheck.findings.join('; ').slice(0, 300)})`, { status: 'held' }); continue; }
        if (f.policy.cooldown) { done(`HELD: ${f.policy.flags.join('; ')}`, { status: 'held' }); continue; }
      } else if (!cfg.ai.enabled) {
        done('NEEDS HUMAN: no fixed version and AI is disabled (consider a WAF/virtual patch or removing the component)', { status: 'needs-human' });
        continue;
      }
      const next = path.join(workDir, `staging-${++k}`);
      await adapter.prepareStaging(ctx, cur, next);
      const known = await baseline(adapter, ctx, next);
      const actions = [];
      if (f.fix) {
        const a = { kind: 'update', pkg: f.pkg, version: f.fix.version, tarball: f.fix.tarball || undefined, finding: f.id };
        const r = await adapter.applyAction(ctx, next, a);
        if (!r.ok) { done(`FAILED: could not apply update (${r.log?.slice(-200)})`, { status: 'failed' }); await adapter.stop(ctx); continue; }
        actions.push(a);
      }
      let gate = await runGate(adapter, ctx, next, { findingKeys: findingKeys(f), known, restartCheck: cfg.checks.restartCheck });
      f.gateAfterApply = gate.newFailures.map((c) => c.name);
      const preAi = `${next}.pre-ai`;
      if ((!f.fix || !gate.pass) && cfg.ai.enabled) {
        const ignore = [...DIFF_IGNORE, ...(adapter.diffIgnore || [])]; // e.g. WordPress: the SQLite DB the checks write to
        copyTree(next, preAi, { skip: ignore });
        const check = writeCheckScript(ctx, next, f, known);
        const checkCmd = check.cmd;
        const kind = f.fix ? 'repair' : 'hotfix';
        const prompt = kind === 'repair'
          ? repairPrompt({ cfg, finding: f, failing: gate.newFailures, logTail: adapter.logTail?.(ctx, next), notes, checkCmd })
          : hotfixPrompt({ cfg, finding: f, checkCmd, hint: adapter.hotfixHint?.(ctx, f) });
        log.info(`  AI ${kind} (${cfg.ai.model}) on staging...`);
        f.ai = { kind, ...runAgent({ cfg, cwd: next, prompt, checkCmd }) };
        log.info(`  AI ${kind}: $${f.ai.costUsd ?? '?'}, ${f.ai.turns ?? '?'} turns`);
        fs.rmSync(path.join(next, '.autopatch'), { recursive: true, force: true });
        if (!verifyCheckScript(check)) { done('FAILED: the AI modified the gate check script; discarded', { status: 'failed' }); await adapter.stop(ctx); continue; }
        const changed = changedFiles(preAi, next, { ignore });
        const forbidden = changed.filter((c) => !allowed(cfg, c.file));
        f.aiChanges = changed;
        f.aiDiff = unifiedDiff(preAi, next, changed.map((c) => c.file));
        if (forbidden.length) { done(`FAILED: AI touched files outside its allowed paths: ${forbidden.map((c) => c.file).join(', ')}`, { status: 'failed' }); await adapter.stop(ctx); continue; }
        if (changed.length) actions.push({ kind: 'files', finding: f.id, files: Object.fromEntries(changed.map((c) => [c.file, c.change === 'removed' ? null : fs.readFileSync(path.join(next, c.file), 'utf8')])) });
        gate = await runGate(adapter, ctx, next, { findingKeys: findingKeys(f), known, restartCheck: cfg.checks.restartCheck });
        f.sensitive = assessChanges(f.aiDiff, cfg.sensitive.extraPatterns);
      }
      await adapter.stop(ctx);
      f.gate = gate.checks.map(({ name, pass, known: kn, detail }) => ({ name, pass, known: kn, detail }));
      if (!gate.pass) { done(`NOT STAGED: gate failed (${gate.newFailures.map((c) => c.name).join('; ')}); still vulnerable, human alerted`, { status: 'failed' }); continue; }
      if (!actions.length) { done('NOT STAGED: nothing changed', { status: 'failed' }); continue; }
      // Major upgrades always wait for a human, even when every check passes (the Next.js run once jumped 14 -> 15).
      const needsHuman = f.sensitive?.humanApprovalRequired || f.fix?.major;
      f.artifacts = stagedArtifactHashes(next, f);
      const approved = isApproved(f, approve);
      if (needsHuman && !approved) {
        done(`STAGED, NEEDS HUMAN APPROVAL: ${[...(f.sensitive?.reasons || []), f.fix?.major ? `major upgrade ${f.installed} -> ${f.fix.version}${f.ai ? ' with AI code changes' : ''}` : null].filter(Boolean).join('; ')} (after reviewing the staged change, rerun with --approve ${f.id}:${approvalToken(f)})`, { status: 'needs-approval', actions });
        continue; // not carried forward until approved
      }
      accepted.push(...actions);
      cur = next;
      done(`STAGED: ${actions.map((a) => (a.kind === 'update' ? `update to ${a.version}` : `AI ${f.ai.kind}: ${Object.keys(a.files).join(', ')}`)).join(' + ')}`, { status: 'ready', actions });
    }
  } finally { await adapter.stop(ctx); }

  let promotion = null;
  if (mode === 'promote' && accepted.length) {
    log.info(`promoting ${accepted.length} action(s) to the project...`);
    promotion = await adapter.promote(ctx, accepted, { stagingDir: cur });
    log.info(`promotion: ${promotion.ok ? 'done' : 'FAILED'} ${promotion.details || ''}`);
  }
  return { mode, findings, accepted, promotion, finalStaging: cur };
}
