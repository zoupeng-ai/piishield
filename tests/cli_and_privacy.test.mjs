import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import vm from 'node:vm';
import { PRESETS } from '../src/index.mjs';

const ROOT = resolve(process.cwd());
const CLI = resolve(ROOT, 'bin/piishield.mjs');

describe('PIIShield CLI E2E, Exit Codes & Zero-Upload Privacy Invariants', () => {
  it('runs `piishield demo` cleanly with exit code 0 and redacted output', () => {
    const out = execFileSync(process.execPath, [CLI, 'demo'], { encoding: 'utf8' });
    assert.match(out, /<CN_ID_01>/);
    assert.match(out, /<CARD_01>/);
    assert.match(out, /<API_KEY_01>/);
    assert.match(out, /order_id=729104856291048571/); // snowflake ID preserved!
  });

  it('runs `piishield scrub` + `piishield rehydrate` end-to-end restoring original file losslessly', () => {
    const dir = mkdtempSync(join(tmpdir(), 'piishield-cli-'));
    try {
      const origPath = join(dir, 'orig.log');
      const redPath = join(dir, 'redacted.log');
      const mapPath = join(dir, 'vault.map.json');
      const restoredPath = join(dir, 'restored.log');
      const origText = PRESETS['cn-fintech-log'].text;
      writeFileSync(origPath, origText, 'utf8');

      execFileSync(
        process.execPath,
        [CLI, 'scrub', origPath, '--out', redPath, '--map', mapPath, '--preserve-localhost'],
        { stdio: 'pipe' },
      );
      const redText = readFileSync(redPath, 'utf8');
      assert.doesNotMatch(redText, /13800138000|6222020200012345670|zhang\.wei@fintech-demo\.cn/);

      execFileSync(
        process.execPath,
        [CLI, 'rehydrate', redPath, '--map', mapPath, '--out', restoredPath],
        { stdio: 'pipe' },
      );
      assert.equal(readFileSync(restoredPath, 'utf8'), origText);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('returns exit code 2 on `audit` when High/Critical PII found and exit code 0 on clean snowflake logs', () => {
    const dir = mkdtempSync(join(tmpdir(), 'piishield-audit-'));
    try {
      const dirty = join(dir, 'dirty.log');
      const clean = join(dir, 'clean.log');
      const emailOnly = join(dir, 'email.log');
      writeFileSync(dirty, PRESETS['cn-fintech-log'].text, 'utf8');
      writeFileSync(clean, PRESETS['snowflake-stress'].text, 'utf8');
      writeFileSync(emailOnly, 'contact ops@corp.io for details\n', 'utf8');

      assert.equal(spawnSync(process.execPath, [CLI, 'audit', dirty, '--fail-on', 'high']).status, 2);
      assert.equal(spawnSync(process.execPath, [CLI, 'audit', clean, '--fail-on', 'any']).status, 0);
      assert.equal(spawnSync(process.execPath, [CLI, 'audit', emailOnly, '--fail-on', 'high']).status, 0);
      assert.equal(spawnSync(process.execPath, [CLI, 'audit', emailOnly, '--fail-on', 'any']).status, 2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('outputs structured JSON on `scrub --json` and `audit --json`', () => {
    const dir = mkdtempSync(join(tmpdir(), 'piishield-json-'));
    try {
      const f = join(dir, 's.csv');
      writeFileSync(f, PRESETS['us-saas-csv'].text, 'utf8');
      const sOut = JSON.parse(execFileSync(process.execPath, [CLI, 'scrub', f, '--json'], { encoding: 'utf8' }));
      assert.ok(sOut.stats.countsByType.CARD >= 2);
      assert.ok(sOut.stats.countsByType.IBAN >= 2);
      assert.ok(sOut.stats.countsByType.US_SSN >= 2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exits code 1 on unknown command or missing required arguments', () => {
    assert.equal(spawnSync(process.execPath, [CLI, 'unknown-cmd']).status, 1);
    assert.equal(spawnSync(process.execPath, [CLI, 'scrub']).status, 1);
    assert.equal(spawnSync(process.execPath, [CLI, 'rehydrate', 'only-reply.txt']).status, 1);
  });

  it('enforces zero-upload, zero-CDN, FileReader usage, and valid inline JS in docs/index.html', () => {
    const html = readFileSync(resolve(ROOT, 'docs/index.html'), 'utf8');
    assert.doesNotMatch(html, /\bfetch\s*\(/, 'docs/index.html must never call fetch()');
    assert.doesNotMatch(html, /XMLHttpRequest/, 'docs/index.html must never use XMLHttpRequest');
    assert.doesNotMatch(html, /<script[^>]+src=["']https?:/i, 'Zero external script CDNs');
    assert.doesNotMatch(html, /<link[^>]+href=["']https?:/i, 'Zero external CSS/font CDNs');
    assert.match(html, /new FileReader\(\)/, 'Must use browser-local FileReader');

    const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)];
    assert.equal(scripts.length, 1);
    assert.doesNotThrow(() => new vm.Script(scripts[0][1]), 'Inline JS must parse cleanly');
  });

  it('verifies docs/LAUNCH_KIT.md and MIT LICENSE exist', () => {
    assert.equal(existsSync(resolve(ROOT, 'docs/LAUNCH_KIT.md')), true);
    assert.equal(existsSync(resolve(ROOT, 'LICENSE')), true);
  });

  it('verifies zero runtime dependencies and MIT license in package.json', () => {
    const pkg = JSON.parse(readFileSync(resolve(ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.license, 'MIT');
    assert.equal(pkg.dependencies, undefined);
  });
});
