#!/usr/bin/env node
/**
 * PIIShield CLI — Zero-upload checksum-verified PII/secret scrubber & local reversible re-hydrator.
 * Usage:
 *   piishield scrub <input> [--out redacted.txt] [--map vault.map.json] [--preserve-localhost] [--json]
 *   piishield rehydrate <reply.txt> --map <vault.map.json> [--out restored.txt] [--json]
 *   piishield audit <input> [--fail-on high|any] [--preserve-localhost] [--json]
 *   piishield demo [--json]
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { PRESETS, rehydrateText, scrubText } from '../src/index.mjs';

function parseArgs(argv) {
  const args = argv.slice(2);
  const cmd = args[0] || 'help';
  const flags = {
    out: undefined,
    map: undefined,
    failOn: 'high',
    preserveLocalhost: false,
    json: false,
    positional: [],
  };
  for (let i = 1; i < args.length; i += 1) {
    const tok = args[i];
    if (tok === '--json') flags.json = true;
    else if (tok === '--preserve-localhost') flags.preserveLocalhost = true;
    else if (tok === '--out' && args[i + 1]) flags.out = args[++i];
    else if (tok === '--map' && args[i + 1]) flags.map = args[++i];
    else if (tok === '--fail-on' && args[i + 1]) flags.failOn = args[++i].toLowerCase();
    else if (!tok.startsWith('-')) flags.positional.push(tok);
  }
  return { cmd, flags };
}

function printHelp() {
  console.log(`PIIShield — Checksum-Verified PII/Secret Scrubber & Reversible LLM-Prompt Re-Hydrator

Commands:
  piishield scrub <input> [--out redacted.txt] [--map vault.map.json] [--preserve-localhost] [--json]
  piishield rehydrate <reply.txt> --map <vault.map.json> [--out restored.txt] [--json]
  piishield audit <input> [--fail-on high|any] [--preserve-localhost] [--json]
  piishield demo [--json]

Exit Codes (audit):
  0  Clean (or below --fail-on threshold)
  1  Usage / file error
  2  Policy failure (PII or secrets found)
`);
}

function main() {
  const { cmd, flags } = parseArgs(process.argv);
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printHelp();
    process.exit(0);
  }

  if (cmd === 'demo') {
    const res = scrubText(PRESETS['cn-fintech-log'].text, { preserveLocalhost: true });
    if (flags.json) console.log(JSON.stringify(res, null, 2));
    else {
      console.log(`PIIShield Demo — Chinese Fintech Error Log (${res.stats.totalMatches} matches, ${res.stats.uniqueTokens} unique tokens)`);
      console.log(`Counts by type: ${JSON.stringify(res.stats.countsByType)}\n`);
      console.log(res.redactedText);
    }
    process.exit(0);
  }

  if (cmd === 'scrub') {
    const inputPath = flags.positional[0];
    if (!inputPath) throw new Error('Missing <input> file path.');
    const raw = readFileSync(resolve(inputPath), 'utf8');
    const res = scrubText(raw, { preserveLocalhost: flags.preserveLocalhost });

    if (flags.out) writeFileSync(resolve(flags.out), res.redactedText, 'utf8');
    if (flags.map) writeFileSync(resolve(flags.map), JSON.stringify(res.tokenMap, null, 2) + '\n', 'utf8');

    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!flags.out) {
      process.stdout.write(res.redactedText);
    } else {
      console.error(
        `Scrubbed ${res.stats.totalMatches} occurrences (${res.stats.uniqueTokens} unique tokens) -> ${resolve(flags.out)}`,
      );
    }
    process.exit(0);
  }

  if (cmd === 'rehydrate') {
    const replyPath = flags.positional[0];
    if (!replyPath || !flags.map) throw new Error('Usage: piishield rehydrate <reply.txt> --map <vault.map.json>');
    const reply = readFileSync(resolve(replyPath), 'utf8');
    const tokenMap = JSON.parse(readFileSync(resolve(flags.map), 'utf8'));
    const res = rehydrateText(reply, tokenMap);

    if (flags.out) writeFileSync(resolve(flags.out), res.restoredText, 'utf8');
    if (flags.json) console.log(JSON.stringify(res, null, 2));
    else if (!flags.out) process.stdout.write(res.restoredText);
    else console.error(`Restored ${res.restoredCount} token(s) -> ${resolve(flags.out)}`);
    process.exit(0);
  }

  if (cmd === 'audit') {
    const inputPath = flags.positional[0];
    if (!inputPath) throw new Error('Missing <input> file path.');
    const raw = readFileSync(resolve(inputPath), 'utf8');
    const res = scrubText(raw, { preserveLocalhost: flags.preserveLocalhost });
    const sev = res.stats.severityCounts;
    const failed =
      flags.failOn === 'any'
        ? res.stats.totalMatches > 0
        : (sev.critical ?? 0) > 0 || (sev.high ?? 0) > 0;

    if (flags.json) {
      console.log(JSON.stringify({ passed: !failed, stats: res.stats, findings: res.findings }, null, 2));
    } else {
      console.log(
        `PIIShield Audit: ${failed ? 'FAILED' : 'CLEAN'} | matches=${res.stats.totalMatches} | critical=${sev.critical} high=${sev.high} medium=${sev.medium}`,
      );
      if (res.stats.totalMatches > 0) {
        console.log(`  Types: ${JSON.stringify(res.stats.countsByType)}`);
      }
    }
    process.exit(failed ? 2 : 0);
  }

  throw new Error(`Unknown command "${cmd}". Run \`piishield help\` for usage.`);
}

try {
  main();
} catch (err) {
  console.error(`PIIShield Error: ${err.message}`);
  process.exit(1);
}
