/**
 * PIIShield — Deterministic Reversible Pseudonymizer & Local Re-Hydrator
 * Assigns consistent typed tokens (<EMAIL_01>, <CN_ID_01>, <CARD_01>) across repeated occurrences
 * and performs single-pass injection-safe restoration from local tokenMap.
 */
import { detectEntities } from './detectors.mjs';

export const VAULT_SCHEMA_VERSION = '1.0';

function pad2(n) {
  return String(n).padStart(2, '0');
}

export function scrubText(rawText, options = {}) {
  const text = String(rawText ?? '');
  const spans = detectEntities(text, options);

  const valueToToken = new Map();
  const typeCounters = new Map();
  const entries = {};
  const countsByType = {};
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };

  let out = '';
  let cursor = 0;
  const findings = [];

  for (const span of spans) {
    const mapKey = `${span.type}::${span.value}`;
    let token = valueToToken.get(mapKey);
    if (!token) {
      const nextNum = (typeCounters.get(span.type) ?? 0) + 1;
      typeCounters.set(span.type, nextNum);
      token = `<${span.type}_${pad2(nextNum)}>`;
      valueToToken.set(mapKey, token);
      entries[token] = {
        type: span.type,
        severity: span.severity,
        original: span.value,
      };
    }

    out += text.slice(cursor, span.start) + token;
    cursor = span.end;

    countsByType[span.type] = (countsByType[span.type] ?? 0) + 1;
    severityCounts[span.severity] = (severityCounts[span.severity] ?? 0) + 1;
    findings.push({
      type: span.type,
      severity: span.severity,
      token,
      start: span.start,
      end: span.end,
      length: span.value.length,
    });
  }
  out += text.slice(cursor);

  const tokenMap = {
    schema_version: VAULT_SCHEMA_VERSION,
    token_count: Object.keys(entries).length,
    entries,
  };

  return {
    redactedText: out,
    tokenMap,
    findings,
    stats: {
      totalMatches: findings.length,
      uniqueTokens: tokenMap.token_count,
      countsByType,
      severityCounts,
    },
  };
}

/**
 * Single-pass exact token restoration — immune to regex/$-pattern injection and double-replacement.
 */
export function rehydrateText(aiReplyText, tokenMap) {
  const text = String(aiReplyText ?? '');
  const entries = tokenMap?.entries ?? tokenMap ?? {};
  let restoredCount = 0;
  const unknownTokens = [];

  const restoredText = text.replace(/<([A-Z][A-Z0-9_]*_\d{2,})>/g, (fullToken) => {
    const rec = Object.prototype.hasOwnProperty.call(entries, fullToken) ? entries[fullToken] : null;
    if (!rec) {
      unknownTokens.push(fullToken);
      return fullToken;
    }
    restoredCount += 1;
    return typeof rec === 'string' ? rec : rec.original;
  });

  return {
    restoredText,
    restoredCount,
    unknownTokens,
  };
}
