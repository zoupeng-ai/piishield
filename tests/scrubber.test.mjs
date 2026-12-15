import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { PRESETS, rehydrateText, scrubText } from '../src/index.mjs';

describe('PIIShield Reversible Pseudonymizer & Local Re-Hydrator', () => {
  it('assigns identical deterministic tokens across repeated occurrences of the same PII value', () => {
    const raw = 'login fail alice@corp.io; retry alice@corp.io; notify bob@corp.io';
    const res = scrubText(raw);
    assert.equal(res.redactedText, 'login fail <EMAIL_01>; retry <EMAIL_01>; notify <EMAIL_02>');
    assert.equal(res.stats.totalMatches, 3);
    assert.equal(res.stats.uniqueTokens, 2);
  });

  it('increments counters cleanly per entity type', () => {
    const raw = 'a@b.io c@d.io 203.0.113.1 203.0.113.2';
    const res = scrubText(raw);
    assert.equal(res.redactedText, '<EMAIL_01> <EMAIL_02> <IPV4_01> <IPV4_02>');
  });

  it('guarantees byte-for-byte lossless scrub -> rehydrate round-trip on Chinese Fintech & US SaaS presets', () => {
    for (const key of ['cn-fintech-log', 'us-saas-csv']) {
      const original = PRESETS[key].text;
      const scrubbed = scrubText(original, { preserveLocalhost: true });
      assert.ok(scrubbed.stats.totalMatches >= 6);
      assert.notEqual(scrubbed.redactedText, original);
      const restored = rehydrateText(scrubbed.redactedText, scrubbed.tokenMap);
      assert.equal(restored.restoredText, original);
      assert.equal(restored.unknownTokens.length, 0);
    }
  });

  it('is immune to JS replacement-string ($& / $1) injection and double-substitution during rehydrate', () => {
    const tokenMap = {
      schema_version: '1.0',
      token_count: 2,
      entries: {
        '<EMAIL_01>': { type: 'EMAIL', original: 'dollar$&test@corp.io' },
        '<API_KEY_01>': { type: 'API_KEY', original: 'contains_<EMAIL_01>_literal' },
      },
    };
    const reply = 'User <EMAIL_01> used key <API_KEY_01>';
    const restored = rehydrateText(reply, tokenMap);
    assert.equal(restored.restoredText, 'User dollar$&test@corp.io used key contains_<EMAIL_01>_literal');
    assert.equal(restored.restoredCount, 2);
  });

  it('preserves unknown placeholder tokens and reports them in unknownTokens', () => {
    const res = rehydrateText('Hello <EMAIL_01> and <UNKNOWN_99>', {
      entries: { '<EMAIL_01>': { type: 'EMAIL', original: 'a@b.io' } },
    });
    assert.equal(res.restoredText, 'Hello a@b.io and <UNKNOWN_99>');
    assert.deepEqual(res.unknownTokens, ['<UNKNOWN_99>']);
  });

  it('preserves JSON structural validity after scrubbing sensitive string fields', () => {
    const payload = JSON.stringify({
      user: 'alice@corp.io',
      phone: '13800138000',
      orderId: '729104856291048571',
    });
    const scrubbed = scrubText(payload);
    const parsed = JSON.parse(scrubbed.redactedText);
    assert.equal(parsed.user, '<EMAIL_01>');
    assert.equal(parsed.phone, '<CN_PHONE_01>');
    assert.equal(parsed.orderId, '729104856291048571');
  });

  it('leaves clean non-PII text completely untouched with 0 unique tokens', () => {
    const clean = PRESETS['snowflake-stress'].text;
    const res = scrubText(clean);
    assert.equal(res.redactedText, clean);
    assert.equal(res.stats.totalMatches, 0);
    assert.equal(res.stats.uniqueTokens, 0);
  });

  it('emits versioned tokenMap conforming to schema_version 1.0', () => {
    const res = scrubText('contact security@acme.io');
    assert.equal(res.tokenMap.schema_version, '1.0');
    assert.equal(res.tokenMap.token_count, 1);
    assert.equal(res.tokenMap.entries['<EMAIL_01>'].original, 'security@acme.io');
  });
});
