import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  detectEntities,
  PRESETS,
  SYNTHETIC_VALID_CN_ID,
  SYNTHETIC_VALID_CN_ID_2,
  validateCardLuhn,
  validateCnId,
  validateIbanMod97,
  validateIpv4,
} from '../src/index.mjs';

describe('PIIShield Checksum-Verified PII & Secret Detectors', () => {
  it('validates GB 11643-1999 Chinese 18-digit Resident IDs (including X check digit)', () => {
    assert.equal(validateCnId(SYNTHETIC_VALID_CN_ID), true);
    assert.equal(validateCnId(SYNTHETIC_VALID_CN_ID_2), true);
    // Construct an ID whose GB 11643-1999 check digit is X
    const w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const tbl = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
    let xId = '';
    for (let seq = 100; seq < 999; seq += 1) {
      const p17 = `11010519900101${seq}`;
      const sum = [...p17].reduce((acc, ch, i) => acc + Number(ch) * w[i], 0);
      if (tbl[sum % 11] === 'X') {
        xId = `${p17}X`;
        break;
      }
    }
    assert.ok(xId.endsWith('X'));
    assert.equal(validateCnId(xId), true);
    assert.equal(validateCnId(xId.toLowerCase()), true);
  });

  it('rejects invalid GB 11643-1999 checksums, bad provinces, impossible dates, and 18-digit snowflake IDs', () => {
    assert.equal(validateCnId('110105199205184310'), false); // bad check digit
    assert.equal(validateCnId('990105199205184311'), false); // invalid province 99
    assert.equal(validateCnId('110105199202304311'), false); // Feb 30 impossible
    assert.equal(validateCnId('189456123456789012'), false); // snowflake ID
    assert.equal(validateCnId('729104856291048571'), false); // order ID
  });

  it('validates Visa, Mastercard, Amex, and UnionPay cards with strict Luhn + BIN rules', () => {
    assert.equal(validateCardLuhn('4532-0151-1283-0366'), true);
    assert.equal(validateCardLuhn('5425 2334 3010 9903'), true);
    assert.equal(validateCardLuhn('378282246310005'), true); // Amex 15-digit
    assert.equal(validateCardLuhn('6222020200012345670'), true); // UnionPay 19-digit
  });

  it('rejects failed Luhn checksums, non-network BINs, and mixed separators', () => {
    assert.equal(validateCardLuhn('4532-0151-1283-0367'), false);
    assert.equal(validateCardLuhn('1234567890123452'), false); // non-card BIN 1234
    const spans = detectEntities('mixed=4532 0151-1283 0366');
    assert.equal(spans.filter((s) => s.type === 'CARD').length, 0);
  });

  it('validates ISO 13616 Mod-97 IBANs and rejects tampered check digits or wrong country length', () => {
    assert.equal(validateIbanMod97('DE89 3704 0044 0532 0130 00'), true);
    assert.equal(validateIbanMod97('GB29 NWBK 6016 1331 9268 19'), true);
    assert.equal(validateIbanMod97('FR76 3000 6000 0112 3456 7890 189'), true);
    assert.equal(validateIbanMod97('DE89 3704 0044 0532 0130 99'), false);
    assert.equal(validateIbanMod97('DE89 3704 0044 0532 01'), false); // wrong DE length
  });

  it('validates SSA-legal US SSNs while rejecting illegal area/group/serial patterns', () => {
    const spans = detectEntities('good=123-45-6789 bad1=000-45-6789 bad2=666-12-3456 bad3=900-12-3456 bad4=123-00-6789');
    const ssns = spans.filter((s) => s.type === 'US_SSN');
    assert.equal(ssns.length, 1);
    assert.equal(ssns[0].value, '123-45-6789');
  });

  it('detects EMAIL, CN_PHONE, INTL_PHONE, valid IPV4, and IPV6 without false-positiving timestamps', () => {
    assert.equal(validateIpv4('203.0.113.45'), true);
    assert.equal(validateIpv4('999.1.1.1'), false);
    assert.equal(validateIpv4('01.2.3.4'), false);

    const sample =
      'time=12:34:56 email=dev@corp.io cn=13800138000 us=+1-415-555-0192 ip4=203.0.113.45 ip6=2001:db8:85a3::8a2e:370:7334';
    const types = new Set(detectEntities(sample).map((s) => s.type));
    for (const expected of ['EMAIL', 'CN_PHONE', 'INTL_PHONE', 'IPV4', 'IPV6']) {
      assert.ok(types.has(expected), `Expected ${expected}`);
    }
    assert.equal(detectEntities('timestamp=12:34:56').length, 0);
  });

  it('detects API_KEY, JWT, DB_URI, and PRIVATE_KEY PEM blocks', () => {
    const text = [
      'aws=' + 'AKIA' + 'IOSFODNN7EXAMPLE',
      'oai=' + 'sk-proj-' + 'DemoOpenAIKey0123456789abcdefghij',
      'ant=' + 'sk-ant-api03-' + 'DemoAnthropic0123456789abcdefghij',
      'jwt=' + 'eyJhbGciOiJIUzI1NiJ9.' + 'eyJzdWIiOiIxMjMifQ.' + 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      'db=postgresql://app:' + 'SecPass99!' + '@10.0.0.5:5432/prod',
      '-----BEGIN ' + 'RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END ' + 'RSA PRIVATE KEY-----',
    ].join('\n');
    const types = new Set(detectEntities(text).map((s) => s.type));
    assert.ok(types.has('API_KEY'));
    assert.ok(types.has('JWT'));
    assert.ok(types.has('DB_URI'));
    assert.ok(types.has('PRIVATE_KEY'));
  });

  it('resolves overlapping spans by priority so DB_URI containing IPv4 is not fragmented', () => {
    const text = 'dsn=postgresql://user:' + 'Secret88!' + '@10.20.30.40:5432/db';
    const spans = detectEntities(text);
    assert.equal(spans.length, 1);
    assert.equal(spans[0].type, 'DB_URI');
  });

  it('honors preserveLocalhost option keeping 127.0.0.1 while scrubbing public IPs', () => {
    const spans = detectEntities('local=127.0.0.1 pub=203.0.113.45', { preserveLocalhost: true });
    assert.equal(spans.length, 1);
    assert.equal(spans[0].value, '203.0.113.45');
  });

  it('supports custom allowlist, enabledTypes, and customPatterns', () => {
    const text = 'keep=ops@example.com scrub=real@corp.io emp=EMP-998877';
    const spans = detectEntities(text, {
      enabledTypes: ['EMAIL'],
      allowlist: ['example.com'],
      customPatterns: [{ type: 'EMP_ID', pattern: /EMP-\d{6}/g, severity: 'high' }],
    });
    assert.equal(spans.length, 2);
    assert.deepEqual(
      spans.map((s) => `${s.type}:${s.value}`),
      ['EMAIL:real@corp.io', 'EMP_ID:EMP-998877'],
    );
  });

  it('achieves ZERO false positives on the Clean Non-PII Snowflake IDs Stress Test preset', () => {
    const spans = detectEntities(PRESETS['snowflake-stress'].text);
    assert.equal(spans.length, 0);
  });
});
