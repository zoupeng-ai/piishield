/**
 * PIIShield — Checksum-verified, low-false-positive PII & secret detector engine.
 * Zero runtime dependencies; 100% offline.
 * Implements strict GB 11643-1999 (CN ID), Luhn + IIN/BIN (Payment Card),
 * ISO 13616 Mod-97 (IBAN), SSA-valid US SSN, and cloud/AI credential rules.
 */

export const ALL_ENTITY_TYPES = Object.freeze([
  'PRIVATE_KEY',
  'DB_URI',
  'API_KEY',
  'JWT',
  'CN_ID',
  'CARD',
  'IBAN',
  'US_SSN',
  'EMAIL',
  'CN_PHONE',
  'INTL_PHONE',
  'IPV4',
  'IPV6',
]);

export const ENTITY_SEVERITY = Object.freeze({
  PRIVATE_KEY: 'critical',
  DB_URI: 'critical',
  API_KEY: 'critical',
  JWT: 'high',
  CN_ID: 'high',
  CARD: 'critical',
  IBAN: 'high',
  US_SSN: 'critical',
  EMAIL: 'medium',
  CN_PHONE: 'high',
  INTL_PHONE: 'medium',
  IPV4: 'medium',
  IPV6: 'medium',
});

const VALID_CN_PROVINCES = new Set([
  '11', '12', '13', '14', '15',
  '21', '22', '23',
  '31', '32', '33', '34', '35', '36', '37',
  '41', '42', '43', '44', '45', '46',
  '50', '51', '52', '53', '54',
  '61', '62', '63', '64', '65',
  '71', '81', '82', '91',
]);

const GB11643_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const GB11643_CHECK = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];

/**
 * Strict GB 11643-1999 Chinese 18-digit Resident ID validation.
 * Rejects random 18-digit snowflake/order IDs with province + calendar date + mod-11 check.
 */
export function validateCnId(raw) {
  const s = String(raw ?? '').trim().toUpperCase();
  if (!/^\d{17}[\dX]$/.test(s)) return false;
  if (!VALID_CN_PROVINCES.has(s.slice(0, 2))) return false;

  const year = Number(s.slice(6, 10));
  const month = Number(s.slice(10, 12));
  const day = Number(s.slice(12, 14));
  if (year < 1900 || year > 2099 || month < 1 || month > 12 || day < 1 || day > 31) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (dt.getUTCFullYear() !== year || dt.getUTCMonth() !== month - 1 || dt.getUTCDate() !== day) {
    return false;
  }

  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    sum += Number(s[i]) * GB11643_WEIGHTS[i];
  }
  return GB11643_CHECK[sum % 11] === s[17];
}

/**
 * Strict Luhn algorithm + major payment network IIN/BIN & length check.
 */
export function validateCardLuhn(raw) {
  const digits = String(raw ?? '').replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;

  const isVisa = /^4\d{12}(?:\d{3}|\d{6})?$/.test(digits);
  const isMastercard = /^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits);
  const isAmex = /^3[47]\d{13}$/.test(digits);
  const isUnionPay = /^62\d{14,17}$/.test(digits);
  const isDiscover = /^(?:6011\d{12}|65\d{14})$/.test(digits);
  const isJcb = /^35(?:2[89]|[3-8]\d)\d{12}$/.test(digits);
  if (!(isVisa || isMastercard || isAmex || isUnionPay || isDiscover || isJcb)) return false;

  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const IBAN_LENGTHS = {
  AT: 20, BE: 16, CH: 21, DE: 22, DK: 18, ES: 24, FI: 18, FR: 27,
  GB: 22, IE: 22, IT: 27, LU: 20, NL: 18, NO: 15, PL: 28, PT: 25, SE: 24,
};

/**
 * Strict ISO 13616 IBAN Mod-97 checksum validation.
 */
export function validateIbanMod97(raw) {
  const clean = String(raw ?? '').replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const cc = clean.slice(0, 2);
  if (IBAN_LENGTHS[cc] && clean.length !== IBAN_LENGTHS[cc]) return false;

  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const ch = rearranged[i];
    if (ch >= '0' && ch <= '9') {
      rem = (rem * 10 + (ch.charCodeAt(0) - 48)) % 97;
    } else {
      const val = ch.charCodeAt(0) - 55; // A=10 .. Z=35
      rem = (rem * 100 + val) % 97;
    }
  }
  return rem === 1;
}

export function validateIpv4(raw) {
  const parts = String(raw ?? '').split('.');
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return false;
    if (p.length > 1 && p.startsWith('0')) return false;
    const n = Number(p);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

const DETECTOR_SPECS = [
  {
    type: 'PRIVATE_KEY',
    priority: 100,
    re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----|-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,
  },
  {
    type: 'DB_URI',
    priority: 95,
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^/\s:@]+:[^/\s@]{3,}@[^\s"'`,;)]+/gi,
  },
  {
    type: 'API_KEY',
    priority: 92,
    re: /\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|sk-ant-(?:api\d+-)?[A-Za-z0-9_-]{20,}|sk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{20,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b/g,
  },
  {
    type: 'JWT',
    priority: 88,
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    type: 'IBAN',
    priority: 82,
    re: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    validate: (m) => validateIbanMod97(m),
  },
  {
    type: 'CN_ID',
    priority: 80,
    re: /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![\dA-Za-z])/g,
    validate: (m) => validateCnId(m),
  },
  {
    type: 'CARD',
    priority: 78,
    re: /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g,
    validate: (m) => {
      if (m.includes(' ') && m.includes('-')) return false;
      return validateCardLuhn(m);
    },
  },
  {
    type: 'US_SSN',
    priority: 76,
    re: /(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)/g,
  },
  {
    type: 'EMAIL',
    priority: 72,
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    type: 'CN_PHONE',
    priority: 68,
    re: /(?<!\d)(?:\+?86[- ]?)?(1[3-9]\d{9})(?!\d)/g,
  },
  {
    type: 'INTL_PHONE',
    priority: 64,
    re: /(?<!\d)\+[1-9]\d{0,2}[-.\s]\(?\d{2,4}\)?[-.\s]\d{3,4}[-.\s]\d{3,4}(?!\d)/g,
  },
  {
    type: 'IPV4',
    priority: 60,
    re: /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])/g,
    validate: (m) => validateIpv4(m),
  },
  {
    type: 'IPV6',
    priority: 58,
    re: /(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|::(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})(?![0-9A-Fa-f:])/g,
    validate: (m) => m.includes('::') || m.split(':').length === 8,
  },
];

function isAllowlisted(value, allowlist) {
  if (!allowlist || !allowlist.length) return false;
  for (const item of allowlist) {
    if (typeof item === 'string') {
      if (value === item || value.endsWith(`@${item}`)) return true;
    } else if (item instanceof RegExp) {
      if (item.test(value)) return true;
    }
  }
  return false;
}

export function detectEntities(rawText, options = {}) {
  const text = String(rawText ?? '');
  const enabled = options.enabledTypes ? new Set(options.enabledTypes) : new Set(ALL_ENTITY_TYPES);
  const allowlist = [...(options.allowlist ?? [])];
  if (options.preserveLocalhost) {
    allowlist.push('127.0.0.1', '::1', '0.0.0.0');
  }

  const candidates = [];

  for (const spec of DETECTOR_SPECS) {
    if (!enabled.has(spec.type)) continue;
    const re = new RegExp(spec.re.source, spec.re.flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      const value = m[0];
      if (!value) break;
      if (spec.validate && !spec.validate(value)) continue;
      if (isAllowlisted(value, allowlist)) continue;
      candidates.push({
        type: spec.type,
        severity: ENTITY_SEVERITY[spec.type] || 'medium',
        priority: spec.priority,
        start: m.index,
        end: m.index + value.length,
        value,
      });
    }
  }

  // Optional custom user regex rules
  for (const custom of options.customPatterns ?? []) {
    if (!custom?.type || !custom?.pattern) continue;
    const re = custom.pattern instanceof RegExp
      ? new RegExp(custom.pattern.source, custom.pattern.flags.includes('g') ? custom.pattern.flags : `${custom.pattern.flags}g`)
      : new RegExp(String(custom.pattern), 'g');
    let m;
    while ((m = re.exec(text)) !== null) {
      const value = m[0];
      if (!value) break;
      if (isAllowlisted(value, allowlist)) continue;
      candidates.push({
        type: String(custom.type).toUpperCase().replace(/[^A-Z0-9_]/g, '_'),
        severity: custom.severity || 'high',
        priority: 85,
        start: m.index,
        end: m.index + value.length,
        value,
      });
    }
  }

  // Greedy non-overlapping span resolution: higher priority, then longer match, then earlier start
  candidates.sort((a, b) => b.priority - a.priority || (b.end - b.start) - (a.end - a.start) || a.start - b.start);
  const selected = [];
  for (const cand of candidates) {
    const overlaps = selected.some((s) => cand.start < s.end && cand.end > s.start);
    if (!overlaps) selected.push(cand);
  }

  selected.sort((a, b) => a.start - b.start);
  return selected;
}
