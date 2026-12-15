# PIIShield — Zero-Upload Checksum-Verified PII & Secret Scrubber + Reversible LLM Re-Hydrator

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Runtime_Dependencies-0-059669.svg)](./package.json)

**PIIShield** scrubs sensitive PII and live cloud/AI secrets from production logs, CSV exports, customer tickets, and stack traces **100% locally offline**, assigns deterministic relational tokens (`<EMAIL_01>`, `<CN_ID_01>`, `<CARD_01>`, `<API_KEY_01>`), and lets you **re-hydrate the LLM's reply back to original values in 1 click locally**.

---

## Checksum-Verified Accuracy (Zero Snowflake-ID False Positives)

Unlike naive regex scrubbers that mangle 18-digit order/snowflake IDs and timestamps, PIIShield enforces mathematical checksums before redacting:
- **Chinese 18-Digit Resident ID (`CN_ID`)**: strict **GB 11643-1999** mod-11 check digit + valid PRC province prefix + valid calendar date.
- **Payment Cards (`CARD`)**: strict **Luhn mod-10** checksum + real Visa / Mastercard / Amex / UnionPay / Discover / JCB IIN/BIN lengths.
- **IBAN (`IBAN`)**: strict **ISO 13616 Mod-97** streaming verification + country length check.
- **10 Additional High-Signal Entities**: `US_SSN` (SSA-valid area/group/serial), `EMAIL`, `CN_PHONE`, `INTL_PHONE`, `IPV4` (optional loopback allowlist), `IPV6`, `JWT`, `API_KEY` (AWS/OpenAI/Anthropic/GitHub/Stripe/Slack/Google/SendGrid), `DB_URI`, and `PRIVATE_KEY` PEM blocks.

---

## Quick Start (Zero Dependencies · Node.js ≥ 20)

```bash
# Run built-in Chinese fintech log demo
node bin/piishield.mjs demo

# Scrub logs before pasting into Claude / ChatGPT (saving local reversible map)
node bin/piishield.mjs scrub prod.log --out safe.log --map vault.map.json --preserve-localhost

# Restore original identifiers locally inside the LLM's reply
node bin/piishield.mjs rehydrate llm_reply.txt --map vault.map.json --out restored_reply.txt

# CI / pre-commit gate (exits code 2 if High/Critical PII or secrets detected)
node bin/piishield.mjs audit export.csv --fail-on high --json

# Run full automated test suite
npm test
```

## License

MIT © 2026 `zoupeng-ai`
