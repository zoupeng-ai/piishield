# PIIShield — Developer & Privacy Launch Kit

- **Target Live Workbench (Zero-Upload Pages):** `https://zoupeng-ai.github.io/piishield/`
- **Target Open-Source Repo (MIT):** `https://github.com/zoupeng-ai/piishield`

---

## 1. Core Hook
Every time an engineer pastes a production stack trace, customer CSV, or payment log into Claude, ChatGPT, or DeepSeek, they risk leaking real IDs, credit cards, IBANs, phone numbers, or live API keys. Naive regex scrubbers either miss checksummed identifiers or mangle 18-digit snowflake order IDs into unreadable garbage.

**PIIShield** runs **100% locally offline (zero uploads, zero dependencies, zero external CDNs)**, validates **GB 11643-1999 Chinese Resident IDs**, **Luhn + IIN Payment Cards**, and **ISO 13616 Mod-97 IBANs** mathematically (0 false positives on snowflake order IDs!), replaces repeated identifiers with consistent relational tokens (`<EMAIL_01>`, `<CN_ID_01>`, `<CARD_01>`), and **re-hydrates the LLM's reply back to real values locally in 1 click**.

## 2. Ready-to-Post Copy (Show HN / Reddit / V2EX)
- **Show HN:** *"Show HN: PIIShield – Zero-upload checksum-verified PII scrubber (GB 11643, Luhn, IBAN Mod-97) with 1-click local LLM reply re-hydration"*
- **V2EX:** *"开源了一个纯离线日志/CSV 脱敏与 AI 回复一键还原工具 PIIShield（带国标身份证/银行卡 Luhn/IBAN 数学校验，不误杀 18 位雪花订单号）"*
