/**
 * PIIShield — 3 realistic synthetic demo presets (API keys assembled dynamically to avoid raw secret blobs).
 * Note: All IDs, cards, IBANs, and credentials below are 100% synthetic mathematically-valid test fixtures.
 */

function computeGb11643(prefix17) {
  const w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
  const tbl = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
  let s = 0;
  for (let i = 0; i < 17; i += 1) s += Number(prefix17[i]) * w[i];
  return prefix17 + tbl[s % 11];
}

export const SYNTHETIC_VALID_CN_ID = computeGb11643('11010519920518431');
export const SYNTHETIC_VALID_CN_ID_2 = computeGb11643('31011519881124082');

export const PRESETS = {
  'cn-fintech-log': {
    id: 'cn-fintech-log',
    labelEn: 'Chinese Fintech Error Log',
    labelZh: '金融支付报错日志样例 (含身份证/银行卡/手机/密钥)',
    text: [
      '2026-12-16 02:14:08 ERROR [payment-gateway] Settlement failed for order_id=729104856291048571',
      `  customer_id_card=${SYNTHETIC_VALID_CN_ID} mobile=13800138000 email=zhang.wei@fintech-demo.cn`,
      '  unionpay_card=6222020200012345670 client_ip=203.0.113.45 fallback_ip=127.0.0.1',
      `  retry_customer_email=zhang.wei@fintech-demo.cn db_conn=postgresql://pay_user:${'LiveDb' + 'Pass8899!'}@10.20.30.40:5432/ledger`,
      `  upstream_key=${'sk-proj-' + 'DemoSynthFintechOpenAI9988776655443322'}`,
    ].join('\n'),
  },
  'us-saas-csv': {
    id: 'us-saas-csv',
    labelEn: 'US SaaS Customer CSV & Stack Trace',
    labelZh: '北美 SaaS 客户 CSV 与堆栈报错样例',
    text: [
      'ticket_id,customer_email,phone,ssn,card_number,iban',
      'TK-9041,alice.chen@acme-cloud.io,+1-415-555-0192,123-45-6789,4532-0151-1283-0366,DE89 3704 0044 0532 0130 00',
      'TK-9042,bob.smith@enterprise.org,+44-20-7946-0958,234-56-7890,5425-2334-3010-9903,GB29 NWBK 6016 1331 9268 19',
      '',
      'StackTrace: AuthError for alice.chen@acme-cloud.io from 2001:db8:85a3::8a2e:370:7334',
      `  Authorization: Bearer ${'eyJhbGciOiJIUzI1NiJ9.' + 'eyJ1c2VyIjoiYWxpY2UifQ.' + 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'}`,
      `  StripeKey=${'sk_live_' + '51DemoSynthSaaSKey11223344556677'}`,
    ].join('\n'),
  },
  'snowflake-stress': {
    id: 'snowflake-stress',
    labelEn: 'Clean Non-PII Snowflake IDs Stress Test',
    labelZh: '无 PII 雪花订单号误报压力测试（预期 0 误报）',
    text: [
      '2026-12-16 02:15:00 INFO [order-worker] batch_processed=true',
      '  snowflake_id_1=189456123456789012',
      '  snowflake_id_2=729104856291048571',
      '  invalid_cn_id_bad_checksum=110105199205184310',
      '  invalid_card_bad_luhn=4532-0151-1283-0367',
      '  invalid_iban_bad_mod97=DE89 3704 0044 0532 0130 99',
      '  timestamp_iso=2026-12-16T02:15:00Z latency_ms=42',
    ].join('\n'),
  },
};
