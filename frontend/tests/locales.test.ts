import assert from 'node:assert/strict';
import zhCN from '../src/locales/zh-CN';
import enUS from '../src/locales/en-US';

function flatten(obj: any, prefix = '', out: Record<string, string> = {}) {
  for (const [key, value] of Object.entries(obj || {})) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === 'object' && !Array.isArray(value)) flatten(value, path, out);
    else out[path] = String(value ?? '');
  }
  return out;
}

const zh = flatten(zhCN);
const en = flatten(enUS);
const managed = (key: string) => /^(analyze|report|login|tasks|stores|menu|common)\./.test(key);
const zhKeys = Object.keys(zh).filter(managed).sort();
const enKeys = Object.keys(en).filter(managed).sort();
assert.deepEqual(enKeys, zhKeys, 'zh-CN/en-US locale keys must stay in sync');
for (const key of zhKeys) {
  assert.ok(zh[key].trim(), `zh-CN ${key} should not be empty`);
  assert.ok(en[key].trim(), `en-US ${key} should not be empty`);
}
console.log(`locale parity tests passed (${zhKeys.length} keys)`);
