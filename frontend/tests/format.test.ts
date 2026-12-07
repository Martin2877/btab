import assert from 'node:assert/strict';
import {
  clampPercent,
  compactText,
  countBySeverity,
  formatBytes,
  formatDateTime,
  formatDurationMs,
  severityColor,
} from '../src/utils/format';

assert.equal(formatBytes(0), '0 B');
assert.equal(formatBytes(512), '512 B');
assert.equal(formatBytes(1536), '1.5 KB');
assert.equal(formatBytes(4.5 * 1024 * 1024), '4.5 MB');
assert.equal(formatBytes(-1), '0 B');
assert.equal(formatBytes(Number.NaN), '0 B');

assert.equal(formatDateTime('2026-10-21T14:18:07.1069899+08:00'), '2026-10-21 14:18:07');
assert.equal(formatDateTime('2026-10-21 14:18:07'), '2026-10-21 14:18:07');
assert.equal(formatDateTime(''), '-');
assert.equal(formatDateTime(null), '-');
assert.equal(formatDateTime(new Date(2026, 9, 21, 14, 18, 7)), '2026-10-21 14:18:07');

assert.equal(clampPercent(1, 4), 25);
assert.equal(clampPercent(10, 4), 100);
assert.equal(clampPercent(-1, 4), 0);
assert.equal(clampPercent(1, 0), 0);

assert.equal(formatDurationMs(350), '350ms');
assert.equal(formatDurationMs(1200), '1.2s');
assert.equal(formatDurationMs(65_000), '1m 5s');

assert.equal(severityColor('critical'), '#dc2626');
assert.equal(severityColor('HIGH'), '#ea580c');
assert.equal(severityColor(undefined), '#64748b');

assert.equal(compactText('  a\n b  ', 20), 'a b');
assert.equal(compactText('abcdefghijklmnopqrstuvwxyz', 8), 'abcdefg…');

assert.deepEqual(countBySeverity([{ severity: 'high' }, {}, { severity: 'high' }]), {
  high: 2,
  info: 1,
});

console.log('format utility tests passed');
