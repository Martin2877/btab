export function formatBytes(input?: number | null): string {
  const n = Number(input);
  if (!Number.isFinite(n) || n < 0) return '0 B';
  if (n < 1024) return `${Math.floor(n)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = n;
  let unit = 'B';
  for (const next of units) {
    if (value < 1024) break;
    value /= 1024;
    unit = next;
  }
  return `${value >= 100 ? Math.round(value) : value.toFixed(1)} ${unit}`;
}

export function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

// Go 后端时间通常是 RFC3339（带纳秒与时区）。为避免浏览器时区换算造成误读，
// 字符串输入优先做结构化截取；Date 输入则按本地时间格式化。
export function formatDateTime(input?: string | number | Date | null): string {
  if (input == null || input === '') return '-';
  if (input instanceof Date) {
    if (Number.isNaN(input.getTime())) return '-';
    return `${input.getFullYear()}-${pad2(input.getMonth() + 1)}-${pad2(input.getDate())} ${pad2(
      input.getHours()
    )}:${pad2(input.getMinutes())}:${pad2(input.getSeconds())}`;
  }
  const raw = String(input).trim();
  if (!raw) return '-';
  const normalized = raw.replace('T', ' ');
  const matched = normalized.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})/);
  if (matched) return matched[1];
  const date = new Date(raw);
  return Number.isNaN(date.getTime()) ? raw : formatDateTime(date);
}

export function clampPercent(done?: number | null, total?: number | null): number {
  const d = Number(done) || 0;
  const t = Number(total) || 0;
  if (t <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((d / t) * 100)));
}

export function formatDurationMs(ms?: number | null): string {
  const n = Number(ms) || 0;
  if (n < 1000) return `${Math.max(0, Math.round(n))}ms`;
  if (n < 60_000) return `${(n / 1000).toFixed(1)}s`;
  const minutes = Math.floor(n / 60_000);
  const seconds = Math.round((n % 60_000) / 1000);
  return `${minutes}m ${seconds}s`;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | string;

export function severityColor(severity?: Severity): string {
  switch (String(severity || '').toLowerCase()) {
    case 'critical':
      return '#dc2626';
    case 'high':
      return '#ea580c';
    case 'medium':
      return '#d97706';
    case 'low':
      return '#059669';
    default:
      return '#64748b';
  }
}

export function compactText(input: unknown, max = 120): string {
  const text = String(input ?? '').replace(/\s+/g, ' ').trim();
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

export function countBySeverity(events: Array<{ severity?: string }> = []): Record<string, number> {
  return events.reduce((acc: Record<string, number>, ev) => {
    const key = String(ev.severity || 'info').toLowerCase();
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});
}
