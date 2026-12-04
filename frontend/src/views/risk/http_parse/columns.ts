import { h } from 'vue';
import { NTag, NEllipsis } from 'naive-ui';
import { t } from '@/locales';

// 参数来源位置的标签映射
function locationMap() {
  return {
    query: { label: t('Query 参数'), type: 'info' },
    body: { label: t('Body 参数'), type: 'warning' },
    form: { label: t('表单字段'), type: 'success' },
    file: { label: t('上传文件'), type: 'error' },
  } as Record<string, { label: string; type: string }>;
}

// 过长内容省略 + 悬浮查看全文
function ellipsize(content: any, width: number) {
  return h(
    NEllipsis,
    { style: `max-width:${width}px`, tooltip: { width: 460 } },
    { default: () => String(content ?? '') }
  );
}

// 初步判断结果的标签颜色
function judgeTagType(v: string) {
  if (!v) return 'default';
  if (v.includes('可疑') || v.includes('不匹配') || /suspicious|mismatch/i.test(v)) return 'warning';
  if (v.includes('编码') || v.includes('字符串') || v.includes('文件') || /encod|likely|string|file/i.test(v)) return 'info';
  return 'default';
}

// 参数解析表：来源、位置、参数名、原始值、解码值、类型判断
export function paramColumns() {
  return [
    { title: '#', key: '_no', width: 48, render: (_row, index: number) => index + 1 },
    {
      title: t('请求'),
      key: 'exchange',
      width: 56,
      render: (row) => `#${row.exchange}`,
    },
    {
      title: t('位置'),
      key: 'location',
      width: 96,
      render(row) {
        const loc = locationMap()[row.location] || { label: row.location, type: 'default' };
        return h(NTag, { size: 'small', bordered: false, type: loc.type as any }, { default: () => loc.label });
      },
    },
    {
      title: t('参数'),
      key: 'name',
      width: 160,
      render: (row) => ellipsize(row.name, 180),
    },
    {
      title: t('参数值'),
      key: 'value',
      render: (row) => ellipsize(row.value, 340),
    },
    {
      title: t('解码 / 还原'),
      key: 'decoded',
      render(row) {
        if (!row.decoded) {
          return h('span', { style: 'color:#bbb' }, '—');
        }
        return ellipsize(row.decoded, 340);
      },
    },
    {
      title: t('初步判断'),
      key: 'type',
      width: 170,
      render(row) {
        return h(
          NTag,
          { size: 'small', bordered: false, type: judgeTagType(row.type) as any },
          { default: () => row.type || t('未知') }
        );
      },
    },
  ];
}

// 请求/响应头明细表
export function headerColumns() {
  return [
    {
      title: 'Header',
      key: 'name',
      width: 180,
      render: (row) => h('span', { class: 'mono' }, row.name),
    },
    {
      title: t('值'),
      key: 'value',
      render: (row) => ellipsize(row.value, 420),
    },
  ];
}
