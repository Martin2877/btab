import { t } from '@/locales';
import { formatBytes, formatDateTime } from '@/utils/format';

export function columns() {
  return [
    { title: 'ID', key: 'id', width: 58 },
    { title: t('stores.fileName'), key: 'name', width: 210, ellipsis: { tooltip: true } },
    { title: t('stores.lines'), key: 'lines', width: 82 },
    {
      title: t('stores.size'),
      key: 'size',
      width: 100,
      render(row) {
        return formatBytes(row.size);
      },
    },
    { title: 'SHA-1', key: 'sha_1', width: 180, ellipsis: { tooltip: true } },
    {
      title: t('stores.uploadTime'),
      key: 'CreatedAt',
      width: 168,
      render(row) {
        return formatDateTime(row.CreatedAt);
      },
    },
  ];
}
