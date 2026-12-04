import { t } from '@/locales';

export function columns() {
  return [
    {
      title: 'id',
      key: 'id',
      width: 40,
    },
    {
      title: t('名称'),
      key: 'name',
      width: 180,
    },
    {
      title: t('行数'),
      key: 'lines',
      width: 80,
    },
    {
      title: t('大小'),
      key: 'size',
      width: 90,
      render(row) {
        return (row.size / 1000).toFixed(1) + 'KB';
      },
    },
    {
      title: 'sha-1',
      key: 'sha_1',
      width: 160,
    },
    {
      title: t('上传时间'),
      key: 'CreatedAt',
      width: 170,
    },
  ];
}
