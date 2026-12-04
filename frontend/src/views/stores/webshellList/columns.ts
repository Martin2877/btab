import { t } from '@/locales';

export function columns() {
  return [
    {
      title: 'id',
      key: 'id',
      width: 30,
    },
    {
      title: t('名称'),
      key: 'name',
      width: 100,
    },
    {
      title: 'sha-1',
      key: 'sha_1',
      width: 150,
    },
    {
      title: t('大小'),
      key: 'size',
      width: 100,
      render(row) {
        return (row.size / 1000).toFixed(1) + 'KB';
      },
    },
    {
      title: t('上传时间'),
      key: 'CreatedAt',
      width: 150,
    },
  ];
}
