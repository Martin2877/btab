<template>
  <TextStorePage
    :eyebrow="$t('stores.weblogEyebrow')"
    :title="$t('stores.weblogTitle')"
    :description="$t('stores.weblogDesc')"
    :upload-text="$t('stores.uploadWeblog')"
    :task-prefix="$t('stores.weblogTaskPrefix')"
    :columns="columns"
    :list-api="getWeblogTableList"
    :upload-api="uploadWeblogDataReq"
    :delete-api="delWeblogTableList"
    :detail-api="getWeblogDetailBySha"
    analyze-by-id
    analyze-id-param="weblog_id"
  />
</template>

<script lang="ts" setup>
  import TextStorePage from '../components/TextStorePage.vue';
  import {
    getWeblogTableList,
    uploadWeblogDataReq,
    delWeblogTableList,
    getWeblogDetailTableList,
  } from '@/api/table/list';
  import { columns } from './columns';

  // weblog detail API 按 id 获取；这里统一成 TextStorePage 使用的 sha_1/search 调用形态。
  const getWeblogDetailBySha = ({ search }: any) => {
    return getWeblogTableList({ search, page: 1, pageSize: 1 }).then((resp: any) => {
      const item = resp?.list?.[0];
      if (!item?.id) throw new Error('weblog not found');
      return getWeblogDetailTableList({ id: item.id });
    });
  };
</script>
