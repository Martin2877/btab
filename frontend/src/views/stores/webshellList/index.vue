<template>
  <TextStorePage
    :eyebrow="$t('stores.webshellEyebrow')"
    :title="$t('stores.webshellTitle')"
    :description="$t('stores.webshellDesc')"
    :upload-text="$t('stores.uploadWebshell')"
    :task-prefix="$t('stores.webshellTaskPrefix')"
    :columns="columns"
    :list-api="getWebshellTableList"
    :upload-api="uploadWebshellDataReq"
    :delete-api="delWebshellTableList"
    :detail-api="getWebshellDetailTableList"
  />
</template>

<script lang="ts" setup>
  import TextStorePage from '../components/TextStorePage.vue';
  import {
    getWebshellTableList,
    uploadWebshellDataReq,
    delWebshellTableList,
    getWebshellDetailTableList,
  } from '@/api/table/list';
  import { columns } from './columns';
</script>
