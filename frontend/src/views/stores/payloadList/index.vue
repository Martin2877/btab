<template>
  <TextStorePage
    :eyebrow="$t('stores.payloadEyebrow')"
    :title="$t('stores.payloadTitle')"
    :description="$t('stores.payloadDesc')"
    :upload-text="$t('stores.uploadPayload')"
    :task-prefix="$t('stores.payloadTaskPrefix')"
    :columns="columns"
    :list-api="getPayloadTableList"
    :upload-api="uploadPayloadDataReq"
    :delete-api="delPayloadTableList"
    :detail-api="getPayloadDetailTableList"
  />
</template>

<script lang="ts" setup>
  import TextStorePage from '../components/TextStorePage.vue';
  import {
    getPayloadTableList,
    uploadPayloadDataReq,
    delPayloadTableList,
    getPayloadDetailTableList,
  } from '@/api/table/list';
  import { columns } from './columns';
</script>
