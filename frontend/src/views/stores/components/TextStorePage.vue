<template>
  <div class="store-page">
    <n-card :bordered="false" class="proCard store-hero">
      <div class="store-hero-main">
        <div>
          <div class="store-eyebrow">{{ eyebrow }}</div>
          <h2>{{ title }}</h2>
          <p>{{ description }}</p>
        </div>
        <n-upload
          ref="fileRef"
          multiple
          directory-dnd
          action=""
          :max="5"
          :custom-request="processFile"
          class="upload-box"
        >
          <n-upload-dragger class="compact-dragger">
            <n-icon size="24" :depth="3"><archive-icon /></n-icon>
            <span>{{ uploadText }}</span>
            <small>{{ $t('stores.uploadHint') }}</small>
          </n-upload-dragger>
        </n-upload>
      </div>
    </n-card>

    <n-card :bordered="false" class="proCard">
      <BasicTable
        :columns="columns()"
        :request="loadDataTable"
        :row-key="(row) => row.id"
        ref="actionRef"
        :actionColumn="actionColumn"
        :scroll-x="980"
      >
        <template #toolbar>
          <div class="table-toolbar">
            <n-input
              v-model:value="formParams.search"
              clearable
              size="small"
              class="toolbar-search"
              :placeholder="$t('stores.searchPlaceholder')"
              @keyup.enter="reloadTable"
            />
            <n-button size="small" type="primary" secondary @click="reloadTable">
              {{ $t('common.search') }}
            </n-button>
            <n-button size="small" secondary @click="resetSearch">
              {{ $t('common.refresh') }}
            </n-button>
          </div>
        </template>
      </BasicTable>
    </n-card>

    <StoreDetailDrawer
      v-model:show="showDetail"
      :title="detailRecord?.name || $t('stores.detail')"
      :filename="detailRecord?.name || ''"
      :record="detailRecord || {}"
      :content="detailContent"
      :loading="detailLoading"
      analyzable
      @analyze="handleAnalyze(detailRecord)"
    />
  </div>
</template>

<script lang="ts" setup>
  import { h, reactive, ref, computed } from 'vue';
  import { useDialog, useMessage, UploadCustomRequestOptions } from 'naive-ui';
  import { useRouter } from 'vue-router';
  import { t } from '@/locales';
  import { BasicTable, TableAction } from '@/components/Table';
  import { submitAnalyzeTask } from '@/api/analyze';
  import { ArchiveOutline as ArchiveIcon } from '@vicons/ionicons5';
  import StoreDetailDrawer from './StoreDetailDrawer.vue';

  const props = defineProps({
    eyebrow: { type: String, required: true },
    title: { type: String, required: true },
    description: { type: String, required: true },
    uploadText: { type: String, required: true },
    taskPrefix: { type: String, required: true },
    columns: { type: Function, required: true },
    listApi: { type: Function, required: true },
    uploadApi: { type: Function, required: true },
    deleteApi: { type: Function, required: true },
    detailApi: { type: Function, required: true },
    analyzeById: { type: Boolean, default: false },
    analyzeIdParam: { type: String, default: 'weblog_id' },
  });

  const message = useMessage();
  const dialog = useDialog();
  const router = useRouter();
  const fileRef = ref();
  const actionRef = ref();

  const formParams = reactive({ search: '' });
  const params = ref({ pageSize: 10 });
  const showDetail = ref(false);
  const detailRecord = ref<any>(null);
  const detailContent = ref('');
  const detailLoading = ref(false);
  const analyzing = ref(false);

  const actionColumn = computed(() => ({
    width: 238,
    title: t('common.actions'),
    key: 'action',
    fixed: 'right',
    render(record) {
      return h(TableAction as any, {
        style: 'button',
        actions: [
          {
            label: t('stores.detail'),
            size: 'small',
            secondary: true,
            onClick: () => handleDetail(record),
            ifShow: () => true,
            auth: ['basic_list'],
          },
          {
            label: t('stores.analyze'),
            size: 'small',
            type: 'primary',
            loading: analyzing.value,
            onClick: () => handleAnalyze(record),
            ifShow: () => true,
            auth: ['basic_list'],
          },
          {
            label: t('common.delete'),
            size: 'small',
            text: true,
            type: 'error',
            onClick: () => confirmDelete(record),
            ifShow: () => true,
            auth: ['basic_list'],
          },
        ],
      });
    },
  }));

  const loadDataTable = async (res) => {
    return await props.listApi({ ...formParams, ...params.value, ...res });
  };

  function reloadTable() {
    actionRef.value?.reload();
  }

  function resetSearch() {
    formParams.search = '';
    reloadTable();
  }

  function fetchDetail(record: Recordable) {
    detailLoading.value = true;
    return props
      .detailApi({ search: record.sha_1, page: 1, pageSize: 1 })
      .then((resp) => {
        detailContent.value = resp || '';
        return detailContent.value;
      })
      .finally(() => (detailLoading.value = false));
  }

  function handleDetail(record: Recordable) {
    detailRecord.value = record;
    detailContent.value = '';
    showDetail.value = true;
    fetchDetail(record).catch((e: any) => {
      message.error(e?.message || t('stores.detailLoadFailed'));
    });
  }

  function confirmDelete(record: Recordable) {
    dialog.warning({
      title: t('stores.deleteTitle'),
      content: t('stores.deleteFileConfirm', { name: record.name }),
      positiveText: t('common.delete'),
      negativeText: t('common.cancel'),
      onPositiveClick: () => handleDelete(record),
    });
  }

  function handleDelete(record: Recordable) {
    props
      .deleteApi({ id: record.id })
      .then(() => {
        message.success(t('common.success'));
        reloadTable();
      })
      .catch((e: any) => message.error(e?.message || t('common.failed')));
  }

  async function handleAnalyze(record: Recordable) {
    if (!record || analyzing.value) return;
    analyzing.value = true;
    try {
      const payload: any = { name: `${props.taskPrefix}${record.name}` };
      if (props.analyzeById) {
        payload[props.analyzeIdParam] = record.id;
      } else {
        payload.content = detailRecord.value?.id === record.id && detailContent.value
          ? detailContent.value
          : await props.detailApi({ search: record.sha_1, page: 1, pageSize: 1 });
      }
      await submitAnalyzeTask(payload);
      message.success(t('stores.analyzeSubmitted'));
      router.push('/analyze/tasks');
    } catch (e: any) {
      message.error(e?.message || t('analyze.taskFail'));
    } finally {
      analyzing.value = false;
    }
  }

  const processFile = ({ file, data }: UploadCustomRequestOptions) => {
    const formData = new FormData();
    if (data) {
      Object.keys(data).forEach((key) => {
        formData.append(key, data[key as keyof UploadCustomRequestOptions['data']]);
      });
    }
    formData.append('file', file.file as File);
    props.uploadApi(formData).then(
      () => {
        message.success(t('common.success'));
        reloadTable();
        fileRef.value?.clear();
      },
      (e: any) => message.error(e?.message || t('common.failed'))
    );
  };
</script>

<style lang="less" scoped>
  .store-page {
    display: grid;
    gap: 14px;
  }

  .store-hero {
    background:
      radial-gradient(circle at 90% 0%, rgba(37, 99, 235, 0.1), transparent 32%),
      linear-gradient(135deg, #fff, #f7faff);
  }

  .store-hero-main {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(280px, 420px);
    gap: 22px;
    align-items: center;

    h2 {
      margin: 5px 0 7px;
      color: #0f172a;
      font-size: 25px;
      letter-spacing: -0.03em;
    }

    p {
      max-width: 680px;
      margin: 0;
      color: #64748b;
      line-height: 1.7;
    }
  }

  .store-eyebrow {
    color: #2563eb;
    font-size: 12px;
    font-weight: 800;
    letter-spacing: 0.07em;
    text-transform: uppercase;
  }

  .compact-dragger {
    display: grid;
    justify-items: center;
    gap: 5px;
    padding: 18px 12px !important;

    span {
      color: #334155;
      font-weight: 650;
    }

    small {
      color: #8290a5;
    }
  }

  .table-toolbar {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .toolbar-search {
    width: min(320px, 45vw);
  }

  @media (max-width: 760px) {
    .store-hero-main {
      grid-template-columns: 1fr;
    }

    .table-toolbar {
      width: 100%;
    }

    .toolbar-search {
      flex: 1;
      width: auto;
    }
  }
</style>
