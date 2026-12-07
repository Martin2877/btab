<template>
  <div class="store-page">
    <n-card :bordered="false" class="proCard store-hero">
      <div class="store-hero-main">
        <div>
          <div class="store-eyebrow">{{ $t('stores.pcapEyebrow') }}</div>
          <h2>{{ $t('stores.pcapTitle') }}</h2>
          <p>{{ $t('stores.pcapDesc') }}</p>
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
            <span>{{ $t('stores.uploadPcap') }}</span>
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

    <n-drawer v-model:show="showDetail" placement="right" :width="drawerWidth">
      <n-drawer-content closable :native-scrollbar="false">
        <template #header>
          <div class="drawer-title">
            <span>{{ detailRecord?.name || $t('stores.pcapDetail') }}</span>
            <n-tag size="small" :bordered="false">#{{ detailRecord?.id || '-' }}</n-tag>
          </div>
        </template>
        <PcapFlowViewer
          v-if="detailRecord?.id"
          :pcap-id="detailRecord.id"
          :filename="detailRecord.name"
          :analyzing="analyzing"
          @analyze="handleAnalyze(detailRecord)"
        />
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<script lang="ts" setup>
  import { h, reactive, ref, computed, onMounted, onUnmounted } from 'vue';
  import { useDialog, useMessage, UploadCustomRequestOptions } from 'naive-ui';
  import { useRouter } from 'vue-router';
  import { t } from '@/locales';
  import { BasicTable, TableAction } from '@/components/Table';
  import {
    getPcapTableList,
    uploadDataReq,
    delPcapTableList,
  } from '@/api/table/list';
  import { submitAnalyzeTask } from '@/api/analyze';
  import { columns } from './columns';
  import { ArchiveOutline as ArchiveIcon } from '@vicons/ionicons5';
  import PcapFlowViewer from '../components/PcapFlowViewer.vue';

  const message = useMessage();
  const dialog = useDialog();
  const router = useRouter();
  const fileRef = ref();
  const actionRef = ref();

  const formParams = reactive({ search: '' });
  const params = ref({ pageSize: 10 });
  const showDetail = ref(false);
  const detailRecord = ref<any>(null);
  const analyzing = ref(false);
  const deleting = ref(false);

  const windowWidth = ref(window.innerWidth);
  const onResize = () => (windowWidth.value = window.innerWidth);
  onMounted(() => window.addEventListener('resize', onResize));
  onUnmounted(() => window.removeEventListener('resize', onResize));
  const drawerWidth = computed(() => Math.max(360, windowWidth.value - 12));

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
    return await getPcapTableList({ ...formParams, ...params.value, ...res });
  };

  function reloadTable() {
    actionRef.value?.reload();
  }

  function resetSearch() {
    formParams.search = '';
    reloadTable();
  }

  function handleDetail(record: Recordable) {
    detailRecord.value = record;
    showDetail.value = true;
  }

  function confirmDelete(record: Recordable) {
    dialog.warning({
      title: t('stores.deleteTitle'),
      content: t('stores.deletePcapConfirm', { name: record.name }),
      positiveText: t('common.delete'),
      negativeText: t('common.cancel'),
      onPositiveClick: () => handleDelete(record),
    });
  }

  async function handleDelete(record: Recordable) {
    if (deleting.value) return;
    deleting.value = true;
    try {
      await delPcapTableList({ id: record.id });
      message.success(t('common.success'));
      reloadTable();
    } catch (e: any) {
      message.error(e?.message || t('common.failed'));
    } finally {
      deleting.value = false;
    }
  }

  function handleAnalyze(record: Recordable) {
    if (!record?.id || analyzing.value) return;
    analyzing.value = true;
    submitAnalyzeTask({ pcap_id: record.id, name: t('stores.pcapTaskName', { name: record.name }) })
      .then(() => {
        message.success(t('stores.analyzeSubmitted'));
        router.push('/analyze/tasks');
      })
      .catch(() => message.error(t('analyze.taskFail')))
      .finally(() => (analyzing.value = false));
  }

  const processFile = ({ file, data }: UploadCustomRequestOptions) => {
    const formData = new FormData();
    if (data) {
      Object.keys(data).forEach((key) => {
        formData.append(key, data[key as keyof UploadCustomRequestOptions['data']]);
      });
    }
    formData.append('file', file.file as File);
    uploadDataReq(formData).then(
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

  .drawer-title {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;

    span:first-child {
      overflow: hidden;
      max-width: 70vw;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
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
