<template>
  <div>
    <n-alert type="info" :show-icon="false" style="margin-bottom: 12px">
      {{ $t('字典资源供模板的') }} <code>payloads</code> {{ $t('引用（如') }} <code>helpers/wordlists/users.txt</code>{{ $t('），按路径后缀匹配，目录前缀可不一致。') }}
      {{ $t('被动检测时字典值会展开为具体请求特征；缺少字典则该变量按通配符匹配。zip 模板包会自动导入其中的字典。') }}
    </n-alert>
    <n-space style="margin-bottom: 12px" align="center">
      <n-input v-model:value="q.search" :placeholder="$t('搜索路径')" clearable style="width: 220px" @keyup.enter="reload" />
      <n-select v-model:value="q.kind" :options="kindOptions" :placeholder="$t('类型')" clearable style="width: 130px" @update:value="reload" />
      <n-button type="primary" @click="reload">{{ $t('查询') }}</n-button>
      <n-upload multiple action="" :show-file-list="false" :custom-request="processFile" accept=".txt,.lst,.list,.dic,.dict,.csv,.json,.zip">
        <n-button>{{ $t('上传字典') }}</n-button>
      </n-upload>
      <n-input v-model:value="uploadPath" :placeholder="$t('上传路径（可选，如 helpers/wordlists/users.txt）')" style="width: 320px" />
    </n-space>
    <n-data-table remote size="small" :loading="loading" :columns="columns" :data="rows" :pagination="pagination" :row-key="(r) => r.id" />

    <n-modal v-model:show="show" preset="card" :style="{ width: '760px' }" :title="view.path">
      <n-text depth="3">{{ $t('共 {n} 行', { n: view.lines }) }}<span v-if="view.truncated">{{ $t('，仅预览前 200 行') }}</span></n-text>
      <pre class="res-view">{{ view.content }}</pre>
    </n-modal>
  </div>
</template>

<script lang="ts" setup>
import { h, reactive, ref, computed, onMounted } from 'vue';
import { NTag, NButton, NSpace, useMessage, useDialog, UploadCustomRequestOptions } from 'naive-ui';
import { getVulnResources, getVulnResourceContent, delVulnResource, uploadVulnFile } from '@/api/engine/vuln';
import { t } from '@/locales';

const message = useMessage();
const dialog = useDialog();
const q = reactive({ search: '', kind: null as any });
const rows = ref<any[]>([]);
const loading = ref(false);
const uploadPath = ref('');
const show = ref(false);
const view = reactive<any>({});
const kindOptions = ['wordlist', 'payload', 'helper', 'workflow', 'profile'].map((v) => ({ label: v, value: v }));
const pagination = reactive({
  page: 1, pageSize: 20, itemCount: 0, showSizePicker: true, pageSizes: [10, 20, 50],
  prefix: ({ itemCount }) => t('共 {n} 条', { n: itemCount }),
  onUpdatePage: (p: number) => { pagination.page = p; load(); },
  onUpdatePageSize: (s: number) => { pagination.pageSize = s; pagination.page = 1; load(); },
});

function load() {
  loading.value = true;
  getVulnResources({ search: q.search, kind: q.kind || '', page: pagination.page, pageSize: pagination.pageSize })
    .then((r) => { rows.value = r.list || []; pagination.itemCount = r.total || 0; })
    .finally(() => (loading.value = false));
}
function reload() { pagination.page = 1; load(); }
onMounted(load);

const columns = computed(() => [
  { title: t('路径'), key: 'path', ellipsis: { tooltip: true } },
  { title: t('类型'), key: 'kind', width: 90, render: (r) => h(NTag, { size: 'small', bordered: false }, () => r.kind) },
  { title: t('行数'), key: 'lines', width: 80 },
  { title: t('大小'), key: 'size', width: 90, render: (r) => (r.size / 1024).toFixed(1) + 'KB' },
  { title: t('更新时间'), key: 'UpdatedAt', width: 180, render: (r) => (r.UpdatedAt || '').replace('T', ' ').slice(0, 19) },
  {
    title: t('操作'), key: 'action', width: 110,
    render: (r) => h(NSpace, { size: 6 }, () => [
      h(NButton, { size: 'tiny', text: true, type: 'primary', onClick: () => preview(r) }, () => t('预览')),
      h(NButton, { size: 'tiny', text: true, type: 'error', onClick: () => del(r) }, () => t('删除')),
    ]),
  },
]);

function preview(r: any) {
  getVulnResourceContent({ id: r.id, limit: 200 }).then((c) => { Object.assign(view, c); show.value = true; });
}
function del(r: any) {
  dialog.warning({
    title: t('删除资源'), content: t('确认删除 {path}？引用它的模板将回退为通配匹配。', { path: r.path }), positiveText: t('删除'), negativeText: t('取消'),
    onPositiveClick: () => delVulnResource({ id: r.id }).then(() => { message.success(t('已删除')); load(); }),
  });
}
const processFile = ({ file, onFinish, onError }: UploadCustomRequestOptions) => {
  const fd = new FormData();
  fd.append('file', file.file as File);
  if (uploadPath.value && !file.name.toLowerCase().endsWith('.zip')) fd.append('path', uploadPath.value);
  uploadVulnFile(fd).then((r) => { message.success(r?.message || t('上传成功')); onFinish(); load(); }).catch(() => onError());
};
</script>

<style lang="less" scoped>
.res-view {
  background: #0d1117;
  color: #c9d1d9;
  font-family: Consolas, 'Courier New', monospace;
  font-size: 12px;
  border-radius: 6px;
  padding: 10px 12px;
  max-height: 55vh;
  overflow: auto;
}
</style>
