<template>
  <div class="tasks-page">
    <n-card :bordered="false" class="proCard tasks-hero">
      <div class="hero-main">
        <div>
          <div class="eyebrow">{{ $t('tasks.eyebrow') }}</div>
          <h2>{{ $t('tasks.title') }}</h2>
          <p>{{ $t('tasks.desc') }}</p>
        </div>
        <n-button type="primary" round size="large" @click="goHome">
          {{ $t('tasks.newAnalysis') }}
        </n-button>
      </div>
      <div class="stats-grid">
        <div class="stat-card">
          <span>{{ $t('tasks.total') }}</span>
          <strong>{{ pagination.itemCount }}</strong>
        </div>
        <div class="stat-card running">
          <span>{{ $t('tasks.running') }}</span>
          <strong>{{ stats.running }}</strong>
        </div>
        <div class="stat-card risk">
          <span>{{ $t('tasks.risk') }}</span>
          <strong>{{ stats.risk }}</strong>
        </div>
        <div class="stat-card done">
          <span>{{ $t('tasks.finished') }}</span>
          <strong>{{ stats.finished }}</strong>
        </div>
      </div>
    </n-card>

    <n-card :bordered="false" class="proCard tasks-card">
      <div class="toolbar">
        <n-input
          v-model:value="search"
          :placeholder="$t('搜索任务名称/内容')"
          clearable
          class="search-input"
          @keyup.enter="reload()"
        >
          <template #prefix>
            <n-icon><SearchOutlined /></n-icon>
          </template>
        </n-input>
        <div class="toolbar-actions">
          <n-button secondary @click="load()">{{ $t('common.refresh') }}</n-button>
          <n-button type="primary" @click="reload()">{{ $t('common.search') }}</n-button>
        </div>
      </div>

      <div class="desktop-table">
        <n-data-table
          remote
          :loading="loading"
          :columns="columns"
          :data="rows"
          :row-key="(r) => r.id"
          :pagination="pagination"
          :scroll-x="980"
          size="small"
        />
      </div>

      <div class="mobile-list" :class="{ loading }">
        <n-empty v-if="!loading && !rows.length" :description="$t('tasks.empty')">
          <template #extra>
            <n-button type="primary" @click="goHome">{{ $t('tasks.newAnalysis') }}</n-button>
          </template>
        </n-empty>
        <article v-for="r in rows" :key="r.id" class="task-item">
          <div class="task-item-head">
            <div class="task-title">
              <span class="task-id">#{{ r.id }}</span>
              <strong>{{ r.name }}</strong>
            </div>
            <n-tag :type="stateTagType(r.state)" size="small" :bordered="false">
              {{ stateTagText(r.state) }}
            </n-tag>
          </div>
          <div class="task-meta">
            <n-tag :type="inputTagType(r.input_type)" size="small" :bordered="false">
              {{ inputTagText(r.input_type) }}
            </n-tag>
            <span>{{ displayInputName(r.input_name) }}</span>
            <span>{{ fmtTime(r.CreatedAt) }}</span>
          </div>
          <div v-if="r.state === 1 && r.progress" class="mobile-progress">
            <n-progress
              type="line"
              :percentage="progressPct(r.progress)"
              :height="5"
              processing
              :show-indicator="false"
            />
            <span>{{ r.progress.current || $t('分析中') }} {{ r.progress.done }}/{{ r.progress.total }}</span>
          </div>
          <div class="task-verdict" :class="{ risk: r.risk }">{{ r.verdict || '-' }}</div>
          <div class="task-actions">
            <n-button size="small" type="primary" secondary @click="openReport(r)">
              {{ $t('tasks.report') }}
            </n-button>
            <n-button size="small" quaternary type="error" @click="del(r)">
              {{ $t('common.delete') }}
            </n-button>
          </div>
        </article>
      </div>
    </n-card>
  </div>
</template>

<script lang="ts" setup>
  import { h, ref, reactive, computed, onMounted, onUnmounted } from 'vue';
  import { NTag, NButton, NSpace, NProgress, useMessage, useDialog } from 'naive-ui';
  import { SearchOutlined } from '@vicons/antd';
  import { useRouter } from 'vue-router';
  import { getAnalyzeTasks, delAnalyzeTask } from '@/api/analyze';
  import { t, displayInputName } from '@/locales';
  import { clampPercent, formatDateTime } from '@/utils/format';

  const message = useMessage();
  const dialog = useDialog();
  const router = useRouter();

  const search = ref('');
  const rows = ref<any[]>([]);
  const loading = ref(false);
  const pagination = reactive({
    page: 1,
    pageSize: 20,
    itemCount: 0,
    showSizePicker: true,
    pageSizes: [10, 20, 50],
    prefix: ({ itemCount }) => t('共 {n} 条', { n: itemCount }),
    onUpdatePage: (p: number) => {
      pagination.page = p;
      load();
    },
    onUpdatePageSize: (s: number) => {
      pagination.pageSize = s;
      pagination.page = 1;
      load();
    },
  });

  const stats = computed(() => ({
    running: rows.value.filter((r) => r.state === 1).length,
    risk: rows.value.filter((r) => r.state === 4 && r.risk).length,
    finished: rows.value.filter((r) => r.state === 4).length,
  }));

  const stateTag = (s: number) =>
    s === 1
      ? h(NTag, { type: 'info', size: 'small', bordered: false }, () => t('分析中'))
      : s === 4
      ? h(NTag, { type: 'success', size: 'small', bordered: false }, () => t('已完成'))
      : h(NTag, { type: 'error', size: 'small', bordered: false }, () => t('失败'));

  const inputTag = (ty: string) =>
    h(NTag, { type: inputTagType(ty), size: 'small', bordered: false }, () => inputTagText(ty));

  const stateTagType = (s: number) => (s === 1 ? 'info' : s === 4 ? 'success' : 'error');
  const stateTagText = (s: number) =>
    s === 1 ? t('分析中') : s === 4 ? t('已完成') : t('失败');
  const inputTagType = (ty: string) => (ty === 'pcap' ? 'warning' : ty === 'log' ? 'info' : 'default');
  const inputTagText = (ty: string) =>
    ty === 'pcap' ? t('流量包') : ty === 'log' ? t('web日志') : t('文本');

  const progressPct = (p: any) => clampPercent(p?.done, p?.total);

  const columns = computed<any[]>(() => [
    { title: 'ID', key: 'id', width: 64 },
    { title: t('任务'), key: 'name', width: 230, ellipsis: { tooltip: true } },
    {
      title: t('输入'),
      key: 'input',
      width: 170,
      render: (r) =>
        h('div', [
          inputTag(r.input_type),
          h(
            'div',
            { style: 'font-size:12px;color:#64748b;margin-top:3px' },
            displayInputName(r.input_name)
          ),
        ]),
    },
    {
      title: t('状态'),
      key: 'state',
      width: 132,
      render: (r) => {
        const tag = stateTag(r.state);
        const p = r.progress;
        if (r.state === 1 && p) {
          return h('div', [
            tag,
            h(NProgress, {
              type: 'line',
              percentage: progressPct(p),
              height: 5,
              processing: true,
              showIndicator: false,
              style: 'margin-top:5px;width:92px',
            }),
            h(
              'div',
              { style: 'font-size:11px;color:#64748b;margin-top:2px' },
              `${p.current || t('分析中')} ${p.done}/${p.total}`
            ),
          ]);
        }
        return tag;
      },
    },
    {
      title: t('结论'),
      key: 'verdict',
      ellipsis: { tooltip: true },
      render: (r) =>
        r.risk
          ? h(
              NTag,
              { type: 'error', size: 'small', bordered: false },
              () => r.verdict || t('检出风险')
            )
          : h('span', { style: 'color:#475569;font-size:12px' }, r.verdict || '-'),
    },
    { title: t('时间'), key: 'CreatedAt', width: 168, render: (r) => fmtTime(r.CreatedAt) },
    {
      title: t('操作'),
      key: 'action',
      width: 142,
      fixed: 'right',
      render: (r) =>
        h(NSpace, { size: 8, align: 'center' }, () => [
          h(
            NButton,
            { size: 'small', type: 'primary', secondary: true, onClick: () => openReport(r) },
            () => t('报告')
          ),
          h(
            NButton,
            { size: 'tiny', text: true, type: 'error', onClick: () => del(r) },
            () => t('删除')
          ),
        ]),
    },
  ]);

  function fmtTime(value: string) {
    return formatDateTime(value);
  }

  function load() {
    loading.value = true;
    getAnalyzeTasks({ search: search.value, page: pagination.page, pageSize: pagination.pageSize })
      .then((r) => {
        rows.value = r.list || [];
        pagination.itemCount = r.total || 0;
        hasRunning = (r.list || []).some((x: any) => x.state === 1);
      })
      .finally(() => (loading.value = false));
  }
  function reload() {
    pagination.page = 1;
    load();
  }
  function goHome() {
    router.push({ name: 'analyze-home' });
  }
  function openReport(r: any) {
    router.push({ name: 'analyze-report', query: { id: r.id } });
  }
  function del(r: any) {
    dialog.warning({
      title: t('删除任务'),
      content: t('确认删除任务「{name}」及其报告？', { name: r.name }),
      positiveText: t('删除'),
      negativeText: t('取消'),
      onPositiveClick: () =>
        delAnalyzeTask({ id: r.id }).then(() => {
          message.success(t('已删除'));
          load();
        }),
    });
  }

  let hasRunning = false;
  let timer: any = null;
  onMounted(() => {
    load();
    timer = setInterval(() => {
      if (hasRunning) load();
    }, 2500);
  });
  onUnmounted(() => timer && clearInterval(timer));
</script>

<style lang="less" scoped>
  .tasks-page {
    display: grid;
    gap: 14px;
  }

  .tasks-hero {
    overflow: hidden;
    background:
      radial-gradient(circle at 88% 0%, rgba(37, 99, 235, 0.1), transparent 30%),
      linear-gradient(135deg, #ffffff, #f6f9ff);
  }

  .hero-main {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 20px;

    h2 {
      margin: 6px 0 6px;
      color: #0f172a;
      font-size: 26px;
      letter-spacing: -0.03em;
    }

    p {
      margin: 0;
      color: #64748b;
    }
  }

  .eyebrow {
    color: #2563eb;
    font-size: 12px;
    font-weight: 750;
    letter-spacing: 0.06em;
    text-transform: uppercase;
  }

  .stats-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin-top: 18px;
  }

  .stat-card {
    padding: 12px 14px;
    border: 1px solid rgba(226, 232, 240, 0.9);
    border-radius: 12px;
    background: rgba(255, 255, 255, 0.78);

    span {
      display: block;
      color: #64748b;
      font-size: 12px;
    }

    strong {
      display: block;
      margin-top: 4px;
      color: #0f172a;
      font-size: 24px;
      line-height: 1;
    }

    &.running strong {
      color: #2563eb;
    }

    &.risk strong {
      color: #dc2626;
    }

    &.done strong {
      color: #059669;
    }
  }

  .toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
  }

  .search-input {
    max-width: 360px;
  }

  .toolbar-actions {
    display: flex;
    flex: none;
    gap: 8px;
  }

  .mobile-list {
    display: none;
  }

  .task-item {
    padding: 14px;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    background: #fff;

    + .task-item {
      margin-top: 10px;
    }
  }

  .task-item-head,
  .task-meta,
  .task-actions {
    display: flex;
    align-items: center;
  }

  .task-item-head {
    justify-content: space-between;
    gap: 10px;
  }

  .task-title {
    min-width: 0;

    strong {
      display: block;
      overflow: hidden;
      color: #0f172a;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
  }

  .task-id {
    color: #64748b;
    font-family: 'JetBrains Mono', Consolas, monospace;
    font-size: 11px;
  }

  .task-meta {
    flex-wrap: wrap;
    gap: 7px;
    margin-top: 9px;
    color: #64748b;
    font-size: 12px;
  }

  .mobile-progress {
    margin-top: 10px;

    span {
      display: block;
      margin-top: 4px;
      color: #64748b;
      font-size: 11px;
    }
  }

  .task-verdict {
    margin-top: 10px;
    color: #475569;
    font-size: 13px;
    word-break: break-word;

    &.risk {
      color: #dc2626;
      font-weight: 650;
    }
  }

  .task-actions {
    justify-content: flex-end;
    gap: 8px;
    margin-top: 12px;
  }

  @media (max-width: 760px) {
    .hero-main {
      align-items: flex-start;
      flex-direction: column;

      .n-button {
        width: 100%;
      }
    }

    .stats-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .toolbar {
      align-items: stretch;
      flex-direction: column;
    }

    .search-input {
      max-width: none;
    }

    .toolbar-actions .n-button {
      flex: 1;
    }

    .desktop-table {
      display: none;
    }

    .mobile-list {
      display: block;
    }
  }
</style>
