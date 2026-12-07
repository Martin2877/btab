<template>
  <div class="pcap-flow-viewer">
    <div class="flow-toolbar">
      <n-input
        v-model:value="filter"
        size="small"
        class="filter-input"
        :placeholder="$t('stores.filterPlaceholder')"
        @keyup.enter="load"
      >
        <template #prefix>
          <span class="filter-label">filter</span>
        </template>
      </n-input>
      <n-button size="small" type="primary" secondary :loading="loading" @click="load">
        {{ $t('stores.applyFilter') }}
      </n-button>
      <n-button size="small" secondary tag="a" :href="downloadUrl" download>
        {{ $t('stores.download') }}
      </n-button>
      <n-button size="small" type="primary" :loading="analyzing" @click="$emit('analyze')">
        {{ $t('stores.analyze') }}
      </n-button>
    </div>

    <n-alert v-if="error" type="error" :show-icon="false" class="flow-alert">{{ error }}</n-alert>

    <div class="flow-summary">
      <div class="summary-item">
        <span>{{ $t('stores.packets') }}</span>
        <strong>{{ summary.total_flows || 0 }}</strong>
      </div>
      <div class="summary-item">
        <span>{{ $t('stores.hitPackets') }}</span>
        <strong :class="{ danger: (summary.detected_flows || 0) > 0 }">{{
          summary.detected_flows || 0
        }}</strong>
      </div>
      <div class="summary-item wide">
        <span>{{ $t('stores.attackTypes') }}</span>
        <div class="type-list">
          <n-tag
            v-for="ty in summary.attack_types || []"
            :key="ty"
            size="small"
            type="error"
            :bordered="false"
            >{{ ty }}</n-tag
          >
          <span v-if="!(summary.attack_types || []).length" class="empty-text">-</span>
        </div>
      </div>
    </div>

    <n-spin :show="loading">
      <div class="flow-panes">
        <div class="packet-list">
          <n-data-table
            size="small"
            :columns="columns"
            :data="visibleFlows"
            :row-key="(row) => row.frame"
            :row-props="rowProps"
            :pagination="false"
            :scroll-x="720"
            max-height="42vh"
            virtual-scroll
          />
          <div v-if="flows.length > visibleFlows.length" class="truncate-note">
            {{ $t('stores.truncatedPackets', { shown: visibleFlows.length, total: flows.length }) }}
          </div>
        </div>

        <aside class="packet-detail">
          <template v-if="selected">
            <div class="detail-head">
              <div>
                <span class="detail-kicker">Frame {{ selected.frame }}</span>
                <h3>{{ selectedTitle }}</h3>
              </div>
              <n-tag v-if="selected.detections?.length" type="error" size="small" :bordered="false">
                {{ selected.detections.length }} {{ $t('stores.hits') }}
              </n-tag>
              <n-tag v-else type="success" size="small" :bordered="false">{{
                $t('stores.clean')
              }}</n-tag>
            </div>

            <n-tabs size="small" type="line" animated>
              <n-tab-pane name="overview" :tab="$t('stores.overview')">
                <n-descriptions :column="1" size="small" bordered label-placement="left">
                  <n-descriptions-item :label="$t('stores.time')">{{
                    selected.time || '-'
                  }}</n-descriptions-item>
                  <n-descriptions-item :label="$t('stores.source')">{{
                    endpoint(selected, 'src')
                  }}</n-descriptions-item>
                  <n-descriptions-item :label="$t('stores.destination')">{{
                    endpoint(selected, 'dst')
                  }}</n-descriptions-item>
                  <n-descriptions-item :label="$t('stores.protocol')">{{
                    selected.protocol || 'HTTP'
                  }}</n-descriptions-item>
                  <n-descriptions-item :label="$t('stores.stream')">{{
                    selected.stream || '-'
                  }}</n-descriptions-item>
                  <n-descriptions-item :label="$t('stores.length')">{{
                    selected.length || '-'
                  }}</n-descriptions-item>
                  <n-descriptions-item :label="$t('stores.info')">{{
                    selected.info || '-'
                  }}</n-descriptions-item>
                </n-descriptions>
              </n-tab-pane>

              <n-tab-pane name="http" tab="HTTP">
                <div class="http-values">
                  <div><span>Method</span><code>{{ selected.method || '-' }}</code></div>
                  <div><span>Host</span><code>{{ selected.host || '-' }}</code></div>
                  <div><span>URI</span><code>{{ selected.uri || '-' }}</code></div>
                  <div><span>User-Agent</span><code>{{ selected.user_agent || '-' }}</code></div>
                  <div><span>Cookie</span><code>{{ selected.cookie || '-' }}</code></div>
                  <div><span>Referer</span><code>{{ selected.referer || '-' }}</code></div>
                  <div><span>Content-Type</span><code>{{ selected.content_type || '-' }}</code></div>
                </div>
              </n-tab-pane>

              <n-tab-pane name="body" :tab="$t('stores.body')">
                <pre v-if="selected.body" class="body-view">{{ selected.body }}</pre>
                <n-empty v-else :description="$t('stores.noBody')" size="small" />
              </n-tab-pane>

              <n-tab-pane name="detect" :tab="$t('stores.detections')">
                <div v-if="selected.detections?.length" class="detection-list">
                  <div v-for="(d, i) in selected.detections" :key="i" class="detection-item">
                    <n-tag type="error" size="small" :bordered="false">{{ d.type }}</n-tag>
                    <span>{{ d.detail }}</span>
                  </div>
                </div>
                <n-empty v-else :description="$t('stores.noDetections')" size="small" />
              </n-tab-pane>
            </n-tabs>
          </template>
          <n-empty v-else :description="$t('stores.selectPacket')" class="select-empty" />
        </aside>
      </div>
    </n-spin>
  </div>
</template>

<script lang="ts" setup>
  import { computed, h, ref, watch } from 'vue';
  import { NTag } from 'naive-ui';
  import { getPcapDownloadUrl, getPcapFlows } from '@/api/table/list';
  import { t } from '@/locales';

  const props = defineProps({
    pcapId: { type: Number, required: true },
    filename: { type: String, default: '' },
    analyzing: { type: Boolean, default: false },
  });
  defineEmits(['analyze']);

  const loading = ref(false);
  const error = ref('');
  const filter = ref('all');
  const flows = ref<any[]>([]);
  const summary = ref<any>({});
  const selectedFrame = ref<number>(0);

  const visibleFlows = computed(() => flows.value.slice(0, 1000));
  const selected = computed(
    () => flows.value.find((f) => f.frame === selectedFrame.value) || visibleFlows.value[0]
  );
  const selectedTitle = computed(() => {
    const f: any = selected.value;
    if (!f) return '-';
    return f.method && f.uri ? `${f.method} ${f.uri}` : f.info || `Frame ${f.frame}`;
  });
  const downloadUrl = computed(() => getPcapDownloadUrl(props.pcapId));

  const columns = computed<any[]>(() => [
    { title: '#', key: 'frame', width: 62 },
    { title: t('stores.time'), key: 'time', width: 158, ellipsis: { tooltip: true } },
    {
      title: t('stores.source'),
      key: 'src',
      width: 128,
      ellipsis: { tooltip: true },
      render: (r) => endpoint(r, 'src'),
    },
    {
      title: t('stores.destination'),
      key: 'dst',
      width: 128,
      ellipsis: { tooltip: true },
      render: (r) => endpoint(r, 'dst'),
    },
    {
      title: t('stores.protocol'),
      key: 'protocol',
      width: 82,
      render: (r) => r.protocol || 'HTTP',
    },
    {
      title: t('stores.info'),
      key: 'info',
      ellipsis: { tooltip: true },
      render: (r) => (r.method && r.uri ? `${r.method} ${r.uri}` : r.info || '-'),
    },
    {
      title: t('stores.risk'),
      key: 'risk',
      width: 76,
      render: (r) =>
        r.detections?.length
          ? h(NTag, { type: 'error', size: 'small', bordered: false }, () => r.detections.length)
          : h('span', { class: 'muted-cell' }, '—'),
    },
  ]);

  function endpoint(row: any, side: 'src' | 'dst') {
    const ip = side === 'src' ? row.src_ip : row.dst_ip;
    const port = side === 'src' ? row.src_port : row.dst_port;
    return [ip, port].filter(Boolean).join(':') || '-';
  }

  function rowProps(row: any) {
    return {
      class: row.frame === selected.value?.frame ? 'selected-flow-row' : '',
      onClick: () => {
        selectedFrame.value = row.frame;
      },
    };
  }

  function load() {
    if (!props.pcapId) return;
    loading.value = true;
    error.value = '';
    getPcapFlows({ id: props.pcapId, filter: filter.value.trim() || 'all', detect: 1 })
      .then((resp: any) => {
        flows.value = resp?.flows || [];
        summary.value = resp?.summary || {};
        selectedFrame.value = flows.value[0]?.frame || 0;
      })
      .catch((e: any) => {
        flows.value = [];
        summary.value = {};
        error.value = e?.message || t('stores.flowLoadFailed');
      })
      .finally(() => (loading.value = false));
  }

  watch(() => props.pcapId, load, { immediate: true });
</script>

<style lang="less" scoped>
  .pcap-flow-viewer {
    min-height: 420px;
  }

  .flow-toolbar {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 12px;
  }

  .filter-input {
    flex: 1;
    min-width: 180px;
  }

  .filter-label {
    color: #2563eb;
    font-family: 'JetBrains Mono', Consolas, monospace;
    font-size: 11px;
    font-weight: 700;
  }

  .flow-alert {
    margin-bottom: 12px;
  }

  .flow-summary {
    display: grid;
    grid-template-columns: 110px 110px minmax(0, 1fr);
    gap: 8px;
    margin-bottom: 12px;
  }

  .summary-item {
    min-width: 0;
    padding: 9px 11px;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    background: #f8fafc;

    span {
      display: block;
      color: #64748b;
      font-size: 11px;
    }

    strong {
      display: block;
      margin-top: 2px;
      color: #0f172a;
      font-size: 18px;

      &.danger {
        color: #dc2626;
      }
    }
  }

  .type-list {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
    margin-top: 3px;
  }

  .empty-text,
  .muted-cell {
    color: #94a3b8;
  }

  .flow-panes {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 12px;
    align-items: start;
  }

  .packet-list,
  .packet-detail {
    min-width: 0;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    background: #fff;
  }

  .packet-list {
    overflow: hidden;
  }

  .packet-detail {
    padding: 14px;
  }

  :deep(.selected-flow-row) {
    background: #eff6ff !important;
  }

  :deep(.n-data-table-td) {
    cursor: pointer;
  }

  .truncate-note {
    padding: 8px 10px;
    border-top: 1px solid #e2e8f0;
    color: #64748b;
    font-size: 12px;
  }

  .detail-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;

    h3 {
      margin: 3px 0 0;
      overflow-wrap: anywhere;
      color: #0f172a;
      font-family: 'JetBrains Mono', Consolas, monospace;
      font-size: 14px;
      line-height: 1.45;
    }
  }

  .detail-kicker {
    color: #2563eb;
    font-family: 'JetBrains Mono', Consolas, monospace;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
  }

  .http-values {
    display: grid;
    gap: 8px;

    div {
      min-width: 0;
    }

    span {
      display: block;
      margin-bottom: 2px;
      color: #64748b;
      font-size: 11px;
    }

    code {
      display: block;
      padding: 7px 8px;
      overflow-wrap: anywhere;
      border-radius: 7px;
      color: #334155;
      background: #f8fafc;
      font-size: 11px;
    }
  }

  .body-view {
    max-height: 390px;
    margin: 0;
    padding: 10px;
    overflow: auto;
    border-radius: 8px;
    color: #dbeafe;
    background: #0f172a;
    font-size: 11px;
    line-height: 1.6;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .detection-list {
    display: grid;
    gap: 8px;
  }

  .detection-item {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 9px;
    border: 1px solid rgba(220, 38, 38, 0.16);
    border-radius: 8px;
    color: #7f1d1d;
    background: #fff7f7;
    font-size: 12px;
  }

  .select-empty {
    padding: 70px 0;
  }

  @media (max-width: 640px) {
    .flow-toolbar {
      flex-wrap: wrap;
    }

    .filter-input {
      flex: 1 1 100%;
    }

    .flow-summary {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .summary-item.wide {
      grid-column: 1 / -1;
    }
  }
</style>
