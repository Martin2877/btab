<template>
  <n-card :bordered="false" class="proCard">
    <div class="report-hero" :class="{ risk: task.risk }">
      <div class="report-hero-main">
        <n-button size="small" secondary @click="goBack">{{ $t('report.back') }}</n-button>
        <div class="report-title-wrap">
          <div class="report-kicker">{{ $t('report.kicker') }}</div>
          <h2>{{ task.name || $t('report.title') }}</h2>
          <div class="report-submeta">
            <n-tag v-if="task.state === 1" type="info" size="small" :bordered="false">{{ $t('report.running') }}</n-tag>
            <n-tag v-else-if="task.state === 4 && task.risk" type="error" size="small" :bordered="false">{{ $t('report.riskFound') }}</n-tag>
            <n-tag v-else-if="task.state === 4" type="success" size="small" :bordered="false">{{ $t('report.noRisk') }}</n-tag>
            <n-tag v-else type="error" size="small" :bordered="false">{{ $t('report.failed') }}</n-tag>
            <span class="muted">{{ fmtTime(task.CreatedAt) }}</span>
          </div>
        </div>
      </div>
      <div class="report-actions">
        <n-button size="small" secondary @click="downloadReport">{{ $t('report.download') }}</n-button>
      </div>
    </div>

    <div class="summary-grid">
      <div class="summary-card" :class="task.risk ? 'danger' : 'safe'">
        <span>{{ $t('report.verdictLabel') }}</span>
        <strong>{{ task.risk ? $t('report.riskFound') : $t('report.noRisk') }}</strong>
      </div>
      <div class="summary-card">
        <span>{{ $t('report.events') }}</span>
        <strong>{{ (report.events || []).length }}</strong>
      </div>
      <div class="summary-card">
        <span>{{ $t('report.typesLabel') }}</span>
        <strong>{{ (report.types || []).length }}</strong>
      </div>
      <div class="summary-card">
        <span>{{ $t('report.flowsLabel') }}</span>
        <strong>{{ report.flows || 0 }}</strong>
      </div>
    </div>

    <n-card v-if="progress?.running" size="small" style="margin-bottom: 14px">
      <n-space align="center" :wrap-item="false" style="width: 100%">
        <n-spin size="small" />
        <div style="flex: 1">
          <n-progress
            type="line"
            :percentage="progressPct"
            :height="5"
            :border-radius="2"
            processing
            :show-indicator="false"
          />
        </div>
        <span class="muted" style="flex: none"
          >{{ progress.current || $t('进行中') }}（{{ progress.done }}/{{ progress.total }}）</span
        >
      </n-space>
    </n-card>

    <n-card size="small" :title="$t('report.inputInfo')" style="margin-bottom: 14px">
      <n-descriptions :column="3" label-placement="left" size="small" bordered>
        <n-descriptions-item :label="$t('report.inputType')">{{
          task.input_type === 'pcap'
            ? $t('report.inputPcap')
            : task.input_type === 'log'
            ? $t('report.inputLog')
            : $t('report.inputText')
        }}</n-descriptions-item>
        <n-descriptions-item :label="$t('report.inputSource')">{{
          displayInputName(task.input_name)
        }}</n-descriptions-item>
        <n-descriptions-item :label="$t('report.size')">{{ fmtSize(task.input_size) }}</n-descriptions-item>
        <n-descriptions-item :label="$t('report.methods')">{{ methodText }}</n-descriptions-item>
        <n-descriptions-item :label="$t('report.taskId')">{{ task.id }}</n-descriptions-item>
        <n-descriptions-item label="UUID">{{ task.uuid }}</n-descriptions-item>
      </n-descriptions>
      <pre v-if="task.preview" class="preview">{{ task.preview }}</pre>
    </n-card>

    <n-card size="small" :title="$t('report.process')" style="margin-bottom: 14px">
      <n-timeline v-if="steps.length">
        <n-timeline-item
          v-for="(s, i) in steps"
          :key="i"
          :type="
            s.status === 'hit'
              ? 'error'
              : s.status === 'error'
              ? 'warning'
              : s.status === 'running'
              ? 'info'
              : s.status === 'skip'
              ? 'default'
              : 'success'
          "
          :title="displayStepName(s)"
        >
          <div class="step-line">
            <n-tag size="tiny" :bordered="false" :type="stepTagType(s.status)">{{
              stepText(s.status)
            }}</n-tag>
            <span class="step-detail">{{ displayStepDetail(s.detail) }}</span>
            <span class="muted" v-if="s.status !== 'running'">{{ s.ms }}ms</span>
            <n-spin v-else size="tiny" />
          </div>
        </n-timeline-item>
      </n-timeline>
      <n-empty v-else :description="$t('report.noProcess')" />
    </n-card>

    <n-card v-if="sankey.nodes.length" size="small" style="margin-bottom: 14px">
      <template #header>
        <n-space align="center" :size="8">
          <span>{{ $t('report.link') }}</span>
          <span class="muted">Src IP → Dst IP</span>
        </n-space>
      </template>
      <div ref="sankeyRef" class="sankey" :style="{ height: sankeyHeight + 'px' }" />
    </n-card>

    <n-card size="small" :title="$t('report.result')">
      <n-alert
        :type="report.risk ? 'error' : 'success'"
        :show-icon="false"
        style="margin-bottom: 12px"
      >
        {{ displayVerdict(report.verdict || task.verdict) }}
      </n-alert>
      <n-space v-if="(report.types || []).length" size="small" style="margin-bottom: 12px">
        <n-tag v-for="t in report.types" :key="t" size="small" type="warning" :bordered="false">{{
          displayType(t)
        }}</n-tag>
      </n-space>
      <n-alert
        v-for="(e, i) in report.errors || []"
        :key="'err' + i"
        type="warning"
        :show-icon="false"
        style="margin-bottom: 6px"
      >
        {{ e }}
      </n-alert>

      <n-collapse v-model:expanded-names="expPanels" class="result-collapse">
        <n-collapse-item v-if="(report.items || []).length" name="items">
          <template #header>
            <span class="sec-title"
              >{{ $t('report.items') }}
              <n-tag size="tiny" :bordered="false">{{ report.items.length }}</n-tag></span
            >
          </template>
          <n-data-table size="small" :columns="itemCols" :data="report.items" :pagination="false" />
        </n-collapse-item>

        <n-collapse-item v-if="httpSummary.length" name="http" :title="$t('report.http')">
          <n-descriptions :column="2" label-placement="left" size="small" bordered>
            <n-descriptions-item v-for="it in httpSummary" :key="it.k" :label="it.k">{{
              it.v
            }}</n-descriptions-item>
          </n-descriptions>
          <template v-if="httpArgs.length">
            <n-divider dashed style="margin: 10px 0">{{ $t('可疑参数') }}</n-divider>
            <n-descriptions :column="2" label-placement="left" size="small" bordered>
              <n-descriptions-item v-for="it in httpArgs" :key="it.k" :label="it.k">
                {{ it.type }}：{{ it.value }}
              </n-descriptions-item>
            </n-descriptions>
          </template>
        </n-collapse-item>

        <n-collapse-item v-if="report.log" name="log" :title="$t('report.logOverview')">
          <n-descriptions :column="3" label-placement="left" size="small" bordered>
            <n-descriptions-item :label="$t('report.logLines')">{{ report.log.lines }}</n-descriptions-item>
            <n-descriptions-item :label="$t('report.startTime')">{{ report.log.start_time || '-' }}</n-descriptions-item>
            <n-descriptions-item :label="$t('report.endTime')">{{ report.log.end_time || '-' }}</n-descriptions-item>
          </n-descriptions>
          <template v-if="(report.log.top_ip || []).length">
            <n-divider dashed style="margin: 10px 0">{{ $t('report.topIp') }}</n-divider>
            <n-descriptions :column="2" label-placement="left" size="small" bordered>
              <n-descriptions-item v-for="it in report.log.top_ip" :key="it[0]" :label="it[0]">
                {{ it[1] }} {{ $t('次') }}
              </n-descriptions-item>
            </n-descriptions>
          </template>
          <template v-if="(report.log.top_path || []).length">
            <n-divider dashed style="margin: 10px 0">{{ $t('report.topPath') }}</n-divider>
            <n-descriptions :column="1" label-placement="left" size="small" bordered>
              <n-descriptions-item v-for="it in report.log.top_path" :key="it[0]" :label="it[0]">
                {{ it[1] }} {{ $t('次') }}
              </n-descriptions-item>
            </n-descriptions>
          </template>
          <template v-if="report.log.status && Object.keys(report.log.status).length">
            <n-divider dashed style="margin: 10px 0">{{ $t('report.statusDist') }}</n-divider>
            <n-space size="small">
              <n-tag v-for="(cnt, code) in report.log.status" :key="code" size="small"
                     :type="+code >= 500 ? 'error' : +code >= 400 ? 'warning' : 'success'" :bordered="false">
                {{ code }} × {{ cnt }}
              </n-tag>
            </n-space>
          </template>
        </n-collapse-item>

        <n-collapse-item v-if="(report.events || []).length" name="events">
          <template #header>
            <span class="sec-title"
              >{{ $t('report.events') }}
              <n-tag size="tiny" :bordered="false">{{ report.events.length }}</n-tag>
              <span v-if="report.flows != null" class="muted"
                >{{ $t('，HTTP 会话 {n} 条', { n: report.flows }) }}</span
              ></span
            >
          </template>
          <div class="ev-toolbar">
            <a @click="expandAllEvents">{{ $t('report.expandAll') }}</a>
            <n-divider vertical />
            <a @click="expEvents = []">{{ $t('report.collapseAll') }}</a>
          </div>
          <n-collapse v-model:expanded-names="expEvents" class="ev-collapse">
            <n-collapse-item v-for="(ev, i) in report.events" :key="i" :name="i">
              <template #header>
                <n-space align="center" :size="8" :wrap-item="false">
                  <span class="ev-dot" :class="{ attack: ev.type === 'attack' }"></span>
                  <n-tag
                    v-if="ev.severity"
                    size="tiny"
                    :bordered="false"
                    :color="{ color: sevColor(ev.severity), textColor: '#fff' }"
                    class="sev-tag"
                    >{{ ev.severity }}</n-tag
                  >
                  <span class="event-name">{{ ev.name || $t('未命名事件') }}</span>
                  <n-tag
                    v-if="ev.type"
                    size="tiny"
                    :bordered="false"
                    :type="ev.type === 'attack' ? 'error' : 'default'"
                    >{{ ev.type }}</n-tag
                  >
                  <n-tag v-if="ev.engine" size="tiny" type="primary" :bordered="false">{{
                    ev.engine
                  }}</n-tag>
                  <n-tag v-if="ev.rule" size="tiny" :bordered="false" class="rule-tag">{{
                    ev.rule
                  }}</n-tag>
                  <n-tag v-if="ev.phase" size="tiny" type="info" :bordered="false">{{
                    ev.phase
                  }}</n-tag>
                  <n-tag v-if="ev.strategy" size="tiny" type="warning" :bordered="false">{{
                    ev.strategy
                  }}</n-tag>
                </n-space>
              </template>
              <div class="event-meta" v-if="(ev.src || []).length || (ev.dst || []).length">
                <span class="meta-label">{{ $t('源/目的') }}</span>
                <span class="meta-val"
                  >{{ (ev.src || []).join(', ') || '?' }} →
                  {{ (ev.dst || []).join(', ') || '?' }}</span
                >
              </div>
              <!-- nuclei 命中：按 请求行/matcher/响应证据/提取值 结构化展示 -->
              <div v-if="ev.nuclei" class="nk">
                <div class="nk-req">
                  <span class="nk-method">{{ ev.nuclei.method }}</span>
                  <span class="nk-uri">{{ ev.nuclei.uri }}</span>
                  <n-tag
                    v-if="ev.nuclei.status"
                    size="tiny"
                    :bordered="false"
                    :type="
                      ev.nuclei.status >= 500
                        ? 'error'
                        : ev.nuclei.status >= 400
                        ? 'warning'
                        : 'success'
                    "
                    >{{ ev.nuclei.status }}</n-tag
                  >
                </div>
                <div class="nk-meta">
                  <span v-if="ev.nuclei.host">Host: {{ ev.nuclei.host }}</span>
                  <span v-if="ev.nuclei.req_frame">
                    {{ $t('帧') }} {{ ev.nuclei.req_frame
                    }}<template v-if="ev.nuclei.resp_frame">
                      → {{ ev.nuclei.resp_frame }}</template
                    >
                  </span>
                  <n-tag
                    v-for="tg in ev.nuclei.tags || []"
                    :key="tg"
                    size="tiny"
                    :bordered="false"
                    >{{ tg }}</n-tag
                  >
                </div>
                <div v-if="(ev.nuclei.matchers || []).length" class="nk-line">
                  <span class="nk-label">{{ $t('命中 matcher') }}</span>
                  <n-tag
                    v-for="m in ev.nuclei.matchers"
                    :key="m"
                    size="tiny"
                    type="info"
                    :bordered="false"
                    class="mono"
                    >{{ m }}</n-tag
                  >
                </div>
                <div v-if="(ev.nuclei.resp_evidence || []).length" class="nk-line">
                  <span class="nk-label">{{ $t('响应证据') }}</span>
                  <div class="nk-ev">
                    <code v-for="(e2, j) in ev.nuclei.resp_evidence" :key="j">{{ e2 }}</code>
                  </div>
                </div>
                <div
                  v-if="ev.nuclei.extracted && Object.keys(ev.nuclei.extracted).length"
                  class="nk-line"
                >
                  <span class="nk-label">{{ $t('提取值') }}</span>
                  <div class="nk-ex">
                    <div v-for="(vals, k) in ev.nuclei.extracted" :key="k">
                      <span class="mono">{{ k }}</span
                      >: {{ (vals || []).join(', ') }}
                    </div>
                  </div>
                </div>
                <div v-if="ev.nuclei.description" class="nk-desc">{{ ev.nuclei.description }}</div>
                <div v-if="(ev.nuclei.reference || []).length" class="nk-refs">
                  <a
                    v-for="r in ev.nuclei.reference"
                    :key="r"
                    :href="r"
                    target="_blank"
                    rel="noopener"
                    >{{ r }}</a
                  >
                </div>
              </div>
              <pre v-else-if="ev.desc" class="event-desc">{{ ev.desc }}</pre>
            </n-collapse-item>
          </n-collapse>
        </n-collapse-item>
      </n-collapse>
      <n-empty v-if="emptyResult" :description="$t('report.emptyResult')" style="padding: 20px 0" />
    </n-card>
  </n-card>
</template>

<script lang="ts" setup>
  import { h, ref, reactive, computed, watch, nextTick, onMounted, onUnmounted } from 'vue';
  import type { Ref } from 'vue';
  import { NTag, useMessage } from 'naive-ui';
  import { useRoute, useRouter } from 'vue-router';
  import { SankeyChart } from 'echarts/charts';
  import { getAnalyzeTask, getAnalyzeMethods } from '@/api/analyze';
  import { useECharts } from '@/hooks/web/useECharts';
  import { t, displayInputName, i18n } from '@/locales';
  import { formatBytes, formatDateTime } from '@/utils/format';

  const route = useRoute();
  const router = useRouter();
  const message = useMessage();

  const task = reactive<any>({});
  const report = reactive<any>({});
  const progress = ref<any>(null);
  const methodNames = ref<Record<string, string>>({});

  // ===== 攻击链路桑基图：源 IP → 目的 IP =====
  // 节点 key 带层级前缀（s:/d:），避免同一 IP 既为源又为目的时成环
  const sankeyRef = ref<HTMLDivElement | null>(null);
  const { setOptions: setSankeyOptions, echarts } = useECharts(
    sankeyRef as Ref<HTMLDivElement>
  );
  echarts.use([SankeyChart]);

  const stripKey = (n: string) => String(n).replace(/^[spd]:/, '');
  // 单列节点数过多时按热度收敛，避免图形不可读
  function topKeys(m: Map<string, number>, limit: number, otherKey: string) {
    if (m.size <= limit) return (k: string) => k;
    const keep = new Set(
      [...m.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, limit)
        .map(([k]) => k)
    );
    return (k: string) => (keep.has(k) ? k : otherKey);
  }
  const sankey = computed(() => {
    const srcN = new Map<string, number>();
    const dstN = new Map<string, number>();
    const evs = (report.events || []).filter(
      (e: any) => (e.src || []).length || (e.dst || []).length
    );
    for (const e of evs) {
      (e.src || []).forEach((s: string) => srcN.set(s, (srcN.get(s) || 0) + 1));
      (e.dst || []).forEach((d: string) => dstN.set(d, (dstN.get(d) || 0) + 1));
    }
    const mapSrc = topKeys(srcN, 15, t('其他来源'));
    const mapDst = topKeys(dstN, 15, t('其他目标'));
    const nodes = new Map<string, any>();
    const linkN = new Map<string, { value: number; phases: Set<string> }>();
    const node = (key: string, color: string) => {
      if (!nodes.has(key)) nodes.set(key, { name: key, itemStyle: { color } });
    };
    for (const e of evs) {
      // 源/目的缺省时挂到占位节点，保证事件数与列表一致
      const srcs = (e.src || []).length ? (e.src || []).map(mapSrc) : [t('(未知源)')];
      const dsts = (e.dst || []).length ? (e.dst || []).map(mapDst) : [t('(未知目的)')];
      for (const s of srcs) {
        node('s:' + s, '#2d8cf0');
        for (const d of dsts) {
          node('d:' + d, '#d03050');
          const k = 's:' + s + '→d:' + d;
          let l = linkN.get(k);
          if (!l) linkN.set(k, (l = { value: 0, phases: new Set<string>() }));
          l.value++;
          if (e.phase) l.phases.add(e.phase);
        }
      }
    }
    return {
      nodes: [...nodes.values()],
      links: [...linkN.entries()].map(([k, v]) => {
        const [source, target] = k.split('→');
        return { source, target, value: v.value, phases: [...v.phases] };
      }),
    };
  });
  // 高度按最多的单列节点数伸缩
  const sankeyHeight = computed(() => {
    const s = sankey.value.nodes.filter((n) => n.name.startsWith('s:')).length;
    const d = sankey.value.nodes.filter((n) => n.name.startsWith('d:')).length;
    return Math.min(Math.max(s, d, 3) * 34 + 40, 520);
  });
  watch(
    () => sankey.value,
    (d) => {
      if (!d.nodes.length) return;
      nextTick(() =>
        setSankeyOptions({
          tooltip: {
            trigger: 'item',
            formatter: (p: any) =>
              p.dataType === 'edge'
                ? `${stripKey(p.data.source)} → ${stripKey(p.data.target)}：${t('{n} 条事件', { n: p.data.value })}` +
                  (p.data.phases?.length ? `<br/>${t('阶段')}：${p.data.phases.join('、')}` : '')
                : `${stripKey(p.name)}：${t('{n} 条事件', { n: p.value })}`,
          },
          series: [
            {
              type: 'sankey',
              left: 16,
              // 最右列节点标签向右绘制，留出足够边距避免被裁剪
              right: 110,
              top: 10,
              bottom: 10,
              nodeWidth: 12,
              nodeGap: 10,
              emphasis: { focus: 'adjacency' },
              label: { fontSize: 11, formatter: (p: any) => stripKey(p.name) },
              lineStyle: { color: 'gradient', curveness: 0.5, opacity: 0.35 },
              data: d.nodes,
              links: d.links,
            },
          ],
        })
      );
    },
    { deep: true }
  );

  // 运行中优先展示后端实时回传的步骤快照，末尾追加"进行中"的当前步骤
  const steps = computed(() => {
    const live = progress.value?.steps || [];
    const base = live.length > (report.steps || []).length ? live : report.steps || [];
    const arr = [...base];
    if (progress.value?.running && progress.value.current) {
      arr.push({ name: progress.value.current, status: 'running', detail: '', ms: 0 });
    }
    return arr;
  });
  const progressPct = computed(() => {
    const p = progress.value;
    return p?.total ? Math.round(((p.done || 0) / p.total) * 100) : 0;
  });
  // 检出等级配色：critical 红 / high 橙 / medium 金 / low 绿 / info 灰
  const sevColor = (s?: string) => {
    switch (String(s || '').toLowerCase()) {
      case 'critical':
        return '#d03050';
      case 'high':
        return '#e8801a';
      case 'medium':
        return '#d9a021';
      case 'low':
        return '#18a058';
      default:
        return '#909399';
    }
  };
  // 结果区块折叠状态；事件逐个可折叠，事件少时默认展开
  const expPanels = ref<string[]>(['items', 'http', 'log', 'events']);
  const expEvents = ref<number[]>([]);
  let evInit = false;
  const allEventNames = () => (report.events || []).map((_: any, i: number) => i);
  function expandAllEvents() {
    expEvents.value = allEventNames();
  }

  // webshell/bash 等引擎的 result 是对象，String() 会得到 [object Object]，统一转可读文本
  const itemResultText = (r: any) =>
    r.result == null
      ? ''
      : typeof r.result === 'string'
      ? r.result
      : JSON.stringify(r.result, null, 2);
  const itemCols = computed(() => [
    {
      type: 'expand',
      width: 36,
      renderExpand: (r: any) =>
        h('pre', { class: 'item-expand' }, itemResultText(r) || t('无详情')),
    },
    { title: t('引擎'), key: 'title', width: 120 },
    {
      title: t('判定'),
      key: 'found',
      width: 80,
      render: (r: any) =>
        h(NTag, { size: 'small', bordered: false, type: r.found ? 'error' : 'default' }, () =>
          r.found ? t('命中') : t('未命中')
        ),
    },
    { title: t('分值'), key: 'score', width: 60 },
    {
      title: t('结果'),
      key: 'result',
      ellipsis: { tooltip: true },
      render: (r: any) => itemResultText(r),
    },
  ]);

  const httpSummary = computed(() => {
    const s = report.http?.summary || {};
    return Object.entries(s)
      .filter(([, v]) => v !== '' && v != null)
      .map(([k, v]) => ({ k, v: String(v) }));
  });
  const httpArgs = computed(() => {
    const a = report.http?.url_args || {};
    return Object.entries(a)
      .filter(([, v]: any) => v?.type === '可疑' || v?.type === 'suspicious')
      .map(([k, v]: any) => ({ k, type: v.type, value: String(v.value ?? '') }));
  });
  const emptyResult = computed(
    () =>
      !report.risk &&
      !(report.items || []).length &&
      !httpSummary.value.length &&
      !(report.events || []).length &&
      !report.log
  );

  const methodText = computed(() => {
    if (!task.methods) return t('自动（全部适用）');
    return task.methods
      .split(',')
      .map((m: string) => methodNames.value[m] || m)
      .join('、');
  });

  function fmtSize(n: number) {
    return formatBytes(n);
  }
  function fmtTime(value: string) {
    return formatDateTime(value);
  }
  function downloadReport() {
    const payload = { task, report, exported_at: new Date().toISOString() };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `btab-report-${task.id || 'unknown'}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }
  // 后端报告按服务端语言生成；这里把历史英文步骤名/常见动态说明映射回前端当前语言。
  const legacyStepNames: Record<string, string> = {
    'Archive sample': '样本归档',
    'Identify input': '输入识别',
    'Payload detection': '载荷检测',
    'nuclei rule detection': 'nuclei 检测',
    'HTTP flow extraction': 'HTTP 会话提取',
    'Behavior detection scripts': '行为脚本',
    'nuclei rules & cross-session analysis': '规则与会话分析',
    'Log parsing': '日志解析',
    'URL rule detection': 'URL 规则',
    'Log behavior analysis': '日志行为',
    'loading nuclei template cache…': '加载 nuclei 模板缓存…',
    'extracting HTTP exchanges…': '提取 HTTP 交互…',
  };
  const stepKeys: Record<string, string> = {
    archive: '样本归档',
    input: '输入识别',
    payload: '载荷检测',
    nuclei: 'nuclei 检测',
    flow: 'HTTP 会话提取',
    strategy: '行为脚本',
    vuln_session: '规则与会话分析',
    log_parse: '日志解析',
    urlrules: 'URL 规则',
    log_behavior: '日志行为',
  };
  function displayStepName(step: any): string {
    const raw = String(step?.name || '');
    if (step?.key && stepKeys[step.key]) return t(stepKeys[step.key]);
    const nuclei = raw.match(/^(?:nuclei rule detection |nuclei 规则检测 )?(\d+)\/(\d+) templates .+? · interactions (\d+)\/(\d+)$/i);
    if (nuclei) {
      return t('nuclei 模板 {done}/{total} · 交互 {cur}/{max}', {
        done: nuclei[1], total: nuclei[2], cur: nuclei[3], max: nuclei[4],
      });
    }
    const nucleiPlain = raw.match(/^(?:nuclei rule detection |nuclei 规则检测 )?(\d+)\/(\d+) templates .+$/i);
    if (nucleiPlain) return t('nuclei 模板 {done}/{total}', { done: nucleiPlain[1], total: nucleiPlain[2] });
    return t(legacyStepNames[raw] || raw);
  }
  function displayStepDetail(detail: string): string {
    const raw = String(detail || '');
    if (!raw || i18n.global.locale.value !== 'zh-CN') return raw;
    let m = raw.match(/^identical (pcap|log|payload) already in threat store/i);
    if (m) {
      const kind = { pcap: '流量包', log: '日志', payload: '载荷' }[m[1].toLowerCase()];
      return `相同${kind}已存在`;
    }
    m = raw.match(/^extracted (\d+) HTTP flows, (\d+) with attack payloads/i);
    if (m) return `提取 HTTP 会话 ${m[1]} 条，${m[2]} 条命中`;
    m = raw.match(/^extracted (\d+) HTTP flows, no payload attacks/i);
    if (m) return `提取 HTTP 会话 ${m[1]} 条，未命中`;
    m = raw.match(/^ran (\d+) scripts(.*)$/i);
    if (m) {
      let out = `执行 ${m[1]} 个脚本`;
      const rest = m[2] || '';
      const failed = rest.match(/(\d+) failed/i);
      const hit = rest.match(/(\d+) hit/i);
      if (failed) out += `，${failed[1]} 个失败`;
      if (hit) out += `，命中 ${hit[1]} 个`;
      else if (/none hit/i.test(rest)) out += '，均未命中';
      return out;
    }
    m = raw.match(/^nuclei: (\d+) findings, session: (\d+) findings/i);
    if (m) return `nuclei 检出 ${m[1]} 条，跨会话检出 ${m[2]} 条`;
    m = raw.match(/^(\d+) rules scanned (\d+) lines, (\d+) hits/i);
    if (m) return `${m[1]} 条规则扫描 ${m[2]} 行，命中 ${m[3]} 处`;
    m = raw.match(/^parsed (\d+) HTTP exchanges, nuclei found (\d+)/i);
    if (m) return `解析 HTTP 交互 ${m[1]} 条，nuclei 检出 ${m[2]} 条`;
    m = raw.match(/^parsed (\d+) HTTP exchanges, nuclei no hits/i);
    if (m) return `解析 HTTP 交互 ${m[1]} 条，nuclei 未检出`;
    return raw;
  }

  function localizeTypeText(raw: string): string {
    return raw.replace(/strategy hit:/g, '策略命中:').replace(/session:/g, '会话:');
  }
  function displayType(v: string): string {
    const raw = String(v || '');
    return i18n.global.locale.value === 'zh-CN' ? localizeTypeText(raw) : raw;
  }
  function displayVerdict(v: string): string {
    const raw = String(v || '');
    if (!raw) return t('report.noVerdict');
    if (i18n.global.locale.value !== 'zh-CN') return raw;
    const localized = localizeTypeText(raw);
    if (localized === 'No obvious risk found') return '未发现明显风险';
    if (localized === 'Risk detected') return '检出风险';
    if (localized.startsWith('Risk detected: ')) return '检出风险：' + localized.slice('Risk detected: '.length);
    return localized;
  }

  const stepText = (s: string) =>
    (({
      hit: t('检出'),
      error: t('异常'),
      skip: t('跳过'),
      ok: t('完成'),
      running: t('进行中'),
    } as any)[s] || s);
  const stepTagType = (s: string) =>
    (({ hit: 'error', error: 'warning', skip: 'default', ok: 'success', running: 'info' } as any)[
      s
    ] || 'default');

  let timer: any = null;
  let errs = 0;
  function load() {
    const id = Number(route.query.id);
    if (!id) {
      message.warning(t('缺少任务 id'));
      return;
    }
    getAnalyzeTask({ id })
      .then((r: any) => {
        errs = 0;
        Object.assign(task, r.task || {});
        if (r.report) Object.assign(report, r.report);
        const evN = (r.report?.events || []).length;
        if (!evInit && evN > 0) {
          evInit = true;
          expEvents.value = evN <= 5 ? allEventNames() : [];
        }
        progress.value = r.progress || null;
        if (task.state === 1 && !timer) {
          timer = setInterval(load, 1500);
        }
        if (task.state !== 1 && timer) {
          clearInterval(timer);
          timer = null;
        }
      })
      .catch(() => {
        // 连续失败（如任务被删）时停止轮询
        if (++errs >= 5 && timer) {
          clearInterval(timer);
          timer = null;
        }
      });
  }
  function goBack() {
    router.push({ name: 'analyze-tasks' });
  }

  onMounted(() => {
    load();
    getAnalyzeMethods()
      .then((r: any[]) => {
        (r || []).forEach((m) => (methodNames.value[m.key] = m.label));
      })
      .catch(() => {});
  });
  onUnmounted(() => timer && clearInterval(timer));
</script>

<style lang="less" scoped>
  .muted {
    font-size: 12px;
    color: #999;
  }

  .report-hero {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 18px;
    margin-bottom: 14px;
    padding: 16px;
    border: 1px solid #e2e8f0;
    border-radius: 14px;
    background:
      radial-gradient(circle at 92% 0%, rgba(37, 99, 235, 0.1), transparent 30%),
      linear-gradient(135deg, #ffffff, #f7faff);

    &.risk {
      border-color: rgba(220, 38, 38, 0.2);
      background:
        radial-gradient(circle at 92% 0%, rgba(220, 38, 38, 0.1), transparent 30%),
        linear-gradient(135deg, #ffffff, #fff8f8);
    }
  }

  .report-hero-main {
    display: flex;
    align-items: flex-start;
    gap: 14px;
    min-width: 0;
  }

  .report-title-wrap {
    min-width: 0;

    h2 {
      margin: 3px 0 7px;
      overflow-wrap: anywhere;
      color: #0f172a;
      font-size: 22px;
      line-height: 1.25;
      letter-spacing: -0.025em;
    }
  }

  .report-kicker {
    color: #2563eb;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }

  .report-submeta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }

  .report-actions {
    flex: none;
  }

  .summary-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 14px;
  }

  .summary-card {
    padding: 12px 14px;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    background: #fff;

    span {
      display: block;
      color: #64748b;
      font-size: 12px;
    }

    strong {
      display: block;
      margin-top: 4px;
      color: #0f172a;
      font-size: 20px;
      line-height: 1.1;
    }

    &.danger strong {
      color: #dc2626;
    }

    &.safe strong {
      color: #059669;
    }
  }

  @media (max-width: 760px) {
    .report-hero {
      flex-direction: column;
    }

    .report-hero-main {
      width: 100%;
    }

    .report-actions,
    .report-actions .n-button {
      width: 100%;
    }

    .summary-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  .sankey {
    width: 100%;
  }
  .preview {
    margin: 10px 0 0;
    padding: 10px 12px;
    background: #0d1117;
    color: #c9d1d9;
    border-radius: 6px;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 200px;
    overflow-y: auto;
  }
  .step-line {
    display: flex;
    align-items: baseline;
    gap: 8px;
    font-size: 13px;
  }
  .step-detail {
    flex: 1;
    word-break: break-all;
  }
  .sec-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-weight: 600;
  }
  .result-collapse {
    :deep(.n-collapse-item__header) {
      padding: 10px 0;
    }
  }
  .ev-toolbar {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    margin-bottom: 6px;
    a {
      color: #2d8cf0;
      cursor: pointer;
      &:hover {
        text-decoration: underline;
      }
    }
  }
  .ev-collapse {
    :deep(.n-collapse-item) {
      border-bottom: 1px solid rgba(16, 24, 40, 0.06);
    }
    :deep(.n-collapse-item__header) {
      padding: 8px 0;
    }
  }
  .item-expand {
    margin: 0;
    padding: 10px 12px;
    background: #0d1117;
    color: #c9d1d9;
    border-radius: 6px;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 320px;
    overflow-y: auto;
  }
  .ev-dot {
    flex: none;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #c2c8d0;
    &.attack {
      background: #d03050;
      box-shadow: 0 0 0 3px rgba(208, 48, 80, 0.15);
    }
  }
  .event-name {
    font-weight: 600;
  }
  .rule-tag {
    font-family: Consolas, 'Courier New', monospace;
  }
  .event-meta {
    display: flex;
    align-items: baseline;
    font-size: 12px;
    margin-bottom: 6px;
  }
  .meta-label {
    flex: none;
    width: 52px;
    opacity: 0.55;
  }
  .meta-val {
    font-family: monospace;
    word-break: break-all;
  }
  .event-desc {
    margin: 0;
    padding: 10px 12px;
    background: #0d1117;
    color: #c9d1d9;
    border-radius: 6px;
    font-family: Consolas, 'Courier New', monospace;
    font-size: 12px;
    line-height: 1.7;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 320px;
    overflow-y: auto;
  }
  // ===== nuclei 命中结构化展示 =====
  .nk {
    margin-top: 2px;
    font-size: 12px;
    .mono {
      font-family: Consolas, 'Courier New', monospace;
    }
  }
  .nk-req {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    background: rgba(45, 140, 240, 0.06);
    border-left: 3px solid #2d8cf0;
    border-radius: 4px;
    font-family: Consolas, 'Courier New', monospace;
    word-break: break-all;
  }
  .nk-method {
    flex: none;
    font-weight: 700;
    color: #2d8cf0;
  }
  .nk-uri {
    flex: 1;
  }
  .nk-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 6px;
    color: #888;
  }
  .nk-line {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin-top: 6px;
  }
  .nk-label {
    flex: none;
    width: 84px;
    padding-top: 2px;
    color: #888;
  }
  .nk-ev {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 3px;
    code {
      padding: 2px 8px;
      background: rgba(208, 48, 80, 0.06);
      border-radius: 4px;
      font-family: Consolas, 'Courier New', monospace;
      word-break: break-all;
    }
  }
  .nk-ex {
    flex: 1;
    word-break: break-all;
  }
  .nk-desc {
    margin-top: 6px;
    color: #555;
  }
  .nk-refs {
    margin-top: 6px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    a {
      color: #2d8cf0;
      word-break: break-all;
    }
  }
</style>
