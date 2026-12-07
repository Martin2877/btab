<template>
  <n-card
    :bordered="false"
    class="proCard chat-page"
    @dragenter="onDragEnter"
    @dragover.prevent
    @dragleave="onDragLeave"
    @drop.prevent="onDrop"
  >
    <div class="page-bg" aria-hidden="true"></div>

    <transition name="fade">
      <div v-if="dragging" class="drop-mask">
        <div class="drop-box">
          <n-icon size="56" color="#2563eb"><CloudUploadOutlined /></n-icon>
          <div class="drop-title">{{ $t('analyze.releaseFile') }}</div>
          <div class="drop-desc">{{ $t('analyze.releaseDesc') }}</div>
        </div>
      </div>
    </transition>

    <div class="chat-list" ref="listRef" aria-live="polite">
      <div v-if="!msgs.length" class="hero">
        <div class="hero-copy">
          <div class="hero-eyebrow">
            <span class="pulse-dot" aria-hidden="true"></span>
            {{ $t('analyze.heroEyebrow') }}
          </div>
          <h1 class="hero-title">{{ $t('analyze.heroTitle') }}</h1>
          <p class="hero-desc">{{ $t('analyze.heroDesc') }}</p>
          <div class="hero-caps" :aria-label="$t('analyze.capabilityLabel')">
            <span v-for="c in caps" :key="c" class="cap">{{ c }}</span>
          </div>
          <div class="hero-hint">
            <n-icon size="14" aria-hidden="true"><CloudUploadOutlined /></n-icon>
            <span>{{ $t('analyze.heroHint') }}</span>
          </div>
        </div>
        <div class="hero-visual" aria-hidden="true">
          <img class="hero-img" :src="analysisImg" alt="" />
          <div class="scan-card scan-card-a">
            <span class="scan-dot ok"></span>
            <span>{{ $t('analyze.visualFlow') }}</span>
          </div>
          <div class="scan-card scan-card-b">
            <span class="scan-dot risk"></span>
            <span>{{ $t('analyze.visualEvidence') }}</span>
          </div>
        </div>
      </div>

      <template v-for="m in msgs" :key="m.key">
        <div class="msg user" v-if="m.role === 'user'">
          <div class="bubble user-b">
            <div class="msg-meta">{{ m.time }}</div>
            <n-tag v-if="m.file" size="small" class="file-chip" :bordered="false">{{
              m.file
            }}</n-tag>
            <pre v-if="m.text" class="msg-text">{{ m.text }}</pre>
            <n-space v-if="m.methods" size="small" style="margin-top: 6px">
              <n-tag v-for="tag in m.methods" :key="tag" size="small" type="info" :bordered="false">{{
                tag
              }}</n-tag>
            </n-space>
          </div>
        </div>
        <div class="msg bot" v-else>
          <div class="bubble bot-b" :class="{ running: m.running, risk: !m.running && m.risk }">
            <div class="bot-head">
              <span class="msg-meta">{{ $t('analyze.taskPrefix') }}{{ m.taskId || '—' }}</span>
              <span v-if="m.elapsedMs != null" class="elapsed">{{ formatDurationMs(m.elapsedMs) }}</span>
            </div>
            <template v-if="m.running">
              <div class="progress-row">
                <n-progress
                  type="line"
                  :percentage="pct(m)"
                  :height="6"
                  :border-radius="4"
                  processing
                  :show-indicator="false"
                />
                <span class="pct">{{ pct(m) }}%</span>
              </div>
              <div class="bot-status">
                <n-spin size="small" style="margin-right: 8px" />
                <span>
                  {{ m.progress || $t('analyze.running') }}
                  <span class="muted" v-if="m.total">（{{ m.done }}/{{ m.total }}）</span>
                </span>
              </div>
              <div v-if="(m.steps || []).length" class="mini-steps">
                <div v-for="(s, i) in m.steps" :key="i" class="mini-step">
                  <span class="dot" :class="s.status"></span>
                  <span class="mini-name">{{ s.name }}</span>
                  <span class="mini-detail">{{ s.detail }}</span>
                </div>
              </div>
            </template>
            <template v-else-if="m.error">
              <n-alert type="error" :show-icon="false" class="error-alert">{{ m.error }}</n-alert>
            </template>
            <template v-else>
              <div class="result-tags">
                <n-tag :type="m.risk ? 'error' : 'success'" :bordered="false" size="small">
                  {{ m.risk ? $t('analyze.riskFound') : $t('analyze.noRisk') }}
                </n-tag>
                <n-tag v-for="tag in m.types" :key="tag" size="small" :bordered="false">{{ tag }}</n-tag>
              </div>
              <div class="verdict">{{ m.verdict }}</div>
              <n-button
                type="primary"
                round
                size="large"
                class="report-button"
                @click="openReport(m.taskId)"
              >
                <template #icon>
                  <n-icon><FileSearchOutlined /></n-icon>
                </template>
                {{ $t('analyze.viewReport') }}
              </n-button>
            </template>
          </div>
        </div>
      </template>
    </div>

    <div class="composer">
      <div class="composer-box" :class="{ 'has-file': !!file }">
        <n-upload
          v-if="file"
          action=""
          :show-file-list="false"
          :custom-request="pickFile"
          class="file-slot"
        >
          <div class="file-pill">
            <n-icon size="16" style="margin-right: 6px"><FileOutlined /></n-icon>
            <span class="file-name">{{ file.name }}</span>
            <span class="file-size">{{ fmtSize(file.size) }}</span>
            <n-icon size="14" class="file-close" @click.stop="file = null" role="button" aria-label="remove file">
              <CloseOutlined />
            </n-icon>
          </div>
        </n-upload>
        <n-input
          v-model:value="text"
          type="textarea"
          :autosize="{ minRows: 2, maxRows: 8 }"
          :bordered="false"
          :placeholder="file ? $t('analyze.fileHint') : $t('analyze.placeholder')"
          :input-props="{ 'aria-label': $t('analyze.inputAria') }"
          @keydown.enter.ctrl="send"
        />
        <div class="composer-meta">
          <span v-if="text.trim()">{{ text.length }} {{ $t('analyze.chars') }}</span>
          <span v-else-if="file">{{ fmtSize(file.size) }}</span>
          <span v-else>{{ $t('analyze.inputEmptyHint') }}</span>
          <span class="meta-divider" aria-hidden="true"></span>
          <span>{{ $t('analyze.submitHint') }}</span>
        </div>
        <div class="composer-bar">
          <div class="composer-actions">
            <n-upload action="" :show-file-list="false" :custom-request="pickFile">
              <n-button size="small" secondary>
                <template #icon>
                  <n-icon><CloudUploadOutlined /></n-icon>
                </template>
                {{ $t('analyze.uploadFile') }}
              </n-button>
            </n-upload>
            <n-button size="small" secondary :loading="sampling" @click="runSample">
              <template #icon>
                <n-icon><PlayCircleOutlined /></n-icon>
              </template>
              {{ $t('analyze.samplePcap') }}
            </n-button>
            <n-dropdown trigger="click" :options="payloadSampleOptions" @select="fillPayloadSample">
              <n-button size="small" secondary>
                <template #icon>
                  <n-icon><FileOutlined /></n-icon>
                </template>
                {{ $t('analyze.samplePayload') }}
              </n-button>
            </n-dropdown>
            <n-select
              v-model:value="methods"
              multiple
              :options="methodOptions"
              :placeholder="$t('analyze.methodPlaceholder')"
              size="small"
              class="method-select"
              max-tag-count="responsive"
            />
          </div>
          <div class="composer-submit">
            <n-button size="small" quaternary :disabled="!canSend && !text && !file" @click="clearInput">
              {{ $t('analyze.clear') }}
            </n-button>
            <n-button type="primary" round :disabled="!canSend" :loading="submitting" @click="send">
              <template #icon>
                <n-icon><ThunderboltOutlined /></n-icon>
              </template>
              {{ $t('analyze.run') }}
            </n-button>
          </div>
        </div>
      </div>
    </div>
  </n-card>
</template>

<script lang="ts" setup>
  import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue';
  import { useRouter } from 'vue-router';
  import { useMessage } from 'naive-ui';
  import {
    CloudUploadOutlined,
    ThunderboltOutlined,
    FileOutlined,
    CloseOutlined,
    FileSearchOutlined,
    PlayCircleOutlined,
  } from '@vicons/antd';
  import {
    getAnalyzeMethods,
    submitAnalyzeTask,
    submitAnalyzeFile,
    getAnalyzeTask,
  } from '@/api/analyze';
  import { getPcapTableList } from '@/api/table/list';
  import analysisImg from '@/assets/images/analysis.svg';
  import { t } from '@/locales';
  import { clampPercent, compactText, formatBytes, formatDurationMs } from '@/utils/format';

  const router = useRouter();
  const message = useMessage();

  const text = ref('');
  const file = ref<File | null>(null);
  const methods = ref<string[]>([]);
  const methodOptions = ref<any[]>([]);
  const submitting = ref(false);
  const sampling = ref(false);
  const msgs = ref<any[]>([]);
  const listRef = ref<HTMLElement>();
  const dragging = ref(0);
  let seq = 0;

  const canSend = computed(() => !!file.value || !!text.value.trim());
  const caps = computed(() => methodOptions.value.map((o: any) => o.label));
  const pct = (m: any) => clampPercent(m.done, m.total);
  const payloadSampleOptions = computed(() => [
    { label: t('analyze.sampleSQLi'), key: 'sqli' },
    { label: t('analyze.sampleXSS'), key: 'xss' },
    { label: t('analyze.sampleWebshell'), key: 'webshell' },
  ]);

  const payloadSamples: Record<string, string> = {
    sqli: "GET /index.php?id=1' AND 1=1-- HTTP/1.1\nHost: demo.local\nUser-Agent: btab-sample\nAccept: */*\n\n",
    xss: "GET /search?q=\u003cscript\u003ealert(1)\u003c/script\u003e HTTP/1.1\nHost: demo.local\nUser-Agent: btab-sample\nAccept: text/html\n\n",
    webshell: "\u003c?php\n// webshell detection sample\n@eval($_POST['cmd']);\n?\u003e",
  };

  const pickFile = ({ file: f }: any) => {
    file.value = f.file as File;
  };

  function fmtSize(n: number) {
    return formatBytes(n);
  }

  const hasFiles = (e: DragEvent) => !!e.dataTransfer?.types?.includes('Files');
  function onDragEnter(e: DragEvent) {
    if (hasFiles(e)) dragging.value++;
  }
  function onDragLeave(e: DragEvent) {
    if (hasFiles(e)) dragging.value = Math.max(0, dragging.value - 1);
  }
  function onDrop(e: DragEvent) {
    dragging.value = 0;
    const f = e.dataTransfer?.files?.[0];
    if (!f) return;
    file.value = f;
    message.info(`${t('analyze.fileImported')}${f.name}`);
  }

  function fillPayloadSample(key: string) {
    text.value = payloadSamples[key] || '';
    file.value = null;
    message.info(t('analyze.sampleFilled'));
    scrollBottom(false);
  }

  function clearInput() {
    text.value = '';
    file.value = null;
    methods.value = [];
  }

  onMounted(() => {
    getAnalyzeMethods()
      .then((r: any[]) => {
        methodOptions.value = (r || []).map((m) => ({ label: m.label, value: m.key }));
      })
      .catch(() => {});
  });

  function scrollBottom(toBottom = true) {
    nextTick(() => {
      if (listRef.value && toBottom) listRef.value.scrollTop = listRef.value.scrollHeight;
    });
  }

  function methodLabels() {
    if (!methods.value.length) return null;
    return methodOptions.value.filter((o) => methods.value.includes(o.value)).map((o) => o.label);
  }

  function now() {
    return new Date().toLocaleTimeString();
  }

  // launch 推送用户/机器人消息后提交任务并轮询进度；doSubmit 返回任务提交响应
  async function launch(userMsg: any, doSubmit: () => Promise<any>) {
    msgs.value.push(userMsg);
    const bot: any = {
      key: ++seq,
      role: 'bot',
      taskId: 0,
      running: true,
      progress: t('analyze.submitting'),
      done: 0,
      total: 0,
      steps: [],
      startTs: Date.now(),
      elapsedMs: 0,
    };
    msgs.value.push(bot);
    scrollBottom();
    try {
      const resp: any = await doSubmit();
      bot.taskId = resp?.id || 0;
      bot.progress = t('analyze.running');
      if (bot.taskId) {
        poll(bot);
      } else {
        bot.running = false;
        bot.error = t('analyze.taskFail');
      }
    } catch (e: any) {
      bot.running = false;
      bot.error = e?.message || t('analyze.taskFail');
    } finally {
      scrollBottom();
    }
  }

  async function send() {
    if (!canSend.value) return;
    submitting.value = true;
    const userMsg = {
      key: ++seq,
      role: 'user',
      time: now(),
      text: file.value ? '' : compactText(text.value, 2000),
      file: file.value ? `${t('analyze.filePrefix')}${file.value.name}` : '',
      methods: methodLabels(),
    };
    const doSubmit = file.value
      ? () => {
          const fd = new FormData();
          fd.append('file', file.value as File);
          if (methods.value.length) fd.append('methods', methods.value.join(','));
          return submitAnalyzeFile(fd);
        }
      : () => submitAnalyzeTask({ content: text.value, methods: methods.value });
    await launch(userMsg, doSubmit);
    text.value = '';
    file.value = null;
    submitting.value = false;
  }

  // 示例：直接引用威胁仓库中内置的 goby.pcap（随包发布，列表接口自动补录），免上传提交分析
  async function runSample() {
    if (sampling.value) return;
    sampling.value = true;
    try {
      const resp: any = await getPcapTableList({ search: 'goby', page: 1, pageSize: 10 });
      const demo = (resp?.list || []).find((p: any) => (p.name || '').includes('goby'));
      if (!demo) {
        message.error(t('analyze.sampleFail'));
        return;
      }
      const userMsg = {
        key: ++seq,
        role: 'user',
        time: now(),
        text: '',
        file: `${t('analyze.samplePrefix')}${demo.name}`,
        methods: methodLabels(),
      };
      await launch(userMsg, () =>
        submitAnalyzeTask({
          pcap_id: demo.id,
          name: t('示例-{name}', { name: demo.name }),
          methods: methods.value,
        })
      );
    } catch (e) {
      message.error(t('analyze.sampleSubmitFail'));
    } finally {
      sampling.value = false;
    }
  }

  const timers = new Set<any>();
  onUnmounted(() => timers.forEach((timer) => clearInterval(timer)));

  function poll(bot: any) {
    let errs = 0;
    const timer = setInterval(async () => {
      try {
        bot.elapsedMs = Date.now() - bot.startTs;
        const r: any = await getAnalyzeTask({ id: bot.taskId });
        errs = 0;
        const p = r?.progress;
        const task = r?.task;
        if (p?.running) {
          bot.progress = p.current || t('分析中');
          bot.done = p.done || 0;
          bot.total = p.total || 0;
          bot.steps = p.steps || [];
        } else if (task && task.state === 1) {
          bot.progress = t('排队等待执行…');
        }
        if (task && task.state !== 1) {
          clearInterval(timer);
          timers.delete(timer);
          bot.running = false;
          bot.elapsedMs = Date.now() - bot.startTs;
          if (task.state === 4) {
            bot.risk = task.risk;
            bot.verdict = task.verdict || '';
            bot.types = (r?.report?.types || []).slice(0, 5);
          } else {
            bot.error = task.verdict || t('analyze.failed');
          }
          scrollBottom();
        }
      } catch (e) {
        // 连续失败说明任务已消失或服务异常，停止无限重试
        if (++errs >= 5) {
          clearInterval(timer);
          timers.delete(timer);
          bot.running = false;
          bot.error = t('进度查询失败，任务可能已删除或服务异常');
          scrollBottom();
        }
      }
    }, 1000);
    timers.add(timer);
  }

  function openReport(id: number) {
    router.push({ name: 'analyze-report', query: { id } });
  }
</script>

<style lang="less" scoped>
  .chat-page {
    position: relative;
    display: flex;
    flex-direction: column;
    height: calc(100vh - 140px);
    min-height: 560px;
    overflow: hidden;
    isolation: isolate;
  }

  .page-bg {
    position: absolute;
    inset: 0;
    z-index: -1;
    pointer-events: none;
    background:
      radial-gradient(circle at 78% 8%, rgba(37, 99, 235, 0.12), transparent 32%),
      radial-gradient(circle at 12% 82%, rgba(8, 145, 178, 0.1), transparent 30%),
      linear-gradient(160deg, #f8fbff 0%, #f4f7fb 52%, #eef4fb 100%);
  }

  .chat-list {
    position: relative;
    flex: 1;
    overflow-y: auto;
    padding: 8px 6px 18px;
    scroll-behavior: smooth;
  }

  .hero {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(280px, 410px);
    gap: clamp(24px, 5vw, 70px);
    align-items: center;
    min-height: 100%;
    padding: clamp(26px, 5vh, 58px) clamp(16px, 4vw, 54px);
  }

  .hero-copy {
    max-width: 700px;
  }

  .hero-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 11px;
    border: 1px solid rgba(37, 99, 235, 0.15);
    border-radius: 999px;
    color: #1d4ed8;
    background: rgba(255, 255, 255, 0.72);
    box-shadow: 0 8px 22px rgba(37, 99, 235, 0.08);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.04em;
  }

  .pulse-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #059669;
    box-shadow: 0 0 0 5px rgba(5, 150, 105, 0.12);
  }

  .hero-title {
    margin: 20px 0 14px;
    color: #0f172a;
    font-size: clamp(30px, 4vw, 48px);
    line-height: 1.08;
    letter-spacing: -0.045em;
  }

  .hero-desc {
    max-width: 640px;
    margin: 0;
    color: #526076;
    font-size: 15px;
    line-height: 1.9;
  }

  .hero-caps {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 22px;

    .cap {
      padding: 6px 12px;
      border: 1px solid rgba(37, 99, 235, 0.15);
      border-radius: 999px;
      color: #1e40af;
      background: rgba(255, 255, 255, 0.75);
      box-shadow: 0 5px 16px rgba(15, 23, 42, 0.04);
      font-size: 12px;
      font-weight: 600;
    }
  }

  .hero-hint {
    display: flex;
    align-items: center;
    gap: 7px;
    margin-top: 24px;
    color: #738198;
    font-size: 12px;
  }

  .hero-visual {
    position: relative;
    min-height: 320px;

    &::before {
      position: absolute;
      inset: 15% 8% 6%;
      content: '';
      border-radius: 36px;
      background: linear-gradient(135deg, rgba(37, 99, 235, 0.15), rgba(8, 145, 178, 0.11));
      filter: blur(1px);
      transform: rotate(-3deg);
    }
  }

  .hero-img {
    position: relative;
    z-index: 1;
    display: block;
    width: 100%;
    max-width: 410px;
    margin: 0 auto;
    filter: drop-shadow(0 24px 34px rgba(37, 99, 235, 0.16));
  }

  .scan-card {
    position: absolute;
    z-index: 2;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 9px 12px;
    border: 1px solid rgba(226, 232, 240, 0.9);
    border-radius: 12px;
    color: #334155;
    background: rgba(255, 255, 255, 0.9);
    box-shadow: 0 12px 28px rgba(15, 23, 42, 0.1);
    font-size: 12px;
    font-weight: 650;
    backdrop-filter: blur(10px);
  }

  .scan-card-a {
    top: 52px;
    right: 8px;
  }

  .scan-card-b {
    bottom: 42px;
    left: 2px;
  }

  .scan-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;

    &.ok {
      background: #059669;
      box-shadow: 0 0 0 4px rgba(5, 150, 105, 0.12);
    }

    &.risk {
      background: #dc2626;
      box-shadow: 0 0 0 4px rgba(220, 38, 38, 0.12);
    }
  }

  .msg {
    display: flex;
    margin-bottom: 16px;

    &.user {
      justify-content: flex-end;
    }

    &.bot {
      justify-content: flex-start;
    }
  }

  .bubble {
    max-width: min(760px, 78%);
    padding: 12px 15px;
    border-radius: 14px;
    font-size: 13px;
    line-height: 1.65;
    box-shadow: 0 8px 22px rgba(15, 23, 42, 0.07);
  }

  .user-b {
    border-bottom-right-radius: 5px;
    color: #172033;
    background: linear-gradient(135deg, #dbeafe, #c7e4ff);
  }

  .bot-b {
    min-width: min(420px, 100%);
    border: 1px solid rgba(226, 232, 240, 0.9);
    border-bottom-left-radius: 5px;
    background: rgba(255, 255, 255, 0.94);

    &.running {
      border-color: rgba(37, 99, 235, 0.2);
    }

    &.risk {
      border-color: rgba(220, 38, 38, 0.22);
    }
  }

  .bot-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 7px;
  }

  .msg-meta {
    color: #738198;
    font-size: 11px;
  }

  .user-b .msg-meta {
    margin-bottom: 6px;
    color: rgba(15, 23, 42, 0.55);
  }

  .elapsed {
    color: #64748b;
    font-family: 'JetBrains Mono', 'Fira Code', Consolas, monospace;
    font-size: 11px;
  }

  .msg-text {
    max-height: 220px;
    margin: 0;
    overflow-y: auto;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .file-chip {
    margin-bottom: 6px;
  }

  .progress-row {
    display: grid;
    grid-template-columns: 1fr 44px;
    gap: 10px;
    align-items: center;
    margin-bottom: 9px;
  }

  .pct {
    color: #1d4ed8;
    font-family: 'JetBrains Mono', 'Fira Code', Consolas, monospace;
    font-size: 12px;
    font-weight: 700;
    text-align: right;
  }

  .bot-status {
    display: flex;
    align-items: center;
    color: #334155;

    .muted {
      color: #94a3b8;
      font-size: 12px;
    }
  }

  .mini-steps {
    margin-top: 9px;
    padding-top: 7px;
    border-top: 1px dashed rgba(148, 163, 184, 0.35);
  }

  .mini-step {
    display: flex;
    align-items: baseline;
    gap: 8px;
    font-size: 12px;
    line-height: 1.8;

    .dot {
      flex: none;
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #059669;

      &.hit {
        background: #dc2626;
      }

      &.error {
        background: #d97706;
      }

      &.skip {
        background: #cbd5e1;
      }
    }

    .mini-name {
      flex: none;
      color: #334155;
      font-weight: 650;
    }

    .mini-detail {
      overflow: hidden;
      color: #8290a5;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
  }

  .error-alert {
    border-radius: 10px;
  }

  .result-tags {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 7px;
  }

  .verdict {
    color: #334155;
    font-size: 13px;
    word-break: break-word;
  }

  .report-button {
    min-width: 170px;
    margin-top: 12px;
    font-weight: 700;
    box-shadow: 0 10px 22px rgba(37, 99, 235, 0.2);
  }

  .composer {
    position: relative;
    padding: 12px 4px 0;
  }

  .composer-box {
    padding: 11px 12px 9px;
    border: 1px solid rgba(37, 99, 235, 0.2);
    border-radius: 16px;
    background: rgba(255, 255, 255, 0.91);
    box-shadow: 0 14px 34px rgba(15, 23, 42, 0.1);
    backdrop-filter: blur(12px);
    transition: border-color 0.2s, box-shadow 0.2s;

    &:focus-within {
      border-color: rgba(37, 99, 235, 0.56);
      box-shadow: 0 16px 38px rgba(37, 99, 235, 0.14);
    }

    &.has-file {
      border-style: dashed;
    }
  }

  .file-pill {
    display: inline-flex;
    align-items: center;
    max-width: 100%;
    margin-bottom: 8px;
    padding: 5px 10px;
    border: 1px solid rgba(37, 99, 235, 0.22);
    border-radius: 9px;
    background: rgba(37, 99, 235, 0.07);
    font-size: 12px;

    .file-name {
      max-width: 360px;
      overflow: hidden;
      font-weight: 650;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .file-size {
      flex: none;
      margin-left: 8px;
      color: #8290a5;
    }

    .file-close {
      flex: none;
      margin-left: 8px;
      color: #8290a5;
      cursor: pointer;

      &:hover {
        color: #dc2626;
      }
    }
  }

  .composer-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 18px;
    margin-top: 2px;
    color: #8a97aa;
    font-size: 11px;
  }

  .meta-divider {
    width: 3px;
    height: 3px;
    border-radius: 50%;
    background: #cbd5e1;
  }

  .composer-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-top: 8px;
  }

  .composer-actions,
  .composer-submit {
    display: flex;
    align-items: center;
    gap: 9px;
  }

  .composer-actions {
    flex: 1;
    min-width: 0;
    flex-wrap: wrap;
  }

  .composer-submit {
    flex: none;
  }

  .method-select {
    width: min(320px, 100%);
    min-width: 210px;
  }

  .drop-mask {
    position: absolute;
    inset: 0;
    z-index: 10;
    display: flex;
    align-items: center;
    justify-content: center;
    background: rgba(37, 99, 235, 0.09);
    backdrop-filter: blur(3px);
  }

  .drop-box {
    padding: 36px 64px;
    border: 2px dashed rgba(37, 99, 235, 0.58);
    border-radius: 18px;
    background: rgba(255, 255, 255, 0.94);
    text-align: center;
    box-shadow: 0 22px 60px rgba(37, 99, 235, 0.13);

    .drop-title {
      margin-top: 10px;
      font-size: 16px;
      font-weight: 700;
    }

    .drop-desc {
      margin-top: 4px;
      color: #8290a5;
      font-size: 12px;
    }
  }

  .fade-enter-active,
  .fade-leave-active {
    transition: opacity 0.15s;
  }

  .fade-enter-from,
  .fade-leave-to {
    opacity: 0;
  }

  @media (max-width: 980px) {
    .hero {
      grid-template-columns: 1fr;
      gap: 18px;
      align-content: center;
      padding-top: 34px;
    }

    .hero-copy {
      max-width: none;
      text-align: center;
    }

    .hero-caps {
      justify-content: center;
    }

    .hero-hint {
      justify-content: center;
    }

    .hero-visual {
      min-height: 220px;
    }

    .hero-img {
      max-width: 330px;
    }

    .scan-card {
      display: none;
    }
  }

  @media (max-width: 700px) {
    .chat-page {
      height: calc(100vh - 128px);
      min-height: 500px;
    }

    .chat-list {
      padding-inline: 2px;
    }

    .hero {
      padding-inline: 8px;
    }

    .hero-title {
      font-size: 28px;
    }

    .hero-desc {
      font-size: 13px;
    }

    .hero-visual {
      display: none;
    }

    .bubble {
      max-width: 94%;
    }

    .bot-b {
      min-width: 0;
      width: 94%;
    }

    .composer {
      padding-inline: 0;
    }

    .composer-bar {
      align-items: stretch;
      flex-direction: column;
    }

    .composer-actions,
    .composer-submit {
      width: 100%;
    }

    .composer-submit {
      justify-content: flex-end;
    }

    .method-select {
      flex: 1 1 100%;
      width: 100%;
      min-width: 0;
    }

    .drop-box {
      width: calc(100% - 32px);
      padding: 28px 18px;
    }
  }
</style>
