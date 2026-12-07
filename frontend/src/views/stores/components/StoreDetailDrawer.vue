<template>
  <n-drawer v-model:show="visible" placement="right" :width="drawerWidth" class="store-detail-drawer">
    <n-drawer-content closable :native-scrollbar="false">
      <template #header>
        <div class="drawer-title">
          <span class="title-text">{{ title }}</span>
          <n-tag size="small" :bordered="false">#{{ record?.id || '-' }}</n-tag>
        </div>
      </template>
      <template #header-extra>
        <n-space size="small" class="drawer-actions">
          <n-button size="small" secondary @click="copyContent">
            {{ $t('stores.copy') }}
          </n-button>
          <n-button size="small" secondary @click="downloadContent">
            {{ $t('stores.download') }}
          </n-button>
          <n-button v-if="analyzable" size="small" type="primary" @click="$emit('analyze')">
            {{ $t('stores.analyze') }}
          </n-button>
        </n-space>
      </template>

      <div class="detail-meta">
        <div class="meta-item">
          <span>{{ $t('stores.fileName') }}</span>
          <strong>{{ filename || '-' }}</strong>
        </div>
        <div class="meta-item">
          <span>{{ $t('stores.size') }}</span>
          <strong>{{ formatBytes(record?.size || content.length) }}</strong>
        </div>
        <div class="meta-item wide">
          <span>SHA-1</span>
          <strong>{{ record?.sha_1 || '-' }}</strong>
        </div>
      </div>

      <n-spin :show="loading">
        <CodeView :content="content" :filename="filename" :height="editorHeight" />
      </n-spin>
    </n-drawer-content>
  </n-drawer>
</template>

<script lang="ts" setup>
  import { computed, onMounted, onUnmounted, ref } from 'vue';
  import { useMessage } from 'naive-ui';
  import CodeView from '@/components/CodeView/index.vue';
  import { formatBytes } from '@/utils/format';
  import { t } from '@/locales';

  const props = defineProps({
    show: { type: Boolean, default: false },
    title: { type: String, default: '' },
    content: { type: String, default: '' },
    filename: { type: String, default: '' },
    record: { type: Object, default: () => ({}) },
    analyzable: { type: Boolean, default: true },
    loading: { type: Boolean, default: false },
  });
  const emit = defineEmits(['update:show', 'analyze']);
  const message = useMessage();

  const visible = computed({
    get: () => props.show,
    set: (value: boolean) => emit('update:show', value),
  });

  const windowWidth = ref(window.innerWidth);
  const windowHeight = ref(window.innerHeight);
  const onResize = () => {
    windowWidth.value = window.innerWidth;
    windowHeight.value = window.innerHeight;
  };
  onMounted(() => window.addEventListener('resize', onResize));
  onUnmounted(() => window.removeEventListener('resize', onResize));

  const drawerWidth = computed(() => Math.min(1080, Math.max(360, windowWidth.value - 24)));
  const editorHeight = computed(() => Math.max(320, windowHeight.value - 230));

  async function copyContent() {
    try {
      await navigator.clipboard.writeText(props.content || '');
      message.success(t('stores.copied'));
    } catch {
      message.error(t('stores.copyFailed'));
    }
  }

  function downloadContent() {
    const blob = new Blob([props.content || ''], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = props.filename || 'btab-store-item.txt';
    a.click();
    URL.revokeObjectURL(url);
  }
</script>

<style lang="less" scoped>
  .drawer-title {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .title-text {
    overflow: hidden;
    max-width: 58vw;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .detail-meta {
    display: grid;
    grid-template-columns: minmax(0, 1.3fr) 130px minmax(0, 1.4fr);
    gap: 10px;
    margin-bottom: 14px;
  }

  .meta-item {
    min-width: 0;
    padding: 10px 12px;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    background: #f8fafc;

    span {
      display: block;
      margin-bottom: 3px;
      color: #64748b;
      font-size: 11px;
    }

    strong {
      display: block;
      overflow: hidden;
      color: #0f172a;
      font-family: 'JetBrains Mono', Consolas, monospace;
      font-size: 12px;
      font-weight: 600;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
  }

  @media (max-width: 720px) {
    .drawer-actions {
      max-width: 42vw;
      flex-wrap: wrap;
      justify-content: flex-end;
    }

    .title-text {
      max-width: 38vw;
    }

    .detail-meta {
      grid-template-columns: 1fr;
    }
  }
</style>
