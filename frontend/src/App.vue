<template>
  <NConfigProvider
    v-if="!isLock"
    :locale="naiveLocale"
    :theme="getDarkTheme"
    :theme-overrides="getThemeOverrides"
    :date-locale="naiveDateLocale"
  >
    <AppProvider>
      <RouterView />
    </AppProvider>
  </NConfigProvider>

  <transition v-if="isLock && $route.name !== 'login'" name="slide-up">
    <LockScreen />
  </transition>
</template>

<script lang="ts" setup>
  import { computed, onMounted, onUnmounted, watch } from 'vue';
  import { zhCN, dateZhCN, enUS, dateEnUS, darkTheme } from 'naive-ui';
  import { useI18n } from 'vue-i18n';
  import { LockScreen } from '@/components/Lockscreen';
  import { AppProvider } from '@/components/Application';
  import { useLockscreenStore } from '@/store/modules/lockscreen';
  import { useRoute } from 'vue-router';
  import { useDesignSettingStore } from '@/store/modules/designSetting';
  import { lighten } from '@/utils/index';
  import { initLocaleSync } from '@/locales/sync';

  const route = useRoute();
  const useLockscreen = useLockscreenStore();
  const designStore = useDesignSettingStore();
  const isLock = computed(() => useLockscreen.isLock);
  const lockTime = computed(() => useLockscreen.lockTime);

  /**
   * @type import('naive-ui').GlobalThemeOverrides
   */
  const getThemeOverrides = computed(() => {
    const appTheme = designStore.appTheme;
    const lightenStr = lighten(designStore.appTheme, 6);
    return {
      common: {
        primaryColor: appTheme,
        primaryColorHover: lightenStr,
        primaryColorPressed: lightenStr,
        infoColor: '#0ea5e9',
        infoColorHover: '#38bdf8',
        infoColorPressed: '#0284c7',
        successColor: '#059669',
        warningColor: '#d97706',
        errorColor: '#dc2626',
        fontFamily:
          'Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif',
        fontFamilyMono:
          '"JetBrains Mono", "Fira Code", SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace',
        borderRadius: '8px',
        borderRadiusSmall: '6px',
        lineHeight: '1.55',
        fontWeightStrong: '600',
      },
      Card: {
        borderRadius: '12px',
        boxShadow: '0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px rgba(15, 23, 42, 0.05)',
      },
      Button: {
        borderRadiusMedium: '8px',
        borderRadiusSmall: '7px',
      },
      Input: {
        borderRadius: '8px',
      },
      DataTable: {
        thColor: '#f8fafc',
        thTextColor: '#475569',
        tdColorHover: '#f8fafc',
        borderColor: '#e2e8f0',
      },
      Menu: {
        borderRadius: '8px',
      },
      LoadingBar: {
        colorLoading: appTheme,
      },
    };
  });

  const getDarkTheme = computed(() => (designStore.darkTheme ? darkTheme : undefined));

  watch(
    () => designStore.darkTheme,
    (dark) => {
      document.documentElement.classList.toggle('dark', dark);
      document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    },
    { immediate: true }
  );

  // naive-ui 组件文案跟随全局语言
  const { locale } = useI18n();
  const naiveLocale = computed(() => (locale.value === 'en-US' ? enUS : zhCN));
  const naiveDateLocale = computed(() => (locale.value === 'en-US' ? dateEnUS : dateZhCN));

  let timer;

  const timekeeping = () => {
    clearInterval(timer);
    if (route.name == 'login' || isLock.value) return;
    // 设置不锁屏
    useLockscreen.setLock(false);
    // 重置锁屏时间
    useLockscreen.setLockTime();
    timer = setInterval(() => {
      // 锁屏倒计时递减
      useLockscreen.setLockTime(lockTime.value - 1);
      if (lockTime.value <= 0) {
        // 设置锁屏
        useLockscreen.setLock(true);
        return clearInterval(timer);
      }
    }, 1000);
  };

  onMounted(() => {
    document.addEventListener('mousedown', timekeeping);
    initLocaleSync();
  });

  onUnmounted(() => {
    document.removeEventListener('mousedown', timekeeping);
  });
</script>

<style lang="less">
  @import 'styles/index.less';
</style>
