import type { App } from 'vue';
import { createI18n } from 'vue-i18n';
import zhCN from './zh-CN';
import enUS from './en-US';

export type AppLocale = 'zh-CN' | 'en-US';
export const LOCALE_KEY = 'btab-locale';

export function getLocale(): AppLocale {
  const v = localStorage.getItem(LOCALE_KEY);
  return v === 'en-US' ? 'en-US' : 'zh-CN';
}

export const i18n = createI18n({
  legacy: false,
  globalInjection: true,
  locale: getLocale(),
  fallbackLocale: 'zh-CN',
  missingWarn: false,
  fallbackWarn: false,
  messages: {
    'zh-CN': zhCN,
    'en-US': enUS,
  },
});

// flatT：先按完整 msgid 精确匹配当前语言消息表（支持含 '.' 的中文 msgid），
// 未命中再回退 vue-i18n 的路径解析（menu./analyze./common. 等嵌套 key）。
function flatT(msgid: string, args?: Record<string, unknown> | unknown[]): string {
  const g = i18n.global as any;
  const msgs = (g.messages?.value?.[g.locale.value] ?? {}) as Record<string, unknown>;
  const v = msgs[msgid];
  let out: string;
  if (typeof v === 'string') {
    out = v;
  } else {
    // 未命中 flat 键：回退 vue-i18n 路径解析（menu./analyze./common. 等嵌套 key）
    const resolved = args ? g.t(msgid, args) : g.t(msgid);
    if (resolved !== msgid) return resolved;
    // 仍解析不出：msgid 即中文原文（缺失键 vue-i18n 不做具名插值），手动插值
    out = msgid;
  }
  if (!args) return out;
  const named: Record<string, unknown> = Array.isArray(args)
    ? Object.fromEntries((args as unknown[]).map((x, i) => [String(i), x]))
    : (args as Record<string, unknown>);
  for (const [k, val] of Object.entries(named)) {
    out = out.split('{' + k + '}').join(String(val));
  }
  return out;
}

export function setupI18n(app: App) {
  app.use(i18n);
  // 覆盖模板注入的 $t，使含 '.' 的中文 msgid 也能命中 flat 键
  app.config.globalProperties.$t = flatT as any;
}

export function setLocale(locale: AppLocale) {
  i18n.global.locale.value = locale;
  localStorage.setItem(LOCALE_KEY, locale);
}

// tt 路由/菜单文案翻译：有对应 key 则翻译，否则回退原中文标题
export function tt(key: string, fallback?: string): string {
  const t = i18n.global.t;
  const te = i18n.global.te.bind(i18n.global);
  return te(key) ? t(key) : (fallback ?? key);
}

// t msgid 式翻译：与后端 i18n 一致，直接用中文做键；
// zh 或英文缺译时原样返回 msgid，不会显示空白。
// 可在任意位置调用（含非组件文件如 columns.ts），
// 内部读取 i18n.global.locale，放进 computed/渲染期调用即可随语言切换刷新。
export function t(msgid: string, args?: Record<string, unknown> | unknown[]): string {
  return flatT(msgid, args);
}

// 分析任务"粘贴文本"输入的入库名：历史版本按创建时的后端语言落库
// （粘贴文本 / pasted text），现行版本写中立标记 paste。
// 展示时统一按前端当前语言翻译，避免英文界面残留中文。
const pasteInputNames = new Set(['粘贴文本', 'pasted text', 'paste']);
export function displayInputName(name: string): string {
  return pasteInputNames.has(name) ? t('粘贴文本') : name;
}
