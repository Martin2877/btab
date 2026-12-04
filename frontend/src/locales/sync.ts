import { getSystemConfig, updateSystemConfig } from '@/api/system/system';
import { getLocale, setLocale, LOCALE_KEY, type AppLocale } from './index';

// Web UI locale -> 后端 config.yaml 的 language 值
export function toBackendLang(l: AppLocale): string {
  return l === 'en-US' ? 'en' : 'zh';
}

function toAppLocale(l: string): AppLocale {
  return (l || '').toLowerCase().startsWith('zh') ? 'zh-CN' : 'en-US';
}

// 切换语言：更新前端文案，并把 language 写回后端（持久化 config.yaml，
// 此后 API 返回的报告/消息等动态内容也按同语言产出）
export async function applyLocale(l: AppLocale) {
  setLocale(l);
  try {
    await updateSystemConfig({ language: toBackendLang(l) });
  } catch (e) {
    // 后端不可达时不阻塞前端切换
  }
}

// 启动时对齐两侧语言：
//  - 浏览器已有用户选择(localStorage) → 以其为准回写后端；
//  - 没有 → 前端跟随后端 config.yaml 的 language。
export async function initLocaleSync() {
  try {
    const res: any = await getSystemConfig();
    const be: string = res?.config?.language ?? res?.result?.config?.language ?? '';
    const saved = localStorage.getItem(LOCALE_KEY) as AppLocale | null;
    if (saved) {
      if (be && be !== toBackendLang(saved)) {
        await updateSystemConfig({ language: toBackendLang(saved) });
      }
    } else if (be) {
      const l = toAppLocale(be);
      if (l !== getLocale()) setLocale(l);
    }
  } catch (e) {
    // 服务未就绪等场景下忽略，沿用本地默认
  }
}
