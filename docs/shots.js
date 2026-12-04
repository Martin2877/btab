// Regenerate docs/screenshots/*.png against a running btab server.
// Usage: node docs/shots.js   (env: BTAB_URL, CHROME)
const path = require('path');
const puppeteer = require(path.join(__dirname, '../frontend/node_modules/puppeteer-core'));

const BASE = process.env.BTAB_URL || 'http://localhost:8001/ui/';
const CHROME =
  process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const OUT = path.join(__dirname, 'screenshots') + '/';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// real mouse click on first VISIBLE element matching sel + text filter
async function clickEl(page, sel, text) {
  const handles = await page.$$(sel);
  for (const h of handles) {
    const ok = await h.evaluate((el, t) => {
      const r = el.getBoundingClientRect();
      const vis = r.width > 0 && r.height > 0 && r.top >= 0 && r.left >= 0;
      return vis && (!t || el.innerText.trim().includes(t));
    }, text || null);
    if (ok) {
      await h.click();
      return true;
    }
    h.dispose();
  }
  return false;
}

async function mustClick(page, sel, text) {
  if (!(await clickEl(page, sel, text))) throw new Error(`no visible ${sel} "${text}"`);
}

async function clickBtnInRow(page, rowText, btnText) {
  const rows = await page.$$('.n-data-table-tbody tr');
  for (const row of rows) {
    const has = await row.evaluate((r, t) => r.innerText.includes(t), rowText);
    if (!has) continue;
    const btns = await row.$$('button');
    for (const b of btns) {
      const match = await b.evaluate((el, t) => el.innerText.trim().includes(t), btnText);
      if (match) {
        await b.click();
        return;
      }
    }
    throw new Error('no btn ' + btnText + ' in row ' + rowText);
  }
  throw new Error('no row ' + rowText);
}

async function go(page, hash, extraMs = 1500) {
  await page.goto(BASE + '#' + hash, { waitUntil: 'networkidle2', timeout: 60000 });
  await page
    .waitForFunction(() => document.querySelectorAll('.n-data-table-tbody tr').length > 0, {
      timeout: 8000,
    })
    .catch(() => {});
  await sleep(extraMs);
}

async function shot(page, name) {
  await page.screenshot({ path: OUT + name });
  console.log('saved', name);
}

(async () => {
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: 'new',
    args: ['--window-size=1600,900', '--lang=zh-CN'],
  });
  const page = await browser.newPage();
  await page.setViewport({ width: 1600, height: 900, deviceScaleFactor: 1 });

  // ---- login ----
  await page.goto(BASE + '#/login', { waitUntil: 'networkidle2' });
  await sleep(1200);
  await mustClick(page, 'button', '登录');
  await page.waitForFunction(() => !location.hash.includes('/login'), { timeout: 15000 });
  console.log('logged in');

  // ---- analyze home ----
  await go(page, '/analyze/home');
  await shot(page, 'analyze-home.png');

  // ---- analyze tasks ----
  await go(page, '/analyze/tasks', 2000);
  await shot(page, 'analyze-tasks.png');

  // ---- analyze report (task id=1, pcap) ----
  await go(page, '/analyze/report?id=1', 3000);
  await shot(page, 'analyze-report.png');

  // ---- risk paonline list ----
  await go(page, '/risk/paonline', 2500);
  await shot(page, 'risk-paonline.png');

  // ---- paonline result modal ----
  try {
    await clickBtnInRow(page, 'nuclei_test', '结果');
    await page.waitForSelector('.n-modal', { timeout: 10000 });
    await sleep(1500);
    await shot(page, 'risk-paonline-result.png');
    await page.keyboard.press('Escape');
    await sleep(500);
  } catch (e) {
    console.log('paonline-result failed:', e.message);
  }

  // ---- http parse: 示例 -> httpstream(log4j2) (auto-submits) ----
  await go(page, '/risk/http_parse');
  try {
    await mustClick(page, 'button', '示例');
    await sleep(800);
    await mustClick(page, '.n-dropdown-option', 'httpstream');
    await page.waitForFunction(() => document.body.innerText.includes('风险判定'), {
      timeout: 30000,
    });
    await sleep(1500);
  } catch (e) {
    console.log('http_parse interact failed:', e.message);
  }
  await shot(page, 'risk-http-parse.png');

  // ---- payload: 示例 -> SQL注入 -> 智能识别 ----
  await go(page, '/risk/payload');
  try {
    await mustClick(page, 'button', '示例');
    await sleep(800);
    await mustClick(page, '.n-dropdown-option', 'SQL注入');
    await sleep(800);
    await mustClick(page, 'button', '智能识别');
    await page.waitForFunction(() => document.body.innerText.includes('识别为'), {
      timeout: 30000,
    });
    await sleep(1200);
  } catch (e) {
    console.log('payload interact failed:', e.message);
  }
  await shot(page, 'risk-payload.png');

  // ---- engine vuln ----
  await go(page, '/engine/vuln', 2000);
  await shot(page, 'engine-vuln.png');
  await go(page, '/engine/vuln?tab=templates', 3500);
  await shot(page, 'engine-vuln-templates.png');

  // ---- engine logic ----
  await go(page, '/engine/logic', 2000);
  await shot(page, 'engine-logic.png');
  await go(page, '/engine/logic?tab=scripts', 3000);
  await shot(page, 'engine-logic-scripts.png');

  // ---- engine urlrule (new screenshot) ----
  await go(page, '/engine/urlrule', 3000);
  await shot(page, 'engine-urlrule.png');

  // ---- stores pcap ----
  await go(page, '/stores/pcap-list', 2500);
  await shot(page, 'stores-pcap.png');

  // ---- tools behinder: 示例 -> 客户端→服务端 -> 解密 ----
  await go(page, '/tools/behinder');
  try {
    await mustClick(page, 'button', '示例');
    await sleep(800);
    await mustClick(page, '.n-dropdown-option', '客户端');
    await sleep(1500);
    await mustClick(page, 'button', '解密');
    await page.waitForFunction(
      () =>
        document.body.innerText.includes('解密成功') ||
        document.body.innerText.includes('解密失败'),
      { timeout: 30000 }
    );
    await sleep(1000);
  } catch (e) {
    console.log('behinder interact failed:', e.message);
  }
  await shot(page, 'tools-behinder.png');

  // ---- tools shiro: 示例 -> 检测 ----
  await go(page, '/tools/shiro');
  try {
    await mustClick(page, 'button', '示例');
    await page.waitForFunction(
      () => [...document.querySelectorAll('textarea')].some((t) => t.value.length > 20),
      { timeout: 15000 }
    );
    await mustClick(page, 'button', '检测');
    await page.waitForFunction(
      () =>
        document.body.innerText.includes('命中密钥') || document.body.innerText.includes('未命中'),
      { timeout: 40000 }
    );
    await sleep(1000);
  } catch (e) {
    console.log('shiro interact failed:', e.message);
  }
  await shot(page, 'tools-shiro.png');

  // ---- tools jq: 示例 -> 提交 ----
  await go(page, '/tools/jq');
  try {
    await mustClick(page, 'button', '示例');
    await sleep(600);
    await mustClick(page, 'button', '提交');
    await sleep(2500);
  } catch (e) {
    console.log('jq interact failed:', e.message);
  }
  await shot(page, 'tools-jq.png');

  await browser.close();
  console.log('done');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
