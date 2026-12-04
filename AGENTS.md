# BTAB

Go 后端（`backend/`，go:embed 内嵌前端）+ Vue3 前端（`frontend/`）。

## 打包

```bash
bash backend/pack.sh           # dev 模式（默认）：增量构建，输出 release/btab_dev/，直接运行其中的 btab.exe 检查
bash backend/pack.sh release   # 完整构建，输出 release/btab_windows_amd64.zip
bash backend/pack.sh dev --skip-frontend   # 跳过前端构建（仅改了 Go 代码时用）
```

流程：前端 `npm run build` → 同步 `frontend/dist` 到 `backend/web/dist`（含 `web/cyberchef` → `dist/assets/cyberchef`）→ `go build -o btab.exe` → 组装 `btab.exe + config.yaml + btab.sqlite + README.md + stores/ + wireshark/`。

`config.yaml` 中 `pcapAnalyseConfig.tsharkpath` 保留开发者本机路径供 dev 使用；release 打包时脚本按目标平台重写为系统默认路径（Windows `C:\Program Files\Wireshark\tshark.exe`、darwin `/Applications/Wireshark.app/...`、linux `/usr/bin/tshark`），运行时 `pkg/pcap.ResolveTsharkPath` 还会按 配置→TSHARK 环境变量→PATH/常见目录 回退探测。

注意：`backend/pack.bat` 已废弃——在 cmd 下解析异常，文件拷贝命令不会执行，请使用 `pack.sh`。

## 内置 nuclei 模板库更新

随包发布的 `backend/btab.sqlite` 内置官方 nuclei-templates。更新方式（在 `backend/` 下执行）：

```bash
go run ./tools/import_nuclei -dir ../tmp/nt/nuclei-templates-main
```

全量同步：目录树中的 yaml 经 `engine/vuln` 管线（解析元信息、按默认策略启用 http 模板）入库，并删除库中不存在于目录树的旧模板；随后执行 `bash backend/pack.sh dev` 重新打包。

## 内置示例样本

`backend/pkg/db/samples/` 中的文件经 `go:embed` 编译进二进制，启动时由 `pkg/db/stores_seed.go` 的 `SeedBuiltinSamples()` 一次性导入样本仓库（webshell / payload 表）。按 sha1 在 `nuclei_settings` 记 `builtin_sample:*` 标记，用户删除后不会回补。新增内置样本：把文件放入 `samples/` 并在 `builtinSamples` 列表登记。

## CLI / TUI

- 命令注册在 `backend/entry/btab.go`（urfave/cli v2）；子命令实现分散在 `entry/cli_*.go`（`analyze`/`detect`/`pcap`/`decode`/`task`/`tui`）。
- 分析管线的无 HTTP 版本在 `api/routers/v2/analyze/service.go`（`Submit`/`FileInput`/`ContentInput`/`PcapFlows`/`SessionReport`/`DecodeContent`/`DetectEngines`），Web handler 与 CLI/TUI 共用——新能力请先沉淀到这里再分别暴露。
- `backend/tui/` 是 bubbletea 界面（任务列表/新建分析/实时进度/报告/系统状态）；`tui/render.go` 的报告渲染器被 CLI 非交互输出复用（`styled` 参数控制是否输出 ANSI）。
- stdout 纯净约定：banner、conf/db 提示走 stderr；CLI/TUI 用 `initCLI()` 初始化（`logging.ConsoleEnabled=false`、`db.LogWriter=io.Discard`），保证 `--json` 可管道。
- 检测命中类命令用退出码 3 表示检出风险（`detect`、`pcap nuclei/session`），`analyze` 任务执行失败返回 2。
- urfave/cli v2 在首个位置参数后停止解析 flag——flag 必须写在位置参数之前；`checkArgs` 会对多余位置参数显式报错。智能体调用规范见 `.devin/skills/btab/SKILL.md`。

## i18n（中英双语，默认英文）

- 用户可见字符串以中文为 msgid：`i18n.T("中文")` 返回值、`i18n.Tf("...%d...", x)` 格式化字符串、`i18n.Ef(...)` 生成 error；英文译文登记在 `pkg/i18n/messages.go`。**新增中文串时同步补 en 译文**（漏译在 en 下会原样显示中文）。
- 语言判定 `i18n.Resolve(os.Args)` 在 `RunApp` 构建命令**之前**执行（`--lang` > `BTAB_LANG` > `config.yaml: language` > `LC_ALL`/`LANG` > `en`）——因此 `cli.Command` 结构体必须写成**函数**（`func xCmd() *cli.Command`），不能是包级 var，否则 Usage 在 init 期按默认语言固化。
- JSON 输出语义：字段名、`type` 枚举码、`found`/`risk`/`score` 等与语言无关；`verdict`/`title`/步骤 `detail` 等自然语言字段随语言变化，解析方勿按文本匹配。
- 测试：`pkg/i18n`（Resolve 优先级/译文完整性）、`entry`（checkArgs/csvList/hexClean/detectInput/DecodeContent）、`analyze`（FileInput/ContentInput 类型判定）、`tui`（无头渲染，注意测试中 `tea.Cmd` 需手动投递）、`engine/nuclei`（弱特征字面量规则）、`pkg/bench`（指标计算/数据集加载）。已知环境性失败：`pkg/pcap`、`engine/plugin`（依赖本机 pcap fixture + tshark 路径）、`pkg/pocloader`（外网下载模板）。

## Benchmark

- `pkg/bench`：外置结构化数据集，样本为带类型字段的记录（`feature`=待检测内容、`label`=期望类别，可选 `id`/`type`）；`LoadFile` 支持 `.jsonl`（每行一条）/`.json`（数组或 `{"samples":[...]}`）/`.csv`（表头含 `feature,label`）；`Run(samples, detect)` 汇总 recall/precision/FPR/accuracy/F1 与分族 det%/typed%/missed/mismatched。`benign/normal/clean` 为良性标签，`attack` 泛攻击。
- 数据集不内置（无 go:embed）：`btab bench --dataset <file>` 必填；仓库自带基线 `corpus/bench.jsonl`（sqli/xss/webshell/bash/log4j2/benign，73 条）仅作外置文件维护。
- 外部数据集：`bash backend/tools/fetch_corpus.sh ./corpus.jsonl` 浅克隆 PayloadsAllTheThings + SecLists 并清洗为 JSONL（去注释/空行/超长行）。
- **修改检测规则（engine/local/*/rules.go、engine/nuclei 特征判定）后必跑 `btab bench --dataset corpus/bench.jsonl`** 对比 recall/precision/FPR 是否退化；新增攻击样本时优先按对应 label 补进 `corpus/bench.jsonl`。

## 工作流约定

- **每次代码优化/修改完成后，默认执行 `bash backend/pack.sh dev` 打包 Windows dev 版本**，供使用者在 `release/btab_dev/` 直接运行检查。
- 仅当改动涉及前端代码时脚本才会自动重建前端（按 `frontend/src` 与 `dist/index.html` 时间戳判断）。
