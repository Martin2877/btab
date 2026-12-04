---
name: btab
description: 使用 BTAB 蓝队分析工具箱（CLI）检测载荷、分析流量包与日志、管理分析任务——支持 --json 机器可读输出与退出码语义
argument-hint: "[分析目标：文件/pcap/载荷/任务]"
allowed-tools:
  - exec
  - read
triggers:
  - user
  - model
---

# BTAB 智能体调用指南

BTAB（Blue Team Analysis Box）是蓝队分析工具箱：载荷检测、pcap 流量分析、Web 日志研判、nuclei 规则检测、载荷解码。除 Web UI 外，全部能力均可用 `btab` CLI 非交互调用。

## 运行前提

- 二进制位置：`release/btab_dev/btab.exe`（dev 构建）。若不存在或需要最新构建，执行 `bash backend/pack.sh dev --skip-frontend`。
- **必须在安装目录下运行**（`config.yaml` + `btab.sqlite` 所在目录），即 `release/btab_dev/`；否则配置与内置 nuclei 模板库加载不到。
- 所有输出约定：**stdout 只承载结果**（人类可读文本或 `--json` 的机器输出）；banner、配置、任务进度、日志提示全部走 stderr。管道化时建议 `2>/dev/null` 或直接忽略 stderr。
- pcap 能力依赖 tshark：优先读 `config.yaml` 的 `pcapAnalyseConfig.tsharkpath`，回退 `TSHARK` 环境变量、PATH 与常见安装目录。
- `btab tui` 仅用于人工交互终端；智能体/CI 一律走非交互子命令。非 TTY 下调用 `tui` 会直接报错退出。

## 语言（i18n）

- 默认**英文**；切换中文：`btab --lang zh <cmd>`，或环境变量 `BTAB_LANG=zh`，或 `config.yaml` 顶层 `language: zh`；未显式设置时回退 `LC_ALL`/`LANG` 系统语言。
- 优先级：`--lang` > `BTAB_LANG` > `config.yaml language` > 系统 locale > `en`。`--lang` 是全局 flag，必须放在子命令之前（`btab --lang zh detect ...`）。
- 语言影响帮助文本、报告渲染、错误提示及报告中的自然语言字段（`verdict`、步骤 `name`/`detail` 等）。**解析 JSON 时只依赖稳定的机器字段**：`found`、`risk`、`type` 枚举码（`sqli`/`xss`/`webshell`/`bash`/`log4j2`/`nuclei`）、`state`、`events[].severity`、`items[].score`；不要按文本内容匹配 `verdict`/`title`/`message`。

## 关键规则

- **flag 必须放在位置参数之前**。urfave/cli v2 在首个位置参数后停止解析 flag；写错位置会被拒绝并提示（如 `btab decode --json "SGVsbG8="`，不要写成 `btab decode "SGVsbG8=" --json`）。
- 位置参数 `<file>` 与 `-f/--file`、`-c/--content`、`--stdin` 等价；stdin 为管道时自动读取，无需显式 `--stdin`。
- 退出码：`0` 成功/未检出风险；`1` 参数或运行错误；`2` 分析任务执行失败；`3` **检出风险**（仅 detect、pcap nuclei/session 等检测类命令使用）。
- `--json` 产生格式化 JSON 到 stdout；`analyze` 另有 `-o <file>` 写完整报告文件。
- `analyze` 检出风险时退出码仍为 0（分析成功≠无风险），判定风险读 JSON 的 `.risk` 字段。

## 命令参考

### 载荷检测 `btab detect`

```bash
btab detect -c "1' OR '1'='1"              # 自动分类：webshell/bash/log4j2/sqli/xss/nuclei 特征
btab detect -f payload.bin --json          # 从文件
cat payload | btab detect --stdin --json   # 管道
btab detect -c "..." -e sqli,xss           # 指定单引擎（sqli/xss/bash/webshell）
btab detect --hex -c "7b2261..."           # hex 字节输入（如 tcp.payload 导出）
btab detect --url-decode -c "%27%20OR..."  # 先 URL 解码再检测
```

JSON 输出：自动分类返回 `{found, type, title, items[]}`；指定引擎返回 `{risk, <engine>:{found,message,...}, summary}`。命中时退出码 3。

### 一键分析 `btab analyze`（创建持久任务，与 Web 共用数据库）

```bash
btab analyze -f sample.pcap                # 自动识别 pcap：flow/strategy/nuclei/session
btab analyze -f access.log                 # 自动识别日志：urlrules + 日志行为分析
btab analyze -c "GET /a?id=1' HTTP/1.1"    # 文本载荷/HTTP 报文
btab analyze -f x.pcap -m flow,strategy    # 指定检测方式
btab analyze -f x.pcap --json -o report.json
btab analyze --list-methods                # 列出全部检测方式
```

报告 JSON 关键字段：`risk`（bool）、`verdict`、`types`、`steps[]`（每步状态/耗时/错误）、`items[]`、`http[]`、`flows[]`、`events[]`、`log`。

### 流量包专项 `btab pcap`

```bash
btab pcap flows x.pcap [--filter http] [--no-detect] [--json]  # HTTP 会话梳理 + 载荷检测
btab pcap detect x.pcap [-s id1,id2] [--json]                  # 内置行为检测策略（JS）
btab pcap nuclei x.pcap [--tags cve] [--min-severity high] [--templates-dir d] [--json]
btab pcap session x.pcap [--json]      # 跨会话关联（webshell 密钥还原/加密流量解密）
btab pcap strategies                   # 列出全部策略
```

### 解码 `btab decode`

```bash
btab decode -e base64 "aGVsbG8="       # auto|base64|base64url|url|hex|java
btab decode -f shell.bin -e auto --json
```

### 能力清单 `btab spec`（智能体自发现）

```bash
btab spec                              # JSON 清单：全部命令/输入方式/输出契约/退出码/运行前提
```

首次接入时先跑 `btab spec`，一张 JSON 即得到完整调用契约，无需阅读本文档。

### 基准评测 `btab bench`

```bash
btab bench --dataset corpus/bench.jsonl        # 外置数据集（仓库自带基线：sqli/xss/webshell/bash/log4j2/benign）
btab bench --dataset corpus/bench.jsonl -v     # 列出漏报/误分类明细
btab bench --dataset ds.jsonl --json -o metrics.json   # 指标写文件，供趋势对比
```

数据集为结构化记录文件，每条样本含类型字段：`feature`（待检测内容）+ `label`（期望类别），可选 `id`/`type`。支持 `.jsonl`（每行一条 JSON）、`.json`（数组或 `{"samples":[...]}`）、`.csv`（表头含 `feature,label`）。label 取值：`sqli|xss|webshell|bash|log4j2|nuclei|attack(泛攻击)|benign|normal|clean`。

JSON 字段：`recall`（检出率）、`precision`、`fpr`（误报率）、`accuracy`、`f1`、`families[]`（分族 det%/typed%/missed/mismatched）。下载社区数据集：`bash backend/tools/fetch_corpus.sh ./corpus.jsonl`（PayloadsAllTheThings + SecLists 清洗为 JSONL）。

### 任务 `btab task`

```bash
btab task list [-s 关键词] [--json]    # 任务列表（与 Web UI 同一库）
btab task show <id> [--json]           # 完整报告（--json 输出报告原文 JSON）
btab task del <id>
```

### 引擎/工作流 `btab engine` / `btab workflow(wf)`

```bash
btab engine -l                         # 检测类引擎列表
btab engine -e pcap -f x.pcap          # pcap 四元组解析
btab engine -q "| jq |: filter .x |: content {...}"   # DSL 查询（同 POST /api/analyze/engine）
btab wf -l                             # workflow 模板列表
btab wf -t sqli -c "' and 1+1"         # 工作流模板执行
```

## 典型智能体工作流

1. **判定一段流量/载荷是否恶意**：`btab detect -c "<payload>" --json` → 读 `found`/`type`/`items`；退出码 3 即命中。
2. **分析可疑 pcap**：`btab analyze -f x.pcap --json -o rep.json` → 读 `rep.json` 的 `risk`、`verdict`、`events[]`、`flows[]`；需要更细粒度时追加 `btab pcap nuclei/session x.pcap --json`。
3. **研判访问日志**：`btab analyze -f access.log --json -o rep.json` → `events[]` 给出攻击类型/来源 IP/严重级别，`log` 给出时段/方法/状态码/top IP/路径概览。
4. **可疑字符串解码**：`btab decode -e auto -c "<suspect>" --json` → 遍历 `results[]` 中 `success=true` 的 `output`，再对 `output` 做 `detect`。
5. **回溯任务**：`btab task list --json` 找任务 ID → `btab task show <id> --json` 取完整报告。
6. **回归评测**：修改检测规则后用 `btab bench --dataset corpus/bench.jsonl --json` 对比 recall/precision/fpr 是否退化；扩展样本追加进 `--dataset` 指向的 JSONL 即可增量评估。
