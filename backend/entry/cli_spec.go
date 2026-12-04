package entry

import (
	"github.com/Martin2877/blue-team-box/pkg/conf"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/urfave/cli/v2"
)

// btab spec — 输出面向智能体的机器可读能力清单（命令/参数/输出契约/退出码）。
// 智能体可凭一份 JSON 自发现全部能力，无需人工阅读文档。
func specCmd() *cli.Command {
	return &cli.Command{
		Name:    "spec",
		Usage:   i18n.T("输出智能体能力清单（JSON：命令、参数、输出契约、退出码）"),
		Aliases: []string{"agent"},
		Action: func(c *cli.Context) error {
			if err := checkArgs(c, 0); err != nil {
				return err
			}
			return writeJSON(agentSpec())
		},
	}
}

func agentSpec() map[string]interface{} {
	return map[string]interface{}{
		"name":        conf.ServiceName,
		"version":     conf.Version,
		"description": i18n.T("蓝队分析工具箱：载荷检测、pcap 流量分析、Web 日志研判、nuclei 规则检测、载荷解码"),
		"runtime": map[string]interface{}{
			"cwd":        i18n.T("必须在安装目录运行（config.yaml + btab.sqlite 所在目录）"),
			"tshark":     i18n.T("pcap 能力需要 tshark：config.yaml pcapAnalyseConfig.tsharkpath > TSHARK 环境变量 > PATH"),
			"tty":        i18n.T("tui 子命令仅用于交互终端；智能体一律使用非交互子命令"),
			"stdio":      i18n.T("stdout 只承载结果（文本或 --json）；诊断/banner/进度全部走 stderr"),
			"flag_order": i18n.T("flag 必须写在位置参数之前（首个位置参数后不再解析 flag）"),
		},
		"i18n": map[string]interface{}{
			"default":    "en",
			"flag":       "--lang en|zh",
			"env":        "BTAB_LANG",
			"config_key": "language",
			"note":       i18n.T("JSON 字段名与 type 枚举码与语言无关；verdict/title 等文本字段随语言"),
		},
		"exit_codes": map[string]int{
			"success_or_no_risk":   0,
			"arg_or_runtime_error": 1,
			"analysis_failed":      2,
			"risk_detected":        3,
		},
		"commands": []map[string]interface{}{
			{
				"name":  "detect",
				"usage": i18n.T("载荷检测：自动分类（webshell/bash/log4j2/sqli/xss/nuclei 特征）或 -e 指定引擎"),
				"input": "-c 内容 | -f 文件 | --stdin | [位置参数]；--hex hex输入；--url-decode 先解码",
				"json":  "{found, type, title, items:[{type,title,found,score,result}]}；type∈sqli|xss|webshell|bash|log4j2|nuclei",
				"exit":  "命中=3，未命中=0，错误=1",
			},
			{
				"name":  "analyze",
				"usage": i18n.T("一键分析：自动识别 pcap/日志/载荷 → 任务管线 → 报告"),
				"input": "-f 文件 | -c 内容 | --stdin | [位置参数]；-m 方法列表；-o 报告文件",
				"json":  "{risk, verdict, types[], steps[], items[], http[], flows[], events[], log}",
				"exit":  "成功=0（风险看 .risk），任务失败=2，错误=1",
			},
			{
				"name":  "pcap",
				"usage": i18n.T("流量包专项：flows(会话梳理+载荷检测) detect(行为策略) nuclei session(跨会话) strategies(策略列表)"),
				"json":  "flows:{exchanges[],items[]} nuclei/session:{findings,annotations[]} 等",
				"exit":  "nuclei/session 命中=3",
			},
			{
				"name":  "decode",
				"usage": i18n.T("载荷解码：auto|base64|base64url|url|hex|java"),
				"json":  "{results:[{encoding,success,output,error}]}",
			},
			{
				"name":  "task",
				"usage": i18n.T("任务管理：list(-s 搜索) / show <id>(完整报告) / del <id>；与 Web UI 共用数据库"),
			},
			{
				"name":  "engine",
				"usage": i18n.T("引擎直查：-l 列表；-q DSL 查询；-e pcap -f 文件"),
			},
			{
				"name":  "workflow",
				"usage": i18n.T("工作流：-l 模板列表；-t 模板 -c/-f 输入"),
			},
			{
				"name":  "bench",
				"usage": i18n.T("检测能力基准评测：--dataset 外置数据集（.jsonl/.json/.csv，feature+label 字段）"),
				"json":  "{total,attack,benign,tp,fp,fn,tn,recall,precision,fpr,accuracy,f1,families:[{label,total,detected,correct,recall,type_acc,missed[],mismatched[]}]}",
			},
			{
				"name":  "server",
				"usage": i18n.T("启动 Web 服务（默认 :8001）"),
			},
			{
				"name":  "tui",
				"usage": i18n.T("终端交互界面（仅人工，非 TTY 拒绝运行）"),
			},
		},
		"examples": []string{
			"btab detect --json -c \"1' OR '1'='1\"",
			"btab analyze -f sample.pcap --json -o report.json",
			"btab pcap nuclei x.pcap --json",
			"btab decode -e base64 \"aGVsbG8=\"",
			"btab task show 1 --json",
			"btab bench --dataset corpus.jsonl --json",
		},
	}
}
