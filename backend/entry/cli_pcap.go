package entry

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/engine/nuclei"
	"github.com/Martin2877/blue-team-box/engine/pcapjs"
	"github.com/Martin2877/blue-team-box/pkg/file"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/gin-gonic/gin"
	"github.com/urfave/cli/v2"
)

// btab pcap — 流量包专项检测（复用 /api/analyze 的分析引擎）
func pcapCmd() *cli.Command {
	return &cli.Command{
		Name:  "pcap",
		Usage: i18n.T("流量包分析：HTTP 会话梳理 / 行为检测脚本 / nuclei 规则 / 跨会话关联"),
		Subcommands: []*cli.Command{
			{
				Name:      "flows",
				Usage:     i18n.T("提取 HTTP 会话并做载荷检测（sqli/xss/bash 注入特征）"),
				ArgsUsage: "<file.pcap>",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "filter", Value: "http", Usage: i18n.T("tshark 显示过滤器")},
					&cli.StringFlag{Name: "fields", Usage: i18n.T("额外提取的 tshark 字段，逗号分隔")},
					&cli.BoolFlag{Name: "no-detect", Usage: i18n.T("不做载荷检测，仅梳理会话")},
					&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出")},
				},
				Action: runPcapFlows,
			},
			{
				Name:      "detect",
				Usage:     i18n.T("运行内置行为检测脚本（goja JS 策略，无需 python/suricata）"),
				ArgsUsage: "<file.pcap>",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "strategies", Aliases: []string{"s"}, Usage: i18n.T("指定策略 ID/名称，逗号分隔（空=全部）")},
					&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出")},
				},
				Action: runPcapDetect,
			},
			{
				Name:      "nuclei",
				Usage:     i18n.T("用启用的 nuclei 模板检测流量中的攻击/漏洞"),
				ArgsUsage: "<file.pcap>",
				Flags:     nucleiFlags(),
				Action:    runPcapNuclei,
			},
			{
				Name:      "session",
				Usage:     i18n.T("跨会话关联分析（webshell 密钥还原/流量解密）+ nuclei 检测"),
				ArgsUsage: "<file.pcap>",
				Flags:     nucleiFlags(),
				Action:    runPcapSession,
			},
			{
				Name:   "strategies",
				Usage:  i18n.T("列出全部行为检测策略"),
				Action: runStrategies,
			},
		},
	}
}

func nucleiFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "templates-dir", Usage: i18n.T("额外模板目录（同时加载库中启用模板）")},
		&cli.StringFlag{Name: "tags", Usage: i18n.T("按标签过滤模板，逗号分隔")},
		&cli.StringFlag{Name: "min-severity", Usage: i18n.T("最低严重级别：info/low/medium/high/critical")},
		&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出")},
	}
}

func pcapFileArg(c *cli.Context) (string, error) {
	if err := checkArgs(c, 1); err != nil {
		return "", err
	}
	p := c.Args().First()
	if p == "" {
		return "", errors.New(i18n.T("缺少 pcap 文件路径参数"))
	}
	if !file.Exists(p) {
		return "", i18n.Ef("文件不存在: %s", p)
	}
	return p, nil
}

func runPcapFlows(c *cli.Context) error {
	initCLI()
	f, err := pcapFileArg(c)
	if err != nil {
		return fail(err)
	}
	detect := !c.Bool("no-detect")
	flows, err := analyze.PcapFlows(f, c.String("filter"), csvList(c.String("fields")), detect, nil)
	if err != nil {
		return fail(err)
	}
	summary := gin.H{"total_flows": len(flows)}
	hits := 0
	kinds := map[string]bool{}
	for _, fl := range flows {
		if len(fl.Detections) > 0 {
			hits++
			for _, d := range fl.Detections {
				kinds[d.Type] = true
			}
		}
	}
	summary["detected_flows"] = hits
	var ks []string
	for k := range kinds {
		ks = append(ks, k)
	}
	summary["attack_types"] = ks

	if c.Bool("json") {
		return writeJSON(gin.H{"summary": summary, "flows": flows})
	}
	fmt.Printf(i18n.T("HTTP 会话: %d 条，载荷检出: %d 条\n\n"), len(flows), hits)
	for _, fl := range flows {
		fmt.Printf("  #%-6d %s:%s → %s:%s  %s %s\n", fl.Frame, fl.SrcIP, fl.SrcPort, fl.DstIP, fl.DstPort, fl.Method, fl.URI)
		for _, d := range fl.Detections {
			fmt.Printf("      %s %s\n", hitMark(), d.Detail)
		}
	}
	return nil
}

func runPcapDetect(c *cli.Context) error {
	initCLI()
	f, err := pcapFileArg(c)
	if err != nil {
		return fail(err)
	}
	results, err := pcapjs.Default().Run(&pcapjs.TsharkSource{File: f}, csvList(c.String("strategies")))
	if err != nil {
		return fail(err)
	}
	events := []pcapjs.Event{}
	hit := 0
	for _, r := range results {
		if r.Hit {
			hit++
		}
		events = append(events, r.Events...)
	}
	if c.Bool("json") {
		return writeJSON(gin.H{
			"summary": gin.H{"strategies": len(results), "hit": hit, "events": len(events)},
			"events":  events,
			"results": results,
		})
	}
	fmt.Printf(i18n.T("执行 %d 个策略，命中 %d 个，检出事件 %d 条\n\n"), len(results), hit, len(events))
	for _, r := range results {
		status := "  -"
		if r.Error != "" {
			status = "  !"
		} else if r.Hit {
			status = "  ✦"
		}
		fmt.Printf("%s %-28s %s\n", status, r.Strategy, r.Error)
		for _, ev := range r.Events {
			fmt.Printf("      [%s] %s\n      %s\n", ev.Severity, ev.Name, ev.Desc)
		}
	}
	return nil
}

// loadPcapExchanges 加载 pcap → HTTP 交互 + nuclei 引擎
func loadPcapExchanges(c *cli.Context) ([]*nuclei.Exchange, *nuclei.Engine, []error, error) {
	f, err := pcapFileArg(c)
	if err != nil {
		return nil, nil, nil, err
	}
	exs, err := nuclei.LoadExchanges(f)
	if err != nil {
		return nil, nil, nil, err
	}
	eng, loadErrs := analyze.LoadNucleiEngine(&analyze.NucleiDetectRequest{
		TemplatesDir: c.String("templates-dir"),
		MinSeverity:  c.String("min-severity"),
		Tags:         csvList(c.String("tags")),
	})
	return exs, eng, loadErrs, nil
}

func runPcapNuclei(c *cli.Context) error {
	initCLI()
	exs, eng, loadErrs, err := loadPcapExchanges(c)
	if err != nil {
		return fail(err)
	}
	if len(eng.Templates) == 0 {
		return fail(errors.New(i18n.T("没有可用的 nuclei 模板（请在引擎中启用模板或用 --templates-dir 提供）")))
	}
	findings := eng.Detect(exs)
	sev := map[string]int{}
	for _, f := range findings {
		sev[f.Severity]++
	}
	if c.Bool("json") {
		if err := writeJSON(gin.H{
			"summary": gin.H{
				"templates": len(eng.Templates), "exchanges": len(exs),
				"findings": len(findings), "severity": sev, "template_errors": len(loadErrs),
			},
			"findings": findings,
			"errors":   analyze.ErrStringSlice(loadErrs),
		}); err != nil {
			return fail(err)
		}
	} else {
		fmt.Printf(i18n.T("模板 %d 个，HTTP 交互 %d 条，检出 %d 条\n\n"), len(eng.Templates), len(exs), len(findings))
		for _, f := range findings {
			fmt.Printf("  [%s] %s\n      %s %s  帧 %d  模板 %s\n", strings.ToUpper(f.Severity), f.Name, f.Method, f.URI, f.ReqFrame, f.TemplateID)
		}
	}
	if len(findings) > 0 {
		return cli.Exit("", 3)
	}
	return nil
}

func runPcapSession(c *cli.Context) error {
	initCLI()
	exs, eng, loadErrs, err := loadPcapExchanges(c)
	if err != nil {
		return fail(err)
	}
	res := analyze.SessionReport(exs, eng, loadErrs)
	sum := res["summary"].(gin.H)
	if c.Bool("json") {
		if err := writeJSON(res); err != nil {
			return fail(err)
		}
	} else {
		fmt.Printf(i18n.T("HTTP 交互 %v 条，模板 %v 个；nuclei 检出 %v，会话检出 %v，标注帧 %v\n\n"),
			sum["exchanges"], sum["templates"], sum["nuclei_findings"], sum["session_findings"], sum["annotated_frames"])
		if anns, ok := res["annotations"].([]analyze.Annotation); ok {
			for _, a := range anns {
				fmt.Printf("  #%-6d [%-8s] %s  %s\n      %s\n", a.Frame, a.Severity, a.Title, a.Kind, a.Detail)
			}
		}
	}
	if n, _ := sum["nuclei_findings"].(int); n > 0 {
		return cli.Exit("", 3)
	}
	if n, _ := sum["session_findings"].(int); n > 0 {
		return cli.Exit("", 3)
	}
	return nil
}

func runStrategies(c *cli.Context) error {
	if err := checkArgs(c, 0); err != nil {
		return err
	}
	initCLI()
	for _, s := range pcapjs.Default().List() {
		state := i18n.T("启用")
		if s.Disabled {
			state = i18n.T("停用")
		}
		fmt.Printf("  %-28s %-6s %s  [%s] %s\n", s.ID, s.Input, i18n.T(s.Name), state, i18n.T(s.Desc))
	}
	return nil
}

func hitMark() string { return "[hit]" }
