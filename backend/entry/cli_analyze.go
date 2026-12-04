package entry

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/Martin2877/blue-team-box/tui"
	"github.com/urfave/cli/v2"
)

// btab analyze — 一键分析：文件（pcap/日志/载荷）或文本 → 任务管线 → 报告
func analyzeCmd() *cli.Command {
	return &cli.Command{
		Name:      "analyze",
		Usage:     i18n.T("一键分析：自动识别输入类型（pcap 流量包 / web 日志 / 载荷文本）并执行全套检测"),
		ArgsUsage: i18n.T("[文件路径]"),
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: i18n.T("分析文件（pcap/log/txt，自动识别）")},
			&cli.StringFlag{Name: "content", Aliases: []string{"c"}, Usage: i18n.T("分析文本内容（载荷/HTTP 报文/日志）")},
			&cli.BoolFlag{Name: "stdin", Usage: i18n.T("从标准输入读取内容")},
			&cli.StringFlag{Name: "methods", Aliases: []string{"m"}, Usage: i18n.T("检测方式，逗号分隔：classify,http,flow,strategy,nuclei,session,urlrules（空=自动全部）")},
			&cli.BoolFlag{Name: "list-methods", Aliases: []string{"l"}, Usage: i18n.T("列出可用检测方式")},
			&cli.StringFlag{Name: "name", Aliases: []string{"n"}, Usage: i18n.T("任务名称")},
			&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出报告")},
			&cli.StringFlag{Name: "out", Aliases: []string{"o"}, Usage: i18n.T("将 JSON 报告写入文件")},
		},
		Action: runAnalyze,
	}
}

func runAnalyze(c *cli.Context) error {
	if err := checkArgs(c, 1); err != nil {
		return err
	}
	initCLI()

	if c.Bool("list-methods") {
		for _, o := range analyze.MethodOptions() {
			fmt.Printf("  %-10s %-24s %s\n", o["key"], o["label"], i18n.Tf("适用输入: %s", o["input"]))
		}
		return nil
	}

	in, err := buildAnalyzeInput(c)
	if err != nil {
		return fail(err)
	}
	in.Name = c.String("name")
	in.Methods = csvList(c.String("methods"))

	id, prog, err := analyze.Submit(in)
	if err != nil {
		return fail(err)
	}
	styled := stdoutTTY() && !c.Bool("json")
	fmt.Fprintf(os.Stderr, i18n.Tf("任务 #%d 已创建，分析中…\n", id))
	t := watchTask(id, prog, styled)

	_, rep, rerr := analyze.TaskResult(id)
	if rerr != nil {
		return fail(rerr)
	}

	if out := c.String("out"); out != "" {
		if err := os.WriteFile(out, []byte(t.Report), 0644); err != nil {
			return fail(err)
		}
		fmt.Fprintf(os.Stderr, i18n.Tf("报告已写入 %s\n", out))
	}
	if c.Bool("json") {
		fmt.Println(t.Report)
	} else {
		printLines(tui.RenderReport(&t, rep, styled))
	}
	if t.State == db.PAStateFailed {
		return cli.Exit("", 2)
	}
	return nil
}

// buildAnalyzeInput 从命令行参数构造归一化输入
func buildAnalyzeInput(c *cli.Context) (*analyze.SubmitInput, error) {
	filePath := c.String("file")
	content := c.String("content")
	if p := c.Args().First(); p != "" && filePath == "" && content == "" {
		// 位置参数视为文件路径；不存在则按内容处理
		if _, err := os.Stat(p); err == nil {
			filePath = p
		} else {
			content = p
		}
	}
	switch {
	case filePath != "":
		return analyze.FileInput(filePath)
	case content != "":
		return analyze.ContentInput(content), nil
	case c.Bool("stdin") || stdinPiped():
		data, err := readStdin()
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(data) == "" {
			return nil, errors.New(i18n.T("标准输入为空"))
		}
		return analyze.ContentInput(data), nil
	}
	return nil, errors.New(i18n.T("缺少输入：使用 -f 文件 / -c 内容 / --stdin，或 btab analyze --list-methods 查看检测方式"))
}
