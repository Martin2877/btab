package entry

import (
	"errors"
	"fmt"
	"os"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/Martin2877/blue-team-box/tui"
	"github.com/urfave/cli/v2"
)

// btab task — 分析任务的查看与管理（任务记录与 Web UI 共享同一数据库）
func taskCmd() *cli.Command {
	return &cli.Command{
		Name:  "task",
		Usage: i18n.T("分析任务管理：list / show / del"),
		Subcommands: []*cli.Command{
			{
				Name:  "list",
				Usage: i18n.T("列出分析任务"),
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "search", Aliases: []string{"s"}, Usage: i18n.T("按名称/内容搜索")},
					&cli.IntFlag{Name: "page", Aliases: []string{"p"}, Value: 1},
					&cli.IntFlag{Name: "size", Value: 20},
					&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出")},
				},
				Action: runTaskList,
			},
			{
				Name:      "show",
				Usage:     i18n.T("查看任务报告"),
				ArgsUsage: "<id>",
				Flags: []cli.Flag{
					&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出报告原文")},
				},
				Action: runTaskShow,
			},
			{
				Name:      "del",
				Usage:     i18n.T("删除任务"),
				ArgsUsage: "<id>",
				Action:    runTaskDel,
			},
		},
	}
}

func runTaskList(c *cli.Context) error {
	if err := checkArgs(c, 0); err != nil {
		return err
	}
	initCLI()
	field := &db.AnalyzeTaskSearchField{Search: c.String("search")}
	page, size := c.Int("page"), c.Int("size")
	if page < 1 {
		page = 1
	}
	list := db.GetAnalyzeTasks(page, size, field)
	total := db.GetAnalyzeTaskTotal(field)
	if c.Bool("json") {
		return writeJSON(map[string]interface{}{"total": total, "list": list})
	}
	fmt.Printf(i18n.T("任务 %d 条（第 %d 页）\n\n"), total, page)
	fmt.Printf("  %-5s %-34s %-6s %-8s %-6s %-30s %s\n", "ID", i18n.T("名称"), i18n.T("类型"), i18n.T("状态"), i18n.T("风险"), i18n.T("结论"), i18n.T("时间"))
	for _, t := range list {
		state := map[int]string{db.PAStateRunning: i18n.T("运行中"), db.PAStateFinish: i18n.T("完成"), db.PAStateFailed: i18n.T("失败")}[t.State]
		if state == "" {
			state = i18n.T("状态") + fmt.Sprint(t.State)
		}
		risk := "-"
		if t.State == db.PAStateFinish {
			if t.Risk {
				risk = i18n.T("检出")
			} else {
				risk = i18n.T("安全")
			}
		}
		name := t.Name
		if len([]rune(name)) > 32 {
			name = string([]rune(name)[:31]) + "…"
		}
		verdict := t.Verdict
		if len([]rune(verdict)) > 28 {
			verdict = string([]rune(verdict)[:27]) + "…"
		}
		fmt.Printf("  %-5d %-34s %-6s %-8s %-6s %-30s %s\n",
			t.Id, name, t.InputType, state, risk, verdict, t.CreatedAt.Format("01-02 15:04"))
	}
	return nil
}

func runTaskShow(c *cli.Context) error {
	if err := checkArgs(c, 1); err != nil {
		return err
	}
	initCLI()
	id := c.Args().First()
	if id == "" {
		return fail(errors.New(i18n.T("缺少任务 ID: btab task show <id>")))
	}
	var taskID int
	if _, err := fmt.Sscanf(id, "%d", &taskID); err != nil {
		return fail(errors.New(i18n.T("任务 ID 应为数字")))
	}
	t, rep, err := analyze.TaskResult(taskID)
	if err != nil {
		return fail(err)
	}
	if c.Bool("json") {
		fmt.Println(t.Report)
		return nil
	}
	printLines(tui.RenderReport(t, rep, stdoutTTY()))
	return nil
}

func runTaskDel(c *cli.Context) error {
	if err := checkArgs(c, 1); err != nil {
		return err
	}
	initCLI()
	var taskID int
	if _, err := fmt.Sscanf(c.Args().First(), "%d", &taskID); err != nil || taskID <= 0 {
		return fail(errors.New(i18n.T("任务 ID 应为数字: btab task del <id>")))
	}
	if !db.ExistAnalyzeTaskById(taskID) {
		return fail(i18n.Ef("任务 %d 不存在", taskID))
	}
	db.DeleteAnalyzeTask(taskID)
	fmt.Fprintf(os.Stderr, i18n.Tf("已删除任务 #%d\n", taskID))
	return nil
}
