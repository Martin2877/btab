package entry

import (
	"errors"
	"os"

	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/Martin2877/blue-team-box/tui"
	"github.com/mattn/go-isatty"
	"github.com/urfave/cli/v2"
)

// btab tui — 纯终端交互界面：任务列表 / 新建分析 / 实时进度 / 报告 / 系统状态
func tuiCmd() *cli.Command {
	return &cli.Command{
		Name:   "tui",
		Usage:  i18n.T("启动终端交互界面（任务管理、新建分析、进度与报告可视化）"),
		Action: runTUI,
	}
}

func runTUI(c *cli.Context) error {
	fd := os.Stdout.Fd()
	if !isatty.IsTerminal(fd) && !isatty.IsCygwinTerminal(fd) {
		return cli.Exit(i18n.T("btab tui 需要交互式终端"), 1)
	}
	initCLI()
	if err := tui.Run(); err != nil {
		return fail(errors.New(i18n.T("TUI 运行失败: ") + err.Error()))
	}
	return nil
}
