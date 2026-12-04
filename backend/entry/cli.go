package entry

// CLI 共用基础设施：子系统初始化、输出格式、进度轮询。
// 与 server 路径并行：CLI 命令只初始化核心子系统（配置/日志/数据库/引擎），
// 不启动 HTTP/gRPC 监听。

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/engine/vuln"
	"github.com/Martin2877/blue-team-box/pkg/conf"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/Martin2877/blue-team-box/pkg/logging"
	"github.com/Martin2877/blue-team-box/pkg/util"
	"github.com/Martin2877/blue-team-box/tui"
	"github.com/mattn/go-isatty"
	"github.com/urfave/cli/v2"
)

// initCLI 初始化 CLI/TUI 子系统。
// CLI 场景下日志只写文件（不写 stdout），gorm 诊断静音，保证 stdout 输出纯净。
func initCLI() {
	logging.ConsoleEnabled = false
	db.LogWriter = io.Discard
	conf.Setup()
	logging.Setup()
	db.Setup()
	// 后台预热漏洞检测引擎缓存，避免首次检测长时间阻塞
	vuln.Warmup()
	util.Setup()
}

// stdoutTTY 输出是否为终端（决定彩色/动态进度显示）
func stdoutTTY() bool {
	fd := os.Stdout.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// writeJSON 以格式化 JSON 输出到 stdout
func writeJSON(v interface{}) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

// csvList 解析逗号分隔列表
func csvList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// readStdin 读取标准输入全部内容
func readStdin() (string, error) {
	b, err := io.ReadAll(os.Stdin)
	return string(b), err
}

// stdinPiped 标准输入是否来自管道/重定向（非交互终端）
func stdinPiped() bool {
	fd := os.Stdin.Fd()
	return !isatty.IsTerminal(fd) && !isatty.IsCygwinTerminal(fd)
}

// fail 输出错误到 stderr 并以非零码退出
func fail(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(cli.ExitCoder); ok {
		return err
	}
	return cli.Exit(i18n.T("错误: ")+err.Error(), 1)
}

// checkArgs 校验位置参数个数。urfave/cli 在首个位置参数后停止解析 flag，
// 多余的参数往往是被误吞的 flag（如 `btab decode "..." --json`），必须显式报错。
func checkArgs(c *cli.Context, max int) error {
	if c.Args().Len() <= max {
		return nil
	}
	extra := c.Args().Slice()[max]
	return cli.Exit(i18n.Tf("多余的位置参数 %q：请把所有 flag（如 --json/-f/-c）放在位置参数之前", extra), 1)
}

// printLines 逐行输出渲染结果
func printLines(lines []string) {
	for _, l := range lines {
		fmt.Println(l)
	}
}

// watchTask 轮询任务进度直至结束：TTY 下显示动态步骤行，非 TTY 逐条打印完成步骤。
// 返回最终任务记录。
func watchTask(id int, prog *analyze.Progress, styled bool) db.AnalyzeTask {
	spinChars := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	printed := 0
	spin := 0
	for {
		cur, _, total, steps := prog.Snapshot()
		for printed < len(steps) {
			if styled {
				fmt.Print("\r\033[K") // 清掉 spinner 行再打印步骤
			}
			printLines(tui.RenderStepLine(steps[printed], styled))
			printed++
		}
		t := db.GetAnalyzeTask(id)
		if t.State != db.PAStateRunning {
			if styled {
				fmt.Print("\r\033[K")
			}
			return t
		}
		if styled {
			fmt.Printf("\r%s %s  步骤 %d/%d   ", spinChars[spin%len(spinChars)], cur, printed, total)
			spin++
		}
		time.Sleep(150 * time.Millisecond)
	}
}
