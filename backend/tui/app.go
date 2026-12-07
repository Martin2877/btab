// Package tui 提供纯终端下的交互式可视化界面（bubbletea + lipgloss）：
// 任务列表/报告查看、新建分析（文件/粘贴文本）、实时进度、系统状态。
package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/engine/pcapjs"
	"github.com/Martin2877/blue-team-box/engine/vuln"
	"github.com/Martin2877/blue-team-box/pkg/conf"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	pkgpcap "github.com/Martin2877/blue-team-box/pkg/pcap"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
	reflowansi "github.com/muesli/reflow/ansi"
)

type screenID int

const (
	scrTasks   screenID = iota // 任务列表（默认屏）
	scrNew                     // 新建分析表单
	scrRunning                 // 分析运行进度
	scrDetail                  // 任务报告详情
	scrAbout                   // 系统状态
)

type tickMsg time.Time
type tasksMsg []db.AnalyzeTask

type app struct {
	screen  screenID
	tasks   tasksModel
	form    formModel
	running runModel
	detail  detailModel
	about   aboutModel
	w, h    int
}

// Run 启动 TUI 主程序（进入 altscreen）
func Run() error {
	m := newApp()
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithMouseCellMotion())
	_, err := p.Run()
	return err
}

func newApp() app {
	return app{
		screen: scrTasks,
		tasks:  newTasksModel(),
		about:  newAboutModel(),
	}
}

func (a app) Init() tea.Cmd {
	return tea.Batch(loadTasks(), tickEvery(time.Second))
}

func (a app) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		a.w, a.h = m.Width, m.Height
		a.tasks, _ = a.tasks.updateSize(m.Width, a.bodyHeight())
		a.detail, _ = a.detail.updateSize(m.Width, a.bodyHeight())
		a.running, _ = a.running.updateSize(m.Width, a.bodyHeight())
		a.form, _ = a.form.updateSize(m.Width, a.bodyHeight())
		return a, nil
	case navTasksMsg:
		return a.goTasks()
	case navNewMsg:
		a = a.goNew()
		return a, nil
	case navAboutMsg:
		return a.goAbout(), nil
	case navDetailMsg:
		a = a.goDetail(m.taskID)
		return a, nil
	case navRunningMsg:
		return a.goRunning(m.taskID, m.prog)
	case tickMsg:
		return a.withChild(msg, tickEvery(time.Second))
	case tea.KeyMsg:
		if m.String() == "ctrl+c" {
			return a, tea.Quit
		}
		// Tab 在非输入屏循环主界面：Tasks → New → About → Tasks。
		if m.String() == "tab" && a.screen != scrNew && a.screen != scrRunning {
			switch a.screen {
			case scrTasks:
				a = a.goNew()
				return a, nil
			case scrDetail, scrAbout:
				return a.goTasks()
			}
		}
		// 数字键切换主屏（表单内把按键留给输入控件）
		if a.screen != scrNew {
			switch m.String() {
			case "1":
				return a.goTasks()
			case "2":
				a = a.goNew()
				return a, nil
			case "3":
				return a.goAbout(), nil
			}
		}
	}
	return a.withChild(msg, nil)
}

// withChild 把消息派发给当前屏的子模型
func (a app) withChild(msg tea.Msg, extra tea.Cmd) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch a.screen {
	case scrNew:
		a.form, cmd = a.form.Update(msg)
	case scrRunning:
		a.running, cmd = a.running.Update(msg)
	case scrDetail:
		a.detail, cmd = a.detail.Update(msg)
	case scrAbout:
		if k, ok := msg.(tea.KeyMsg); ok {
			switch k.String() {
			case "esc", "q", "enter", "backspace":
				return a.goTasks()
			}
		}
	default: // scrTasks
		a.tasks, cmd = a.tasks.Update(msg)
	}
	return a, tea.Batch(cmd, extra)
}

// 界面路由：子屏通过返回值请求切换
func (a app) goTasks() (app, tea.Cmd) {
	a.screen = scrTasks
	return a, loadTasks()
}

func (a app) goNew() app {
	a.screen = scrNew
	a.form = newFormModel(a.w, a.bodyHeight())
	return a
}

func (a app) goRunning(taskID int, prog *analyze.Progress) (app, tea.Cmd) {
	a.screen = scrRunning
	a.running = newRunModel(taskID, prog, a.w, a.bodyHeight())
	return a, a.running.Init()
}

func (a app) goDetail(taskID int) app {
	a.screen = scrDetail
	a.detail = newDetailModel(taskID, a.w, a.bodyHeight())
	return a
}

func (a app) goAbout() app {
	a.screen = scrAbout
	a.about = newAboutModel()
	return a
}

func (a app) bodyHeight() int {
	h := a.h - 4 // header 1 行；footer 含边框 2 行；保留 1 行终端边距
	if h < 5 {
		h = 5
	}
	return h
}

// fitTerminalLine 按终端显示宽度截断一行（保留 ANSI 样式），防止长文本换行后覆盖上一屏内容。
func fitTerminalLine(s string, width int) string {
	if width <= 0 {
		return s
	}
	var out strings.Builder
	printable := 0
	inANSI := false
	truncated := false
	for _, r := range s {
		if r == '' {
			inANSI = true
			out.WriteRune(r)
			continue
		}
		if inANSI {
			out.WriteRune(r)
			if reflowansi.IsTerminator(r) {
				inANSI = false
			}
			continue
		}
		rw := runewidth.RuneWidth(r)
		if printable+rw > width {
			truncated = true
			break
		}
		printable += rw
		out.WriteRune(r)
	}
	if truncated || strings.Contains(s, "[") {
		out.WriteString("[0m")
	}
	return out.String()
}

// fitBody 固定正文区域高度：宽度过长截断、行数不足补空行。
// bubbletea 的增量重绘不会主动清除“本帧没有输出”的历史行，补齐空行可消除页面切换残影/重叠。
func fitBody(body string, width, height int) string {
	if height < 1 {
		height = 1
	}
	lines := strings.Split(strings.ReplaceAll(body, "\r", ""), "\n")
	out := make([]string, 0, height)
	for i := 0; i < height; i++ {
		line := ""
		if i < len(lines) {
			line = lines[i]
		}
		out = append(out, fitTerminalLine(line, width))
	}
	if len(lines) > height && height > 0 {
		out[height-1] = fitTerminalLine("…", width)
	}
	return strings.Join(out, "\n")
}

// ===== View =====

func (a app) View() string {
	if a.w > 0 && (a.w < 64 || a.h < 18) {
		return a.header() + "\n\n  " + styleWarn.Render("! "+i18n.Tf("终端尺寸过小（当前 %dx%d，至少需要 64x18）", a.w, a.h)) + "\n\n" + a.footer()
	}
	var body string
	switch a.screen {
	case scrNew:
		body = a.form.View()
	case scrRunning:
		body = a.running.View()
	case scrDetail:
		body = a.detail.View()
	case scrAbout:
		body = a.about.View()
	default:
		body = a.tasks.View()
	}
	return a.header() + "\n" + fitBody(body, a.w, a.bodyHeight()) + "\n" + a.footer()
}

// tabIdx 当前激活的主标签序号（running/detail 归入任务屏）
func (a app) tabIdx() int {
	switch a.screen {
	case scrNew:
		return 1
	case scrAbout:
		return 2
	default:
		return 0
	}
}

func (a app) header() string {
	title := styleTitle.Render("BTAB") + " " + styleDim.Render("v"+conf.Version+" · "+i18n.Lang())
	tabs := []string{i18n.T("任务"), i18n.T("新建分析"), i18n.T("系统状态")}
	var parts []string
	for i, name := range tabs {
		label := fmt.Sprintf("%d %s", i+1, name)
		if i == a.tabIdx() {
			parts = append(parts, styleTabActive.Render(label))
		} else {
			parts = append(parts, styleTab.Render(label))
		}
	}
	right := strings.Join(parts, "")
	gap := a.w - lipgloss.Width(title) - lipgloss.Width(right) - 2
	if gap < 1 {
		gap = 1
	}
	return " " + title + strings.Repeat(" ", gap) + right
}

// hint 渲染一条按键提示：key 高亮 + dim 描述
func hint(k, desc string) string {
	return styleKey.Render(k) + styleDim.Render(" "+desc)
}

func (a app) footer() string {
	var keys []string
	switch a.screen {
	case scrNew:
		keys = []string{hint("tab", i18n.T("下一项")), hint("ctrl+enter", i18n.T("开始")), hint("esc", i18n.T("返回"))}
	case scrRunning:
		if a.running.finished {
			keys = []string{hint("any", i18n.T("查看报告")), hint("ctrl+c", i18n.T("退出"))}
		} else {
			keys = []string{hint("esc", i18n.T("后台运行并返回")), hint("ctrl+c", i18n.T("退出"))}
		}
	case scrDetail:
		keys = []string{hint("↑/↓", i18n.T("滚动")), hint("tab", i18n.T("任务")), hint("esc/q", i18n.T("返回"))}
	case scrAbout:
		keys = []string{hint("tab", i18n.T("任务")), hint("esc/q", i18n.T("返回"))}
	default:
		keys = []string{
			hint("enter", i18n.T("打开")), hint("/", i18n.T("过滤")), hint("n", i18n.T("新建")),
			hint("d", i18n.T("删除")), hint("tab", i18n.T("下一屏")), hint("q", i18n.T("退出")),
		}
	}
	keys = append(keys, styleDim.Render("│")+" "+hint("1-3", i18n.T("直达")))
	line := " " + strings.Join(keys, styleDim.Render("  ·  "))
	return styleFooter.Width(a.w).Render(fitTerminalLine(line, a.w))
}

// ===== 数据加载 =====

func loadTasks() tea.Cmd {
	return func() tea.Msg {
		if db.GlobalDB == nil {
			return tasksMsg(nil)
		}
		field := &db.AnalyzeTaskSearchField{}
		return tasksMsg(db.GetAnalyzeTasks(1, 200, field))
	}
}

// ===== 系统状态屏 =====

type aboutModel struct {
	lines []string
}

func newAboutModel() aboutModel {
	var lines []string
	lines = append(lines, styleHeader.Render(i18n.T("系统状态")), "")
	lines = append(lines, fmt.Sprintf("  "+i18n.T("版本: %s"), conf.Version+"  ·  "+i18n.Lang()))
	lines = append(lines, fmt.Sprintf("  "+i18n.T("配置文件: %s"), conf.ConfigFile()))

	resolved, err := pkgpcap.ResolveTsharkPath()
	if err == nil {
		lines = append(lines, styleOK.Render("  tshark: ")+resolved)
	} else {
		lines = append(lines, styleErr.Render("  "+i18n.T("tshark 不可用: "))+err.Error())
	}
	var tplTotal, tplEnabled int64
	if db.GlobalDB != nil {
		db.GlobalDB.Model(&db.NucleiTemplate{}).Count(&tplTotal)
		db.GlobalDB.Model(&db.NucleiTemplate{}).Where("enabled = ?", true).Count(&tplEnabled)
	}
	lines = append(lines, "  "+i18n.Tf("nuclei 模板: %d（启用 %d）", tplTotal, tplEnabled))
	lines = append(lines, "  "+i18n.Tf("行为检测脚本: %d", len(pcapjs.Default().List())))

	lines = append(lines, "", styleHeader.Render(i18n.T("检测能力")),
		"  "+i18n.T("载荷识别")+": webshell / bash / log4j2 / sqli / xss / nuclei",
		"  "+i18n.T("流量分析")+": "+i18n.T("HTTP 会话梳理")+" · "+i18n.T("行为检测脚本")+" · nuclei · "+i18n.T("跨会话关联分析"),
		"  "+i18n.T("日志分析")+": "+i18n.T("URL规则检测")+" · "+i18n.T("日志行为分析"),
		"",
		styleDim.Render("  btab server (Web UI + API)  ·  btab analyze/detect/pcap/decode/task"),
	)
	if eng, _ := vuln.Cached(); eng != nil {
		lines = append(lines, styleDim.Render("  "+i18n.Tf("引擎缓存已构建（编译模板 %d 个）", len(eng.Templates))))
	}
	lines = append(lines, "", styleDim.Render("  "+i18n.T("语言切换")+": btab --lang zh tui / BTAB_LANG=zh / config.yaml language"))
	return aboutModel{lines: lines}
}

func (m aboutModel) View() string {
	return "  " + strings.Join(m.lines, "\n  ")
}
