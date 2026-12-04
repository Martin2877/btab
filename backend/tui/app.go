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
	h := a.h - 4 // header 1 行 + 间隔 + footer
	if h < 5 {
		h = 5
	}
	return h
}

// ===== View =====

func (a app) View() string {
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
	return a.header() + "\n" + body + "\n" + a.footer()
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
		keys = []string{hint("tab", i18n.T("切换")), hint("space", i18n.T("勾选")), hint("ctrl+enter", i18n.T("提交")), hint("esc", i18n.T("返回"))}
	case scrRunning:
		if a.running.finished {
			keys = []string{hint("any", i18n.T("查看报告")), hint("ctrl+c", i18n.T("退出"))}
		} else {
			keys = []string{hint("esc", i18n.T("后台运行并返回")), hint("ctrl+c", i18n.T("退出"))}
		}
	case scrDetail:
		keys = []string{hint("↑/↓", i18n.T("滚动")), hint("esc/q", i18n.T("返回"))}
	case scrAbout:
		keys = []string{hint("esc/q", i18n.T("返回"))}
	default:
		keys = []string{
			hint("enter", i18n.T("报告")), hint("n", i18n.T("新建")), hint("d", i18n.T("删除")),
			hint("r", i18n.T("刷新")), hint("a", i18n.T("关于")), hint("q", i18n.T("退出")),
		}
	}
	keys = append(keys, styleDim.Render("│")+" "+hint("1-3", i18n.T("切换"))+" "+styleDim.Render("·")+" "+hint("ctrl+c", i18n.T("退出")))
	line := " " + strings.Join(keys, styleDim.Render("  ·  "))
	return styleFooter.Width(a.w).Render(line)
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
