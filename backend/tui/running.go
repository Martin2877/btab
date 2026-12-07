package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type runTickMsg time.Time
type runDoneMsg struct{ taskID int }

// 分析运行进度屏：实时展示已完成步骤与当前步骤
type runModel struct {
	taskID   int
	taskName string
	prog     *analyze.Progress
	spinner  spinner.Model
	vp       viewport.Model
	steps    []analyze.Step
	cur      string
	done     int
	total    int
	elapsed  time.Duration
	start    time.Time
	finished bool
	failed   bool
	w, h     int
}

func newRunModel(taskID int, prog *analyze.Progress, w, h int) runModel {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(colorAccent)
	vp := viewport.New(w, h-8)
	name := ""
	if db.GlobalDB != nil {
		name = db.GetAnalyzeTask(taskID).Name
	}
	return runModel{taskID: taskID, taskName: name, prog: prog, spinner: sp, vp: vp, start: time.Now(), w: w, h: h}
}

func (m runModel) Init() tea.Cmd {
	return tea.Batch(m.spinner.Tick, runTick())
}

func runTick() tea.Cmd {
	return tea.Tick(200*time.Millisecond, func(t time.Time) tea.Msg { return runTickMsg(t) })
}

func (m runModel) updateSize(w, h int) (runModel, tea.Cmd) {
	m.w, m.h = w, h
	m.vp.Width = w
	m.vp.Height = max(4, h-8)
	m.refresh()
	return m, nil
}

func (m *runModel) refresh() {
	var b strings.Builder
	for _, s := range m.steps {
		icon, is := statusIcon(s.Status, true)
		ms := fmt.Sprintf("%dms", s.Ms)
		if s.Ms >= 1000 {
			ms = fmt.Sprintf("%.1fs", float64(s.Ms)/1000)
		}
		fmt.Fprintf(&b, "  %s %-16s %8s  %s\n", is.Render(icon), s.Name, styleDim.Render(ms), s.Detail)
	}
	m.vp.SetContent(b.String())
	m.vp.GotoBottom()
}

// progressBar 纯字符进度条（不依赖 bubbles/progress）
func progressBar(done, total, width int) string {
	if total <= 0 {
		total = 1
	}
	if done > total {
		done = total
	}
	fill := done * width / total
	return styleBarFill.Render(strings.Repeat("█", fill)) + styleBarEmpty.Render(strings.Repeat("░", width-fill))
}

func (m runModel) Update(msg tea.Msg) (runModel, tea.Cmd) {
	switch mm := msg.(type) {
	case runTickMsg:
		if m.finished {
			return m, nil
		}
		m.elapsed = time.Since(m.start)
		if m.prog != nil {
			cur, done, total, steps := m.prog.Snapshot()
			m.cur, m.done, m.total, m.steps = cur, done, total, steps
			m.refresh()
		}
		if db.GlobalDB == nil {
			return m, runTick()
		}
		t := db.GetAnalyzeTask(m.taskID)
		if t.State != db.PAStateRunning {
			m.finished = true
			m.failed = t.State != db.PAStateFinish
			m.done = m.total
			// 短暂停留展示完成态后自动进入报告
			return m, tea.Tick(1200*time.Millisecond, func(time.Time) tea.Msg { return runDoneMsg{taskID: m.taskID} })
		}
		return m, runTick()
	case runDoneMsg:
		return m, func() tea.Msg { return navDetailMsg{taskID: mm.taskID} }
	case tea.KeyMsg:
		if m.finished {
			return m, func() tea.Msg { return navDetailMsg{taskID: m.taskID} }
		}
		switch mm.String() {
		case "esc":
			// 任务继续在后台运行，回任务列表（可再次进入查看进度）
			return m, func() tea.Msg { return navTasksMsg{} }
		}
	}
	var cmd tea.Cmd
	m.spinner, cmd = m.spinner.Update(msg)
	vp, vcmd := m.vp.Update(msg)
	m.vp = vp
	return m, tea.Batch(cmd, vcmd)
}

func (m runModel) View() string {
	var b strings.Builder
	name := ""
	if db.GlobalDB != nil {
		name = db.GetAnalyzeTask(m.taskID).Name
	}
	b.WriteString(fmt.Sprintf("  %s  %s\n", styleHeader.Render(i18n.T("分析中")), styleDim.Render("#"+fmt.Sprint(m.taskID)+" "+name)))

	barW := min(50, max(20, m.w-30))
	bar := progressBar(m.done, m.total, barW)
	if m.finished {
		mark := styleOK.Render("✓")
		if m.failed {
			mark = styleErr.Render("✗")
		}
		b.WriteString(fmt.Sprintf("  %s %s %s  %s\n\n", mark, bar,
			styleDim.Render(i18n.Tf("步骤 %d/%d", m.done, m.total)),
			styleDim.Render(i18n.Tf("耗时 %.1fs", m.elapsed.Seconds()))))
		b.WriteString("  " + styleDim.Render(i18n.Tf("完成 · 耗时 %.1fs · 按任意键查看报告", m.elapsed.Seconds())) + "\n\n")
	} else {
		b.WriteString(fmt.Sprintf("  %s %s  %s %s  %s\n\n", m.spinner.View(), bar,
			styleDim.Render(i18n.Tf("步骤 %d/%d", m.done, m.total)), m.cur,
			styleDim.Render(i18n.Tf("耗时 %.1fs", m.elapsed.Seconds()))))
	}
	b.WriteString(m.vp.View())
	return b.String()
}

// ===== 报告详情屏 =====

type detailModel struct {
	taskID int
	vp     viewport.Model
	err    string
	w, h   int
}

func newDetailModel(taskID, w, h int) detailModel {
	vp := viewport.New(w, h)
	m := detailModel{taskID: taskID, vp: vp, w: w, h: h}
	t, rep, err := analyze.TaskResult(taskID)
	if err != nil {
		m.err = err.Error()
		return m
	}
	lines := RenderReport(t, rep, true)
	m.vp.SetContent(strings.Join(lines, "\n"))
	return m
}

func (m detailModel) updateSize(w, h int) (detailModel, tea.Cmd) {
	m.w, m.h = w, h
	m.vp.Width = w
	m.vp.Height = h
	return m, nil
}

func (m detailModel) Update(msg tea.Msg) (detailModel, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.String() {
		case "esc", "q", "backspace":
			return m, func() tea.Msg { return navTasksMsg{} }
		}
	}
	var cmd tea.Cmd
	m.vp, cmd = m.vp.Update(msg)
	return m, cmd
}

func (m detailModel) View() string {
	if m.err != "" {
		return "  " + styleErr.Render(i18n.T("错误: ")+m.err)
	}
	pct := styleDim.Render(fmt.Sprintf("  %3.0f%%", m.vp.ScrollPercent()*100))
	return m.vp.View() + "\n" + pct
}
