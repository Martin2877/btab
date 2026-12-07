package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// ===== 界面导航消息 =====

type navTasksMsg struct{}
type navNewMsg struct{}
type navAboutMsg struct{}
type navDetailMsg struct{ taskID int }
type navRunningMsg struct {
	taskID int
	prog   *analyze.Progress
}
type errMsg struct{ err error }

// ===== 任务列表屏 =====

type tasksModel struct {
	table        table.Model
	filter       textinput.Model
	filtering    bool
	tasks        []db.AnalyzeTask
	confirm      int // 待确认删除的任务 id，0=无
	err          string
	w, h         int
	nameWidth    int
	verdictWidth int
}

func taskColumnWidths(width int) (nameW, verdictW int) {
	// 固定列：ID/类型/状态/风险/时间；剩余宽度按 42/58 分配给名称与结论
	fixed := 5 + 7 + 10 + 8 + 19 + 8
	avail := width - fixed
	if avail < 34 {
		avail = 34
	}
	nameW = avail * 42 / 100
	if nameW < 16 {
		nameW = 16
	}
	if nameW > 36 {
		nameW = 36
	}
	verdictW = avail - nameW
	if verdictW < 18 {
		verdictW = 18
	}
	return nameW, verdictW
}

func taskColumns(width int) []table.Column {
	nameW, verdictW := taskColumnWidths(width)
	return []table.Column{
		{Title: "ID", Width: 5},
		{Title: i18n.T("名称"), Width: nameW},
		{Title: i18n.T("类型"), Width: 7},
		{Title: i18n.T("状态"), Width: 10},
		{Title: i18n.T("风险"), Width: 8},
		{Title: i18n.T("结论"), Width: verdictW},
		{Title: i18n.T("时间"), Width: 19},
	}
}

func newTasksModel() tasksModel {
	t := table.New(
		table.WithColumns(taskColumns(120)),
		table.WithFocused(true),
		table.WithHeight(16),
	)
	s := table.DefaultStyles()
	s.Header = s.Header.BorderStyle(lipgloss.NormalBorder()).
		BorderForeground(lipgloss.Color("60")).BorderBottom(true).
		Bold(true).Foreground(colorAccent).Padding(0, 1)
	s.Selected = s.Selected.Foreground(lipgloss.Color("230")).
		Background(colorAccent).Bold(true)
	s.Cell = s.Cell.Padding(0, 1)
	t.SetStyles(s)

	fi := textinput.New()
	fi.Placeholder = i18n.T("输入关键字过滤任务")
	fi.CharLimit = 80
	fi.Width = 36
	nameW, verdictW := taskColumnWidths(120)
	return tasksModel{table: t, filter: fi, nameWidth: nameW, verdictWidth: verdictW}
}

func (m tasksModel) updateSize(w, h int) (tasksModel, tea.Cmd) {
	m.w, m.h = w, h
	m.table.SetWidth(w - 2)
	m.table.SetColumns(taskColumns(w - 2))
	m.nameWidth, m.verdictWidth = taskColumnWidths(w - 2)
	if h-9 > 5 {
		m.table.SetHeight(h - 9)
	}
	m.filter.Width = min(44, max(18, w-18))
	m.table.SetRows(m.rows())
	return m, nil
}

func (m tasksModel) filteredTasks() []db.AnalyzeTask {
	q := strings.ToLower(strings.TrimSpace(m.filter.Value()))
	if q == "" {
		return m.tasks
	}
	out := make([]db.AnalyzeTask, 0, len(m.tasks))
	for _, task := range m.tasks {
		hay := strings.ToLower(task.Name + " " + task.InputType + " " + task.InputName + " " + task.Verdict)
		if strings.Contains(hay, q) {
			out = append(out, task)
		}
	}
	return out
}

func (m tasksModel) rows() []table.Row {
	items := m.filteredTasks()
	rows := make([]table.Row, 0, len(items))
	for _, t := range items {
		risk := styleDim.Render("—")
		if t.State == db.PAStateFinish {
			if t.Risk {
				risk = styleHit.Render("! " + i18n.T("检出"))
			} else {
				risk = styleOK.Render("✓ " + i18n.T("安全"))
			}
		} else if t.State == db.PAStateFailed {
			risk = styleErr.Render("✗ " + i18n.T("失败"))
		}
		name := clip(t.Name, m.nameWidth)
		verdict := clip(t.Verdict, m.verdictWidth)
		state := stateText(t.State, true)
		if t.State == db.PAStateRunning {
			if prog, ok := analyze.TaskProgress(t.Id); ok {
				_, done, total, _ := prog.Snapshot()
				state = styleWarn.Render(fmt.Sprintf("%d/%d", done, total))
			}
		}
		rows = append(rows, table.Row{
			fmt.Sprint(t.Id), name, t.InputType, state, risk, verdict,
			t.CreatedAt.Format("01-02 15:04:05"),
		})
	}
	return rows
}

func (m tasksModel) Update(msg tea.Msg) (tasksModel, tea.Cmd) {
	switch mm := msg.(type) {
	case tasksMsg:
		m.tasks = []db.AnalyzeTask(mm)
		m.table.SetRows(m.rows())
		return m, nil
	case tickMsg:
		// 有运行中任务时自动刷新列表
		for _, t := range m.tasks {
			if t.State == db.PAStateRunning {
				return m, loadTasks()
			}
		}
		return m, nil
	case errMsg:
		m.err = mm.err.Error()
		return m, nil
	case tea.KeyMsg:
		if m.filtering {
			switch mm.String() {
			case "esc":
				m.filtering = false
				m.filter.Blur()
				if m.filter.Value() != "" {
					m.filter.SetValue("")
					m.table.SetRows(m.rows())
				}
				return m, nil
			case "enter":
				m.filtering = false
				m.filter.Blur()
				return m, nil
			}
			var cmd tea.Cmd
			m.filter, cmd = m.filter.Update(msg)
			m.table.SetRows(m.rows())
			return m, cmd
		}
		if m.confirm > 0 {
			switch mm.String() {
			case "y", "Y":
				db.DeleteAnalyzeTask(m.confirm)
				m.confirm = 0
				return m, loadTasks()
			default:
				m.confirm = 0
				return m, nil
			}
		}
		switch mm.String() {
		case "q":
			return m, tea.Quit
		case "esc":
			return m, tea.Quit
		case "n", "tab":
			return m, func() tea.Msg { return navNewMsg{} }
		case "a":
			return m, func() tea.Msg { return navAboutMsg{} }
		case "r":
			return m, loadTasks()
		case "/":
			m.filtering = true
			return m, m.filter.Focus()
		case "d":
			if id := m.selectedID(); id > 0 {
				m.confirm = id
			}
			return m, nil
		case "enter":
			if id := m.selectedID(); id > 0 {
				// 运行中且为本进程任务 → 实时进度屏；否则 → 报告详情
				if prog, ok := analyze.TaskProgress(id); ok {
					return m, func() tea.Msg { return navRunningMsg{taskID: id, prog: prog} }
				}
				return m, func() tea.Msg { return navDetailMsg{taskID: id} }
			}
		}
	}
	var cmd tea.Cmd
	m.table, cmd = m.table.Update(msg)
	return m, cmd
}

func (m tasksModel) selectedID() int {
	row := m.table.SelectedRow()
	if len(row) == 0 {
		return 0
	}
	var id int
	fmt.Sscanf(row[0], "%d", &id)
	return id
}

func (m tasksModel) summary() (running, risk, finished int) {
	for _, task := range m.tasks {
		switch {
		case task.State == db.PAStateRunning:
			running++
		case task.State == db.PAStateFinish && task.Risk:
			risk++
			finished++
		case task.State == db.PAStateFinish:
			finished++
		}
	}
	return running, risk, finished
}

func (m tasksModel) View() string {
	var b strings.Builder
	running, risk, finished := m.summary()
	title := "  " + styleHeader.Render(i18n.T("任务")) + styleDim.Render(fmt.Sprintf("  %d", len(m.filteredTasks())))
	stats := styleDim.Render("  ") +
		styleWarn.Render(fmt.Sprintf("● %d", running)) + styleDim.Render(" "+i18n.T("运行中")+"  ") +
		styleHit.Render(fmt.Sprintf("! %d", risk)) + styleDim.Render(" "+i18n.T("检出")+"  ") +
		styleOK.Render(fmt.Sprintf("✓ %d", finished)) + styleDim.Render(" "+i18n.T("完成"))
	b.WriteString(title + stats + "\n")

	if m.err != "" {
		b.WriteString("  " + styleErr.Render("✗ "+i18n.T("错误: ")+m.err) + "\n")
	}
	if m.confirm > 0 {
		b.WriteString("  " + stylePanelOn.Render(styleWarn.Render(i18n.Tf("确认删除任务 #%d ?", m.confirm))+"  "+styleDim.Render("[y/n]")) + "\n")
	}
	if m.filtering || m.filter.Value() != "" {
		b.WriteString("  " + styleKey.Render("/ ") + m.filter.View() + "\n")
	}

	if len(m.filteredTasks()) == 0 {
		b.WriteString("\n  " + stylePanel.Render(
			styleHeader.Render(i18n.T("暂无分析任务"))+"\n"+
				styleDim.Render(i18n.T("按 n 新建分析，或按 / 调整过滤条件")),
		) + "\n")
		return b.String()
	}
	b.WriteString(m.table.View())
	return b.String()
}

func tickEvery(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return tickMsg(t) })
}
