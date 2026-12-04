package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/charmbracelet/bubbles/table"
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
	table   table.Model
	tasks   []db.AnalyzeTask
	confirm int // 待确认删除的任务 id，0=无
	err     string
	w, h    int
}

func newTasksModel() tasksModel {
	cols := []table.Column{
		{Title: "ID", Width: 5},
		{Title: i18n.T("名称"), Width: 34},
		{Title: i18n.T("类型"), Width: 6},
		{Title: i18n.T("状态"), Width: 8},
		{Title: i18n.T("风险"), Width: 8},
		{Title: i18n.T("结论"), Width: 40},
		{Title: i18n.T("时间"), Width: 19},
	}
	t := table.New(
		table.WithColumns(cols),
		table.WithFocused(true),
		table.WithHeight(16),
	)
	s := table.DefaultStyles()
	s.Header = s.Header.BorderStyle(lipgloss.NormalBorder()).
		BorderForeground(lipgloss.Color("62")).BorderBottom(true).
		Bold(true).Foreground(colorAccent)
	s.Selected = s.Selected.Foreground(lipgloss.Color("230")).
		Background(lipgloss.Color("62")).Bold(true)
	t.SetStyles(s)
	return tasksModel{table: t}
}

func (m tasksModel) updateSize(w, h int) (tasksModel, tea.Cmd) {
	m.w, m.h = w, h
	m.table.SetWidth(w - 2)
	if h-8 > 5 {
		m.table.SetHeight(h - 8)
	}
	return m, nil
}

func (m tasksModel) rows() []table.Row {
	rows := make([]table.Row, 0, len(m.tasks))
	for _, t := range m.tasks {
		risk := styleDim.Render("—")
		if t.State == db.PAStateFinish {
			if t.Risk {
				risk = styleHit.Render(i18n.T("检出"))
			} else {
				risk = styleOK.Render(i18n.T("安全"))
			}
		} else if t.State == db.PAStateFailed {
			risk = styleErr.Render(i18n.T("失败"))
		}
		name := t.Name
		if lipgloss.Width(name) > 32 {
			name = name[:31] + "…"
		}
		verdict := t.Verdict
		if lipgloss.Width(verdict) > 38 {
			verdict = verdict[:37] + "…"
		}
		state := stateText(t.State, true)
		if t.State == db.PAStateRunning {
			if prog, ok := analyze.TaskProgress(t.Id); ok {
				cur, done, total, _ := prog.Snapshot()
				_ = cur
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

func (m tasksModel) View() string {
	var b strings.Builder
	if m.err != "" {
		b.WriteString("  " + styleErr.Render(i18n.T("错误: ")+m.err) + "\n")
	}
	if m.confirm > 0 {
		b.WriteString("  " + styleWarn.Render(i18n.Tf("确认删除任务 #%d ? [y/n]", m.confirm)) + "\n")
	}
	if len(m.tasks) == 0 {
		b.WriteString("\n  " + styleHeader.Render(i18n.T("任务")) + "\n\n")
		b.WriteString("  " + styleDim.Render(i18n.T("暂无分析任务，按 n 新建分析")) + "\n")
	} else {
		b.WriteString("  " + styleHeader.Render(i18n.T("任务")) + styleDim.Render(fmt.Sprintf("  %d", len(m.tasks))) + "\n")
		b.WriteString(m.table.View())
	}
	return b.String()
}

func tickEvery(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return tickMsg(t) })
}
