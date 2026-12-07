package tui

import (
	"fmt"
	"strings"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// 表单区域焦点：文件路径 → 粘贴文本 → 检测方式 → 提交。
// 不再要求用户先选择“文件/文本”模式：两个输入区同时可见，填写任意一个即可提交。
const (
	fPath = iota
	fText
	fMethods
	fSubmit
)

type methodOpt struct {
	key, label, input string
	sel               bool
}

type formModel struct {
	focus   int
	pathIn  textinput.Model
	textIn  textarea.Model
	methods []methodOpt
	mCur    int
	err     string
	busy    bool
	inited  bool
	w, h    int
}

func newFormModel(w, h int) formModel {
	ti := textinput.New()
	ti.Placeholder = "sample.pcap / access.log / payload.txt"
	ti.CharLimit = 512
	ti.Width = min(76, w-12)
	ti.Focus()

	ta := textarea.New()
	ta.Placeholder = "payload / HTTP request / web log…"
	ta.SetWidth(min(82, w-12))
	ta.SetHeight(5)

	var methods []methodOpt
	for _, o := range analyze.MethodOptions() {
		methods = append(methods, methodOpt{
			key:   fmt.Sprint(o["key"]),
			label: fmt.Sprint(o["label"]),
			input: fmt.Sprint(o["input"]),
		})
	}
	return formModel{focus: fPath, pathIn: ti, textIn: ta, methods: methods, w: w, h: h, inited: true}
}

func (m formModel) updateSize(w, h int) (formModel, tea.Cmd) {
	if !m.inited {
		return m, nil
	}
	m.w, m.h = w, h
	m.pathIn.Width = min(76, w-12)
	m.textIn.SetWidth(min(82, w-12))
	m.textIn.SetHeight(min(7, max(4, h-15)))
	return m, nil
}

func (m formModel) selectedMethods() []string {
	var sel []string
	for _, o := range m.methods {
		if o.sel {
			sel = append(sel, o.key)
		}
	}
	return sel
}

func (m formModel) submit() tea.Cmd {
	path, content := strings.TrimSpace(m.pathIn.Value()), strings.TrimSpace(m.textIn.Value())
	methods := m.selectedMethods()
	return func() tea.Msg {
		var in *analyze.SubmitInput
		var err error
		switch {
		case path != "":
			in, err = analyze.FileInput(path)
		case content != "":
			in = analyze.ContentInput(content)
		default:
			return errMsg{fmt.Errorf("%s", i18n.T("请输入文件路径或粘贴文本"))}
		}
		if err != nil {
			return errMsg{err}
		}
		in.Methods = methods
		id, prog, err := analyze.Submit(in)
		if err != nil {
			return errMsg{err}
		}
		return navRunningMsg{taskID: id, prog: prog}
	}
}

func (m formModel) Update(msg tea.Msg) (formModel, tea.Cmd) {
	switch mm := msg.(type) {
	case errMsg:
		m.err, m.busy = mm.err.Error(), false
		return m, nil
	case tea.KeyMsg:
		m.err = ""
		switch mm.String() {
		case "esc":
			return m, func() tea.Msg { return navTasksMsg{} }
		case "ctrl+enter", "ctrl+s":
			if !m.busy {
				m.busy = true
				return m, m.submit()
			}
			return m, nil
		case "tab", "shift+tab":
			if mm.String() == "shift+tab" {
				m.focus = (m.focus + 3) % 4
			} else {
				m.focus = (m.focus + 1) % 4
			}
			m.syncFocus()
			return m, nil
		}
		if m.focus == fMethods {
			switch mm.String() {
			case "up", "left":
				m.mCur = (m.mCur + len(m.methods) - 1) % len(m.methods)
			case "down", "right":
				m.mCur = (m.mCur + 1) % len(m.methods)
			case " ", "enter":
				m.methods[m.mCur].sel = !m.methods[m.mCur].sel
			case "x":
				for i := range m.methods {
					m.methods[i].sel = false
				}
			}
			return m, nil
		}
		if m.focus == fSubmit {
			if mm.String() == "enter" && !m.busy {
				m.busy = true
				return m, m.submit()
			}
			return m, nil
		}
	}
	var cmd tea.Cmd
	switch m.focus {
	case fPath:
		m.pathIn, cmd = m.pathIn.Update(msg)
	case fText:
		m.textIn, cmd = m.textIn.Update(msg)
	}
	return m, cmd
}

func (m *formModel) syncFocus() {
	m.pathIn.Blur()
	m.textIn.Blur()
	switch m.focus {
	case fPath:
		m.pathIn.Focus()
	case fText:
		m.textIn.Focus()
	}
}

// panel 按焦点状态渲染带边框的分组
func (m formModel) panel(active bool, title, body string) string {
	s := stylePanel
	if active {
		s = stylePanelOn
	}
	head := styleKey.Render(" " + title + " ")
	return "  " + s.Render(head+"\n"+body)
}

func (m formModel) methodGrid() string {
	items := make([]string, 0, len(m.methods))
	for i, o := range m.methods {
		mark := styleDim.Render("[ ]")
		if o.sel {
			mark = styleOK.Render("[x]")
		}
		label := o.label + styleDim.Render(" "+o.input)
		if m.focus == fMethods && m.mCur == i {
			label = lipgloss.NewStyle().Background(lipgloss.Color("62")).Foreground(lipgloss.Color("230")).Render(" " + label + " ")
		}
		items = append(items, mark+" "+label)
	}
	// 宽屏两列、窄屏一列，避免长列表撑出屏幕。
	if m.w < 100 {
		return strings.Join(items, "\n")
	}
	half := (len(items) + 1) / 2
	left := strings.Join(items[:half], "\n")
	right := strings.Join(items[half:], "\n")
	return lipgloss.JoinHorizontal(lipgloss.Top, left, strings.Repeat(" ", 4), right)
}

func (m formModel) View() string {
	var b strings.Builder
	b.WriteString("  " + styleHeader.Render(i18n.T("新建分析")) + styleDim.Render("  "+i18n.T("填写文件路径或粘贴内容，Ctrl+Enter 直接开始")) + "\n\n")

	b.WriteString(m.panel(m.focus == fPath, i18n.T("文件路径"), m.pathIn.View()) + "\n")
	b.WriteString("  " + styleDim.Render("   "+i18n.T("支持 pcap / web 日志 / 载荷文件，自动识别")) + "\n\n")
	b.WriteString(m.panel(m.focus == fText, i18n.T("粘贴文本"), m.textIn.View()) + "\n")
	b.WriteString("  " + styleDim.Render("   "+i18n.T("文件路径优先；路径为空时分析粘贴内容")) + "\n")

	sel := m.selectedMethods()
	hintTxt := i18n.T("自动全部")
	if len(sel) > 0 {
		hintTxt = strings.Join(sel, ",")
	}
	b.WriteString("\n" + m.panel(m.focus == fMethods,
		i18n.T("检测方式")+styleDim.Render(" "+hintTxt+" · x "+i18n.T("清空")),
		m.methodGrid()) + "\n")

	btnLabel := i18n.T(" 开始分析 ")
	if m.busy {
		btnLabel = i18n.T(" 提交中… ")
	}
	btnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Padding(0, 2)
	if m.focus == fSubmit && !m.busy {
		btnStyle = btnStyle.Bold(true).Background(colorOK)
	}
	if m.busy {
		btnStyle = lipgloss.NewStyle().Foreground(colorDim).Padding(0, 2)
	}
	b.WriteString("\n  " + btnStyle.Render(btnLabel) + "\n")

	if m.err != "" {
		b.WriteString("\n  " + styleErr.Render(i18n.T("错误: ")+m.err) + "\n")
	}
	return b.String()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
