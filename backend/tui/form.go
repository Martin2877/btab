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

// 表单区域焦点：模式 → 输入 → 检测方式 → 提交
const (
	fMode = iota
	fInput
	fMethods
	fSubmit
)

type methodOpt struct {
	key, label, input string
	sel               bool
}

type formModel struct {
	focus   int
	mode    int // 0=文件 1=粘贴文本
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
	ti.Width = min(70, w-10)

	ta := textarea.New()
	ta.Placeholder = "payload / HTTP request / web log…"
	ta.SetWidth(min(80, w-10))
	ta.SetHeight(6)

	var methods []methodOpt
	for _, o := range analyze.MethodOptions() {
		methods = append(methods, methodOpt{
			key:   fmt.Sprint(o["key"]),
			label: fmt.Sprint(o["label"]),
			input: fmt.Sprint(o["input"]),
		})
	}
	return formModel{pathIn: ti, textIn: ta, methods: methods, w: w, h: h, inited: true}
}

func (m formModel) updateSize(w, h int) (formModel, tea.Cmd) {
	if !m.inited {
		return m, nil // 表单尚未初始化（未进入过新建屏）
	}
	m.w, m.h = w, h
	m.pathIn.Width = min(70, w-10)
	m.textIn.SetWidth(min(80, w-10))
	m.textIn.SetHeight(min(8, max(4, h-14)))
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
	mode, path, content := m.mode, strings.TrimSpace(m.pathIn.Value()), m.textIn.Value()
	methods := m.selectedMethods()
	return func() tea.Msg {
		var in *analyze.SubmitInput
		var err error
		if mode == 0 {
			if path == "" {
				return errMsg{fmt.Errorf("%s", i18n.T("请输入文件路径"))}
			}
			in, err = analyze.FileInput(path)
		} else {
			if strings.TrimSpace(content) == "" {
				return errMsg{fmt.Errorf("%s", i18n.T("请输入检测内容"))}
			}
			in = analyze.ContentInput(content)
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
		switch m.focus {
		case fMode:
			switch mm.String() {
			case "left", "right", " ", "enter":
				m.mode = 1 - m.mode
				m.syncFocus()
			}
			return m, nil
		case fMethods:
			switch mm.String() {
			case "up", "left":
				m.mCur = (m.mCur + len(m.methods) - 1) % len(m.methods)
			case "down", "right":
				m.mCur = (m.mCur + 1) % len(m.methods)
			case " ", "enter":
				m.methods[m.mCur].sel = !m.methods[m.mCur].sel
			}
			return m, nil
		case fSubmit:
			if mm.String() == "enter" && !m.busy {
				m.busy = true
				return m, m.submit()
			}
			return m, nil
		}
	}
	// 输入控件
	var cmd tea.Cmd
	if m.focus == fInput {
		if m.mode == 0 {
			m.pathIn, cmd = m.pathIn.Update(msg)
		} else {
			m.textIn, cmd = m.textIn.Update(msg)
		}
	}
	return m, cmd
}

func (m *formModel) syncFocus() {
	m.pathIn.Blur()
	m.textIn.Blur()
	if m.focus == fInput {
		if m.mode == 0 {
			m.pathIn.Focus()
		} else {
			m.textIn.Focus()
		}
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

// modeCard 输入方式选项卡
func modeCard(label, desc string, active bool) string {
	s := stylePanel
	if active {
		s = stylePanelOn
		return s.Render(styleOK.Render("● "+label) + "\n" + styleDim.Render(desc))
	}
	return s.Render(styleDim.Render("○ "+label) + "\n" + styleDim.Render(desc))
}

func (m formModel) View() string {
	var b strings.Builder
	b.WriteString("  " + styleHeader.Render(i18n.T("新建分析")) + "\n\n")

	// 输入方式：两张卡片并排
	fileCard := modeCard(i18n.T("文件"), "pcap / access.log / *.txt", m.mode == 0)
	textCard := modeCard(i18n.T("粘贴文本"), "payload / http / log", m.mode == 1)
	cards := lipgloss.JoinHorizontal(lipgloss.Top, fileCard, " ", textCard)
	modeTitle := styleKey.Render(" " + i18n.T("输入方式"))
	if m.focus == fMode {
		modeTitle = styleTabActive.Render(" " + i18n.T("输入方式") + " ")
	}
	b.WriteString("  " + modeTitle + "\n  " + cards + "\n\n")

	// 输入区
	if m.mode == 0 {
		b.WriteString(m.panel(m.focus == fInput, i18n.T("文件"), m.pathIn.View()) + "\n")
		b.WriteString("  " + styleDim.Render("   "+i18n.T("支持 pcap 流量包 / web 访问日志 / 载荷文本文件，自动识别")) + "\n")
	} else {
		b.WriteString(m.panel(m.focus == fInput, i18n.T("粘贴文本"), m.textIn.View()) + "\n")
		b.WriteString("  " + styleDim.Render("   "+i18n.T("自动识别 web 日志 / HTTP 报文 / 载荷文本")) + "\n")
	}

	// 检测方式：网格勾选
	var opts []string
	for i, o := range m.methods {
		mark := styleDim.Render("[ ]")
		if o.sel {
			mark = styleOK.Render("[x]")
		}
		label := o.label + styleDim.Render(" ("+o.input+")")
		if m.focus == fMethods && m.mCur == i {
			label = lipgloss.NewStyle().Background(lipgloss.Color("62")).Foreground(lipgloss.Color("230")).Render(" " + label + " ")
		}
		opts = append(opts, "  "+mark+" "+label)
	}
	sel := m.selectedMethods()
	hintTxt := i18n.T("（不勾选=自动全部）")
	if len(sel) > 0 {
		hintTxt = strings.Join(sel, ",")
	}
	b.WriteString("\n" + m.panel(m.focus == fMethods,
		i18n.T("检测方式")+styleDim.Render(" "+hintTxt),
		strings.Join(opts, "\n")) + "\n")

	// 提交按钮
	btnLabel := i18n.T(" 开始分析 ")
	if m.busy {
		btnLabel = i18n.T(" 提交中… ")
	}
	if m.focus == fSubmit && !m.busy {
		b.WriteString("\n  " + lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(colorOK).Padding(0, 2).Render(btnLabel) + "\n")
	} else if m.busy {
		b.WriteString("\n  " + styleDim.Render(btnLabel) + "\n")
	} else {
		b.WriteString("\n  " + lipgloss.NewStyle().Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Padding(0, 2).Render(btnLabel) + "\n")
	}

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
