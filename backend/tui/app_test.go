package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	tea "github.com/charmbracelet/bubbletea"
)

// 无终端环境下对 TUI 各屏做渲染冒烟测试（不启动 altscreen）

func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case " ":
		return tea.KeyMsg{Type: tea.KeySpace}
	default:
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
}

func withLang(l string, fn func()) {
	old := i18n.Lang()
	i18n.Set(l)
	defer i18n.Set(old)
	fn()
}

func sizedApp(t *testing.T) app {
	a := newApp()
	m, _ := a.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	return m.(app)
}

func TestAppScreensRenderZH(t *testing.T) {
	withLang("zh", func() {
		a := sizedApp(t)

		m, _ := a.Update(tasksMsg([]db.AnalyzeTask{{
			Id: 1, Name: "test.pcap", InputType: "pcap", InputName: "test.pcap",
			State: db.PAStateFinish, Risk: true, Verdict: "检出风险：sqli",
		}}))
		a = m.(app)
		if out := a.View(); !strings.Contains(out, "test.pcap") {
			t.Fatalf("任务列表未渲染任务: %s", out)
		}

		a = a.goDetail(999)
		if out := a.detail.View(); !strings.Contains(out, "未初始化") && !strings.Contains(out, "不存在") {
			t.Fatalf("详情屏错误分支未渲染: %s", out)
		}

		a = a.goAbout()
		if out := a.View(); !strings.Contains(out, "系统状态") {
			t.Fatalf("状态屏未渲染: %s", out)
		}

		a = a.goNew()
		if out := a.View(); !strings.Contains(out, "新建分析") {
			t.Fatalf("表单屏未渲染: %s", out)
		}
	})
}

func TestAppScreensRenderEN(t *testing.T) {
	withLang("en", func() {
		a := sizedApp(t)
		out := a.View()
		// 顶部标签与底部提示应为英文
		for _, want := range []string{"Tasks", "New", "About", "BTAB", "report", "quit"} {
			if !strings.Contains(out, want) {
				t.Fatalf("英文界面缺少 %q:\n%s", want, out)
			}
		}
		// 任务屏不应再出现中文标签
		if strings.Contains(out, "任务") || strings.Contains(out, "新建分析") {
			t.Fatalf("英文模式仍渲染中文:\n%s", out)
		}
	})
}

func TestTabNavigation(t *testing.T) {
	withLang("en", func() {
		a := sizedApp(t)
		// 数字键切换主屏
		m, _ := a.Update(key("2"))
		a = m.(app)
		if a.screen != scrNew {
			t.Fatalf("key 2 should go to form, got screen %d", a.screen)
		}
		// 表单内数字键不切换（留给输入控件）
		m, _ = a.Update(key("3"))
		a = m.(app)
		if a.screen != scrNew {
			t.Fatalf("digit keys inside form should not switch screens")
		}
		// esc 发出 navTasksMsg（运行时再派发；测试中手动投递）
		m, _ = a.Update(navTasksMsg{})
		a = m.(app)
		m, _ = a.Update(key("3"))
		a = m.(app)
		if a.screen != scrAbout {
			t.Fatalf("key 3 should go to about, got screen %d", a.screen)
		}
		m, _ = a.Update(key("1"))
		a = m.(app)
		if a.screen != scrTasks {
			t.Fatalf("key 1 should go to tasks, got screen %d", a.screen)
		}
		// tab 键从任务屏发出 navNewMsg
		_, cmd := a.tasks.Update(key("tab"))
		if cmd == nil {
			t.Fatal("tab on tasks should produce a command")
		}
		if _, ok := cmd().(navNewMsg); !ok {
			t.Fatalf("tab should emit navNewMsg, got %T", cmd())
		}
		m, _ = a.Update(navNewMsg{})
		a = m.(app)
		if a.screen != scrNew {
			t.Fatalf("navNewMsg should go to form, got screen %d", a.screen)
		}
	})
}

func TestFormModel(t *testing.T) {
	withLang("en", func() {
		m := newFormModel(120, 40)
		// 默认方法未勾选
		if sel := m.selectedMethods(); len(sel) != 0 {
			t.Fatalf("methods should default empty: %v", sel)
		}
		// tab 循环焦点
		m2, _ := m.Update(key("tab"))
		if m2.focus != fInput {
			t.Fatalf("tab should move focus to input, got %d", m2.focus)
		}
		// 回到 mode，切换输入方式
		m2, _ = m2.Update(key("shift+tab"))
		if m2.focus != fMode {
			t.Fatalf("shift+tab back to mode, got %d", m2.focus)
		}
		m2, _ = m2.Update(key(" "))
		if m2.mode != 1 {
			t.Fatalf("space should toggle mode, got %d", m2.mode)
		}
		// 跳到 methods，勾选第一个
		m2, _ = m2.Update(key("tab"))
		m2, _ = m2.Update(key("tab"))
		if m2.focus != fMethods {
			t.Fatalf("focus should be methods, got %d", m2.focus)
		}
		m2, _ = m2.Update(key(" "))
		if sel := m2.selectedMethods(); len(sel) != 1 {
			t.Fatalf("one method should be selected: %v", sel)
		}
		// View 渲染不 panic 且含关键区块
		out := m2.View()
		for _, want := range []string{"Input", "Methods", "Analyze"} {
			if !strings.Contains(out, want) {
				t.Fatalf("form view missing %q:\n%s", want, out)
			}
		}
	})
}

func TestProgressBar(t *testing.T) {
	b := progressBar(3, 4, 20)
	// 含填充与空槽字符
	if !strings.Contains(b, "█") || !strings.Contains(b, "░") {
		t.Fatalf("progress bar missing blocks: %q", b)
	}
	// done > total 截断
	b = progressBar(10, 4, 10)
	if strings.Contains(b, "░") {
		t.Fatalf("full bar should have no empty slots: %q", b)
	}
	// total=0 不 panic
	_ = progressBar(0, 0, 10)
}

func TestRunningScreen(t *testing.T) {
	withLang("en", func() {
		rm := newRunModel(1, nil, 120, 30) // prog=nil → Snapshot 安全返回零值
		rm2, _ := rm.Update(runTickMsg(time.Now()))
		out := rm2.View()
		// 无 db 环境下仍应渲染进度区（spinner/bar/steps）
		if !strings.Contains(out, "█") && !strings.Contains(out, "░") {
			t.Fatalf("running view missing progress bar:\n%s", out)
		}
	})
}

func TestRenderReport(t *testing.T) {
	task := &db.AnalyzeTask{Id: 1, Name: "x", InputType: "text", State: db.PAStateFinish, Risk: true, Verdict: "检出风险：sqli"}
	task.CreatedAt = time.Now()
	rep := &analyze.Report{
		Risk:    true,
		Verdict: "检出风险：sqli",
		Types:   []string{"sqli"},
		Steps:   []analyze.Step{{Name: "样本归档", Status: "ok", Detail: "ok", Ms: 3}},
	}
	withLang("zh", func() {
		for _, styled := range []bool{true, false} {
			lines := RenderReport(task, rep, styled)
			joined := strings.Join(lines, "\n")
			if !strings.Contains(joined, "sqli") || !strings.Contains(joined, "样本归档") {
				t.Fatalf("渲染缺失内容 styled=%v", styled)
			}
			if !styled && strings.Contains(joined, "\x1b[") {
				t.Fatal("styled=false 不应包含 ANSI 转义")
			}
		}
	})
	withLang("en", func() {
		lines := RenderReport(task, rep, false)
		joined := strings.Join(lines, "\n")
		if !strings.Contains(joined, "Risk detected") || !strings.Contains(joined, "Analysis steps") {
			t.Fatalf("英文报告渲染缺失:\n%s", joined)
		}
	})
}
