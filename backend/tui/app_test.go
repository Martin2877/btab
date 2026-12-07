package tui

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-runewidth"
	reflowansi "github.com/muesli/reflow/ansi"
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
		for _, want := range []string{"Tasks", "New", "About", "BTAB", "open", "quit"} {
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
		// 初始聚焦文件路径，tab 依次进入文本/方法/提交
		if m.focus != fPath {
			t.Fatalf("initial focus should be path input, got %d", m.focus)
		}
		m2, _ := m.Update(key("tab"))
		if m2.focus != fText {
			t.Fatalf("tab should move focus to text input, got %d", m2.focus)
		}
		m2, _ = m2.Update(key("tab"))
		if m2.focus != fMethods {
			t.Fatalf("tab should move focus to methods, got %d", m2.focus)
		}
		m2, _ = m2.Update(key("shift+tab"))
		if m2.focus != fText {
			t.Fatalf("shift+tab should return to text input, got %d", m2.focus)
		}
		// 跳到 methods，勾选第一个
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
		for _, want := range []string{"File Path", "Methods", "Analyze"} {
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

func TestDisplayWidthHelpers(t *testing.T) {
	clipped := clip("SQL注入攻击任务名称很长需要截断", 10)
	if !utf8.ValidString(clipped) {
		t.Fatalf("clip produced invalid utf8: %q", clipped)
	}
	if got := runewidth.StringWidth(clipped); got > 10 {
		t.Fatalf("clip width %d > 10: %q", got, clipped)
	}
	padded := padCell("SQL注入", 10)
	if got := runewidth.StringWidth(padded); got != 10 {
		t.Fatalf("padCell width=%d want 10", got)
	}
}

func TestTasksFilterAndUnicodeRows(t *testing.T) {
	tm := newTasksModel()
	tm, _ = tm.updateSize(100, 30)
	tm.tasks = []db.AnalyzeTask{
		{Id: 1, Name: "SQL注入攻击复盘", InputType: "text", State: db.PAStateFinish, Risk: true, Verdict: "检出SQL注入风险"},
		{Id: 2, Name: "normal access log", InputType: "log", State: db.PAStateFinish, Verdict: "未发现明显风险"},
	}
	if got := len(tm.rows()); got != 2 {
		t.Fatalf("rows=%d want 2", got)
	}
	tm.filter.SetValue("sql")
	if got := len(tm.rows()); got != 1 {
		t.Fatalf("filtered rows=%d want 1", got)
	}
	for _, row := range tm.rows() {
		for _, cell := range row {
			if !utf8.ValidString(cell) {
				t.Fatalf("row cell is invalid utf8: %q", cell)
			}
		}
	}
}

func TestSmallTerminalFallback(t *testing.T) {
	withLang("en", func() {
		a := sizedApp(t)
		a.w, a.h = 50, 12
		out := a.View()
		if !strings.Contains(out, "terminal too small") {
			t.Fatalf("small terminal fallback missing:\n%s", out)
		}
	})
}

func TestRenderStepLinePlainOutput(t *testing.T) {
	line := RenderStepLine(analyze.Step{Name: "载荷检测", Status: "hit", Detail: "SQL注入", Ms: 12}, false)[0]
	if strings.Contains(line, "\x1b[") {
		t.Fatalf("plain output contains ANSI: %q", line)
	}
	if !utf8.ValidString(line) {
		t.Fatalf("plain output invalid utf8: %q", line)
	}
}

func TestTerminalFrameBoundsAndNoOverlapArtifacts(t *testing.T) {
	withLang("en", func() {
		a := sizedApp(t)
		out := a.View()
		lines := strings.Split(out, "\n")
		if len(lines) > a.h-1 {
			t.Fatalf("rendered %d lines, want at most %d", len(lines), a.h-1)
		}
		for i, line := range lines {
			if w := reflowansi.PrintableRuneWidth(line); w > a.w {
				t.Fatalf("line %d width %d exceeds terminal width %d: %q", i, w, a.w, line)
			}
		}

		long := strings.Repeat("长", 200)
		clipped := fitTerminalLine(long, 40)
		if got := reflowansi.PrintableRuneWidth(clipped); got != 40 {
			t.Fatalf("fitTerminalLine width=%d want 40", got)
		}
		if !utf8.ValidString(clipped) {
			t.Fatalf("fitTerminalLine invalid utf8: %q", clipped)
		}

		body := fitBody("short", 80, a.bodyHeight())
		if got := len(strings.Split(body, "\n")); got != a.bodyHeight() {
			t.Fatalf("fitBody lines=%d want %d", got, a.bodyHeight())
		}
	})
}

func TestTabCyclesPrimaryScreens(t *testing.T) {
	withLang("en", func() {
		a := sizedApp(t)
		m, _ := a.Update(key("tab"))
		a = m.(app)
		if a.screen != scrNew {
			t.Fatalf("tab from tasks should open new analysis, got %d", a.screen)
		}
		// 表单内 tab 留给表单焦点；返回任务后 detail/about 的 tab 也回到任务屏。
		m, _ = a.Update(navTasksMsg{})
		a = m.(app)
		a = a.goAbout()
		m, _ = a.Update(key("tab"))
		a = m.(app)
		if a.screen != scrTasks {
			t.Fatalf("tab from about should return to tasks, got %d", a.screen)
		}
	})
}
