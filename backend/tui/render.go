package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/api/routers/v2/risk"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// RenderReport 把一键分析报告渲染为带样式的文本行（styled=false 输出纯文本）。
// CLI 的 analyze/task show 与 TUI 的报告视图共用。
func RenderReport(t *db.AnalyzeTask, rep *analyze.Report, styled bool) []string {
	var out []string
	h := sty(styleHeader, styled)

	if t != nil {
		out = append(out,
			h.Render(i18n.T("任务"))+fmt.Sprintf(" #%d  %s", t.Id, t.Name),
			fmt.Sprintf("%s %s    %s %s    %s %s    %s %s",
				sty(styleDim, styled).Render(i18n.T("类型")), t.InputType,
				sty(styleDim, styled).Render(i18n.T("输入")), t.InputName,
				sty(styleDim, styled).Render(i18n.T("状态")), stateText(t.State, styled),
				sty(styleDim, styled).Render(i18n.T("大小")), humanSize(t.InputSize)),
			fmt.Sprintf("%s %s", sty(styleDim, styled).Render(i18n.T("时间")), t.CreatedAt.Format("2006-01-02 15:04:05")),
			"",
		)
	}

	// 结论
	verdict := ""
	if t != nil {
		verdict = t.Verdict
	}
	if verdict == "" && rep != nil {
		verdict = rep.Verdict
	}
	if (rep != nil && rep.Risk) || (t != nil && t.Risk) {
		out = append(out, sty(styleVerdictRisk, styled).Render(" "+i18n.T("检出风险")+" ")+"  "+strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(verdict, i18n.T("检出风险")), "检出风险"), "："))
	} else {
		out = append(out, sty(styleVerdictSafe, styled).Render("✓ ")+verdict)
	}
	if rep == nil {
		return out
	}
	out = append(out, "")

	// 分析步骤
	if len(rep.Steps) > 0 {
		out = append(out, h.Render(i18n.T("分析过程")))
		for _, s := range rep.Steps {
			out = append(out, RenderStepLine(s, styled)...)
		}
		out = append(out, "")
	}

	// 判定类别
	if len(rep.Types) > 0 {
		var tags []string
		for _, tp := range rep.Types {
			tags = append(tags, sty(styleTag, styled).Render(" "+tp+" "))
		}
		out = append(out, h.Render(i18n.T("判定类别"))+"  "+strings.Join(tags, " "), "")
	}

	// 载荷识别明细
	if len(rep.Items) > 0 {
		out = append(out, h.Render(i18n.T("载荷识别明细")))
		for _, it := range rep.Items {
			mark, ms := "  ", sty(styleSkip, styled)
			if it.Found {
				mark, ms = "● ", sty(styleHit, styled)
			}
			line := fmt.Sprintf("  %s%-14s %s  %v", ms.Render(mark), i18n.T(it.Title), i18n.Tf("命中=%v 置信=%d", it.Found, it.Score), clip(fmt.Sprint(it.Result), 140))
			out = append(out, line)
		}
		out = append(out, "")
	}

	// 检出事件
	if len(rep.Events) > 0 {
		out = append(out, h.Render(fmt.Sprintf("%s (%d)", i18n.T("检出事件"), len(rep.Events))))
		for _, ev := range rep.Events {
			sev := ev.Severity
			if sev == "" {
				sev = "info"
			}
			badge := sty(lipgloss.NewStyle().Bold(true).Foreground(severityColor(sev)), styled).Render(fmt.Sprintf("%-8s", sev))
			src := ""
			if len(ev.Src) > 0 {
				src = " " + strings.Join(ev.Src, ",")
				if len(ev.Dst) > 0 {
					src += "→" + strings.Join(ev.Dst, ",")
				}
			}
			out = append(out, fmt.Sprintf("  %s %s%s", badge, ev.Name, sty(styleDim, styled).Render(src)))
			if ev.Desc != "" {
				out = append(out, "      "+sty(styleDim, styled).Render(clip(ev.Desc, 200)))
			}
		}
		out = append(out, "")
	}

	// HTTP 解析摘要
	if rep.HTTP != nil {
		out = append(out, h.Render(i18n.T("HTTP 深度解析")))
		for _, line := range flattenMap("  ", rep.HTTP) {
			out = append(out, line)
		}
		out = append(out, "")
	}

	// 日志概览
	if rep.Log != nil {
		out = append(out, h.Render(i18n.T("日志梳理概览")))
		for _, line := range flattenMap("  ", rep.Log) {
			out = append(out, line)
		}
		out = append(out, "")
	}

	if rep.Flows > 0 {
		out = append(out, h.Render(i18n.T("流量会话"))+"  "+i18n.Tf("提取 HTTP 会话 %d 条", rep.Flows), "")
	}

	if len(rep.Errors) > 0 {
		out = append(out, sty(styleErr, styled).Render(i18n.T("错误")))
		for _, e := range rep.Errors {
			out = append(out, "  "+e)
		}
	}
	return out
}

// padCell 按终端显示宽度补齐/截断单元格文本，避免中文宽度导致表格错位。
func padCell(s string, width int) string {
	if runewidth.StringWidth(s) > width {
		return runewidth.Truncate(s, width, "")
	}
	return s + strings.Repeat(" ", width-runewidth.StringWidth(s))
}

// RenderStepLine 单条分析步骤行（实时进度与报告视图共用）
func RenderStepLine(s analyze.Step, styled bool) []string {
	icon, is := statusIcon(s.Status, styled)
	ms := fmt.Sprintf("%dms", s.Ms)
	if s.Ms >= 1000 {
		ms = fmt.Sprintf("%.1fs", float64(s.Ms)/1000)
	}
	return []string{fmt.Sprintf("  %s %s %8s  %s", is.Render(icon), padCell(s.Name, 14), sty(styleDim, styled).Render(ms), s.Detail)}
}

// flattenMap 把 map[string]interface{} 摘要展开为 "  key: value" 行
func flattenMap(indent string, v interface{}) []string {
	var out []string
	switch m := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			switch val := m[k].(type) {
			case map[string]interface{}, []interface{}:
				out = append(out, indent+k+":")
				out = append(out, flattenMap(indent+"  ", val)...)
			default:
				out = append(out, fmt.Sprintf("%s%s: %v", indent, k, val))
			}
		}
	case []interface{}:
		for i, e := range m {
			if i >= 20 {
				out = append(out, fmt.Sprintf(i18n.T("%s… 共 %d 项"), indent, len(m)))
				break
			}
			switch e.(type) {
			case map[string]interface{}, []interface{}:
				out = append(out, fmt.Sprintf("%s[%d]", indent, i))
				out = append(out, flattenMap(indent+"  ", e)...)
			default:
				out = append(out, fmt.Sprintf("%s%v", indent, e))
			}
		}
	default:
		out = append(out, fmt.Sprintf("%s%v", indent, v))
	}
	return out
}

// RenderDetectResult 载荷分类识别结果（risk.DetectContent）渲染
func RenderDetectResult(res *risk.DetectResult, styled bool) []string {
	var out []string
	h := sty(styleHeader, styled)
	if res.Found {
		out = append(out, sty(styleVerdictRisk, styled).Render(" "+i18n.T("检出风险")+" ")+"  "+i18n.T("识别为 ")+i18n.T(res.Title))
	} else {
		out = append(out, sty(styleVerdictSafe, styled).Render("✓ ")+i18n.T("未识别出攻击类别"))
	}
	out = append(out, "", h.Render(i18n.T("引擎明细")))
	for _, it := range res.Items {
		mark, ms := "○ ", sty(styleSkip, styled)
		if it.Found {
			mark, ms = "● ", sty(styleHit, styled)
		}
		out = append(out, fmt.Sprintf("  %s%-14s %s  %v",
			ms.Render(mark), i18n.T(it.Title), i18n.Tf("命中=%v 置信=%d", it.Found, it.Score), clip(fmt.Sprint(it.Result), 160)))
	}
	return out
}

func clip(s string, n int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	if runewidth.StringWidth(s) > n {
		return runewidth.Truncate(s, n, "…")
	}
	return s
}

func humanSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}
