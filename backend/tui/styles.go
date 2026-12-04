package tui

import (
	"fmt"

	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/charmbracelet/lipgloss"
)

// 配色：蓝队工具风格，深色终端优先；样式在 CLI 非 TTY 输出时会被禁用（styled=false）
var (
	colorTitle   = lipgloss.Color("63")  // 紫
	colorAccent  = lipgloss.Color("39")  // 蓝
	colorOK      = lipgloss.Color("42")  // 绿
	colorHit     = lipgloss.Color("196") // 红
	colorErr     = lipgloss.Color("203") // 橙红
	colorSkip    = lipgloss.Color("244") // 灰
	colorWarn    = lipgloss.Color("214") // 橙
	colorDim     = lipgloss.Color("240")
	colorBadgeBg = lipgloss.Color("52")

	styleTitle       = lipgloss.NewStyle().Bold(true).Foreground(colorTitle)
	styleHeader      = lipgloss.NewStyle().Bold(true).Foreground(colorAccent)
	styleDim         = lipgloss.NewStyle().Foreground(colorDim)
	styleOK          = lipgloss.NewStyle().Foreground(colorOK)
	styleHit         = lipgloss.NewStyle().Bold(true).Foreground(colorHit)
	styleErr         = lipgloss.NewStyle().Foreground(colorErr)
	styleSkip        = lipgloss.NewStyle().Foreground(colorSkip)
	styleWarn        = lipgloss.NewStyle().Foreground(colorWarn)
	styleVerdictRisk = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("231")).Background(colorBadgeBg).Padding(0, 1)
	styleVerdictSafe = lipgloss.NewStyle().Bold(true).Foreground(colorOK)
	styleKey         = lipgloss.NewStyle().Bold(true).Foreground(colorAccent)
	styleTag         = lipgloss.NewStyle().Foreground(lipgloss.Color("229")).Background(lipgloss.Color("57")).Padding(0, 1)

	// 框架组件：顶部标签页 / 底部按键提示 / 进度条 / 面板边框
	styleTab       = lipgloss.NewStyle().Foreground(colorDim).Padding(0, 2)
	styleTabActive = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(colorAccent).Padding(0, 2)
	stylePanel     = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorDim).Padding(0, 1)
	stylePanelOn   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorAccent).Padding(0, 1)
	styleBarFill   = lipgloss.NewStyle().Foreground(colorAccent)
	styleBarEmpty  = lipgloss.NewStyle().Foreground(lipgloss.Color("238"))
	styleFooter    = lipgloss.NewStyle().Foreground(colorDim).BorderTop(true).BorderStyle(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color("238"))
)

// severityColor 检出等级 → 颜色
func severityColor(sev string) lipgloss.Color {
	switch sev {
	case "critical":
		return lipgloss.Color("201") // 品红
	case "high":
		return colorHit
	case "medium":
		return colorWarn
	case "low":
		return lipgloss.Color("220") // 黄
	default:
		return colorSkip // info / 空
	}
}

// sty 返回 styled=false 时的无样式渲染（纯文本），供管道输出
func sty(s lipgloss.Style, styled bool) lipgloss.Style {
	if styled {
		return s
	}
	return lipgloss.NewStyle()
}

// statusIcon 步骤状态 → 图标+颜色
func statusIcon(status string, styled bool) (icon string, s lipgloss.Style) {
	switch status {
	case "hit":
		return "✦", sty(styleHit, styled)
	case "error":
		return "✗", sty(styleErr, styled)
	case "skip":
		return "○", sty(styleSkip, styled)
	default:
		return "✓", sty(styleOK, styled)
	}
}

// stateText 任务状态（db.PAState*）→ 本地化文本+颜色
func stateText(state int, styled bool) string {
	var text string
	var s lipgloss.Style
	switch state {
	case db.PAStateRunning:
		text, s = i18n.T("运行中"), styleWarn
	case db.PAStateFinish:
		text, s = i18n.T("完成"), styleOK
	case db.PAStateFailed:
		text, s = i18n.T("失败"), styleErr
	default:
		text, s = i18n.T("状态")+fmt.Sprint(state), styleDim
	}
	return sty(s, styled).Render(text)
}
