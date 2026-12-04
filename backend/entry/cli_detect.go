package entry

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/api/routers/v2/risk"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/Martin2877/blue-team-box/tui"
	"github.com/urfave/cli/v2"
)

// btab detect — 载荷快速检测：自动分类（webshell/bash/log4j2/sqli/xss/nuclei 特征）
// 或用 --engines 指定单引擎检测
func detectCmd() *cli.Command {
	return &cli.Command{
		Name:      "detect",
		Usage:     i18n.T("载荷检测：自动识别载荷类别，或用 -e 指定引擎（sqli/xss/bash/webshell）"),
		ArgsUsage: i18n.T("[载荷内容]"),
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "content", Aliases: []string{"c"}, Usage: i18n.T("载荷内容")},
			&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: i18n.T("从文件读取载荷")},
			&cli.BoolFlag{Name: "stdin", Usage: i18n.T("从标准输入读取")},
			&cli.StringFlag{Name: "engines", Aliases: []string{"e"}, Usage: i18n.T("指定引擎，逗号分隔：sqli,xss,bash,webshell（留空=自动分类）")},
			&cli.BoolFlag{Name: "url-decode", Usage: i18n.T("检测前先做 URL 解码")},
			&cli.BoolFlag{Name: "hex", Usage: i18n.T("输入为 hex 编码字节（如 tcp.payload）")},
			&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出结果")},
		},
		Action: runDetect,
	}
}

func runDetect(c *cli.Context) error {
	if err := checkArgs(c, 1); err != nil {
		return err
	}
	initCLI()
	content, err := detectInput(c)
	if err != nil {
		return fail(err)
	}
	if c.Bool("hex") {
		content = hexClean(content)
	}
	if c.Bool("url-decode") {
		if d, err := url.QueryUnescape(content); err == nil {
			content = d
		}
	}

	engines := csvList(c.String("engines"))
	styled := stdoutTTY() && !c.Bool("json")

	if len(engines) == 0 {
		// 自动分类（webshell/bash/log4j2/sqli/xss/nuclei 特征）
		res := risk.DetectContent(content)
		if c.Bool("json") {
			if err := writeJSON(res); err != nil {
				return fail(err)
			}
		} else {
			printLines(tui.RenderDetectResult(&res, styled))
		}
		if res.Found {
			return cli.Exit("", 3)
		}
		return nil
	}

	// 指定引擎检测
	items, summary := analyze.DetectEngines(content, engines)
	if c.Bool("json") {
		out := map[string]interface{}{"risk": len(summary) > 0}
		for k, v := range items {
			out[k] = v
		}
		out["summary"] = summaryText(summary)
		if err := writeJSON(out); err != nil {
			return fail(err)
		}
		if len(summary) > 0 {
			return cli.Exit("", 3)
		}
		return nil
	}
	// 稳定的输出顺序
	for _, e := range []string{"webshell", "bash", "sqli", "xss"} {
		it, ok := items[e]
		if !ok {
			continue
		}
		mark := "○"
		if it.Found {
			mark = "●"
		}
		fmt.Printf("  %s %-10s found=%v  %s\n", mark, e, it.Found, it.Message)
	}
	fmt.Println(summaryText(summary))
	if len(summary) > 0 {
		return cli.Exit("", 3)
	}
	return nil
}

func summaryText(parts []string) string {
	if len(parts) > 0 {
		return i18n.T("检测到攻击: ") + strings.Join(parts, "、")
	}
	return i18n.T("未检测到攻击特征")
}

// hexClean 把 hex 文本还原为字节串（容忍空白/分隔符）；不全是 hex 的输入原样返回
func hexClean(content string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
			return r
		}
		return -1
	}, content)
	if clean == "" {
		return content
	}
	if b, err := hex.DecodeString(clean); err == nil {
		return string(b)
	}
	return content
}

func detectInput(c *cli.Context) (string, error) {
	if v := c.String("content"); v != "" {
		return v, nil
	}
	if p := c.String("file"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	if p := c.Args().First(); p != "" {
		if _, err := os.Stat(p); err == nil {
			b, err := os.ReadFile(p)
			if err != nil {
				return "", err
			}
			return string(b), nil
		}
		return p, nil
	}
	if c.Bool("stdin") || stdinPiped() {
		data, err := readStdin()
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(data) == "" {
			return "", errors.New(i18n.T("标准输入为空"))
		}
		return data, nil
	}
	return "", errors.New(i18n.T("缺少输入：-c 内容 / -f 文件 / --stdin"))
}
