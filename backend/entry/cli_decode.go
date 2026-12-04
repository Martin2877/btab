package entry

import (
	"fmt"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/urfave/cli/v2"
)

// btab decode — 载荷解码：base64 / base64url / url / hex / java 序列化
func decodeCmd() *cli.Command {
	return &cli.Command{
		Name:      "decode",
		Usage:     i18n.T("载荷解码：auto（全部尝试）| base64 | base64url | url | hex | java"),
		ArgsUsage: i18n.T("[载荷内容]"),
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "encoding", Aliases: []string{"e"}, Value: "auto", Usage: i18n.T("解码方式")},
			&cli.StringFlag{Name: "file", Aliases: []string{"f"}, Usage: i18n.T("从文件读取内容")},
			&cli.BoolFlag{Name: "hex-input", Usage: i18n.T("输入为 hex 编码字节")},
			&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出")},
		},
		Action: runDecode,
	}
}

func runDecode(c *cli.Context) error {
	if err := checkArgs(c, 1); err != nil {
		return err
	}
	initCLI()
	content, err := detectInput(c)
	if err != nil {
		return fail(err)
	}
	if c.Bool("hex-input") {
		content = hexClean(content)
	}
	results, err := analyze.DecodeContent(content, c.String("encoding"))
	if err != nil {
		return fail(err)
	}
	if c.Bool("json") {
		return writeJSON(map[string]interface{}{"results": results})
	}
	if len(results) == 0 {
		fmt.Println(i18n.T("未能解码"))
		return nil
	}
	for _, r := range results {
		if r.Success {
			fmt.Printf("── %s ──\n%s\n\n", r.Encoding, r.Output)
		} else {
			fmt.Printf("── %s%s──\n\n", r.Encoding, i18n.Tf("（失败: %s）", r.Note))
		}
	}
	return nil
}
