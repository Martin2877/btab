package entry

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Martin2877/blue-team-box/api/routers/v2/risk"
	"github.com/Martin2877/blue-team-box/pkg/bench"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/urfave/cli/v2"
)

// btab bench — 检测能力基准评测：外置结构化数据集 → 检出率/准确率/误报率
func benchCmd() *cli.Command {
	return &cli.Command{
		Name:  "bench",
		Usage: i18n.T("检测能力基准评测（--dataset 外置数据集）"),
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "dataset", Aliases: []string{"corpus"}, Usage: i18n.T("数据集文件（.jsonl/.json/.csv，每样本含 feature+label 字段；tools/fetch_corpus.sh 可生成）")},
			&cli.BoolFlag{Name: "verbose", Aliases: []string{"v"}, Usage: i18n.T("列出全部失败样本")},
			&cli.BoolFlag{Name: "json", Usage: i18n.T("以 JSON 输出评测结果")},
			&cli.StringFlag{Name: "out", Aliases: []string{"o"}, Usage: i18n.T("将 JSON 结果写入文件")},
		},
		Action: runBench,
	}
}

func runBench(c *cli.Context) error {
	if err := checkArgs(c, 0); err != nil {
		return err
	}
	initCLI()

	ds := c.String("dataset")
	if ds == "" {
		return fail(fmt.Errorf("%s", i18n.T("请用 --dataset 指定数据集文件（.jsonl/.json/.csv）")))
	}
	samples, err := bench.LoadFile(ds)
	if err != nil {
		return fail(err)
	}
	if len(samples) == 0 {
		return fail(fmt.Errorf("%s", i18n.T("数据集为空")))
	}

	res := bench.Run(samples, func(s bench.Sample) (bool, string) {
		r := risk.DetectContent(s.Feature)
		return r.Found, r.Type
	})

	if out := c.String("out"); out != "" {
		data, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return fail(err)
		}
		if err := os.WriteFile(out, data, 0644); err != nil {
			return fail(err)
		}
		fmt.Fprintln(os.Stderr, i18n.Tf("结果已写入 %s", out))
	}
	if c.Bool("json") {
		return writeJSON(res)
	}
	printBench(res, c.Bool("verbose"))
	return nil
}

func printBench(res bench.Result, verbose bool) {
	fmt.Printf("\n  BTAB bench   %s\n\n", i18n.Tf("样本 %d 条（攻击 %d / 良性 %d）", res.Total, res.Attack, res.Benign))
	fmt.Printf("  %s   %s   %s   %s   %s\n",
		i18n.Tf("检出率 %.1f%%", res.Recall*100),
		i18n.Tf("精确率 %.1f%%", res.Precision*100),
		i18n.Tf("误报率 %.1f%%", res.FPR*100),
		i18n.Tf("准确率 %.1f%%", res.Accuracy*100),
		i18n.Tf("F1 %.3f", res.F1))
	fmt.Printf("  %s\n\n", i18n.Tf("TP=%d FP=%d FN=%d TN=%d", res.TP, res.FP, res.FN, res.TN))

	fmt.Printf("  %-12s %-6s %-9s %-9s %-9s\n",
		i18n.T("类别"), i18n.T("样本"), i18n.T("检出%"), i18n.T("判对%"), i18n.T("误报%"))
	missN := 0
	for _, f := range res.Families {
		missN += len(f.Missed) + len(f.Mismatched)
		fpr := "-"
		if bench.IsBenign(f.Label) {
			fpr = fmt.Sprintf("%.0f%%", f.Recall*100) // 良性族：Detected/Total 即误报率
		}
		fmt.Printf("  %-12s %-6d %-9s %-9s %-9s\n",
			f.Label, f.Total,
			fmt.Sprintf("%.0f%%", f.Recall*100),
			fmt.Sprintf("%.0f%%", f.TypeAcc*100), fpr)
		if verbose {
			for _, m := range f.Missed {
				fmt.Printf("      %s\n", i18n.Tf("漏报 %s（期望 %s）", m.ID, m.Expected))
			}
			for _, m := range f.Mismatched {
				fmt.Printf("      %s\n", i18n.Tf("误分类 %s：期望 %s，判定 %s", m.ID, m.Expected, m.Got))
			}
		}
	}
	if !verbose && missN > 0 {
		fmt.Printf("\n  %s\n", i18n.Tf("共 %d 条漏报/误分类，加 -v 查看明细", missN))
	}
	fmt.Println()
}
