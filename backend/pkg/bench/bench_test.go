package bench

import (
	"os"
	"path/filepath"
	"testing"
)

// 模拟检测器：按样本 feature 内容决定判定（可控输入验证指标计算）
func fakeDetect(s Sample) (bool, string) {
	switch s.Feature {
	case "attack-right":
		return true, "sqli"
	case "attack-wrong":
		return true, "xss"
	case "attack-miss":
		return false, ""
	case "benign-ok":
		return false, ""
	case "benign-fp":
		return true, "sqli"
	}
	return false, ""
}

func TestRunMetrics(t *testing.T) {
	samples := []Sample{
		{Label: "sqli", ID: "sqli/1", Feature: "attack-right"},
		{Label: "sqli", ID: "sqli/2", Feature: "attack-wrong"},
		{Label: "sqli", ID: "sqli/3", Feature: "attack-miss"},
		{Label: "benign", ID: "benign/1", Feature: "benign-ok"},
		{Label: "benign", ID: "benign/2", Feature: "benign-fp"},
	}
	r := Run(samples, fakeDetect)

	if r.Total != 5 || r.Attack != 3 || r.Benign != 2 {
		t.Fatalf("counts: %+v", r)
	}
	// TP=2(检出两条), FN=1, FP=1, TN=1
	if r.TP != 2 || r.FN != 1 || r.FP != 1 || r.TN != 1 {
		t.Fatalf("confusion: %+v", r)
	}
	assertF := func(name string, got, want float64) {
		if got < want-0.001 || got > want+0.001 {
			t.Fatalf("%s=%f want %f", name, got, want)
		}
	}
	assertF("recall", r.Recall, 2.0/3)
	assertF("precision", r.Precision, 2.0/3)
	assertF("fpr", r.FPR, 0.5)
	assertF("accuracy", r.Accuracy, 3.0/5)
	assertF("f1", r.F1, 2.0/3)

	// sqli 族：3 样本，检出 2，判对 1
	var sqli *FamilyStat
	var benign *FamilyStat
	for i := range r.Families {
		if r.Families[i].Label == "sqli" {
			sqli = &r.Families[i]
		}
		if r.Families[i].Label == "benign" {
			benign = &r.Families[i]
		}
	}
	if sqli == nil || sqli.Total != 3 || sqli.Detected != 2 || sqli.Correct != 1 {
		t.Fatalf("sqli family: %+v", sqli)
	}
	if len(sqli.Missed) != 1 || len(sqli.Mismatched) != 1 {
		t.Fatalf("sqli miss lists: %+v", sqli)
	}
	if sqli.Missed[0].ID != "sqli/3" || sqli.Mismatched[0].ID != "sqli/2" {
		t.Fatalf("sqli miss ids: %+v", sqli)
	}
	if benign == nil || benign.Detected != 1 || benign.Correct != 1 {
		t.Fatalf("benign family: %+v", benign)
	}
}

func TestMatchTypeAndBenign(t *testing.T) {
	if !IsBenign("benign") || !IsBenign("NORMAL") || IsBenign("sqli") {
		t.Fatal("IsBenign")
	}
	if !matchType("attack", "xss") || matchType("sqli", "xss") || !matchType("sqli", "sqli") {
		t.Fatal("matchType")
	}
}

func write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadJSONL(t *testing.T) {
	p := write(t, "ds.jsonl", `
# 注释行应跳过
{"id":"a1","label":"SQLI","feature":"1' OR '1'='1"}
{"label":"benign","feature":"GET /index.html"}
`)
	samples, err := LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 2 {
		t.Fatalf("got %d samples", len(samples))
	}
	// 按 id 排序：a1 < ds.jsonl:3；label 归一为小写；缺省 id 自动补 <file>:<line>
	if samples[0].ID != "a1" || samples[0].Label != "sqli" {
		t.Fatalf("sample0: %+v", samples[0])
	}
	if samples[1].Label != "benign" || samples[1].ID == "" {
		t.Fatalf("sample1: %+v", samples[1])
	}
}

func TestLoadJSON(t *testing.T) {
	p := write(t, "ds.json", `{"samples":[{"feature":"x","label":"xss"},{"feature":"y","label":"benign"}]}`)
	samples, err := LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 2 || samples[1].Label != "benign" || samples[0].Label != "xss" {
		t.Fatalf("samples: %+v", samples)
	}
}

func TestLoadCSV(t *testing.T) {
	p := write(t, "ds.csv", "id,feature,label,type\nw1,\"eval($_POST['x'])\",webshell,file\n,SELECT 1,sqli,\n")
	samples, err := LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 2 {
		t.Fatalf("got %d samples", len(samples))
	}
	if samples[0].Label != "sqli" || samples[0].ID == "" {
		t.Fatalf("sample0: %+v", samples[0])
	}
	if samples[1].ID != "w1" || samples[1].Type != "file" {
		t.Fatalf("sample1: %+v", samples[1])
	}
}

func TestLoadFileErrors(t *testing.T) {
	if _, err := LoadFile(filepath.Join(t.TempDir(), "nope.jsonl")); err == nil {
		t.Fatal("missing file should error")
	}
	if _, err := LoadFile(write(t, "ds.txt", "x")); err == nil {
		t.Fatal("unsupported ext should error")
	}
	if _, err := LoadFile(write(t, "ds.csv", "a,b\n1,2\n")); err == nil {
		t.Fatal("csv without feature/label header should error")
	}
	if _, err := LoadFile(write(t, "ds.jsonl", "{\"label\":\"sqli\"}\n")); err == nil {
		t.Fatal("missing feature should error")
	}
	if _, err := LoadFile(write(t, "ds.jsonl", "{\"feature\":\"x\"}\n")); err == nil {
		t.Fatal("missing label should error")
	}
}
