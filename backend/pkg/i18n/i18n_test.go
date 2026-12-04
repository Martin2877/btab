package i18n

import (
	"os"
	"path/filepath"
	"testing"
)

func withLang(l string, fn func()) {
	old := Lang()
	Set(l)
	defer Set(old)
	fn()
}

func TestSetAndLang(t *testing.T) {
	for _, in := range []string{"zh", "zh-CN", "zh_CN", "ZH", "zh_TW"} {
		Set(in)
		if Lang() != "zh" {
			t.Fatalf("Set(%q) -> lang=%s, want zh", in, Lang())
		}
	}
	for _, in := range []string{"en", "en-US", "", "fr", "C"} {
		Set(in)
		if Lang() != "en" {
			t.Fatalf("Set(%q) -> lang=%s, want en", in, Lang())
		}
	}
}

func TestT(t *testing.T) {
	withLang("en", func() {
		if got := T("检出风险"); got != "Risk detected" {
			t.Fatalf("en T -> %q", got)
		}
	})
	withLang("zh", func() {
		if got := T("检出风险"); got != "检出风险" {
			t.Fatalf("zh T -> %q", got)
		}
	})
	withLang("en", func() {
		// 未收录字符串回退为原文（不会丢内容）
		if got := T("未收录的新字符串XYZ"); got != "未收录的新字符串XYZ" {
			t.Fatalf("en fallback -> %q", got)
		}
	})
}

func TestTfEf(t *testing.T) {
	withLang("en", func() {
		if got := Tf("任务 %d 不存在", 42); got != "task 42 not found" {
			t.Fatalf("Tf -> %q", got)
		}
		var err error = Ef("任务 %d 不存在", 42)
		if err == nil || err.Error() != "task 42 not found" {
			t.Fatalf("Ef -> %v", err)
		}
	})
}

func TestLangFlagValue(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"btab", "--lang", "zh", "detect"}, "zh"},
		{[]string{"btab", "--lang=zh"}, "zh"},
		{[]string{"btab", "-lang", "en"}, "en"},
		{[]string{"btab", "detect", "--lang", "zh"}, "zh"},
		{[]string{"btab", "detect"}, ""},
		{[]string{"btab", "--lang"}, ""},
	}
	for _, c := range cases {
		if got := langFlagValue(c.args); got != c.want {
			t.Fatalf("langFlagValue(%v) = %q, want %q", c.args, got, c.want)
		}
	}
}

func TestConfigLang(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if got := configLang(p); got != "" {
		t.Fatalf("missing file -> %q", got)
	}
	os.WriteFile(p, []byte("language: zh\nserverConfig:\n  run_mode: release\n"), 0644)
	if got := configLang(p); got != "zh" {
		t.Fatalf("zh config -> %q", got)
	}
	os.WriteFile(p, []byte("language: en\n"), 0644)
	if got := configLang(p); got != "en" {
		t.Fatalf("en config -> %q", got)
	}
	os.WriteFile(p, []byte(":::bad yaml:::"), 0644)
	if got := configLang(p); got != "" {
		t.Fatalf("bad yaml -> %q", got)
	}
}

func TestResolvePrecedence(t *testing.T) {
	// --lang 优先于一切
	if got := Resolve([]string{"btab", "--lang", "zh"}); got != "zh" {
		t.Fatalf("flag precedence -> %q", got)
	}
	// BTAB_LANG 次优
	t.Setenv("BTAB_LANG", "zh")
	if got := Resolve([]string{"btab"}); got != "zh" {
		t.Fatalf("env precedence -> %q", got)
	}
	t.Setenv("BTAB_LANG", "")
	// 无 flag/env 时读 config.yaml 或 LANG；当前目录无 config.yaml 时回退到 LANG/en
	t.Setenv("LANG", "zh_CN.UTF-8")
	if got := Resolve([]string{"btab"}); got != "zh_CN.UTF-8" {
		t.Fatalf("LANG fallback -> %q", got)
	}
	t.Setenv("LANG", "")
	t.Setenv("LC_ALL", "")
	if got := Resolve([]string{"btab"}); got != "en" {
		t.Fatalf("default -> %q", got)
	}
}
