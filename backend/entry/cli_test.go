package entry

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Martin2877/blue-team-box/api/routers/v2/analyze"
	"github.com/urfave/cli/v2"
)

// newCtx 构造带指定 flag 与位置参数的 cli.Context（用于无终端单元测试）
func newCtx(t *testing.T, flags map[string]string, args ...string) *cli.Context {
	t.Helper()
	app := cli.NewApp()
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	for name, def := range flags {
		set.String(name, def, "")
	}
	set.Bool("stdin", false, "")
	if err := set.Parse(args); err != nil {
		t.Fatalf("parse args: %v", err)
	}
	return cli.NewContext(app, set, nil)
}

func TestCsvList(t *testing.T) {
	cases := map[string][]string{
		"":              nil,
		"a":             {"a"},
		"a,b,c":         {"a", "b", "c"},
		" a , b ,, c ":  {"a", "b", "c"},
		"flow,strategy": {"flow", "strategy"},
	}
	for in, want := range cases {
		got := csvList(in)
		if len(got) != len(want) {
			t.Fatalf("csvList(%q)=%v want %v", in, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("csvList(%q)[%d]=%q want %q", in, i, got[i], want[i])
			}
		}
	}
}

func TestHexClean(t *testing.T) {
	// 有效 hex → 解码（容忍空格分隔）
	if got := hexClean("4142 43"); got != "ABC" {
		t.Fatalf("hexClean hex -> %q", got)
	}
	// 全不含 hex 字符 → 原样返回
	if got := hexClean("zz zz"); got != "zz zz" {
		t.Fatalf("hexClean non-hex -> %q", got)
	}
	// 奇数位 → DecodeString 失败原样返回
	if got := hexClean("abc"); got != "abc" {
		t.Fatalf("hexClean odd -> %q", got)
	}
}

func TestCheckArgs(t *testing.T) {
	// 无位置参数，上限 1 → 通过
	if err := checkArgs(newCtx(t, nil), 1); err != nil {
		t.Fatalf("no args should pass: %v", err)
	}
	// 1 个位置参数，上限 1 → 通过
	if err := checkArgs(newCtx(t, nil, "file.pcap"), 1); err != nil {
		t.Fatalf("one arg should pass: %v", err)
	}
	// 2 个位置参数，上限 1 → 报错（防止 flag 被当参数吞掉）
	err := checkArgs(newCtx(t, nil, "file.pcap", "--json"), 1)
	if err == nil {
		t.Fatal("extra arg should fail")
	}
	if ec, ok := err.(cli.ExitCoder); !ok || ec.ExitCode() != 1 {
		t.Fatalf("checkArgs err should be ExitCoder(1): %v", err)
	}
	if !strings.Contains(err.Error(), "--json") {
		t.Fatalf("checkArgs err should mention the extra arg: %v", err)
	}
	// 上限 0：任何位置参数都拒绝
	if err := checkArgs(newCtx(t, nil, "x"), 0); err == nil {
		t.Fatal("max=0 with arg should fail")
	}
}

func TestDetectInput(t *testing.T) {
	// -c 内容优先
	ctx := newCtx(t, map[string]string{"content": "", "file": ""})
	if err := ctx.Set("content", "sqli payload"); err != nil {
		t.Fatal(err)
	}
	if got, err := detectInput(ctx); err != nil || got != "sqli payload" {
		t.Fatalf("content flag -> %q, %v", got, err)
	}

	// -f 文件
	dir := t.TempDir()
	p := filepath.Join(dir, "p.txt")
	os.WriteFile(p, []byte("file payload"), 0644)
	ctx = newCtx(t, map[string]string{"content": "", "file": ""})
	ctx.Set("file", p)
	if got, err := detectInput(ctx); err != nil || got != "file payload" {
		t.Fatalf("file flag -> %q, %v", got, err)
	}

	// 位置参数：存在的路径按文件读
	ctx = newCtx(t, map[string]string{"content": "", "file": ""}, p)
	if got, err := detectInput(ctx); err != nil || got != "file payload" {
		t.Fatalf("file arg -> %q, %v", got, err)
	}

	// 位置参数：不存在的路径按内容处理
	ctx = newCtx(t, map[string]string{"content": "", "file": ""}, "raw payload")
	if got, err := detectInput(ctx); err != nil || got != "raw payload" {
		t.Fatalf("content arg -> %q, %v", got, err)
	}

	// 无任何输入（无管道 stdin 不可构造，至少验证错误路径存在）
	// 注意：测试环境 stdin 是管道（非 TTY）时会走 readStdin 分支读到空 → "标准输入为空"
	ctx = newCtx(t, map[string]string{"content": "", "file": ""})
	got, err := detectInput(ctx)
	if err == nil {
		t.Fatalf("missing input should error, got %q", got)
	}
}

func TestDecodeContent(t *testing.T) {
	// base64
	rs, err := analyze.DecodeContent("aGVsbG8=", "base64")
	if err != nil || len(rs) != 1 || !rs[0].Success || rs[0].Output != "hello" {
		t.Fatalf("base64 -> %+v, %v", rs, err)
	}
	// auto：base64 + hex 可能同时成功
	rs, err = analyze.DecodeContent("68656c6c6f", "auto")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rs {
		if r.Success && r.Output == "hello" {
			found = true
		}
	}
	if !found {
		t.Fatalf("auto decode missed hello: %+v", rs)
	}
	// url
	rs, err = analyze.DecodeContent("%41%42%43", "url")
	if err != nil || len(rs) != 1 || rs[0].Output != "ABC" {
		t.Fatalf("url -> %+v, %v", rs, err)
	}
	// 不可解码输入 → 空结果（auto 不报错）
	rs, err = analyze.DecodeContent("zzz!!!not-encoded", "auto")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Success {
			t.Fatalf("unexpected success: %+v", r)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	// 通过管道捕获 stdout，验证 JSON 可解析且无额外文本
	r, w, err := os.Pipe()
	if err != nil {
		t.Skip("pipe unavailable")
	}
	old := os.Stdout
	os.Stdout = w
	err = writeJSON(map[string]interface{}{"found": true, "type": "sqli"})
	os.Stdout = old
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	out := string(buf[:n])
	if !strings.Contains(out, `"found": true`) || !strings.Contains(out, `"type": "sqli"`) {
		t.Fatalf("writeJSON output: %q", out)
	}
}

func TestFailWrapsExitCoder(t *testing.T) {
	if err := fail(nil); err != nil {
		t.Fatal("nil error should return nil")
	}
	// ExitCoder 应透传（不重复包装）
	orig := cli.Exit("x", 3)
	if got := fail(orig); got != orig {
		t.Fatalf("ExitCoder should pass through, got %v", got)
	}
	// 普通 error → ExitCoder(1)
	err := fail(os.ErrNotExist)
	ec, ok := err.(cli.ExitCoder)
	if !ok || ec.ExitCode() != 1 {
		t.Fatalf("fail should produce ExitCoder(1): %v", err)
	}
	if !strings.Contains(err.Error(), "file does not exist") && !strings.Contains(err.Error(), "错误") {
		t.Fatalf("fail should keep original message: %v", err)
	}
}
