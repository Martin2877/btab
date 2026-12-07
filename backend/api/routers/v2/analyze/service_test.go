package analyze

import (
	"os"
	"path/filepath"
	"testing"
)

// FileInput/ContentInput 的输入类型自动判定（不依赖数据库）

func TestContentInputTypes(t *testing.T) {
	if in := ContentInput("GET /a?id=1 HTTP/1.1\r\nHost: x\r\n\r\n"); in.InputType != "text" {
		t.Fatalf("payload should be text, got %s", in.InputType)
	}
	log := "10.0.0.1 - - [21/Oct/2026:10:00:01 +0800] \"GET / HTTP/1.1\" 200 100 \"-\" \"curl\"\n" +
		"10.0.0.2 - - [21/Oct/2026:10:00:02 +0800] \"POST /login HTTP/1.1\" 302 50 \"-\" \"curl\"\n" +
		"10.0.0.1 - - [21/Oct/2026:10:00:03 +0800] \"GET /a.js HTTP/1.1\" 200 200 \"-\" \"curl\"\n"
	if in := ContentInput(log); in.InputType != "log" {
		t.Fatalf("access log should be log, got %s", in.InputType)
	}
}

func TestFileInputTypes(t *testing.T) {
	dir := t.TempDir()

	// pcap 魔数
	pcap := filepath.Join(dir, "x.pcap")
	os.WriteFile(pcap, append([]byte{0xd4, 0xc3, 0xb2, 0xa1}, make([]byte, 20)...), 0644)
	in, err := FileInput(pcap)
	if err != nil || in.InputType != "pcap" || in.FilePath == "" {
		t.Fatalf("pcap -> %+v, %v", in, err)
	}

	// 文本载荷
	txt := filepath.Join(dir, "p.txt")
	os.WriteFile(txt, []byte("<?php eval($_POST[1]); ?>"), 0644)
	in, err = FileInput(txt)
	if err != nil || in.InputType != "text" {
		t.Fatalf("text -> %+v, %v", in, err)
	}

	// web 日志（LooksLikeLog 要求 ≥3 行且 60% 命中）
	lg := filepath.Join(dir, "access.log")
	os.WriteFile(lg, []byte("10.0.0.1 - - [21/Oct/2026:10:00:01 +0800] \"GET / HTTP/1.1\" 200 100 \"-\" \"curl\"\n"+
		"10.0.0.2 - - [21/Oct/2026:10:00:02 +0800] \"POST /login HTTP/1.1\" 302 50 \"-\" \"curl\"\n"+
		"10.0.0.1 - - [21/Oct/2026:10:00:03 +0800] \"GET /a.js HTTP/1.1\" 200 200 \"-\" \"curl\"\n"), 0644)
	in, err = FileInput(lg)
	if err != nil || in.InputType != "log" {
		t.Fatalf("log -> %+v, %v", in, err)
	}

	// 不存在
	if _, err = FileInput(filepath.Join(dir, "nope.pcap")); err == nil {
		t.Fatal("missing file should error")
	}

	// 非文本非 pcap（含 NUL）→ 不可识别
	bin := filepath.Join(dir, "b.bin")
	os.WriteFile(bin, []byte{0x01, 0x02, 0x00, 0x03}, 0644)
	if _, err = FileInput(bin); err == nil {
		t.Fatal("binary file should be rejected")
	}
}

func TestAnalysisStepKeyLocalizedNames(t *testing.T) {
	cases := map[string]string{
		"Archive sample":             "archive",
		"HTTP flow extraction":       "flow",
		"Behavior detection scripts": "strategy",
		"nuclei rule detection":      "nuclei",
		"Log behavior analysis":      "log_behavior",
	}
	for name, want := range cases {
		if got := analysisStepKey(name); got != want {
			t.Fatalf("analysisStepKey(%q)=%q want %q", name, got, want)
		}
	}
}
