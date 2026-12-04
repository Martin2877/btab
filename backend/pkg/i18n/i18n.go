// Package i18n 提供极简的进程级多语言支持：
// 源码中的用户可见字符串一律以中文为键（msgid），英文为默认目标语言。
//
//	i18n.T("检出风险")        // en -> "Risk detected"；zh -> "检出风险"；缺翻译 -> 原样返回
//	i18n.Tf("任务 %d 不存在", id) // 翻译后 Sprintf
//
// 语言判定（Resolve）：--lang flag > BTAB_LANG > config.yaml 的 language > LANG/LC_ALL > en。
// 默认英文；language: zh 恢复中文行为。
package i18n

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

var lang atomic.Value

func init() {
	lang.Store("en")
}

// Set 设置当前语言（"en"/"zh"/"zh-CN"/"zh_CN"... 均归一化为 zh，其余视为 en）
func Set(l string) {
	l = strings.ToLower(strings.TrimSpace(l))
	l = strings.ReplaceAll(l, "-", "_")
	if strings.HasPrefix(l, "zh") {
		lang.Store("zh")
		return
	}
	lang.Store("en")
}

// Lang 当前生效语言（"en" | "zh"）
func Lang() string {
	if v, ok := lang.Load().(string); ok {
		return v
	}
	return "en"
}

// T 按当前语言翻译 msgid；msgid 即中文字面量。
// zh 或未收录时返回原文——保证新写的中文串在英文模式下至多回退为中文，不会消失。
func T(msgid string) string {
	if Lang() == "en" {
		if v, ok := en[msgid]; ok {
			return v
		}
	}
	return msgid
}

// Tf 等价 fmt.Sprintf(T(format), args...)
func Tf(format string, args ...interface{}) string {
	return fmt.Sprintf(T(format), args...)
}

// Ef 等价 errors.New(Tf(format, args...))
func Ef(format string, args ...interface{}) error {
	return errors.New(Tf(format, args...))
}

// Resolve 决定生效语言。args 为 os.Args（扫描 --lang/--lang=）；
// config.yaml 从 cwd 读取（与 conf.Setup 同目录语义）。
func Resolve(args []string) string {
	if v := langFlagValue(args); v != "" {
		return v
	}
	if v := os.Getenv("BTAB_LANG"); v != "" {
		return v
	}
	if v := configLang(filepath.Join(".", "config.yaml")); v != "" {
		return v
	}
	for _, k := range []string{"LC_ALL", "LANG"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "en"
}

// langFlagValue 从命令行参数中提取 --lang 值（flag 解析前的早期判定，用于帮助文本等）
func langFlagValue(args []string) string {
	for i, a := range args {
		if a == "--lang" || a == "-lang" {
			if i+1 < len(args) {
				return args[i+1]
			}
		} else if strings.HasPrefix(a, "--lang=") || strings.HasPrefix(a, "-lang=") {
			if p := strings.IndexByte(a, '='); p >= 0 {
				return a[p+1:]
			}
		}
	}
	return ""
}

// configLang 从 config.yaml 读取顶层 language 键（轻量解析，不触发完整配置加载）
func configLang(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var doc struct {
		Language string `yaml:"language"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return ""
	}
	return doc.Language
}
