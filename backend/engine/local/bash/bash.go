package bash

import (
	"fmt"
	"strings"

	"github.com/Martin2877/blue-team-box/pkg/i18n"

	"github.com/Martin2877/blue-team-box/api/msg"
)

// CheckResult 单条 bash 命令检测结果
type CheckResult struct {
	Found      bool         `json:"found"`               // 是否检出
	Score      int          `json:"score"`               // 评分
	Normalized string       `json:"normalized"`          // 反混淆/虚拟执行还原后的命令
	Steps      []string     `json:"steps"`               // 还原步骤
	Hits       []string     `json:"hits"`                // 命中规则
	Result     string       `json:"result"`              // 文字结论
	Events     []TraceEvent `json:"events,omitempty"`    // shell 虚拟执行行为事件
	Timeout    bool         `json:"timeout,omitempty"`   // 虚拟执行超时
	Truncated  bool         `json:"truncated,omitempty"` // 行为事件数量达到上限
}

// Check 检测单条命令
func Check(content string) *CheckResult {
	normalized, steps := deobfuscate(content)
	score, hits := scoreCmd(normalized)
	// 原文也匹配一遍，防止还原破坏特征
	rawScore, rawHits := scoreCmd(content)
	if rawScore > score {
		score = rawScore
		hits = rawHits
	}

	// shell 虚拟执行：让真实 shell 语法完成引号、变量、命令替换和嵌套解码展开。
	trace := traceShell(content)
	traceNormalized := strings.Join(trace.Commands, "\n")
	traceScore, traceHits := scoreCmd(traceNormalized)
	if traceScore > score {
		score = traceScore
		hits = traceHits
	}
	behaviorScore, behaviorHits := scoreTraceEvents(trace.Events)
	score += behaviorScore
	hits = mergeHits(hits, traceHits, behaviorHits)
	if traceNormalized != "" {
		normalized = traceNormalized
		if !stringSliceContains(steps, "shell-trace") {
			steps = append(steps, "shell-trace")
		}
	}
	if len(trace.Events) > 0 {
		steps = append(steps, fmt.Sprintf("shell-events:%d", len(trace.Events)))
	}
	if trace.Timeout {
		steps = append(steps, "shell-trace-timeout")
	}
	if trace.Truncated {
		steps = append(steps, "shell-trace-truncated")
	}

	res := &CheckResult{
		Score:      score,
		Normalized: normalized,
		Steps:      steps,
		Hits:       hits,
		Found:      score >= bashScoreThreshold,
		Events:     trace.Events,
		Timeout:    trace.Timeout,
		Truncated:  trace.Truncated,
	}
	if res.Found {
		res.Result = fmt.Sprintf(i18n.T("检测到危险 bash 命令，评分 %d，命中 %d 条特征"), score, len(hits))
	} else {
		res.Result = fmt.Sprintf(i18n.T("未发现危险 bash 命令，评分 %d"), score)
	}
	return res
}

// Result SubmitLines 的结果结构（与原在线实现保持一致）
type Result struct {
	Found   bool     `json:"found"`
	Result  string   `json:"result"`
	Catch   []string `json:"catch"`
	NoCatch []string `json:"no_catch"`
}

// SubmitOnce 即时检测
func SubmitOnce(content string) (*msg.JsonResponse, error) {
	if content == "" {
		return nil, fmt.Errorf(i18n.T("无检测内容"))
	}
	res := Check(content)
	code := 40400
	if res.Found {
		code = 20000
	}
	return &msg.JsonResponse{
		Code:    code,
		Message: res.Result,
		Result:  res,
		Type:    "success",
	}, nil
}

// SubmitLines 按行逐条检测
func SubmitLines(contents []string) (*msg.JsonResponse, error) {
	res := Result{}
	for _, content := range contents {
		if content == "" {
			continue
		}
		if Check(content).Found {
			res.Catch = append(res.Catch, content)
		} else {
			res.NoCatch = append(res.NoCatch, content)
		}
	}
	jres := &msg.JsonResponse{Result: res, Type: "success"}
	if len(res.Catch) > 0 {
		res.Found = true
		res.Result = fmt.Sprintf(i18n.T("存在 bash 命令执行，总数 %d 条, 检出 %d 条，未检出 %d 条"), len(res.Catch)+len(res.NoCatch), len(res.Catch), len(res.NoCatch))
		jres.Code = 20000
	} else {
		res.Result = i18n.T("未发现 bash 命令执行")
		jres.Code = 40400
	}
	return jres, nil
}

func mergeHits(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, group := range groups {
		for _, h := range group {
			if h != "" && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out
}

func stringSliceContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
