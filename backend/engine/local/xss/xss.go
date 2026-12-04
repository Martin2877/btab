package xss

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Martin2877/blue-team-box/pkg/i18n"

	"github.com/Martin2877/blue-team-box/api/msg"
	"github.com/corazawaf/libinjection-go"
)

// extraXSSPatterns 补充 libinjection 的盲区：javascript:/data: URI、内联事件处理器。
// 这些形态在正常业务输入中极少出现，作为载荷文本检测时是强特征。
var extraXSSPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)javascript\s*:`),
	regexp.MustCompile(`(?i)data\s*:\s*text/html`),
	regexp.MustCompile(`(?i)<\w+[^>]{0,200}\bon\w{2,20}\s*=`),
}

func isXSS(content string) bool {
	if libinjection.IsXSS(content) {
		return true
	}
	for _, re := range extraXSSPatterns {
		if re.MatchString(content) {
			return true
		}
	}
	return false
}

type Result struct {
	Found   bool     `json:"found"`
	Result  string   `json:"result"`
	Catch   []string `json:"catch"`
	NoCatch []string `json:"no_catch"`
}

type XSS struct {
}

func (xss *XSS) SubmitLines(contents []string) (*msg.JsonResponse, error) {
	res := Result{}
	for _, content := range contents {
		result := isXSS(content)
		if result {
			res.Catch = append(res.Catch, content)
		} else {
			res.NoCatch = append(res.NoCatch, content)
		}
	}
	if len(res.Catch) > 0 {
		res.Found = true
		res.Result = fmt.Sprintf(i18n.T("存在XSS，总数 %d 条, 检出 %d 条，未检出 %d 条"), len(res.Catch)+len(res.NoCatch), len(res.Catch), len(res.NoCatch))
		jres := msg.JsonResponse{
			Code:    20000,
			Message: "",
			Result:  res,
			Type:    "success",
		}
		return &jres, nil
	} else {
		res.Found = false
		res.Result = i18n.T("未发现XSS")
		jres := msg.JsonResponse{
			Code:    40400,
			Message: "",
			Result:  res,
			Type:    "success",
		}
		return &jres, nil
	}
}

// candidates 收集待检测的字符串：原始内容、URL参数值、POST表单值、URL解码值
func candidates(content string) []string {
	set := map[string]struct{}{content: {}}

	if u, err := url.Parse(content); err == nil && u != nil {
		for _, values := range u.Query() {
			for _, v := range values {
				set[v] = struct{}{}
			}
		}
	}
	// POST 表单形式 k=v&k=v
	if strings.Contains(content, "=") && !strings.Contains(content, "\n") {
		if m, err := url.ParseQuery(content); err == nil {
			for _, values := range m {
				for _, v := range values {
					set[v] = struct{}{}
				}
			}
		}
	}
	// URL 编码过的内容解码后再检测
	if decoded, err := url.QueryUnescape(content); err == nil && decoded != content {
		set[decoded] = struct{}{}
	}

	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	return out
}

func (xss *XSS) SubmitOnce(content string) (*msg.JsonResponse, error) {
	var hits []string
	for _, c := range candidates(content) {
		if isXSS(c) {
			hits = append(hits, c)
		}
	}

	if len(hits) > 0 {
		jres := msg.JsonResponse{
			Code:    20000,
			Message: i18n.T("发现XSS"),
			Result:  fmt.Sprintf(i18n.T("检测到 XSS，命中内容：【%s】"), strings.Join(hits, " , ")),
			Type:    "success",
		}
		return &jres, nil
	}
	jres := msg.JsonResponse{
		Code:    40400,
		Message: i18n.T("未检测到XSS"),
		Result:  i18n.T("未发现 XSS"),
		Type:    "success",
	}
	return &jres, nil
}
