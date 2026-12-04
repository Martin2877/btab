package analyze

import (
	"github.com/Martin2877/blue-team-box/api/msg"
	"github.com/Martin2877/blue-team-box/engine/nuclei"
	"github.com/Martin2877/blue-team-box/engine/session"
	"github.com/gin-gonic/gin"
)

// Annotation 面向可视化的逐帧标注，供 Wireshark 后置解析器写入数据包详情
type Annotation struct {
	Frame    int    `json:"frame"`
	Severity string `json:"severity"`
	Kind     string `json:"kind"` // nuclei / webshell-behinder / webshell-form
	Rule     string `json:"rule"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
}

var severityOrder = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// POST /api/analyze/session
// 综合检测：nuclei 规则单交互检测 + 跨帧/跨会话关联检测（webshell 口令/密钥还原与流量解密）。
// 输入同 /api/analyze/nuclei（pcap 文件或结构化 exchanges）。若无可用 nuclei 模板，仅执行跨会话检测。
func SessionDetect(c *gin.Context) {
	req, cleanup, ok := parseDetectRequest(c)
	defer cleanup()
	if !ok {
		return
	}
	exchanges := req.Exchanges
	if req.File != "" {
		var err error
		if exchanges, err = nuclei.LoadExchanges(req.File); err != nil {
			msg.ResultFailed(c, err.Error())
			return
		}
	}

	eng, loadErrs := loadNucleiEngine(req)
	msg.ResultSuccess(c, SessionReport(exchanges, eng, loadErrs))
}

// Decoded 为 session.Decoded 的别名，避免在注解构造处重复字段
type Decoded = session.Decoded

func clipStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
