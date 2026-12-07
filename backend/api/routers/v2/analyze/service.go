package analyze

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	localbash "github.com/Martin2877/blue-team-box/engine/local/bash"
	localsqli "github.com/Martin2877/blue-team-box/engine/local/sqli"
	"github.com/Martin2877/blue-team-box/engine/local/weblog"
	localwebshell "github.com/Martin2877/blue-team-box/engine/local/webshell"
	localxss "github.com/Martin2877/blue-team-box/engine/local/xss"
	"github.com/Martin2877/blue-team-box/engine/nuclei"
	"github.com/Martin2877/blue-team-box/engine/plugin"
	"github.com/Martin2877/blue-team-box/engine/session"
	"github.com/Martin2877/blue-team-box/pkg/db"
	"github.com/Martin2877/blue-team-box/pkg/file"
	"github.com/Martin2877/blue-team-box/pkg/i18n"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// 本文件把一键分析、流梳理、解码等能力的核心逻辑沉淀为
// 与 HTTP 层无关的服务函数：Web handler 与 CLI/TUI 共用同一管线。

// PasteInputName 粘贴文本输入的语言中立入库标记（取代早期直接落库界面语言的写法）。
// 展示层一律经 DisplayInputName 转成当前语言文案。
const PasteInputName = "paste"

// DisplayInputName 将入库的 input_name 转成当前语言的展示文案：
// 中立标记 paste，以及历史版本按当时语言落库的 "粘贴文本"/"pasted text" 统一归一翻译。
func DisplayInputName(name string) string {
	if isPasteName(name) {
		return i18n.T("粘贴文本")
	}
	return name
}

// isPasteName 判断输入名是否为粘贴文本标记（中立值或历史本地化值）
func isPasteName(name string) bool {
	switch name {
	case PasteInputName, "粘贴文本", "pasted text":
		return true
	}
	return false
}

// SubmitInput 归一化的一键分析输入（Web 上传与 CLI 共用）
type SubmitInput struct {
	Name      string   // 任务名，留空自动取输入摘要
	InputType string   // pcap | log | text；留空时由 Submit 按内容自动判定
	InputName string   // 输入文件名；粘贴文本输入用 PasteInputName 中立标记
	Content   string   // 文本/日志内容
	FilePath  string   // pcap 文件路径（本地路径，不复制）
	TmpFile   string   // 分析完成后需要清理的临时文件
	Methods   []string // 检测方式；空 = 全部适用项
}

// Progress 任务进度句柄，供 CLI/TUI 轮询；内部为 taskProgress 的只读视图
type Progress struct{ p *taskProgress }

// Snapshot 返回当前步骤名、已完成步骤数、总步骤数、已完成步骤快照
func (p *Progress) Snapshot() (current string, done, total int, steps []Step) {
	if p == nil || p.p == nil {
		return "", 0, 0, nil
	}
	return p.p.snapshot()
}

// TaskProgress 查询仍在运行中的任务进度；任务不存在或已结束返回 false
func TaskProgress(id int) (*Progress, bool) {
	if v, ok := taskProgressMap.Load(id); ok {
		return &Progress{p: v.(*taskProgress)}, true
	}
	return nil, false
}

// FileInput 读取本地文件并按内容自动判定输入类型（pcap / web 日志 / 文本载荷）。
// 与 Web 上传路径的判定逻辑一致：先按魔数/后缀识别 pcap，再按可打印性识别文本，
// 文本再按日志特征细分。
func FileInput(path string) (*SubmitInput, error) {
	abs, err := filepath.Abs(path)
	if err != nil || !file.Exists(abs) {
		return nil, i18n.Ef("文件不存在: %s", path)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, i18n.Ef("读取文件失败: %v", err)
	}
	name := file.SafeFileName(filepath.Base(abs))
	if name == "" {
		return nil, errors.New(i18n.T("非法文件名"))
	}
	in := &SubmitInput{InputName: name}
	if isPcapData(name, data) {
		in.InputType, in.FilePath = "pcap", abs
		return in, nil
	}
	if !isTextData(data) {
		return nil, errors.New(i18n.T("无法识别文件类型：支持 pcap 流量包或文本载荷/日志"))
	}
	in.Content = string(data)
	if weblog.LooksLikeLog(in.Content) {
		in.InputType = "log"
	} else {
		in.InputType = "text"
	}
	return in, nil
}

// ContentInput 由原始文本构造输入；自动识别 web 访问日志
func ContentInput(content string) *SubmitInput {
	in := &SubmitInput{InputName: PasteInputName, Content: content, InputType: "text"}
	if weblog.LooksLikeLog(content) {
		in.InputType = "log"
	}
	return in
}

// Submit 校验输入、创建任务记录并异步执行分析；返回任务 ID 与进度句柄。
// 与 POST /api/analyze/task/submit 的后半段逻辑一致。
func Submit(in *SubmitInput) (id int, prog *Progress, err error) {
	// 校验失败时上传的临时文件已无消费者，立即清理避免残留
	defer func() {
		if err != nil && in.TmpFile != "" {
			os.Remove(in.TmpFile)
		}
	}()
	content := strings.TrimSpace(in.Content)
	inputType := in.InputType
	if inputType == "" {
		if in.FilePath != "" {
			inputType = "pcap"
		} else if weblog.LooksLikeLog(content) {
			inputType = "log"
		} else {
			inputType = "text"
		}
	}
	inputName := in.InputName
	if inputName == "" {
		inputName = PasteInputName
	}

	if inputType == "text" || inputType == "log" {
		if content == "" {
			return 0, nil, errors.New(i18n.T("无检测内容"))
		}
		limit := maxTextInput
		if inputType == "log" {
			limit = maxLogInput
		}
		if len(content) > limit {
			return 0, nil, i18n.Ef("内容过大（上限 %dMB）", limit>>20)
		}
	}
	if inputType == "pcap" {
		if in.FilePath == "" || !file.Exists(in.FilePath) {
			return 0, nil, i18n.Ef("文件不存在: %s", in.FilePath)
		}
	}

	// 校验检测方式
	valid := pcapMethods
	switch inputType {
	case "text":
		valid = textMethods
	case "log":
		valid = logMethods
	}
	var sel []string
	for _, m := range in.Methods {
		if valid[m] {
			sel = append(sel, m)
		}
	}

	name := in.Name
	preview := content
	if inputType == "pcap" {
		preview = fmt.Sprintf("[pcap] %s", inputName)
	}
	if len([]rune(preview)) > 300 {
		preview = string([]rune(preview)[:300])
	}
	if name == "" {
		name = preview
		if inputType == "pcap" {
			name = inputName
		}
		if len([]rune(name)) > 40 {
			name = string([]rune(name)[:40]) + "…"
		}
	}

	size := len(content)
	if inputType == "pcap" {
		if fi, err := os.Stat(in.FilePath); err == nil {
			size = int(fi.Size())
		}
	}

	t := db.AnalyzeTask{
		Uuid:      uuid.NewString(),
		Name:      name,
		InputType: inputType,
		InputName: inputName,
		InputSize: size,
		Preview:   preview,
		Methods:   strings.Join(sel, ","),
		State:     db.PAStateRunning,
	}
	db.CreateAnalyzeTask(&t)
	// 进度条目先于 goroutine 创建，保证"运行中但无进度"可判定为残留任务
	// text：归档+识别+载荷检测+nuclei；pcap：归档+流量梳理+行为脚本+漏洞规则
	p := &taskProgress{total: 4}
	taskProgressMap.Store(t.Id, p)
	go runTask(t.Id, p, inputType, inputName, content, in.FilePath, in.TmpFile, sel)
	return t.Id, &Progress{p: p}, nil
}

// TaskResult 读取任务记录并解析报告；任务不存在返回错误
func TaskResult(id int) (*db.AnalyzeTask, *Report, error) {
	if db.GlobalDB == nil {
		return nil, nil, errors.New(i18n.T("数据库未初始化"))
	}
	t := db.GetAnalyzeTask(id)
	if t.Id == 0 {
		return nil, nil, i18n.Ef("任务 %d 不存在", id)
	}
	t.InputName = DisplayInputName(t.InputName)
	rep := &Report{}
	if t.Report != "" {
		if err := json.Unmarshal([]byte(t.Report), rep); err != nil {
			return &t, nil, i18n.Ef("报告解析失败: %v", err)
		}
	}
	return &t, rep, nil
}

// DetectEngines 按指定引擎对 content 做单次检测（与 POST /api/analyze/detect 逻辑一致）。
// engines 为空时默认 ["sqli","xss"]；可选 sqli / xss / bash / webshell。
// 返回各引擎结果与命中摘要列表。
func DetectEngines(content string, engines []string) (map[string]DetectItem, []string) {
	if len(engines) == 0 {
		engines = []string{"sqli", "xss"}
	}
	items := map[string]DetectItem{}
	var summaryParts []string

	for _, eng := range engines {
		switch strings.ToLower(eng) {
		case "sqli":
			s := localsqli.Sqli{}
			jres, err := s.SubmitOnce(content)
			item := DetectItem{Available: true}
			if err != nil {
				item.Message = err.Error()
			} else {
				item.Code = jres.Code
				item.Message = jres.Message
				item.Result = jres.Result
				item.Found = jres.Code == 20000
			}
			items["sqli"] = item
			if item.Found {
				summaryParts = append(summaryParts, i18n.T("SQL注入"))
			}
		case "xss":
			x := localxss.XSS{}
			jres, err := x.SubmitOnce(content)
			item := DetectItem{Available: true}
			if err != nil {
				item.Message = err.Error()
			} else {
				item.Code = jres.Code
				item.Message = jres.Message
				item.Result = jres.Result
				item.Found = jres.Code == 20000
			}
			items["xss"] = item
			if item.Found {
				summaryParts = append(summaryParts, "XSS")
			}
		case "bash":
			item := DetectItem{Available: true}
			res := localbash.Check(content)
			item.Found = res.Found
			item.Message = res.Result
			item.Result = res
			items["bash"] = item
			if item.Found {
				summaryParts = append(summaryParts, i18n.T("Bash命令执行"))
			}
		case "webshell":
			item := DetectItem{Available: true}
			res := localwebshell.Check([]byte(content))
			item.Code = 40400
			item.Found = res.Webshell
			item.Message = res.Result
			item.Result = res
			if res.Webshell {
				item.Code = 20000
			}
			items["webshell"] = item
			if item.Found {
				summaryParts = append(summaryParts, "Webshell")
			}
		}
	}
	return items, summaryParts
}

// EngineRun 执行 btab DSL 引擎查询，返回 {final, steps} JSON（与 POST /api/analyze/engine 一致）
func EngineRun(query string) (string, error) { return engineRun(query) }

// PcapFlows 提取 pcap 中的 HTTP 会话并按需做载荷检测（CLI/TUI 与 HTTP API 共用）
func PcapFlows(filePath, filter string, extraFields []string, detect bool, report func(done, total int)) ([]*FlowItem, error) {
	if filter == "" {
		filter = "http" // 兼容既有 API/CLI：默认仍聚焦 HTTP；显式 all 表示全协议
	}
	if filter == "all" {
		filter = ""
	}
	flows, err := analyzePcapFlows(filePath, filter, extraFields)
	if err != nil {
		return nil, err
	}
	if detect {
		detectPcapFlows(flows, report)
	}
	return flows, nil
}

// LoadNucleiEngine 按请求参数构建 nuclei 引擎（数据库模板 + 可选内联/目录模板）
func LoadNucleiEngine(req *NucleiDetectRequest) (*nuclei.Engine, []error) {
	return loadNucleiEngine(req)
}

// ErrStringSlice 供 CLI 展示模板加载错误
func ErrStringSlice(errs []error) []string { return errStrings(errs) }

// DecodeContent 对 content 做解码尝试；encoding 为空 = auto（返回所有成功项）。
// java 序列化解析失败时返回错误（与 Web 接口语义一致：Check 失败为参数错误，Exec 失败记入 Note）
func DecodeContent(content, encoding string) ([]DecodeResult, error) {
	enc := strings.ToLower(encoding)
	if enc == "" {
		enc = "auto"
	}
	var results []DecodeResult

	tryB64 := func(name string, dec *base64.Encoding) {
		if out, err := dec.DecodeString(strings.TrimSpace(content)); err == nil {
			results = append(results, DecodeResult{Encoding: name, Success: true, Output: string(out)})
		}
	}

	if enc == "auto" || enc == "base64" {
		tryB64("base64", base64.StdEncoding)
	}
	if enc == "auto" || enc == "base64url" {
		tryB64("base64url", base64.URLEncoding)
	}
	if enc == "auto" || enc == "url" {
		if out, err := url.QueryUnescape(content); err == nil && out != content {
			results = append(results, DecodeResult{Encoding: "url", Success: true, Output: out})
		}
	}
	if enc == "auto" || enc == "hex" {
		clean := strings.Map(func(r rune) rune {
			switch {
			case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
				return r
			}
			return -1
		}, content)
		if len(clean) >= 2 && len(clean)%2 == 0 {
			if b, err := hex.DecodeString(clean); err == nil {
				results = append(results, DecodeResult{Encoding: "hex", Success: true, Output: string(b)})
			}
		}
	}

	// java 序列化解析（纯 Go 实现，无需 java 环境）
	if enc == "java" {
		pgs, err := plugin.NewPlugin("SerializationDumper")
		if err != nil {
			return nil, err
		}
		pgs.Plugin.Init()
		pgs.Plugin.Set("content", content)
		if err := pgs.Plugin.Check(); err != nil {
			return nil, err
		}
		if err := pgs.Plugin.Exec(); err != nil {
			results = append(results, DecodeResult{Encoding: "java", Success: false, Note: err.Error()})
		} else {
			results = append(results, DecodeResult{Encoding: "java", Success: true, Output: pgs.Plugin.GetResult()})
		}
	}
	return results, nil
}

// SessionReport 综合检测核心：nuclei 单交互检测 + 跨会话关联分析 → 注解视图。
// 供 HTTP handler 与 CLI 共用；eng 无模板时仅做跨会话检测。
func SessionReport(exchanges []*nuclei.Exchange, eng *nuclei.Engine, loadErrs []error) gin.H {
	var nucleiFindings []nuclei.Finding
	if len(eng.Templates) > 0 {
		nucleiFindings = eng.Detect(exchanges)
	}
	sessions := session.Analyze(exchanges)

	var anns []Annotation
	for _, f := range nucleiFindings {
		anns = append(anns, Annotation{Frame: f.ReqFrame, Severity: f.Severity, Kind: "nuclei", Rule: f.TemplateID, Title: f.Name,
			Detail: fmt.Sprintf("%s %s", f.Method, f.URI)})
		if f.RespFrame > 0 {
			detail := i18n.T("响应命中")
			if len(f.RespEvidence) > 0 {
				detail = i18n.T("响应命中") + " " + strings.Join(f.RespEvidence, i18n.T("；"))
			}
			anns = append(anns, Annotation{Frame: f.RespFrame, Severity: f.Severity, Kind: "nuclei", Rule: f.TemplateID, Title: f.Name, Detail: clipStr(detail, 600)})
		}
	}
	for _, s := range sessions {
		dec := map[int]Decoded{}
		for _, d := range s.Decoded {
			dec[d.Frame] = d
		}
		for _, fr := range s.Frames {
			detail := s.Detail
			if d, ok := dec[fr]; ok {
				detail = fmt.Sprintf("[%s %s] %s", d.Direction, d.Chain, d.Plain)
			} else if fr == s.KeyFrame {
				detail = i18n.Tf("密钥协商：响应中泄露密钥 %s", s.Key)
			}
			anns = append(anns, Annotation{Frame: fr, Severity: s.Severity, Kind: s.Type, Rule: s.Type, Title: s.Title, Detail: clipStr(detail, 600)})
		}
	}
	sort.SliceStable(anns, func(i, j int) bool { return anns[i].Frame < anns[j].Frame })

	worst := ""
	for _, a := range anns {
		if worst == "" || severityOrder[a.Severity] > severityOrder[worst] {
			worst = a.Severity
		}
	}
	return gin.H{
		"summary": gin.H{
			"exchanges": len(exchanges), "templates": len(eng.Templates),
			"nuclei_findings": len(nucleiFindings), "session_findings": len(sessions),
			"annotated_frames": len(anns), "max_severity": worst,
		},
		"nuclei":      nucleiFindings,
		"sessions":    sessions,
		"annotations": anns,
		"errors":      errStrings(loadErrs),
	}
}
