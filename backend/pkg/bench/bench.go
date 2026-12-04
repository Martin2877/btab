// Package bench 提供检测能力的基准评测：
// 评测数据集为外置结构化文件，每条样本是带类型字段的记录
// （feature=待检测内容，label=期望类别），对每条样本执行统一
// 检测入口，统计检出率/准确率/误报率等指标。
//
// 数据集格式（--dataset 指定，文件后缀决定解析方式）：
//   - .jsonl/.ndjson：每行一个对象 {"id"?, "feature": "...", "label": "sqli", "type"?}
//   - .json         ：样本对象数组（或 {"samples": [...]} 包裹形式）
//   - .csv          ：带表头，至少含 feature,label 两列（可选 id,type 列）
//
// label 取值：sqli/xss/webshell/bash/log4j2/nuclei/attack（泛攻击，
// 任意检出即正确）；benign/normal/clean/safe/fp 为良性标签（不期望检出）。
package bench

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 良性标签（不期望检出）
var benignLabels = map[string]bool{
	"benign": true, "normal": true, "clean": true, "safe": true, "fp": true,
}

// labelAliases 样本标签 → 期望的 DetectResult.Type 码
// （同义词归一，如 inj 样本也计入 sqli；nuclei 标签接受 nuclei 判定）
var labelAliases = map[string][]string{
	"sqli":     {"sqli"},
	"xss":      {"xss"},
	"webshell": {"webshell"},
	"bash":     {"bash"},
	"log4j2":   {"log4j2"},
	"nuclei":   {"nuclei"},
	"attack":   {"sqli", "xss", "webshell", "bash", "log4j2", "nuclei"}, // 泛攻击样本：任意检出即正确
}

// Sample 一条评测样本（结构化记录：feature/label 为必填字段）
type Sample struct {
	ID      string `json:"id,omitempty"`   // 样本标识（缺省自动补 <file>:<line>）
	Feature string `json:"feature"`        // 待检测内容
	Label   string `json:"label"`          // 期望类别
	Type    string `json:"type,omitempty"` // 可选：输入类型提示，供检测器选用
}

// Detector 单样本检测函数：返回（是否检出, 判定类别码）
type Detector func(s Sample) (found bool, typ string)

// Miss 一条失败样本记录
type Miss struct {
	ID       string `json:"id"`
	Expected string `json:"expected"`
	Got      string `json:"got"` // 实际判定（"clean" 表示未检出）
}

// FamilyStat 单类别指标
type FamilyStat struct {
	Label      string  `json:"label"`
	Total      int     `json:"total"`
	Detected   int     `json:"detected"`             // found=true（良性类别中为误报数）
	Correct    int     `json:"correct"`              // 检出且类别正确（良性类别中为正确放行数）
	Recall     float64 `json:"recall"`               // Detected/Total；良性类别为误报率 FPR
	TypeAcc    float64 `json:"type_acc"`             // Correct/Total
	Missed     []Miss  `json:"missed,omitempty"`     // 未检出（漏报）
	Mismatched []Miss  `json:"mismatched,omitempty"` // 检出但判错类别
}

// Result 评测总结果
type Result struct {
	Total     int          `json:"total"`
	Attack    int          `json:"attack"` // 攻击样本数
	Benign    int          `json:"benign"` // 良性样本数
	TP        int          `json:"tp"`
	FP        int          `json:"fp"`
	FN        int          `json:"fn"`
	TN        int          `json:"tn"`
	Recall    float64      `json:"recall"`    // 检出率 TP/(TP+FN)
	Precision float64      `json:"precision"` // 准确率 TP/(TP+FP)
	FPR       float64      `json:"fpr"`       // 误报率 FP/(FP+TN)
	Accuracy  float64      `json:"accuracy"`  // (TP+TN)/Total
	F1        float64      `json:"f1"`
	Families  []FamilyStat `json:"families"`
}

// LoadFile 从外置数据集文件加载样本，按后缀解析：
// .jsonl/.ndjson 行式 JSON、.json 数组（或 {"samples": [...]}）、.csv 表头含 feature,label
func LoadFile(path string) ([]Sample, error) {
	var out []Sample
	var err error
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jsonl", ".ndjson":
		out, err = loadJSONL(path)
	case ".json":
		out, err = loadJSON(path)
	case ".csv":
		out, err = loadCSV(path)
	default:
		return nil, fmt.Errorf("unsupported dataset format %q: expect .jsonl/.json/.csv", filepath.Ext(path))
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// valid 校验并归一化单条样本（label 必填并转小写，feature 必填）
func valid(s *Sample, path string, line int) error {
	if strings.TrimSpace(s.Feature) == "" {
		return fmt.Errorf("%s:%d: missing feature", path, line)
	}
	if strings.TrimSpace(s.Label) == "" {
		return fmt.Errorf("%s:%d: missing label", path, line)
	}
	s.Label = strings.ToLower(strings.TrimSpace(s.Label))
	return nil
}

func autoID(s *Sample, path string, line int) {
	if s.ID == "" {
		s.ID = fmt.Sprintf("%s:%d", filepath.Base(path), line)
	}
}

func loadJSONL(path string) ([]Sample, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Sample
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue // 空行与注释行
		}
		var s Sample
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
		if err := valid(&s, path, i+1); err != nil {
			return nil, err
		}
		autoID(&s, path, i+1)
		out = append(out, s)
	}
	return out, nil
}

func loadJSON(path string) ([]Sample, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Sample
	if err := json.Unmarshal(data, &out); err != nil {
		var wrap struct {
			Samples []Sample `json:"samples"`
		}
		if err2 := json.Unmarshal(data, &wrap); err2 != nil || wrap.Samples == nil {
			return nil, err
		}
		out = wrap.Samples
	}
	for i := range out {
		if err := valid(&out[i], path, i+1); err != nil {
			return nil, err
		}
		autoID(&out[i], path, i+1)
	}
	return out, nil
}

func loadCSV(path string) ([]Sample, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rows, err := func() ([][]string, error) {
		r := csv.NewReader(f)
		r.FieldsPerRecord = -1
		r.TrimLeadingSpace = true
		return r.ReadAll()
	}()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s: empty csv", path)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	fi, ok1 := col["feature"]
	li, ok2 := col["label"]
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("%s: csv header must contain feature,label columns", path)
	}
	var out []Sample
	for n, row := range rows[1:] {
		var s Sample
		if fi < len(row) {
			s.Feature = row[fi]
		}
		if li < len(row) {
			s.Label = row[li]
		}
		if i, ok := col["id"]; ok && i < len(row) {
			s.ID = row[i]
		}
		if i, ok := col["type"]; ok && i < len(row) {
			s.Type = row[i]
		}
		if err := valid(&s, path, n+2); err != nil {
			return nil, err
		}
		autoID(&s, path, n+2)
		out = append(out, s)
	}
	return out, nil
}

// IsBenign 标签是否为良性类别
func IsBenign(label string) bool { return benignLabels[strings.ToLower(label)] }

// matchType 判定类别码是否匹配样本标签
func matchType(label, typ string) bool {
	l := strings.ToLower(label)
	if IsBenign(l) {
		return typ == ""
	}
	if l == typ {
		return true
	}
	for _, a := range labelAliases[l] {
		if a == typ {
			return true
		}
	}
	return false
}

// Run 对数据集逐条执行 detect 并汇总指标
func Run(samples []Sample, detect Detector) Result {
	r := Result{}
	fam := map[string]*FamilyStat{}
	var order []string
	get := func(l string) *FamilyStat {
		s, ok := fam[l]
		if !ok {
			s = &FamilyStat{Label: l}
			fam[l] = s
			order = append(order, l)
		}
		return s
	}

	for _, s := range samples {
		if s.Feature == "" {
			continue
		}
		found, typ := detect(s)
		st := get(s.Label)
		st.Total++
		r.Total++
		got := typ
		if got == "" {
			got = "clean"
		}
		if IsBenign(s.Label) {
			r.Benign++
			if found {
				r.FP++
				st.Detected++
				st.Mismatched = append(st.Mismatched, Miss{ID: s.ID, Expected: "benign", Got: got})
			} else {
				r.TN++
				st.Correct++
			}
			continue
		}
		r.Attack++
		if !found {
			r.FN++
			st.Missed = append(st.Missed, Miss{ID: s.ID, Expected: s.Label, Got: "clean"})
			continue
		}
		r.TP++
		st.Detected++
		if matchType(s.Label, typ) {
			st.Correct++
		} else {
			st.Mismatched = append(st.Mismatched, Miss{ID: s.ID, Expected: s.Label, Got: got})
		}
	}

	sort.Strings(order)
	for _, l := range order {
		s := fam[l]
		if s.Total > 0 {
			s.Recall = ratio(s.Detected, s.Total)
			s.TypeAcc = ratio(s.Correct, s.Total)
		}
		r.Families = append(r.Families, *s)
	}
	r.Recall = ratio(r.TP, r.TP+r.FN)
	r.Precision = ratio(r.TP, r.TP+r.FP)
	r.FPR = ratio(r.FP, r.FP+r.TN)
	r.Accuracy = ratio(r.TP+r.TN, r.Total)
	if r.Precision+r.Recall > 0 {
		r.F1 = 2 * r.Precision * r.Recall / (r.Precision + r.Recall)
	}
	return r
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}
