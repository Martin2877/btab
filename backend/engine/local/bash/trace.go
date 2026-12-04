package bash

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// TraceEvent 是 shell 虚拟执行期间产生的行为事件。Target/Value 均为展开后的结果。
type TraceEvent struct {
	Type   string `json:"type"`
	Target string `json:"target,omitempty"`
	Value  string `json:"value,omitempty"`
}

type shellTrace struct {
	Events     []TraceEvent
	Commands   []string
	ParseError string
	Panic      string
	Timeout    bool
	Truncated  bool
}

type traceSandbox struct {
	mu       sync.Mutex
	events   []TraceEvent
	commands []string
	files    map[string][]byte
	depth    int
	limit    bool
}

const (
	maxTraceEvents = 300
	maxTraceDepth  = 5
	maxTraceIO     = 1 << 20
	traceTimeout   = 80 * time.Millisecond
)

func (s *traceSandbox) addEvent(typ, target, value string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) >= maxTraceEvents {
		s.limit = true
		return false
	}
	s.events = append(s.events, TraceEvent{Type: typ, Target: target, Value: value})
	return true
}

func (s *traceSandbox) addCommand(args []string) bool {
	if len(args) == 0 {
		return true
	}
	cmd := strings.Join(args, " ")
	s.mu.Lock()
	if len(s.commands) < maxTraceEvents {
		s.commands = append(s.commands, cmd)
	}
	s.mu.Unlock()
	return s.addEvent("exec", args[0], cmd)
}

func (s *traceSandbox) result() shellTrace {
	s.mu.Lock()
	defer s.mu.Unlock()
	return shellTrace{
		Events:    append([]TraceEvent(nil), s.events...),
		Commands:  append([]string(nil), s.commands...),
		Truncated: s.limit,
	}
}

func cleanGuestPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(p, "~/") {
		p = "/root/" + p[2:]
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join("/root", p)
	}
	return path.Clean(p)
}

type memFile struct {
	data  []byte
	off   int
	name  string
	write bool
	sb    *traceSandbox
}

func (f *memFile) Read(p []byte) (int, error) {
	if f.off >= len(f.data) {
		return 0, io.EOF
	}
	n := copy(p, f.data[f.off:])
	f.off += n
	return n, nil
}
func (f *memFile) Write(p []byte) (int, error) {
	end := f.off + len(p)
	if end > len(f.data) {
		d := make([]byte, end)
		copy(d, f.data)
		f.data = d
	}
	copy(f.data[f.off:], p)
	f.off = end
	return len(p), nil
}
func (f *memFile) Close() error {
	if f.write {
		f.sb.mu.Lock()
		f.sb.files[f.name] = append([]byte(nil), f.data...)
		f.sb.mu.Unlock()
		f.sb.addEvent("file_write", f.name, "")
	}
	return nil
}

type discardFile struct{}

func (discardFile) Read([]byte) (int, error)    { return 0, io.EOF }
func (discardFile) Write(p []byte) (int, error) { return len(p), nil }
func (discardFile) Close() error                { return nil }

func (s *traceSandbox) fileData(p string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.files[p]...)
}

func defaultFileContent(p string) []byte {
	switch p {
	case "/etc/passwd":
		return []byte("root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/bin/sh\n")
	case "/etc/shadow":
		return []byte("root:*:19000:0:99999:7:::\n")
	case "/etc/hosts":
		return []byte("127.0.0.1 localhost\n")
	case "/etc/os-release":
		return []byte("NAME=Linux\n")
	}
	return nil
}

func (s *traceSandbox) open(ctx context.Context, pth string, flag int, perm os.FileMode) (io.ReadWriteCloser, error) {
	pth = cleanGuestPath(pth)
	if strings.HasPrefix(pth, "/dev/tcp/") || strings.HasPrefix(pth, "/dev/udp/") {
		proto := "tcp"
		rest := strings.TrimPrefix(pth, "/dev/tcp/")
		if strings.HasPrefix(pth, "/dev/udp/") {
			proto = "udp"
			rest = strings.TrimPrefix(pth, "/dev/udp/")
		}
		parts := strings.Split(rest, "/")
		target := rest
		if len(parts) >= 2 {
			target = parts[0] + ":" + parts[1]
		}
		s.addEvent("net_redirect", target, proto)
		return discardFile{}, nil
	}
	if pth == "/dev/null" {
		return discardFile{}, nil
	}
	write := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
	data := s.fileData(pth)
	if len(data) == 0 {
		data = append([]byte(nil), defaultFileContent(pth)...)
	}
	if !write {
		if len(data) == 0 && flag&os.O_CREATE == 0 {
			return nil, os.ErrNotExist
		}
		if sensitivePath(pth) {
			s.addEvent("file_read", pth, "sensitive")
		}
	} else {
		if flag&os.O_TRUNC != 0 {
			data = nil
		}
		if sensitivePath(pth) || strings.HasPrefix(pth, "/tmp/") || strings.HasPrefix(pth, "/var/tmp/") || strings.HasPrefix(pth, "/dev/shm/") {
			s.addEvent("file_open_write", pth, "")
		}
	}
	mf := &memFile{data: data, name: pth, write: write, sb: s}
	if flag&os.O_APPEND != 0 {
		mf.off = len(data)
	}
	return mf, nil
}

func sensitivePath(p string) bool {
	return strings.HasPrefix(p, "/etc/passwd") || strings.HasPrefix(p, "/etc/shadow") ||
		strings.HasPrefix(p, "/etc/sudoers") || strings.Contains(p, "/.ssh/") ||
		strings.Contains(p, "authorized_keys") || strings.Contains(p, "id_rsa") ||
		strings.HasPrefix(p, "/etc/cron") || strings.HasPrefix(p, "/var/spool/cron")
}

type fakeInfo struct {
	name string
	dir  bool
	size int64
}

func (i fakeInfo) Name() string { return i.name }
func (i fakeInfo) Size() int64  { return i.size }
func (i fakeInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0755
	}
	return 0644
}
func (i fakeInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (i fakeInfo) IsDir() bool        { return i.dir }
func (i fakeInfo) Sys() any           { return nil }

type fakeEntry struct{ fakeInfo }

func (e fakeEntry) Type() fs.FileMode          { return e.Mode().Type() }
func (e fakeEntry) Info() (fs.FileInfo, error) { return e.fakeInfo, nil }

var fakeBinaries = []string{
	"sh", "bash", "dash", "ash", "zsh", "ksh", "cat", "curl", "wget", "nc", "ncat", "netcat",
	"ping", "whoami", "id", "uname", "ls", "echo", "base64", "xxd", "tr", "rev", "sed", "awk",
	"cut", "sleep", "chmod", "rm", "nmap", "python", "python3", "perl", "php", "ruby", "node", "socat", "telnet",
}

func (s *traceSandbox) readDir(ctx context.Context, pth string) ([]fs.DirEntry, error) {
	pth = cleanGuestPath(pth)
	var out []fs.DirEntry
	if pth == "/bin" || pth == "/usr/bin" || pth == "/usr/local/bin" {
		for _, n := range fakeBinaries {
			out = append(out, fakeEntry{fakeInfo{name: n}})
		}
	}
	return out, nil
}

func (s *traceSandbox) stat(ctx context.Context, pth string, follow bool) (fs.FileInfo, error) {
	p := cleanGuestPath(pth)
	base := path.Base(p)
	if p == "/" || p == "/bin" || p == "/usr" || p == "/usr/bin" || p == "/usr/local/bin" || p == "/root" || p == "/etc" || p == "/tmp" {
		return fakeInfo{name: base, dir: true}, nil
	}
	if b := s.fileData(p); len(b) != 0 {
		return fakeInfo{name: base, size: int64(len(b))}, nil
	}
	if defaultFileContent(p) != nil || strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, "/usr/bin/") || strings.HasPrefix(p, "/etc/") {
		return fakeInfo{name: base}, nil
	}
	return nil, os.ErrNotExist
}

func readAllLimit(r io.Reader, max int64) []byte {
	if r == nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(r, max))
	return b
}

func compactBytes(b []byte) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(" \t\r\n", r) {
			return -1
		}
		return r
	}, string(b))
}

func firstNonFlag(args []string) string {
	for i := len(args) - 1; i >= 1; i-- {
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}

func decodeEchoEscapes(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'x':
			if i+2 < len(s) {
				var v int
				if _, err := fmt.Sscanf(s[i+1:i+3], "%02x", &v); err == nil {
					out.WriteByte(byte(v))
					i += 2
					continue
				}
			}
			out.WriteByte('x')
		case 't':
			out.WriteByte('\t')
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case '\\':
			out.WriteByte('\\')
		default:
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

func expandFakeGlob(arg string) string {
	if !strings.ContainsAny(arg, "*?[") {
		return arg
	}
	dir, pattern := path.Split(arg)
	if dir != "" && dir != "/bin/" && dir != "/usr/bin/" && dir != "/usr/local/bin/" {
		return arg
	}
	var matches []string
	for _, name := range fakeBinaries {
		if ok, _ := path.Match(pattern, name); ok {
			matches = append(matches, name)
		}
	}
	if len(matches) == 0 {
		return arg
	}
	sort.Strings(matches)
	return dir + matches[0]
}

func trRange(spec string) []rune {
	if len(spec) == 3 && spec[1] == '-' {
		var out []rune
		for c := spec[0]; c <= spec[2] && len(out) < 256; c++ {
			out = append(out, rune(c))
		}
		return out
	}
	return []rune(spec)
}

func (s *traceSandbox) execStub(next interp.ExecHandlerFunc) interp.ExecHandlerFunc {
	return func(ctx context.Context, args []string) error {
		hc := interp.HandlerCtx(ctx)
		name := path.Base(strings.ReplaceAll(args[0], "\\", "/"))
		switch name {
		case "whoami":
			fmt.Fprintln(hc.Stdout, "root")
		case "id":
			fmt.Fprintln(hc.Stdout, "uid=0(root) gid=0(root) groups=0(root)")
		case "hostname":
			fmt.Fprintln(hc.Stdout, "sandbox")
		case "uname":
			if len(args) > 1 && strings.Contains(strings.Join(args[1:], ""), "a") {
				fmt.Fprintln(hc.Stdout, "Linux sandbox 6.0 x86_64 GNU/Linux")
			} else {
				fmt.Fprintln(hc.Stdout, "Linux")
			}
		case "_btab_echo":
			vals := args[1:]
			newline := true
			if len(vals) > 0 && vals[0] == "-n" {
				vals = vals[1:]
				newline = false
			}
			if len(vals) > 0 && vals[0] == "-e" {
				vals = vals[1:]
			}
			out := decodeEchoEscapes(strings.Join(vals, " "))
			if newline {
				fmt.Fprintln(hc.Stdout, out)
			} else {
				fmt.Fprint(hc.Stdout, out)
			}
		case "base64":
			input := readAllLimit(hc.Stdin, maxTraceIO)
			if len(input) == 0 {
				if a := firstNonFlag(args); a != "" {
					input = []byte(a)
				}
			}
			decode := false
			for _, a := range args[1:] {
				if a == "-d" || a == "--decode" || a == "-D" {
					decode = true
				}
			}
			if decode {
				s.addEvent("decode", "base64", "")
				compact := compactBytes(input)
				for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
					if b, err := enc.DecodeString(compact); err == nil {
						_, _ = hc.Stdout.Write(b)
						break
					}
				}
			} else {
				fmt.Fprintln(hc.Stdout, base64.StdEncoding.EncodeToString(input))
			}
		case "xxd":
			input := readAllLimit(hc.Stdin, maxTraceIO)
			if len(args) > 1 {
				s.addEvent("decode", "hex", "")
				if b, err := hex.DecodeString(compactBytes(input)); err == nil {
					_, _ = hc.Stdout.Write(b)
				}
			}
		case "rev":
			input := string(readAllLimit(hc.Stdin, maxTraceIO))
			for _, line := range strings.Split(input, "\n") {
				r := []rune(line)
				for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
					r[i], r[j] = r[j], r[i]
				}
				fmt.Fprintln(hc.Stdout, string(r))
			}
		case "tr":
			input := string(readAllLimit(hc.Stdin, maxTraceIO))
			if len(args) >= 3 {
				from, to := trRange(args[1]), trRange(args[2])
				if len(from) > 0 && len(from) == len(to) {
					mapping := map[rune]rune{}
					for i := range from {
						mapping[from[i]] = to[i]
					}
					input = strings.Map(func(r rune) rune {
						if v, ok := mapping[r]; ok {
							return v
						}
						return r
					}, input)
				} else if strings.Contains(args[1], "A-Z") && strings.Contains(args[2], "a-z") {
					input = strings.ToLower(input)
				}
			}
			fmt.Fprint(hc.Stdout, input)
		case "cut":
			input := string(readAllLimit(hc.Stdin, maxTraceIO))
			if len(args) >= 3 && args[1] == "-c" {
				n := 0
				_, _ = fmt.Sscanf(args[2], "%d", &n)
				for _, line := range strings.Split(input, "\n") {
					rr := []rune(line)
					if n > 0 && len(rr) >= n {
						fmt.Fprintln(hc.Stdout, string(rr[n-1]))
					}
				}
			}
		case "cat":
			if len(args) == 1 {
				_, _ = hc.Stdout.Write(readAllLimit(hc.Stdin, maxTraceIO))
				break
			}
			for _, fn := range args[1:] {
				if strings.HasPrefix(fn, "-") {
					continue
				}
				p := cleanGuestPath(fn)
				b := s.fileData(p)
				if len(b) == 0 {
					b = defaultFileContent(p)
				}
				_, _ = hc.Stdout.Write(b)
			}
		case "curl", "wget", "fetch", "lwp-download", "GET":
			for _, a := range args[1:] {
				if strings.Contains(a, "://") || strings.Contains(a, ".") {
					s.addEvent("net_url", a, name)
					break
				}
			}
		case "nc", "ncat", "netcat", "socat", "telnet", "ping", "nslookup", "dig", "host", "traceroute":
			target := ""
			for _, a := range args[1:] {
				if !strings.HasPrefix(a, "-") && (strings.Contains(a, ".") || strings.Count(a, ":") == 1) {
					target = a
					break
				}
			}
			s.addEvent("net_command", target, strings.Join(args, " "))
			_ = readAllLimit(hc.Stdin, maxTraceIO)
		case "sh", "bash", "dash", "ash", "zsh", "ksh":
			s.addEvent("shell", name, strings.Join(args, " "))
			script := ""
			for i := 1; i < len(args)-1; i++ {
				if (args[i] == "-c" || args[i] == "-lc") && script == "" {
					script = args[i+1]
				}
			}
			if script == "" {
				script = string(readAllLimit(hc.Stdin, maxTraceIO))
			}
			if script != "" && s.depth < maxTraceDepth {
				s.depth++
				_ = traceInto(ctx, s, script)
				s.depth--
			}
		case "sed":
			input := string(readAllLimit(hc.Stdin, maxTraceIO))
			if len(args) > 1 && strings.HasPrefix(args[1], "s/") {
				parts := strings.Split(args[1], "/")
				if len(parts) >= 3 {
					input = strings.ReplaceAll(input, parts[1], parts[2])
				}
			}
			fmt.Fprint(hc.Stdout, input)
		case "sleep":
		}
		return nil
	}
}

func traceInto(ctx context.Context, s *traceSandbox, src string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			s.addEvent("panic", fmt.Sprint(r), "")
			err = fmt.Errorf("shell trace panic: %v", r)
		}
	}()
	if strings.Contains(src, "/dev/tcp/") || strings.Contains(src, "/dev/udp/") {
		s.addEvent("net_redirect", "dev-tcp-udp", "literal")
	}
	file, err := syntax.NewParser().Parse(strings.NewReader(src), "payload")
	if err != nil {
		s.addEvent("parse_error", err.Error(), "")
		return err
	}
	callLog := func(ctx context.Context, args []string) ([]string, error) {
		if !s.addCommand(args) {
			return nil, fmt.Errorf("trace event limit")
		}
		if len(args) > 1 && path.Base(args[0]) == "echo" {
			for _, a := range args[1:] {
				if a == "-e" {
					cp := append([]string{"_btab_echo"}, args[1:]...)
					args = cp
					break
				}
			}
		}
		for i := range args {
			args[i] = expandFakeGlob(args[i])
		}
		return args, nil
	}
	env := expand.ListEnviron("PWD=/root", "HOME=/root", "PATH=/usr/local/bin:/usr/bin:/bin", "LS_COLORS=xxxxxxxxxx/")
	runner, err := interp.New(
		interp.Env(env),
		interp.StdIO(nil, io.Discard, io.Discard),
		interp.CallHandler(callLog),
		interp.ExecHandlers(s.execStub),
		interp.OpenHandler(s.open),
		interp.ReadDirHandler2(s.readDir),
		interp.StatHandler(s.stat),
	)
	if err != nil {
		return err
	}
	return runner.Run(ctx, file)
}

// traceShell 对输入执行受限 shell 符号执行。外部命令、网络和文件访问均被虚拟化。
func traceShell(content string) shellTrace {
	s := &traceSandbox{files: map[string][]byte{}}
	ctx, cancel := context.WithTimeout(context.Background(), traceTimeout)
	err := traceInto(ctx, s, content)
	cancel()
	res := s.result()
	if err != nil {
		pe := err.Error()
		if strings.Contains(pe, "deadline exceeded") {
			res.Timeout = true
		} else if strings.HasPrefix(pe, "shell trace panic: ") {
			res.Panic = strings.TrimPrefix(pe, "shell trace panic: ")
		} else if !strings.Contains(pe, "trace event limit") {
			res.ParseError = pe
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.Timeout = true
	}
	return res
}
