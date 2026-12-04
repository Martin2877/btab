package bash

import (
	"net"
	"strings"
)

// scoreTraceEvents 对跨命令行为链打分。单命令特征仍复用 rules.go。
func scoreTraceEvents(events []TraceEvent) (int, []string) {
	score := 0
	var hits []string
	add := func(weight int, name string) {
		for _, h := range hits {
			if h == name {
				return
			}
		}
		score += weight
		hits = append(hits, name)
	}

	hasNetURL := false
	hasShell := false
	hasDecode := false
	tmpWrites := map[string]bool{}
	execs := map[string]bool{}
	var ncCommands []string
	var shellExecs []string

	for _, ev := range events {
		switch ev.Type {
		case "net_redirect":
			add(8, "trace.rev.devtcp")
		case "net_url":
			hasNetURL = true
			host := ev.Target
			host = strings.TrimPrefix(strings.TrimPrefix(host, "http://"), "https://")
			host = strings.TrimPrefix(strings.TrimPrefix(host, "telnet://"), "ftp://")
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			} else if i := strings.IndexByte(host, '/'); i >= 0 {
				host = host[:i]
			}
			if net.ParseIP(host) != nil {
				add(5, "trace.net.ip-download")
			}
		case "net_command":
			ncCommands = append(ncCommands, ev.Value)
		case "shell":
			hasShell = true
			shellExecs = append(shellExecs, ev.Value)
		case "decode":
			hasDecode = true
		case "file_write", "file_open_write":
			if isTempPath(ev.Target) {
				tmpWrites[ev.Target] = true
			}
		case "file_read":
			if ev.Value == "sensitive" {
				add(4, "trace.file.sensitive")
			}
		case "exec":
			execs[ev.Value] = true
			if len(strings.Fields(ev.Value)) > 0 {
				execs[strings.Fields(ev.Value)[0]] = true
			}
		}
	}

	for _, cmd := range ncCommands {
		low := strings.ToLower(cmd)
		if strings.Contains(low, " -e ") || strings.Contains(low, " -c ") || strings.Contains(low, "sh") || strings.Contains(low, "exec") {
			add(8, "trace.rev.netexec")
		}
	}
	for _, shellCmd := range shellExecs {
		for _, ncCmd := range ncCommands {
			_ = ncCmd
			_ = shellCmd
			add(8, "trace.rev.net-shell")
		}
	}
	if hasNetURL && hasShell {
		add(7, "trace.dl.exec-chain")
	}
	if hasDecode && hasShell {
		add(5, "trace.decode.exec-chain")
	}
	for p := range tmpWrites {
		if execs[p] || execs["."+p] || execs["sh "+p] || execs["bash "+p] {
			add(7, "trace.tmp.write-exec")
		}
	}
	if score > 12 {
		score = 12
	}
	return score, hits
}

func isTempPath(p string) bool {
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/var/tmp/") || strings.HasPrefix(p, "/dev/shm/")
}
