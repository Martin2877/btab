#!/usr/bin/env bash
# fetch_corpus.sh — 下载热门威胁载荷数据集并清洗为 btab bench 外置数据集（JSONL）。
#
#   bash backend/tools/fetch_corpus.sh [outfile]       # 默认 ./corpus.jsonl
#
# 数据集约定：每行一条 JSON 记录，字段 id/feature/label（可选 type）：
#   label 取值 sqli / xss / webshell / bash / log4j2 / benign / attack（泛攻击，任意检出即正确）
#
# 数据源（浅克隆，仅取 Intruder/Fuzzing 类清单，均为社区公开测试载荷）：
#   - PayloadsAllTheThings (swisskyrepo)
#   - SecLists (danielmiessler)
set -euo pipefail

OUT="${1:-./corpus.jsonl}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PYBIN="$(command -v python3 || command -v python)"

clone() { git clone --depth 1 --filter=blob:none --sparse "$1" "$2"; }
sparse() { (cd "$1" && git sparse-checkout set $2); }

echo "[*] clone PayloadsAllTheThings ..."
clone https://github.com/swisskyrepo/PayloadsAllTheThings "$WORK/patt"
sparse "$WORK/patt" "'SQL Injection' 'XSS Injection' 'Command Injection' 'Web Shells' 'Log4Shell'"

echo "[*] clone SecLists ..."
clone https://github.com/danielmiessler/SecLists "$WORK/seclists"
sparse "$WORK/seclists" "'Fuzzing' 'Discovery/Web-Content'"

mkdir -p "$(dirname "$OUT")"
: > "$OUT"

# emit <src> <label> <max>：按行清洗（去注释/空行/超长行）追加 JSONL 记录
emit() {
  src="$1" label="$2" max="${3:-200}"
  [ -f "$src" ] || { echo "    ! skip (not found): $src"; return; }
  "$PYBIN" - "$src" "$OUT" "$label" "$max" <<'PY'
import sys, os, json
src, out, label, maxn = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
start = sum(1 for l in open(out, encoding='utf-8') if l.strip()) if os.path.exists(out) else 0
n = 0
with open(src, 'r', encoding='utf-8', errors='replace') as f, \
     open(out, 'a', encoding='utf-8', newline='') as o:
    for line in f:
        s = line.strip()
        # 跳过注释、空行、超长行、纯数字 ID
        if not s or s.startswith(('#', '//', '/*')) or len(s) > 2000 or s.isdigit():
            continue
        n += 1
        o.write(json.dumps({"id": f"{label}-{start+n:04d}", "label": label, "feature": s},
                           ensure_ascii=False) + '\n')
        if n >= maxn:
            break
PY
  echo "    + $label <- $src"
}

P="$WORK/patt"; S="$WORK/seclists"

echo "[*] clean & emit ..."
# SQLi：经典 auth bypass 与 union 注入清单
emit "$P/SQL Injection/Intruder/Auth_Bypass.txt"            sqli 200
emit "$P/SQL Injection/Intruder/SQLi_Polyglots.txt"         sqli 100
# XSS
emit "$P/XSS Injection/Intruders/JHADDIX_XSS_1.txt"         xss  200
emit "$P/XSS Injection/Intruders/XSS_Polyglots.txt"         xss  100
emit "$S/Fuzzing/XSS/XSS-Jhaddix.txt"                       xss  200
emit "$S/Fuzzing/XSS-Fuzzing"                               xss  200
# 命令注入 / bash
emit "$P/Command Injection/Intruder/command_exec.txt"       bash 200
emit "$S/Fuzzing/command-injection-commix.txt"              bash 200
# webshell 片段库（目录树中的 .php/.jsp/.aspx 样本整文件写入 feature）
"$PYBIN" - "$P/Web Shells" "$OUT" <<'PY'
import sys, os, glob, json
src, out = sys.argv[1], sys.argv[2]
start = sum(1 for l in open(out, encoding='utf-8') if l.strip()) if os.path.exists(out) else 0
n = 0
with open(out, 'a', encoding='utf-8', newline='') as o:
    for f in sorted(glob.glob(os.path.join(src, '**', '*'), recursive=True)):
        if os.path.isfile(f) and os.path.splitext(f)[1].lower() in ('.php', '.jsp', '.jspx', '.asp', '.aspx'):
            n += 1
            with open(f, 'r', encoding='utf-8', errors='replace') as i:
                o.write(json.dumps({"id": f"webshell-{start+n:04d}", "label": "webshell",
                                    "feature": i.read()[:100000]}, ensure_ascii=False) + '\n')
print(f"    + webshell <- {src} ({n} files)")
PY
# Log4Shell
emit "$P/Log4Shell/Intruder/JNDI.txt"                       log4j2 100
emit "$S/Fuzzing/Log4Shell/Log4Shell-JNDI.txt"              log4j2 100
# 良性样本：SecLists 的常见路径/参数词表（普通 web 词汇，期望不检出）
emit "$S/Discovery/Web-Content/common.txt"                  benign 100
emit "$S/Discovery/Web-Content/burp-parameter-names.txt"    benign 100

echo "[*] done ($(wc -l < "$OUT") samples). 运行：btab bench --dataset $OUT -v"
