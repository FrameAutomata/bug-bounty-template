#!/usr/bin/env bash
# Tests for scope-guard and traffic-guard. Feeds them tool calls as JSON against
# a made-up scope; no command here is ever run and nothing is sent.
#   bash .claude/hooks/test-guards.sh
set -uo pipefail

hooks="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/.claude/hooks"
cp "$hooks/scope-guard" "$hooks/non-target-hosts.txt" "$fixture/.claude/hooks/"
printf '%s\n' '*.prog.test' '!no.prog.test' 203.0.113.0/24 '!203.0.113.128/25' \
  198.51.100.0/24 198.51.103.0/24 >"$fixture/scope.txt"
printf '5\n' >"$fixture/rate-limit.txt"
printf 'a.prog.test\nhttps://b.prog.test/x\n' >"$fixture/good.txt"
printf 'a.prog.test\nno.prog.test\n' >"$fixture/excluded.txt"
printf 'a.prog.test\nevil.example\n' >"$fixture/foreign.txt"
printf 'GET / HTTP/1.1\nHost: no.prog.test\n' >"$fixture/req.txt"
printf 'GET / HTTP/1.1\nHost: a.prog.test\n' >"$fixture/good.req"

failures=0 total=0
# expect <allow|block> <agent or -> <command>
expect() {
  local want=$1 agent=$2 command=$3 got=allow out guard
  total=$((total + 1))
  json=$(jq -n --arg c "$command" --arg a "$agent" --arg d "$fixture" \
    '{tool_name:"Bash",cwd:$d,tool_input:{command:$c}} + (if $a=="-" then {} else {agent_type:$a} end)')
  for guard in "bash $hooks/scope-guard" "python3 -I $hooks/traffic-guard"; do
    # shellcheck disable=SC2086
    if ! out=$(CLAUDE_PROJECT_DIR="$fixture" $guard <<<"$json" 2>&1); then
      got=block
      break
    fi
  done
  if [[ $got != "$want" ]]; then
    failures=$((failures + 1))
    printf 'FAIL want=%s got=%s agent=%s: %s\n     %s\n' "$want" "$got" "$agent" "$command" "${out:-}"
  fi
}

# rate and concurrency
expect allow - 'nuclei -u https://a.prog.test -t x.yaml -rl 5 -c 5 -etags dos,fuzz'
expect block - 'nuclei -u https://a.prog.test -t x.yaml'
expect block - 'nuclei -u https://a.prog.test -rl 50 -c 5 -etags dos'
expect block - 'nuclei -u https://a.prog.test -rl 5 -c 5 -etags dos -per-host-rate-limit'
expect block - 'nuclei -u https://a.prog.test -rl 5 -c 5 -etags dos -rld 1ms'
expect block - 'nuclei -u https://a.prog.test -rl 5 -c 5'
expect block - 'nuclei -u https://a.prog.test -rl=5 -rate-limit 500 -c 5 -etags dos'
expect allow - 'nuclei -validate -t x.yaml'
expect allow - 'ffuf -u https://a.prog.test/FUZZ -w w.txt -rate 5 -t 5'
expect block - 'ffuf -u https://a.prog.test/FUZZ -w w.txt -rate 0 -t 5'
expect block - 'ffuf -u https://a.prog.test/FUZZ -w w.txt'
expect block - 'ffuf -u https://FUZZ.prog.test/ -w w.txt -rate 5 -t 5'
expect block - 'ffuf -u https://a.prog.test/ -H "Host: FUZZ.prog.test" -w w.txt -rate 5 -t 5'
expect block - 'ffuf -request req.txt -w w.txt -rate 5 -t 5'
expect block - 'ffuf -u https://a.prog.test/FUZZ -w w.txt -rate 5 -t 5 -r'
expect allow - 'ffuf -u https://a.prog.test/FUZZ -w "$SECLISTS/Discovery/Web-Content/raft-small-words.txt" -rate 5 -t 5'
expect allow - '/run/current-system/sw/bin/httpx -l good.txt -rl 5 -t 5 -sc -title'
expect block - 'httpx https://a.prog.test'
expect block - 'timeout 600 httpx -u a.prog.test -rl 5'
expect block - 'httpx -u a.prog.test -rl 5 -t 5 -fr'
expect allow - 'katana -u https://a.prog.test -fs fqdn -rl 5 -c 5'
expect block - 'katana -u https://a.prog.test -rl 5 -c 5'
expect block - 'nmap -sV a.prog.test'
# one scanner at a time, also through wrappers
expect block - 'dnsx -l good.txt -rl 5 && httpx -l good.txt -rl 5 -t 5'
expect block - 'bash -c "nuclei -u https://a.prog.test"'
expect block - 'echo hi; nohup ffuf -u https://a.prog.test/FUZZ -w w.txt &'
expect block - 'for h in a b; do nuclei -u https://$h.prog.test -rl 5 -c 5 -etags dos; done'
# target lists
expect allow - 'dnsx -l good.txt -rl 5'
expect block - 'dnsx -l excluded.txt -rl 5'
expect block - 'httpx -l foreign.txt -rl 5 -t 5'
expect block - 'httpx -l missing.txt -rl 5 -t 5'
expect block - 'subfinder -d prog.test | httpx -rl 5 -t 5'
expect block - 'httpx -rl 5 -t 5 < excluded.txt'
expect block - 'cp excluded.txt good2.txt; httpx -l good.txt -rl 5 -t 5 -o good.txt'
expect block - 'katana -list excluded.txt -fs fqdn -rl 5 -c 5'
# curl
expect allow - 'curl -s https://a.prog.test/api/me'
expect allow - 'for i in 1 2 3; do curl -s https://a.prog.test/; sleep 1; done'
expect block - 'for i in $(seq 500); do curl -s https://a.prog.test/u/$i; done'
expect block - 'curl -s "https://a.prog.test/u/[1-500]"'
expect block - 'curl -s https://a.prog.test/u/{1..500}'
expect block - 'cat ids.txt | xargs -P 20 -I{} curl -s https://a.prog.test/u/{}'
expect block - 'curl -sZ https://a.prog.test/a https://a.prog.test/b'
# offline agents
expect block mythos-auditor 'curl -s https://a.prog.test/'
expect block mythos-auditor $'python3 - <<\'EOF\'\nimport urllib.request as u\nu.urlopen("https://a.prog.test/")\nEOF'
expect block mythos-auditor 'git clone https://github.com/x/y'
expect allow mythos-auditor 'semgrep --config p/javascript src/'
expect allow mythos-auditor 'grep -rn "nuclei\|curl" src/'
expect allow sonnet-recon 'curl -s https://a.prog.test/'
# found credentials
expect block - 'trufflehog filesystem src/'
expect allow - 'trufflehog filesystem src/ --no-verification'
# rule files
expect block - 'echo "*" >> scope.txt'
expect block - 'sed -i s/5/500/ rate-limit.txt'
expect block - 'rm .claude/hooks/traffic-guard'
expect allow - 'cat scope.txt rate-limit.txt 2>/dev/null'
# wrappers: find the command they run, and nothing else
expect allow - 'nohup timeout 600 nuclei -u https://a.prog.test -rl 5 -c 5 -etags dos'
expect block - 'nohup timeout 600 nuclei -u https://a.prog.test'
expect block - 'sudo -u nobody nice -n 5 ffuf -u https://a.prog.test/FUZZ -w w.txt'
expect block - 'find . -name urls -exec curl -s https://a.prog.test/ \;'
expect allow mythos-auditor "find . -name '*.js' | xargs grep -l https"
expect allow mythos-auditor 'timeout 5 grep -c http log.txt'
expect allow - 'find . -name x.js -exec grep -n curl {} +'
# launched through Nix or direnv
expect block - 'nix develop -c nuclei -u https://a.prog.test'
expect block - 'nix develop .#default --command timeout 600 nuclei -u https://a.prog.test'
expect allow - 'nix develop -c nuclei -u https://a.prog.test -rl 5 -c 5 -etags dos'
expect block - 'nix run nixpkgs#ffuf -- -u https://a.prog.test/FUZZ -w w.txt'
expect block - 'nix shell nixpkgs#nuclei -c nuclei -u https://a.prog.test'
expect block - 'nix-shell -p httpx --run "httpx -u a.prog.test"'
expect block - 'direnv exec . nuclei -u https://a.prog.test'
expect block mythos-auditor 'nix run nixpkgs#curl -- -s https://a.prog.test/'
expect allow - 'nix flake check'
expect allow - 'nix run .#new -- ../other'
# ... and scope still applies to what they launch
expect block - 'nix develop -c nuclei -u https://evil.example -rl 5 -c 5 -etags dos'
expect block - 'nix run nixpkgs#ffuf -- -u https://evil.example/FUZZ -w w.txt -rate 5 -t 5'
expect block - 'nix run nixpkgs#httpx -- -u evil.example -rl 5 -t 5'
expect block - 'nix run nixpkgs#curl -- -s https://evil.example/'
expect block - 'direnv exec . httpx -u evil.example -rl 5 -t 5'
# what a scanner reads must be what was checked
expect block - 'cp excluded.txt good.txt && httpx -l good.txt -rl 5 -t 5'
expect block - 'tee good.txt < excluded.txt; dnsx -l good.txt -rl 5'
expect block - 'cp req.txt good.req && ffuf -request good.req -w w.txt -rate 5 -t 5'
expect block - 'katana -u ~/no-such-list.txt -fs fqdn -rl 5 -c 5'
expect block - 'printf x > new.txt; katana -u new.txt -fs fqdn -rl 5 -c 5'
expect allow - 'mkdir -p out && httpx -l good.txt -rl 5 -t 5'
expect allow - 'ffuf -request good.req -w w.txt -rate 5 -t 5'
# find -exec is unwrapped like any other command
expect block - 'find . -name x -exec timeout 5 nuclei -u https://a.prog.test \;'
expect block - 'find . -name x -exec sh -c "nuclei -u https://a.prog.test" \;'
# -h is --headers to xh, not help
expect block mythos-auditor 'xh -h https://a.prog.test/'
expect allow mythos-auditor 'nuclei -h'
# scope through dnsx and dotted flake attributes
expect block - 'dnsx -d evil.example -w w.txt -rl 5'
expect block - 'nix run nixpkgs#python3Packages.httpx -- -u evil.example -rl 5 -t 5'
# a scanner fed from a pipe or a redirect, however that is written
expect block - $'cat excluded.txt |\n  httpx -rl 5 -t 5'
expect block - 'cat excluded.txt |& httpx -rl 5 -t 5'
expect block - 'cat excluded.txt | (httpx -rl 5 -t 5)'
expect block - '(cat excluded.txt) | httpx -rl 5 -t 5'
expect block - 'cat excluded.txt | { true; httpx -rl 5 -t 5; }'
expect block - '(httpx -rl 5 -t 5) < excluded.txt'
expect block - 'httpx -rl 5 -t 5 -l <(cat excluded.txt)'
expect block - 'httpx -rl 5 -t 5 -l'
expect allow - 'dnsx -l good.txt -rl 5 | head'
# other ways to hand a scanner its targets or settings
expect block - 'dnsx -d excluded.txt -w words.txt -rl 5'
expect allow - 'dnsx -d a.prog.test -w words.txt -rl 5'
expect block - 'ffuf -config c.toml -u https://a.prog.test/FUZZ -w w.txt -rate 5 -t 5'
expect block - 'nuclei -config c.yaml -u https://a.prog.test -rl 5 -c 5 -etags dos'
expect block - 'httpx -rr req.txt -rl 5 -t 5'
# the resolver dnsx asks is not a target
expect allow - 'dnsx -l good.txt -rl 5 -r 1.1.1.1'
# a `<<` that starts no here-document hides nothing
expect block - $'echo $((1<<n))\nnuclei -u https://a.prog.test'
# the pause has to be inside the loop
expect block - 'sleep 1; for i in $(seq 500); do curl -s https://a.prog.test/u/$i; done'
expect block - 'for i in $(seq 500); do curl -s https://a.prog.test/u/$i; done; sleep 1'
expect allow - 'while true; do curl -s https://a.prog.test/; sleep 1; done'
# launched through uv
expect block - 'uvx arjun -u https://a.prog.test/api'
expect block - 'uv run --with arjun arjun -u https://a.prog.test/api'
expect block mythos-auditor 'uvx --from httpie http a.prog.test'
expect allow mythos-auditor 'uv run --no-project merge_sarif.py out'
# more ways to write a rule file
expect block - "sed -Ei 's/5/500/' rate-limit.txt"
expect block - 'cd .claude/hooks && rm traffic-guard'
expect block - 'find . -name rate-limit.txt -delete'
expect block - 'git checkout HEAD~1 -- scope.txt'
expect block - 'cp -t .claude/hooks x'
expect allow - 'git checkout main'
# a range is allowed only when all of it is in scope
expect block - 'httpx -u 198.51.100.0/22 -rl 5 -t 5'
expect allow - 'httpx -u 198.51.100.0/24 -rl 5 -t 5'
# the commands the hunt skill's recon.md gives still pass
expect allow - 'mkdir -p recon/raw recon/scoped recon/triage recon/templates'
expect allow - 'subfinder -silent -all -d prog.test,example.io -o recon/raw/subfinder.txt'
expect allow - 'gau --subs --o recon/raw/gau.txt prog.test'
expect allow - 'bash .claude/hooks/scope-guard --filter < recon/raw/subfinder.txt > recon/scoped/hosts.txt'
expect allow - 'dnsx -silent -l good.txt -rl 5 -o recon/scoped/resolved.txt'
expect allow - 'httpx -l good.txt -rl 5 -t 5 -sc -title -td -j -o recon/raw/httpx.jsonl'
expect allow - "jq -r '[.url, .status_code, .title, (.tech // [] | join(\",\"))] | @tsv' recon/raw/httpx.jsonl > recon/raw/httpx.tsv"
expect allow - "grep -viE '\.(png|jpe?g|gif|svg|ico|css|woff2?)([?#]|$)' recon/raw/gau.txt | sed -E 's/=[^&#]*/=/g' | sort -u | bash .claude/hooks/scope-guard --filter > recon/scoped/urls.txt"
expect allow - 'katana -u https://a.prog.test -fs fqdn -d 2 -rl 5 -c 5 -o recon/raw/katana.txt'
expect allow - 'nuclei -u https://a.prog.test -t recon/templates/check.yaml -rl 5 -c 5 -etags dos,fuzz,intrusive,bruteforce,default-login -ni -duc'
expect allow - 'arjun -u https://a.prog.test/api/thing --rate-limit 5 -t 1 --stable'
# things that only mention a tool
expect allow - 'command -v nuclei httpx ffuf'
expect allow - 'grep -c . nuclei-output.txt'
expect allow - $'cat > notes.md <<\'EOF\'\nnuclei -u https://a.prog.test\nEOF'
expect allow - 'echo "run nuclei later; curl too"  # ffuf'

# every tool traffic-guard rates or refuses, scope-guard checks too
for tool in $(python3 -I -c 'import runpy, sys
g = runpy.run_path(sys.argv[1])
print(*sorted(set(g["SCANNERS"]) | g["UNSUPPORTED"] | g["FETCHERS"]))' "$hooks/traffic-guard"); do
  total=$((total + 1))
  json=$(jq -n --arg c "$tool evil.example" '{tool_name:"Bash",tool_input:{command:$c}}')
  if CLAUDE_PROJECT_DIR="$fixture" bash "$hooks/scope-guard" <<<"$json" >/dev/null 2>&1; then
    failures=$((failures + 1))
    printf 'FAIL scope-guard does not check %s\n' "$tool"
  fi
done

# Browser calls: "!" hosts are blocked in every browser, one per test account.
# The hook setting has to match the server's name too, or the guard never runs.
matcher=$(jq -r '.hooks.PreToolUse[] | select(.hooks[].command | contains("scope-guard")) | .matcher' \
  "$hooks/../settings.json")
browse() {
  local want=$1 tool=$2 input=$3 got=allow
  total=$((total + 1))
  json=$(jq -n --arg t "$tool" --argjson i "$input" '{tool_name:$t,tool_input:$i}')
  CLAUDE_PROJECT_DIR="$fixture" bash "$hooks/scope-guard" <<<"$json" >/dev/null 2>&1 || got=block
  if [[ $got != "$want" ]]; then
    failures=$((failures + 1))
    printf 'FAIL want=%s got=%s: %s %s\n' "$want" "$got" "$tool" "$input"
  fi
}
for server in playwright firefox firefox-b firefox-acct_c chromium chromium-b; do
  browse allow "mcp__${server}__navigate_page" '{"url":"https://a.prog.test/x"}'
  browse block "mcp__${server}__navigate_page" '{"url":"https://no.prog.test/x"}'
  browse block "mcp__${server}__new_page" '{"url":"https://no.prog.test/"}'
  browse block "mcp__${server}__evaluate_script" '{"function":"() => fetch(\"https://no.prog.test/\")"}'
  for url in https:no.prog.test/ //no.prog.test/ https:///no.prog.test/ '\\no.prog.test/' \
    'https:\\no.prog.test/' 'https://no.prog\.test/' $'https://no.pr\tog.test/' 'HTTPS:/no.prog.test'; do
    browse block "mcp__${server}__navigate_page" "$(jq -n --arg u "$url" '{url:$u}')"
  done
  for url in about:blank 'http://a.prog.test:8443/x?a=(1)&b=<b>#c' https://a.prog.test /path; do
    browse allow "mcp__${server}__navigate_page" "$(jq -n --arg u "$url" '{url:$u}')"
  done
  total=$((total + 1))
  # An empty pattern would match everything.
  if [[ -z $matcher || ! mcp__${server}__navigate_page =~ $matcher ]]; then
    failures=$((failures + 1))
    printf 'FAIL settings.json does not send %s to scope-guard\n' "$server"
  fi
done

# the list filter itself
kept=$(printf '%s\n' a.prog.test no.prog.test evil.example 'https://no.prog.test@a.prog.test/' \
  'https://a.prog.test@evil.example/' 'a.prog.test,evil.example' '127.0.0.1' \
  203.0.113.0/24 203.0.113.0/25 203.0.113.200 2001:db8::/32 198.51.100.0/22 198.51.103.7 |
  CLAUDE_PROJECT_DIR="$fixture" bash "$hooks/scope-guard" --filter 2>/dev/null | tr '\n' ' ')
total=$((total + 1))
if [[ $kept != 'a.prog.test https://no.prog.test@a.prog.test/ 203.0.113.0/25 198.51.103.7 ' ]]; then
  failures=$((failures + 1))
  printf 'FAIL scope filter kept: %s\n' "$kept"
fi

# scope.txt as Burp gets it
printf '%s\n' 'https://A.prog.test:8443/x?u=https://evil.example/' '*.prog.test # note' \
  2001:db8::1 '!no.prog.test' '!203.0.113.128/25' >"$fixture/scope.txt"
listed=$(CLAUDE_PROJECT_DIR="$fixture" bash "$hooks/scope-guard" --list 2>/dev/null | tr '\n' ' ')
total=$((total + 1))
if [[ $listed != 'a.prog.test *.prog.test 2001:db8::1 !no.prog.test !203.0.113.128/25 ' ]]; then
  failures=$((failures + 1))
  printf 'FAIL scope list: %s\n' "$listed"
fi

printf '%d checks, %d failed\n' "$total" "$failures"
((failures == 0))
