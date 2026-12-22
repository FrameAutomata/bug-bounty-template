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
printf '*.prog.test\n!no.prog.test\n' >"$fixture/scope.txt"
printf '5\n' >"$fixture/rate-limit.txt"
printf 'a.prog.test\nhttps://b.prog.test/x\n' >"$fixture/good.txt"
printf 'a.prog.test\nno.prog.test\n' >"$fixture/excluded.txt"
printf 'a.prog.test\nevil.example\n' >"$fixture/foreign.txt"
printf 'GET / HTTP/1.1\nHost: no.prog.test\n' >"$fixture/req.txt"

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
# things that only mention a tool
expect allow - 'command -v nuclei httpx ffuf'
expect allow - 'grep -c . nuclei-output.txt'
expect allow - $'cat > notes.md <<\'EOF\'\nnuclei -u https://a.prog.test\nEOF'
expect allow - 'echo "run nuclei later; curl too"  # ffuf'

# the list filter itself
kept=$(printf '%s\n' a.prog.test no.prog.test evil.example 'https://no.prog.test@a.prog.test/' \
  'https://a.prog.test@evil.example/' 'a.prog.test,evil.example' '127.0.0.1' |
  CLAUDE_PROJECT_DIR="$fixture" bash "$hooks/scope-guard" --filter 2>/dev/null | tr '\n' ' ')
total=$((total + 1))
if [[ $kept != 'a.prog.test https://no.prog.test@a.prog.test/ ' ]]; then
  failures=$((failures + 1))
  printf 'FAIL scope filter kept: %s\n' "$kept"
fi

printf '%d checks, %d failed\n' "$total" "$failures"
((failures == 0))
