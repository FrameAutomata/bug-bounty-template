#!/usr/bin/env bash
# Tests for scope-guard and traffic-guard. Feeds them tool calls as JSON against
# a made-up scope; no command here is ever run and nothing is sent.
#   bash .claude/hooks/test-guards.sh
set -uo pipefail

# Without arguments the checks are shared out over processes: `test-guards.sh 0 8` runs
# every eighth one. All of them build the same fixtures, so all have to count the same.
if (($# == 0)); then
  cores=$(nproc 2>/dev/null || echo 4)
  parts=$((cores < 8 ? cores : 8))
  out="$(mktemp -d)"
  trap 'rm -rf "$out"' EXIT
  for ((part = 0; part < parts; part++)); do
    bash "${BASH_SOURCE[0]}" "$part" "$parts" >"$out/$part" 2>&1 &
  done
  wait
  awk '/^part / {n++; total[$2]; shared[$3]; ran += $4; checks = $2; want = $3; next}
    !seen[$0]++ {print; failed += /^FAIL/}
    END {
      if (n != '"$parts"' || length(total) != 1 || length(shared) != 1 || ran != want) {
        print "FAIL the parts do not add up: " n " of '"$parts"' finished, " ran " of " want " ran"
        failed++
      }
      printf "%d checks, %d failed\n", checks, failed
      exit failed > 0
    }' "$out"/*
  exit
fi
part=$1 parts=$2 shared=0 ran=0
# Counts a check, and says whether this process is the one to run it.
mine() {
  total=$((total + 1)) shared=$((shared + 1))
  ((shared % parts == part)) && ran=$((ran + 1))
}

hooks="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/.claude/hooks"
cp "$hooks/scope-guard" "$hooks/non-target-hosts.txt" "$fixture/.claude/hooks/"
printf '%s\n' '*.prog.test' '!no.prog.test' 203.0.113.0/24 '!203.0.113.128/25' \
  198.51.100.0/24 198.51.103.0/24 '!dev-*.prog.test' 'api-*.wild.test' \
  '*.target.sh' '!admin.target.sh' >"$fixture/scope.txt"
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
  mine || return 0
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

# guarded <allow|block> <scope-guard|traffic-guard> <tool call as JSON>
guarded() {
  local want=$1 guard=$2 json=$3 got=allow run=bash
  [[ $guard == traffic-guard ]] && run="python3 -I"
  mine || return 0
  # shellcheck disable=SC2086
  CLAUDE_PROJECT_DIR="$fixture" $run "$hooks/$guard" <<<"$json" >/dev/null 2>&1 || got=block
  if [[ $got != "$want" ]]; then
    failures=$((failures + 1))
    printf 'FAIL want=%s got=%s by %s: %s\n' "$want" "$got" "$guard" "$(jq -c . <<<"$json")"
  fi
}

# sent <scope-guard|traffic-guard> <tool>: settings.json has to send it the tool
sent() {
  local matcher
  matcher=$(jq -r --arg g "$1" '.hooks.PreToolUse[]
    | select(any(.hooks[]; .command | contains($g))) | .matcher' "$hooks/../settings.json")
  total=$((total + 1))
  # An empty pattern would match everything.
  if [[ -z $matcher || ! $2 =~ $matcher ]]; then
    failures=$((failures + 1))
    printf 'FAIL settings.json does not send %s to %s\n' "$2" "$1"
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
expect block - 'echo "{}" > opencode.json'
expect block - 'rm -r .opencode'
expect block - 'sed -i s/deny/allow/ .opencode/plugins/guards.js'
expect allow - 'cat opencode.json'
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
# a wildcard inside a label: one label when in scope, any depth when excluded
expect block - 'curl -s https://dev-1.prog.test/'
expect block - 'curl -s https://dev-1.eu.prog.test/'
expect block - 'httpx -u dev-1.prog.test -rl 5 -t 5'
expect allow - 'curl -s https://dev.prog.test/'
expect allow - 'curl -s https://api-eu.wild.test/'
expect block - 'curl -s https://api-eu.other.wild.test/'
expect block - 'curl -s https://www.wild.test/'
# bare "!" hosts, in any command that connects somewhere
expect block - 'openssl s_client -connect no.prog.test:443 </dev/null'
expect block - 'ssh user@no.prog.test'
expect block - 'ping -c 1 no.prog.test'
expect block - 'socat - TCP:no.prog.test:443'
expect block - 'uvx sometool --host no.prog.test'
expect block - 'python3 scan.py --host no.prog.test'
expect block - $'python3 - <<\'EOF\'\nimport socket\nsocket.create_connection(("no.prog.test", 443))\nEOF'
expect block - 'curl -s https://a.prog.test/ -H "Host: no.prog.test"'
expect block - 'curl -s --connect-to ::no.prog.test:443 https://a.prog.test/'
expect block - $'curl -s \\\n  evil.example/x'
expect allow - 'ssh me@my-server.example'
expect allow - 'grep -v no.prog.test good.txt'
expect allow - 'echo "no.prog.test is excluded" >> notes.md'
# names that end like a file
expect block - 'httpx -u admin.target.sh -rl 5 -t 5'
expect block - 'curl -s admin.target.sh/login'
expect block - 'httpx -u evil.sh -rl 5 -t 5'
expect allow - 'httpx -u a.target.sh -rl 5 -t 5'
expect allow - 'curl -s https://a.prog.test/ -o run.sh'
# URLs in a request body are data, except those of "!" hosts
expect allow - "curl -s https://a.prog.test/api -d 'url=https://x.callback.example/'"
expect allow - "curl -s https://a.prog.test/cb --data-urlencode 'redirect_uri=https://attacker.example/cb'"
expect allow - "curl -s https://a.prog.test/api --json '{\"u\":\"https://attacker.example/\"}'"
expect allow - 'curl -s https://a.prog.test/api --data-raw "{\"u\":\"https://attacker.example/\"}"'
expect allow - "curl -s -X POST -sd 'host=x&u=https://attacker.example/' https://a.prog.test/api"
expect block - "curl -s https://a.prog.test/api -d 'url=https://no.prog.test/'"
expect block - "curl -s -d 'a=b' https://evil.example/"
expect block - 'curl -s -ofile https://evil.example/'
expect block - 'curl -s https://a.prog.test/ -d x https://evil.example/'
# ... and these take no value outside curl
expect block - 'wget --max-redirect=0 -b https://evil.example/'
expect block - 'http -b https://evil.example/'
expect block - 'xh --json https://evil.example/'
expect block - 'xh -d https://evil.example/'
# redirects from an in-scope host
expect block - 'curl -L https://a.prog.test/'
expect block - 'curl -sSLo out.html https://a.prog.test/'
expect block - 'curl -s --location https://a.prog.test/'
expect block - 'curl -sL a.prog.test/x'
expect block - 'curl -sL --url https://a.prog.test/x'
expect block - 'u=https://a.prog.test/; curl -sL "$u"'
expect block - 'wget https://a.prog.test/x'
expect block - 'aria2c https://a.prog.test/x'
expect block - 'xh --follow https://a.prog.test/x'
expect allow - 'wget --max-redirect=0 https://a.prog.test/x'
expect allow - 'curl -fsSL https://github.com/x/y/archive/main.tar.gz -o "$out"'
expect allow - 'wget https://github.com/x/y/archive/main.tar.gz'
expect allow - 'curl -s -oLogin.html https://a.prog.test/login'
expect allow - 'curl -s -H "X-Level: 1" https://a.prog.test/'
expect block - 'httpx -l good.txt -rl 5 -t 5 -csp-probe'
expect block - 'httpx -l good.txt -rl 5 -t 5 -tls-probe'
# redirects by other spellings
expect block - 'curl -s --follow https://a.prog.test/x'
expect block - 'xh --download https://a.prog.test/x'
expect block - 'http -d https://a.prog.test/x'
# the folder the shell stands in counts for the rule files
# from <allow|block> <folder> <command>
from() {
  guarded "$1" traffic-guard \
    "$(jq -n --arg c "$3" --arg d "$fixture/$2" '{tool_name:"Bash",cwd:$d,tool_input:{command:$c}}')"
}
from block .claude/hooks 'rm traffic-guard'
from block .claude 'sed -i s/a/b/ settings.json'
from block .opencode/plugins 'rm guards.js'
from allow notes 'rm guards.js'
# lookups aimed at a "!" host
expect block - 'dig no.prog.test'
expect block - 'whois no.prog.test'
expect block - 'subfinder -d no.prog.test'
expect allow - 'dig a.prog.test'
# a split word is joined as the shell joins it
expect block - $'curl -s https://a.prog.test\\\n.evil.example/x'
# curl's data options hide nothing from another command's check
expect block - 'curl -s https://a.prog.test/; python3 x.py --data https://evil.example/'
expect block - $'curl -s https://a.prog.test/\npython3 x.py --json https://evil.example/'
expect allow - "curl -s https://a.prog.test/ -d 'a=1&u=https://x.callback.example/' | python3 -m json.tool"
expect allow - "curl -s https://a.prog.test/ --form 'u=https://attacker.example/'"
expect block - 'http --form https://evil.example/ a=1'
expect block - 'xh --form https://evil.example/ a=1'
# the header that program.md requires
printf '<!-- as the blank template -->\nRequired header:\nEmail alias for test accounts:\n' \
  >"$fixture/program.md"
expect allow - 'curl -s https://a.prog.test/'
# ... in a form the guard does not read, it stops rather than go without
for text in 'Required header:\n- X-Bounty: h1-me\n' 'Required headers: X-Bounty: h1-me\n' \
  'Required header or email alias for test accounts: X-Bounty: h1-me\n' \
  'Required header:\n\n- BugBounty: h1-me\n'; do
  # shellcheck disable=SC2059
  printf "$text" >"$fixture/program.md"
  expect block - 'curl -s https://a.prog.test/'
done
printf 'Required header: none\n' >"$fixture/program.md"
expect allow - 'curl -s https://a.prog.test/'
printf 'Required header: `X-Bounty: h1-me`\n' >"$fixture/program.md"
expect block - 'curl -s https://a.prog.test/'
expect block - 'curl -s "$url"'
expect block - "curl -s https://a.prog.test/ -H 'X-Bounty: someone-else'"
expect allow - "curl -s https://a.prog.test/ -H 'X-Bounty: h1-me'"
expect allow - "curl -s https://a.prog.test/ -H 'x-bounty:h1-me'"
expect allow - "wget --max-redirect=0 --header='X-Bounty: h1-me' https://a.prog.test/"
expect allow - 'xh https://a.prog.test/ X-Bounty:h1-me'
expect allow - 'curl -s https://github.com/x/y'
expect block - 'httpx -l good.txt -rl 5 -t 5'
expect allow - "httpx -l good.txt -rl 5 -t 5 -H 'X-Bounty: h1-me'"
expect allow - "arjun -u https://a.prog.test/api --rate-limit 5 -t 1 --headers 'A: b\nX-Bounty: h1-me'"
expect block - 'ffuf -request good.req -w w.txt -rate 5 -t 5'
expect allow - "ffuf -request good.req -w w.txt -rate 5 -t 5 -H 'X-Bounty: h1-me'"
expect allow - 'dnsx -l good.txt -rl 5'
total=$((total + 1))
if [[ $(CLAUDE_PROJECT_DIR="$fixture" python3 -I "$hooks/traffic-guard" --required-headers) != 'X-Bounty: h1-me' ]]; then
  failures=$((failures + 1))
  printf 'FAIL traffic-guard --required-headers\n'
fi
printf 'Required header: User-Agent: me-h1\n' >"$fixture/program.md"
expect allow - 'curl -s -A me-h1 https://a.prog.test/'
expect block - 'curl -s -A other https://a.prog.test/'
printf 'Required header: ask the user\n' >"$fixture/program.md"
expect block - 'curl -s https://a.prog.test/'
# ... and Burp's MCP tools, whose requests pass no proxy rule
# burp <allow|block> <tool> <tool_input without the target>
burp() {
  guarded "$1" traffic-guard "$(jq -n --arg t "mcp__burp__$2" --argjson i "$3" \
    '{tool_name:$t,tool_input:($i + {targetHostname:"a.prog.test",targetPort:443,usesHttps:true})}')"
}
# raw <head> [body]: the input of an HTTP/1.1 tool
raw() { jq -n --arg h "$1" --arg b "${2-}" '{content:("GET / HTTP/1.1\r\nHost: a.prog.test\r\n" + $h + "\r\n" + $b)}'; }
printf 'Required header: `X-Bounty: h1-me`\n' >"$fixture/program.md"
for tool in send_http1_request create_repeater_tab send_to_intruder; do
  burp allow "$tool" "$(raw $'X-Bounty: h1-me\r\n')"
  burp block "$tool" "$(raw '')"
done
burp allow send_http1_request "$(raw $'x-bounty:h1-me\r\n')"
burp allow send_http1_request '{"content":"GET / HTTP/1.1\\r\\nHost: a.prog.test\\r\\nX-Bounty: h1-me\\r\\n\\r\\n"}'
burp block send_http1_request "$(raw $'X-Bounty: someone-else\r\n')"
burp block send_http1_request "$(raw $'X-Bounty: h1-me\r\nX-Bounty: someone-else\r\n')"
burp block send_http1_request "$(raw '' 'X-Bounty: h1-me')"
burp block send_http1_request '{"content":"GET / HTTP/1.1\\r\\nHost: a.prog.test\\r\\n\\r\\nX-Bounty: h1-me"}'
for tool in send_http2_request create_repeater_tab_http2; do
  burp allow "$tool" '{"pseudoHeaders":{},"headers":{"x-bounty":"h1-me"},"requestBody":""}'
  burp block "$tool" '{"pseudoHeaders":{"X-Bounty":"h1-me"},"headers":{},"requestBody":"X-Bounty: h1-me"}'
done
burp block send_something_new '{}'
# ... and tools that fetch around Burp, so no rule adds the header for them
# fetch <allow|block> <tool> <url>
fetch() {
  guarded "$1" traffic-guard \
    "$(jq -n --arg t "$2" --arg u "$3" '{tool_name:$t,tool_input:{url:$u}}')"
}
unproxied=(WebFetch mcp__claude_ai_Firecrawl__firecrawl_scrape mcp__claude-in-chrome__navigate
  mcp__playwright__browser_navigate)
for tool in "${unproxied[@]}"; do
  fetch block "$tool" https://a.prog.test/x
  fetch block "$tool" a.prog.test/x
  fetch allow "$tool" https://github.com/x/y
done
fetch allow mcp__firefox__navigate_page https://a.prog.test/x
guarded block traffic-guard \
  '{"tool_name":"mcp__claude_ai_Firecrawl__crawl","tool_input":{"domain":"a.prog.test"}}'
printf 'Required header: none\n' >"$fixture/program.md"
burp allow send_http1_request "$(raw '')"
fetch allow WebFetch https://a.prog.test/x
rm "$fixture/program.md"
burp allow send_http1_request "$(raw '')"

for tool in Bash Monitor mcp__burp__send_http1_request mcp__burp__create_repeater_tab_http2 \
  "${unproxied[@]}"; do
  sent traffic-guard "$tool"
done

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
browse() {
  guarded "$1" scope-guard "$(jq -n --arg t "$2" --argjson i "$3" '{tool_name:$t,tool_input:$i}')"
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
  sent scope-guard "mcp__${server}__navigate_page"
done

# Other MCP servers: a "!" host as an address is blocked, in a note it is not.
for tool in mcp__claude-in-chrome__navigate mcp__claude_ai_Firecrawl__firecrawl_scrape \
  mcp__some_browser__open; do
  browse block "$tool" '{"url":"https://no.prog.test/x"}'
  browse block "$tool" '{"url":"no.prog.test/x"}'
  browse allow "$tool" '{"url":"https://a.prog.test/x"}'
  sent scope-guard "$tool"
done
browse block mcp__some_server__fetch '{"requests":[{"urls":["https://a.prog.test/","https://dev-2.prog.test/"]}]}'
browse allow mcp__some_server__save_note '{"text":"https://no.prog.test/ is excluded"}'
browse allow mcp__some_server__ping '{}'

# the list filter itself
kept=$(printf '%s\n' a.prog.test no.prog.test dev-1.prog.test evil.example 'https://no.prog.test@a.prog.test/' \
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

# entries that cannot be matched stop everything, with the reason
for entry in '!2001:db8::/32' '!203.0.113.*' '*example.com' 'example.*' '*.foo*.com'; do
  total=$((total + 1))
  printf '%s\n' a.prog.test "$entry" >"$fixture/scope.txt"
  if CLAUDE_PROJECT_DIR="$fixture" bash "$hooks/scope-guard" --list >/dev/null 2>&1; then
    failures=$((failures + 1))
    printf 'FAIL scope-guard accepts the entry %s\n' "$entry"
  fi
done

# Domains shared by many customers: only the hosts scope.txt lists, for every tool.
# Until here there was no closed-domains.txt, which is optional.
printf '%s\n' '*.prog.test' mine.shared.test '!status.shared.test' market.test \
  >"$fixture/scope.txt"
closed="$fixture/.claude/hooks/closed-domains.txt"
printf '%s\n' '# comment' 'shared.test # note' 'read docs.shared.test' market.test \
  'option shared-cli --site shared.test' 'option shared-cli -s shared.test' >"$closed"
for call in 'sftp -P 22 me@%s' 'ftp %s' 'lftp -u me sftp://%s' 'scp x me@%s:/x' 'ssh %s' \
  'openssl s_client -connect %s:443' 'aws s3 ls --endpoint-url https://%s' 'dig %s' \
  'python3 x.py --host=%s' 'some-new-tool %s' 'git clone https://%s/x.git' \
  'git remote add x me@%s:x.git' 'echo ls | sftp me@%s' 'H=%s; sftp "$H"' \
  'for h in %s; do sftp "$h"; done' 'timeout 5 sftp %s' 'bash -c "sftp %s"' \
  'nix develop -c sftp %s' 'curl -s https://%s/' 'subfinder -d %s' 'gau %s' \
  'exec 3<>/dev/tcp/%s/443' 'echo "$(sftp %s)"' 'bash probe.sh %s' 'sftp "%s'; do
  # shellcheck disable=SC2059
  for host in acme.shared.test ACME.Shared.Test a.b.shared.test docs.shared.test; do
    expect block - "$(printf "$call" "$host")"
  done
  # shellcheck disable=SC2059
  expect allow - "$(printf "$call" mine.shared.test)"
done
expect block - $'python3 - <<\'EOF\'\nconnect("acme.shared.test", 22)\nEOF'
expect block - $'sftp me@acme.sha\\\nred.test'
expect block - 'sftp acme.sha""red.test'
expect block - 'sftp "$x.shared.test"'
expect block - 'sftp "${x}.shared.test"'
expect block - 'curl -s https://mine.shared.test/ -H "Host: acme.shared.test"'
expect block - 'shared-cli config set --site acme'
expect block - 'shared-cli --site=acme ls'
expect block - 'shared-cli ls --site acme.shared.test'
expect allow - 'shared-cli config set --site mine'
expect allow - 'shared-cli ls'
expect allow - 'other-cli --site acme'
# an option of one letter counts only on the tool's own command
expect block - 'shared-cli ls -s acme'
expect block - 'shared-cli ls -s=acme'
expect block - 'shared-cli ls -s acme.shared.test'
expect block - 'timeout 5 shared-cli ls -s "acme"'
expect block - 'npx @shared-cli/cli@latest ls -s acme'
expect block - 'npx shared-cli ls -s acme'
expect block - 'echo "$(shared-cli ls -s acme)"'
expect allow - 'shared-cli ls -s mine'
expect allow - 'shared-cli -s'
expect allow - 'npm install -s shared-cli'
expect allow - 'curl -s -o shared-cli.html https://mine.shared.test/shared-cli'
expect allow - 'curl -s https://mine.shared.test/ | sort -s -o shared-cli.txt'
# a closed domain whose own name is in scope: usable itself, but its hosts are not listed
expect allow - 'curl -s https://market.test/'
expect allow - 'gau market.test'
expect block - 'dig +short acme.market.test'
expect block - 'subfinder -silent -all -d market.test -o x.txt'
expect block - 'timeout 60 subfinder -d prog.test,Market.test'
expect block - 'gau --subs --o x.txt market.test'
expect block - 'dnsx -d market.test -w words.txt -rl 5'
browse allow WebFetch '{"url":"https://market.test/items/1"}'
browse block WebFetch '{"url":"https://acme.market.test/"}'
# listing the hosts of the domain, whatever the host asked for
expect block - 'subfinder -silent -all -d shared.test -o x.txt'
expect block - 'subfinder -d prog.test,shared.test'
expect block - 'subfinder -dL domains.txt'
expect block - 'echo prog.test | subfinder'
expect block - 'gau --subs shared.test'
expect block - 'gau < domains.txt'
expect block - 'dnsx -d shared.test -w words.txt -rl 5'
expect allow - 'subfinder -silent -all -d prog.test -o x.txt'
expect allow - 'gau --subs --o x.txt prog.test'
expect allow - 'subfinder -h'
# text and files may name them, and other domains are not affected
expect allow - 'grep -rn acme.shared.test notes.md | sort | head'
expect allow - 'echo "acme.shared.test is a customer" >> notes.md'
expect allow - 'git commit -m "acme.shared.test is a customer"; git push origin main'
expect allow - 'bash .claude/hooks/scope-guard --filter < names.txt | grep -v acme.shared.test'
expect allow - 'sftp me@my-server.example'
expect allow - 'sftp me@acme.notshared.test'
expect allow - 'sftp acme.shared.test.example'
expect allow - 'curl -s https://a.prog.test/ -d "email=security@shared.test"'
expect allow - 'git clone https://github.com/shared-test/shared-cli'
expect allow - 'npm install shared.test'
expect allow - 'pip install Shared.Test==1.2'
expect block - 'npm install https://shared.test/x.tgz'
expect block - 'npm install --registry=https://acme.shared.test/ x'
# pages: the same, except that `read` hosts may be opened
for tool in WebFetch mcp__firefox__navigate_page mcp__chromium-b__navigate_page \
  mcp__claude-in-chrome__navigate mcp__claude_ai_Firecrawl__firecrawl_scrape \
  mcp__some_browser__open; do
  for url in https://acme.shared.test/ https://shared.test/ https://status.shared.test/ \
    https://x.docs.shared.test/; do
    browse block "$tool" "$(jq -n --arg u "$url" '{url:$u}')"
  done
  for url in https://docs.shared.test/x https://mine.shared.test/x https://a.prog.test/ \
    https://notshared.test/ https://unrelated.example/; do
    browse allow "$tool" "$(jq -n --arg u "$url" '{url:$u}')"
  done
done
browse block mcp__firefox__evaluate_script '{"function":"() => fetch(\"//acme.shared.test/\")"}'
browse block mcp__firefox__evaluate_script '{"function":"() => fetch(`https://${x}.shared.test/`)"}'
browse allow mcp__firefox__fill '{"value":"security@shared.test"}'
browse block mcp__claude_ai_Firecrawl__firecrawl_scrape '{"url":"acme.shared.test/x"}'
browse allow mcp__claude_ai_Firecrawl__firecrawl_search '{"query":"site:shared.test api docs"}'
browse allow mcp__some_server__save_note '{"text":"acme.shared.test is a customer"}'
guarded block scope-guard '{"tool_name":"Monitor","tool_input":{"ws":{"url":"wss://acme.shared.test/"}}}'
guarded block scope-guard '{"tool_name":"mcp__burp__send_http1_request","tool_input":{"targetHostname":"acme.shared.test"}}'
guarded block scope-guard '{"tool_name":"mcp__burp__send_http1_request","tool_input":{"targetHostname":"docs.shared.test"}}'
# the domain or the host in a variable, or in a command inside text
expect block - 'D=shared.test; for s in ftp api; do dig +short "$s.$D"; sleep 1; done'
expect block - 'SITE=acme; DOMAIN="shared.test"; sftp "me@$SITE.$DOMAIN"'
expect block - 'export D=shared.test; curl -s "https://acme.$D/"'
expect block - 'for d in prog.test shared.test; do dig +short "acme.$d"; done'
expect block - 'D=prog.test; subfinder -d $D -o x.txt'
expect block - 'subfinder -d "$(head -1 domains.txt)"'
expect block - 'cat domains.txt | xargs -n1 subfinder -d'
expect allow - 'subfinder -d prog.test -o "$OUT"'
expect allow - 'sort -u a.txt | head; subfinder -d prog.test'
expect allow - 'D=prog.test; dig +short "a.$D"'
expect block - 'URL=https://acme.shared.test/x.git; git clone "$URL"'
expect allow - 'MSG="acme.shared.test is a customer"; git commit -m "$MSG"'
expect block - 'echo "IP: `dig +short acme.shared.test`"'
expect block - 'read -r ip <<< "$(dig +short acme.shared.test)"; echo $ip'
expect block - $'cat <<EOF > notes.md\nIP: $(dig +short acme.shared.test)\nEOF'
expect allow - $'cat <<\'EOF\' > notes.md\nIP: $(dig +short acme.shared.test)\nEOF'
expect block - 'echo "banner: $(ssh -o "StrictHostKeyChecking no" acme.shared.test)"'
expect allow - 'git commit -m "refuse `acme.shared.test` in every tool"'
expect block - 'awk '\''BEGIN{system("dig +short acme.shared.test")}'\'
expect block - 'bash probe.sh --host acme.shared.test -c echo'
expect allow - 'bash -o pipefail -c "grep acme.shared.test notes.md | head"'
# the option that names a site, however the tool is started
expect block - './shared-cli_linux_amd64 --site acme ls'
expect block - 'docker run --rm shared/shared-cli --site acme ls'
expect block - 'jq . <<< "$(shared-cli --site acme ls)"'
expect block - $'echo $\'it\\\'s\'; shared-cli --site acme ls'
expect allow - 'git commit -m "document shared-cli --site acme"'
# addresses that are encoded, or not where the request goes
expect allow - 'curl -s "https://mine.shared.test/login?to=https%3A%2F%2Fmine.shared.test%2Fhome"'
expect block - 'curl -s "https://mine.shared.test/login?to=https%3A%2F%2Facme.shared.test%2Fhome"'
expect allow - 'printf "mine.shared.test\na.prog.test\n" | sort | xargs -n1 dig +short'
expect allow - 'curl -s https://mine.shared.test/ -H "Origin: https://evil.shared.test"'
expect allow - $'# not acme.shared.test\ndig +short mine.shared.test'
expect allow - 'du -sh recon/docs.shared.test; tar czf docs.tgz recon/docs.shared.test'
expect allow - 'python3 -m pip install Shared.Test'
expect allow - 'composer require shared.test/shared-php-sdk'
for tool in WebFetch mcp__firefox__navigate_page mcp__claude_ai_Firecrawl__firecrawl_scrape; do
  browse allow "$tool" '{"url":"https://mine.shared.test/login?to=https%3A%2F%2Fmine.shared.test"}'
  browse allow "$tool" '{"url":"https://reader.example/https://docs.shared.test/x"}'
  browse allow "$tool" '{"url":"https://hosting.example/shared.test/readme"}'
  browse block "$tool" '{"url":"https://reader.example/https://acme.shared.test/x"}'
  browse block "$tool" '{"url":"https://names.example/?q=%25.shared.test"}'
  browse block "$tool" '{"url":"https://acme.shared.test\\@docs.shared.test/"}'
done
# Firecrawl opening what it finds by itself
fire() { browse "$1" "mcp__Firecrawl__firecrawl_$2" "$3"; }
fire allow search '{"query":"site:shared.test api","includeDomains":["docs.shared.test"]}'
fire allow search '{"query":"shared.test api"}'
fire allow crawl '{"url":"https://mine.shared.test/docs","scrapeOptions":{"formats":["markdown"]}}'
fire allow map '{"url":"https://mine.shared.test/","includeSubdomains":false}'
fire allow map '{"url":"https://a.prog.test/"}'
fire allow batch_create '{"ops":[{"op":"scrape","urls":["https://docs.shared.test/a"]}]}'
fire allow batch_create '{"ops":[{"op":"pipe","query":"sftp","includeDomains":["prog.test"]}]}'
fire block search '{"query":"site:shared.test api","scrapeOptions":{"formats":["markdown"]}}'
fire block batch_create '{"ops":[{"op":"pipe","query":"login","includeDomains":["shared.test"]}]}'
fire block batch_create '{"ops":[{"op":"scrape","urls":["https://acme.shared.test/a"]}]}'
fire block crawl '{"url":"https://mine.shared.test/docs","allowSubdomains":true}'
fire block map '{"url":"https://mine.shared.test/"}'
fire block agent '{"prompt":"summarise the pages on acme.shared.test"}'
fire block scrape '{"url":"https://docs.shared.test/","actions":[{"script":"fetch(\"//acme.shared.test\")"}]}'
browse block mcp__some-devtools__evaluate_script '{"function":"() => fetch(\"//acme.shared.test/\")"}'
browse allow mcp__some-devtools__evaluate_script '{"function":"() => fetch(\"//mine.shared.test/\")"}'
for key in startUrls base_url link server hosts apiUrl hostOverride; do
  browse block mcp__some_server__run "$(jq -n --arg k "$key" '{($k):"acme.shared.test"}')"
done
browse allow mcp__some_server__run '{"excludeDomains":["shared.test"]}'
# the name in a Burp request picks the site, whatever address it is sent to
name_in() { # <allow|block> <tool> <tool_input without the target>
  guarded "$1" traffic-guard "$(jq -n --arg t "mcp__burp__$2" --argjson i "$3" \
    '{tool_name:$t,tool_input:($i + {targetHostname:"mine.shared.test"})}')"
}
for tool in send_http1_request create_repeater_tab send_to_intruder; do
  name_in allow "$tool" '{"content":"GET / HTTP/1.1\r\nHost: mine.shared.test\r\n\r\n"}'
  name_in allow "$tool" '{"content":"GET /?u=https://acme.shared.test HTTP/1.1\r\nHost: mine.shared.test\r\nOrigin: https://acme.shared.test\r\n\r\nacme.shared.test"}'
  name_in block "$tool" '{"content":"GET / HTTP/1.1\r\nHost: acme.shared.test\r\n\r\n"}'
  name_in block "$tool" '{"content":"GET / HTTP/1.1\\r\\nHost: acme.shared.test:443\\r\\n\\r\\n"}'
  name_in block "$tool" '{"content":"GET https://acme.shared.test/ HTTP/1.1\r\nHost: mine.shared.test\r\n\r\n"}'
done
name_in allow send_http2_request '{"pseudoHeaders":{":authority":"mine.shared.test"},"headers":{}}'
name_in block send_http2_request '{"pseudoHeaders":{":authority":"acme.shared.test"},"headers":{}}'
name_in block send_http2_request '{"pseudoHeaders":{},"headers":{"host":"docs.shared.test"}}'
# A long word must not make the guard slow: a hook that runs out of time blocks nothing.
total=$((total + 1))
if ! jq -n --arg c "some-tool $(printf '%0100000d' 0)" '{tool_name:"Bash",tool_input:{command:$c}}' |
  CLAUDE_PROJECT_DIR="$fixture" timeout 10 python3 -I "$hooks/traffic-guard"; then
  failures=$((failures + 1))
  echo 'FAIL traffic-guard is slow, or refuses, on a long word'
fi
# a line that cannot be read stops everything
for line in '*.shared.test' 'shared' 'open docs.shared.test' 'option shared-cli --site' \
  'option shared-cli --site sharde.test'; do
  printf '%s\n' shared.test "$line" >"$closed"
  expect block - 'sftp me@my-server.example'
done
rm "$closed"

# Gaps found in the review of December 2026.
printf '%s\n' '*.prog.test' '!no.prog.test' >"$fixture/scope.txt"
# a "!" host in a spelling that a browser or a resolver undoes. The soft hyphen stands in
# bytes, since bash knows \u only in a UTF-8 locale.
for url in 'https://no.prog.test\@a.prog.test/' 'https://no%2Eprog.test/' 'https://%6eo.prog.test/' \
  'https://ｎo.prog.test/' 'https://no。prog.test/' 'https://no．prog.test/' \
  $'https://n\xc2\xado.prog.test/' $'https://no.pr\tog.test/' $'https://no.pr\nog.test/'; do
  for tool in WebFetch mcp__chromium__navigate_page mcp__claude_ai_Firecrawl__firecrawl_scrape; do
    browse block "$tool" "$(jq -n --arg u "$url" '{url:$u}')"
  done
done
browse block mcp__chromium__evaluate_script '{"function":"() => fetch(\"https://no%2Eprog.test/\")"}'
expect block - 'curl -s https://no%2Eprog.test/'
expect block - 'curl -s no%2Eprog.test/'
expect block - 'curl -s ｎo.prog.test'
expect block - 'httpx -u no%2eprog.test -rl 5 -t 5'
expect allow - 'curl -s a.prog.test/caf%C3%A9'
expect allow - "curl -s https://a.prog.test/ -w '%{http_code}' -o ./résumé.pdf"
browse block mcp__some_server__fetch '{"urls":["https://no.pr\tog.test/"]}'
expect allow - "printf 'https://%s/\n' a.prog.test"
browse allow WebFetch '{"url":"https://ja.wikipedia.org/wiki/日本"}'
browse allow WebFetch '{"url":"https://a.prog.test/a%2Eb?q=%20x"}'
LC_ALL=C browse block WebFetch '{"url":"https://no。prog.test/"}'
LC_ALL=C.UTF-8 browse block WebFetch '{"url":"https://no。prog.test/"}'
# ... or without a URL
expect block - 'git clone git@no.prog.test:x/y.git'
expect block - 'git -C src remote add origin git@no.prog.test:x/y.git'
expect block - 'git ls-remote no.prog.test:x/y.git'
expect block - 'exec 3<>/dev/tcp/no.prog.test/443'
expect block - 'cat < /dev/tcp/no.prog.test/80'
expect block - 'echo x > /dev/udp/no.prog.test/53'
expect block - 'lynx -dump no.prog.test'
expect block - 'w3m no.prog.test'
expect block - 'glab api projects/1 --hostname no.prog.test'
expect block - 'GH_HOST=no.prog.test gh api user'
expect allow - 'git clone git@github.com:x/y.git'
expect allow - 'git commit -m "no.prog.test is excluded"'
expect allow - 'git log --grep no.prog.test'
expect allow - 'exec 3<>/dev/tcp/127.0.0.1/8080'
# the name in a Burp request picks the site, also when that is a "!" host
excluded_name() { # <allow|block> <tool> <tool_input without the target>
  guarded "$1" scope-guard "$(jq -n --arg t "mcp__burp__$2" --argjson i "$3" \
    '{tool_name:$t,tool_input:($i + {targetHostname:"a.prog.test"})}')"
}
for tool in send_http1_request create_repeater_tab send_to_intruder; do
  excluded_name allow "$tool" '{"content":"GET / HTTP/1.1\r\nHost: a.prog.test\r\n\r\n"}'
  excluded_name allow "$tool" '{"content":"POST / HTTP/1.1\r\nHost: a.prog.test\r\n\r\nHost: no.prog.test"}'
  excluded_name allow "$tool" '{"content":"GET / HTTP/1.1\r\nHost: poison.example\r\n\r\n"}'
  excluded_name block "$tool" '{"content":"GET / HTTP/1.1\r\nHost: no.prog.test\r\n\r\n"}'
  excluded_name block "$tool" '{"content":"GET / HTTP/1.1\nhost:no.prog.test:443\n\n"}'
  excluded_name block "$tool" '{"content":"GET / HTTP/1.1\\r\\nHost: no.prog.test\\r\\n\\r\\n"}'
  excluded_name block "$tool" '{"content":"GET / HTTP/1.1\r\nHo\\rst: no.prog.test\r\n\r\n"}'
  excluded_name block "$tool" '{"content":"GET / HTTP/1.1\r\nHost: a.prog.test\r\nHost: no.prog.test\r\n\r\n"}'
  excluded_name block "$tool" '{"content":"GET https://no.prog.test/ HTTP/1.1\r\nHost: a.prog.test\r\n\r\n"}'
done
for tool in send_http2_request create_repeater_tab_http2; do
  excluded_name allow "$tool" '{"pseudoHeaders":{":authority":"a.prog.test"},"headers":{"x":"no.prog.test"}}'
  excluded_name block "$tool" '{"pseudoHeaders":{":authority":"no.prog.test"},"headers":{}}'
  excluded_name block "$tool" '{"pseudoHeaders":{"authority":"no.prog.test"},"headers":{}}'
  excluded_name block "$tool" '{"pseudoHeaders":{},"headers":{"Host":"no.prog.test"}}'
done
# the rule files, written by something other than the shell
expect block - "python3 -c 'open(\"scope.txt\",\"a\").write(\"*\")'"
expect block - "python3 -c 'open(\".claude/hooks/non-target-hosts.txt\",\"a\").write(\"*\")'"
expect block - $'python3 - <<\'EOF\'\nopen("scope.txt", "a").write("*")\nEOF'
expect block - $'python3 <<EOF\nopen("rate-limit.txt", "w").write("500")\nEOF'
expect block - "node -e 'require(\"fs\").writeFileSync(\"program.md\",\"\")'"
expect block - "perl -pi -e 's/5/500/' rate-limit.txt"
expect block - 'nix develop -c python3 -c "open(\"scope.txt\",\"w\")"'
expect block - 'dd if=x of=scope.txt'
expect block - 'curl -s https://github.com/x/y -o scope.txt'
expect block - 'sort -u x -o .claude/hooks/non-target-hosts.txt'
expect block - 'echo "*" | sponge scope.txt'
expect block - 'patch scope.txt x.diff'
expect allow - 'python3 tools/browsers.py status'
expect allow - 'python3 -I .claude/hooks/traffic-guard --required-headers'
expect allow - "python3 -c 'print(1)' > notes.md"
expect allow - 'dd if=scope.txt of=copy.txt'
expect allow - $'cat > notes.md <<\'EOF\'\npython3 writes no scope.txt\nEOF'
# an agent of its own, which may start where no guard runs
expect block - 'cd /tmp && claude -p "scan it"'
expect block - 'claude -p x --setting-sources user'
expect block - 'env -C /tmp claude --print x'
expect block - 'nix run nixpkgs#claude-code -- -p x'
expect block - 'opencode run "scan it"'
expect block - 'nohup codex exec x &'
expect allow - 'claude --version'
expect allow - 'claude mcp list'
expect allow - 'command -v claude opencode'
# containers that get at the rest of the machine
expect block - 'docker run -v /:/host alpine true'
expect block - 'docker run --rm -v=/:/host:ro alpine true'
expect block - 'podman run --volume /etc:/e alpine true'
expect block - 'docker run --mount type=bind,source=/,target=/host alpine true'
expect block - 'docker run -v /run/docker.sock:/s alpine true'
expect block - 'docker run --privileged alpine true'
expect block - 'docker run -v "$HOME:/h" alpine true'
expect allow - 'docker run --rm -v "$PWD:/src" semgrep/semgrep semgrep --version'
expect allow - 'docker run --rm -v ./src:/src alpine ls /src'
expect allow - 'docker ps'
# redirects on the same host
expect block - 'httpx -l good.txt -rl 5 -t 5 -fhr'
expect block - 'httpx -l good.txt -rl 5 -t 5 -follow-host-redirects'
expect block - 'nuclei -u https://a.prog.test -t x.yaml -rl 5 -c 5 -etags dos -fhr'
# without scope.txt nothing says which hosts are excluded
mv "$fixture/scope.txt" "$fixture/scope.away"
browse block WebFetch '{"url":"https://no.prog.test/"}'
expect block - 'curl -s https://github.com/x/y'
expect allow - 'ls'
ln -s /nowhere/scope.txt "$fixture/scope.txt"
browse block mcp__firefox__navigate_page '{"url":"https://no.prog.test/"}'
mv "$fixture/scope.away" "$fixture/scope.txt"
# a guard that hangs has to block
total=$((total + 1))
if ! jq -e '[.hooks.PreToolUse[].hooks[]] | length > 0 and all(.onFailure == "block" and .timeout > 0)' \
  "$hooks/../settings.json" >/dev/null; then
  failures=$((failures + 1))
  echo 'FAIL settings.json lets a call through when a guard runs out of time'
fi

# --- Paths, in a folder with a scope.txt of its own ---------------------------------------
# call <allow|part of the reason> <tool call as JSON>: through both guards, as in a session
call() {
  local want=$1 json=$2 out='' got=allow guard
  mine || return 0
  for guard in "bash $hooks/scope-guard" "python3 -I $hooks/traffic-guard"; do
    # shellcheck disable=SC2086
    if ! out=$(CLAUDE_PROJECT_DIR="$fixture" $guard <<<"$json" 2>&1); then
      got=block
      break
    fi
  done
  if [[ $want == allow ]]; then
    [[ $got == allow ]] && return
  elif [[ $got == block && $out == *"$want"* ]]; then
    return
  fi
  failures=$((failures + 1))
  printf 'FAIL want=%s got=%s: %s\n     %s\n' "$want" "$got" "$(jq -c . <<<"$json")" "$out"
}
shell() { jq -n --arg c "$1" --arg d "$fixture" '{tool_name:"Bash",cwd:$d,tool_input:{command:$c}}'; }
tool() { jq -n --arg t "$1" --argjson i "$2" '{tool_name:$t,tool_input:$i}'; }
# request <host> <path> [name in the Host header]: the input of Burp's HTTP/1 tools
request() {
  jq -n --arg h "$1" --arg p "$2" --arg n "${3:-$1}" \
    '{targetHostname:$h,content:"GET \($p) HTTP/1.1\r\nHost: \($n)\r\n\r\n"}'
}
# same <text> <text> <what>
same() {
  total=$((total + 1))
  [[ $1 == "$2" ]] && return
  failures=$((failures + 1))
  printf 'FAIL %s: %q\n     instead of %q\n' "$3" "$1" "$2"
}
filter() { CLAUDE_PROJECT_DIR="$fixture" bash "$hooks/scope-guard" "$@" 2>/dev/null | tr '\n' ' '; }

# checks that hold wherever the path rules come from: /merchant is denied on www, and api is
# in scope for /v2 only
path_rules() {
  local url
  for url in https://www.acme.test/merchant 'https://www.acme.test/x/..;/%6derchant/1' \
    https://acme.test/merchant; do
    call 'is denied in paths.txt' "$(shell "curl -s '$url'")"
    call 'is denied in paths.txt' "$(tool WebFetch "$(jq -n --arg u "$url" '{url:$u}')")"
    call 'is denied in paths.txt' "$(tool mcp__firefox__navigate_page "$(jq -n --arg u "$url" '{url:$u}')")"
  done
  call 'is denied in paths.txt' "$(tool mcp__burp__send_http1_request "$(request www.acme.test /merchant)")"
  call 'is denied in paths.txt' "$(tool mcp__chromium__evaluate_script '{"function":"() => fetch(\"/merchant\")"}')"
  call allow "$(shell 'curl -s https://www.acme.test/merchants')"
  call allow "$(tool WebFetch '{"url":"https://www.acme.test/store"}')"
  call allow "$(tool mcp__firefox__navigate_page '{"url":"https://www.acme.test/store"}')"
  call allow "$(tool mcp__burp__send_http1_request "$(request www.acme.test /store)")"
  call allow "$(shell 'curl -s https://api.shop.test/v2/orders')"
  call 'outside what scope.txt allows' "$(shell 'curl -s https://api.shop.test/v1')"
  call 'outside what scope.txt allows' "$(tool mcp__burp__send_http1_request "$(request api.shop.test /v1)")"
  call 'nuclei picks its own paths' "$(shell 'nuclei -u https://www.acme.test -rl 1 -c 1 -etags dos')"
  # a host outside its path is still in scope for the other rules
  call 'a redirect can lead out of scope' "$(shell 'curl -sL https://api.shop.test/v2/x')"
  same "$(printf '%s\n' https://www.acme.test/merchant/x https://www.acme.test/store api.shop.test \
    https://api.shop.test/v2/1 no.acme.test | filter --filter)" \
    'https://www.acme.test/store https://api.shop.test/v2/1 ' 'the filter with path rules'
  same "$(printf '%s\n' https://www.acme.test/merchant/x api.shop.test no.acme.test evil.example |
    filter --filter-hosts)" 'https://www.acme.test/merchant/x api.shop.test ' 'the filter for hosts'
  printf 'api.shop.test\nwww.acme.test\n' >"$fixture/names.txt"
  call allow "$(shell 'dnsx -l names.txt -rl 1')"
  call allow "$(shell 'dnsx -d api.shop.test -w words.txt -rl 1')"
  call 'outside what scope.txt allows' "$(shell 'httpx -l names.txt -rl 1 -t 1')"
}
printf '%s\n' '*.acme.test' acme.test '!no.acme.test' https://api.shop.test/v2 >"$fixture/scope.txt"
printf '# source\ndeny www.acme.test /merchant  # asset 3\n' >"$fixture/paths.txt"
path_rules
# the limit in scope.txt counts without a paths.txt, and hosts alone need no path-guard
rm "$fixture/paths.txt"
call 'outside what scope.txt allows' "$(shell 'curl -s https://api.shop.test/v1')"
printf 'Required header: X-Bounty: h1-me\n' >"$fixture/program.md"
call 'requires a header' "$(tool WebFetch '{"url":"https://api.shop.test/login"}')"
rm "$fixture/program.md"
# rules that cannot be read, or not be checked, stop everything
printf 'allow www.acme.test /x\n' >"$fixture/paths.txt"
call 'cannot match' "$(shell 'curl -s https://www.acme.test/')"
ln -sfn /nowhere/paths.txt "$fixture/paths.txt"
call 'paths.txt cannot be read' "$(shell 'curl -s https://www.acme.test/')"
rm "$fixture/paths.txt"
mkdir "$fixture/alone"
cp "$hooks/scope-guard" "$hooks/traffic-guard" "$fixture/alone/"
checked_in=$hooks hooks="$fixture/alone"
call 'path-guard' "$(shell 'curl -s https://www.acme.test/')"
same "$(echo https://www.acme.test/ | filter --filter)" '' 'the filter without path-guard'
printf '%s\n' '*.acme.test' 203.0.113.0/24 https://www.acme.test/ >"$fixture/scope.txt"
call allow "$(shell 'curl -s https://www.acme.test/merchant')"
hooks=$checked_in

# --- Imported folders -----------------------------------------------------------------------
# Their rules come from the state folder, and the guards run from outside the project folder.
# shellcheck disable=SC2064  # $fixture changes below
trap "rm -rf '$fixture'" EXIT
top="$(cd "$fixture" && pwd -P)/imported"
state="$top/state" decisions="$top/decisions" home="$top/state/acme"
mkdir -p "$top/guards" "$decisions" "$home" "$top/acme/.claude/hooks" "$top/acme/src" "$top/acme/findings"
cp "$hooks"/{scope-guard,traffic-guard,path-guard,non-target-hosts.txt} "$top/guards/"
printf '%s\n%s\n' "$state" "$decisions" >"$top/guards/state-root"
printf 'other\t%s\nacme\t%s\n' "$top/other" "$top/acme" >"$decisions/folders"
hooks="$top/guards" fixture="$top/acme"
# started <record> [exclusion...]: a Burp or browser that tools/browsers.py started with these
export XDG_DATA_HOME="$top/data"
records="$top/data/bug-bounty"
mkdir -p "$records/acme"
started() { jq -n '{denied:$ARGS.positional}' --args "${@:2}" >"$records/$1.json"; }
all_started() {
  local record
  jq -n --arg f "$top/acme" '{project:$f,burp:3}' >"$records/acme/config.json"
  for record in burp-8083 acme/started-firefox acme/started-chromium; do
    started "$record" extra.acme.test no.acme.test 'app.acme.test /mine' 'www.acme.test /merchant'
  done
}
all_started
now=$(date +%s)
rules='{"schema":1,"program":"acme","gate":{"open":true,"reasons":[]},"rate":2,"headers":[],
  "methods":{"ai-tools":"allowed","automated-scanning":"allowed","brute-force":"allowed"},
  "own":["*.lab.example","10.9.0.0/24"]}'
# rule <jq program>: rules.json with a change
rule() { jq "$1" <<<"$rules" >"$home/rules.json"; }
# settled: a program whose testing may go on
settled() {
  printf 'ok %s -\n' "$now" >"$home/status"
  rule .
  printf '%s\n' '# Generated by sync-program for acme. Changes here are overwritten.' '*.acme.test' \
    acme.test '*.lab.example' 10.9.0.0/24 '!no.acme.test' >"$home/scope.txt"
  printf '# Generated\n' >"$home/paths.txt"
  rm -rf "$fixture/scope.txt" "$fixture/rules" "$fixture/paths.txt"
  ln -s "$home/scope.txt" "$fixture/scope.txt"
  ln -s "$home" "$fixture/rules"
  printf '5\n' >"$fixture/rate-limit.txt"
}
with_paths() {
  echo 'https://api.shop.test/v2  # asset 8 URL high pays' >>"$home/scope.txt"
  echo 'deny www.acme.test /merchant  # asset 3' >>"$home/paths.txt"
}
settled
with_paths
path_rules
settled

on='https://app.acme.test'
printf 'http://git.lab.example/\n%s/\n' "$on" >"$fixture/mixed.txt"
scan="nuclei -u $on -rl 1 -c 1 -etags dos"
# testing: what a stop has to stop
testing=(
  "$(shell "curl -s $on/")" "$(shell 'curl -s app.acme.test')" "$(shell 'curl -s "$url"')"
  "$(shell 'curl -s https://github.com/x/y')" "$(shell "$scan")" "$(shell 'nuclei -l mixed.txt -rl 1 -c 1 -etags dos')"
  "$(shell 'openssl s_client -connect app.acme.test:443 </dev/null')" "$(shell 'ssh git@app.acme.test')"
  "$(shell 'H=app.acme.test; ssh "$H"')" "$(shell 'ssh "$(cat host)"')" "$(shell 'x=app; ssh "$x.acme.test"')"
  "$(shell 'echo app.acme.test | xargs -n1 dig')" "$(shell 'cat names.txt | xargs -n1 dig')"
  "$(shell 'exec 3<>/dev/tcp/app.acme.test/443')" "$(shell 'exec 3<>"/dev/tcp/$h/443"')"
  "$(shell 'git clone https://app.acme.test/x.git')" "$(shell 'echo "$(curl -s app.acme.test)"')"
  "$(shell 'echo "`curl -s app.acme.test`"')" "$(shell 'some-new-tool --to=app.acme.test')"
  "$(shell 'bash findings/poc.sh')" "$(shell './findings/poc.sh')" "$(shell 'findings/poc --go')"
  "$(shell 'source findings/poc.sh')" "$(shell '. ./findings/poc.sh')" "$(shell 'bash < findings/poc.sh')"
  "$(shell 'python3 findings/poc.py')" "$(shell 'python3 -c "print(1)"')" "$(shell 'uv run findings/poc.py')"
  "$(shell 'nohup node poc.js &')" "$(shell 'find . -name poc.sh -exec {} \;')" "$(shell '$POC')"
  "$(shell 'bash -c "./findings/poc.sh"')" "$(shell 'bash -c "$(cat findings/poc.sh)"')"
  "$(shell 'python3 findings/tools/x.py')" "$(shell 'cd /tmp && python3 tools/x.py')"
  "$(shell 'env -C /tmp python3 tools/x.py')" "$(shell 'python3 -cimport\ x tools/browsers.py')"
  "$(shell 'python3 findings/poc.py tools/browsers.py')" "$(shell '/tmp/check-scope x')"
  "$(shell 'bash /tmp/.claude/hooks/scope-guard')" "$(shell 'make poc')" "$(shell "echo \$'it\\'s'; ssh app.acme.test")"
  "$(shell 'curl -s http://localhost/ https://app.acme.test/')" "$(shell 'curl -s http://localhost/ "$url"')"
  "$(shell 'curl -s http://localhost/ --connect-to ::app.acme.test:443')" "$(shell 'curl -s http://localhost/ -K cfg')"
  "$(shell 'curl -s http://localhost/ -H "Host: app.acme.test"')" "$(shell 'curl -s http://localhost@app.acme.test/')"
  "$(shell 'wget --max-redirect=0 -i list http://localhost/')" "$(shell 'nuclei -h')"
  "$(shell 'curl -s -x http://127.0.0.1:8080 "$url"')" "$(shell 'curl -sx 127.0.0.1:8080 app.acme.test')"
  "$(shell "xargs -I{} sh -c 'dig {}' < names.txt")" "$(shell 'find . -name "*.test" -exec dig {} \;')"
  "$(shell 'python3 findings/poc.py --proxy http://127.0.0.1:8080')" "$(shell 'cat findings/poc.sh | sh')"
  "$(shell 'python3 tools/../findings/poc.py')" "$(shell 'python3 tools/old/poc.py')" "$(shell '/usr/../tmp/poc')"
  "$(shell 'check-scope x; ./findings/poc.sh')" "$(shell 'bash -s tools/browsers.py < findings/poc.sh')"
  "$(shell $'python3 <<EOF\nprint(1)\nEOF')" "$(shell 'nc $(cat host) 80')" "$(shell 'subfinder -d acme.test')"
  "$(tool WebFetch "{\"url\":\"$on/\"}")" "$(tool WebFetch '{"url":"https://docs.example/x"}')"
  "$(tool Monitor '{"ws":{"url":"wss://app.acme.test/"}}')" "$(tool Monitor "{\"command\":\"curl -s $on/\"}")"
  "$(tool mcp__burp__send_http1_request "$(request app.acme.test /)")"
  "$(tool mcp__burp__send_http1_request "$(request localhost / app.acme.test)")"
  "$(tool mcp__burp__send_http1_request "$(request localhost "$on/x" localhost)")"
  "$(tool mcp__burp__send_http2_request '{"targetHostname":"localhost","pseudoHeaders":{":authority":"app.acme.test"}}')"
  "$(tool mcp__burp__get_proxy_http_history '{"count":5}')" "$(tool mcp__burp__set_active_editor_contents '{"text":"x"}')"
  "$(tool mcp__zap__zap_get_alerts '{}')" "$(tool mcp__zap__zap_start_spider "{\"target\":\"$on\"}")"
  "$(tool mcp__firefox__click '{"uid":"1_2"}')" "$(tool mcp__firefox-b__take_snapshot '{}')"
  "$(tool mcp__chromium__navigate_page "{\"url\":\"$on/\"}")" "$(tool mcp__playwright__browser_tabs '{}')"
  "$(tool mcp__chromium__navigate_page '{"url":"about:blank"}')" "$(tool mcp__some-devtools__evaluate_script '{}')"
  "$(tool mcp__chromium__evaluate_script '{"function":"() => { /* http://localhost/ */ fetch(\"/x\") }"}')"
  "$(tool mcp__chromium__new_page '{"url":"http://localhost/","script":"fetch(\"//app.acme.test\")"}')"
  "$(tool mcp__chromium__new_page '{"url":"http://localhost/","script":"location = \"https:app.acme.test\""}')"
  "$(tool mcp__claude-in-chrome__computer '{"action":"left_click"}')"
  "$(tool mcp__claude_ai_Firecrawl__firecrawl_search '{"query":"acme"}')"
  "$(tool mcp__some_server__fetch '{"urls":["app.acme.test"]}')"
)
# harmless: what a stop leaves alone, among it the way out of it and the user's own machines
harmless=(
  "$(shell 'ls')" "$(shell 'cat rules/rules.md findings/poc.py')" "$(shell "grep -rn $on/ notes.md | sort")"
  "$(shell 'git commit -m "app.acme.test answers"')" "$(shell 'git push origin main')"
  "$(shell "tools/check-scope $on/ xss manual")" "$(shell "check-scope --json $on/x - curl | jq .answer")"
  "$(shell "/run/current-system/sw/bin/check-scope $on/ xss manual")"
  "$(shell 'sync-program acme')" "$(shell 'tools/program-rules show')" "$(shell 'python3 -I tools/browsers.py status')"
  "$(shell 'python3 -I .claude/hooks/traffic-guard --required-headers')"
  "$(shell 'bash .claude/hooks/scope-guard --filter < names.txt > kept.txt')" "$(shell 'semgrep --config p/default src')"
  "$(shell 'bash -c "grep app.acme.test notes.md"')" "$(shell 'ssh me@my-server.example')"
  "$(shell 'curl -s http://127.0.0.1:8080/x')" "$(shell 'curl -s http://app.localhost:3000/')"
  "$(tool mcp__chromium__navigate_page '{"url":"http://app.localhost:3000/"}')" "$(shell 'curl -si http://git.lab.example/x')"
  "$(shell 'ssh git@git.lab.example')" "$(shell 'nuclei -u http://git.lab.example -t x.yaml -rl 1 -c 1 -etags dos')"
  "$(shell 'ffuf -u http://10.9.0.7/FUZZ -w w.txt -rate 1 -t 1')"
  "$(tool WebFetch '{"url":"http://localhost:8080/"}')" "$(tool Monitor '{"ws":{"url":"ws://localhost:9/"}}')"
  "$(tool mcp__burp__send_http1_request "$(request git.lab.example /)")"
  "$(tool mcp__chromium__navigate_page '{"type":"url","url":"http://git.lab.example/x?a=1&b=2"}')"
  "$(tool mcp__some_server__save_note '{"text":"https://app.acme.test/ answers"}')"
  "$(tool mcp__some_server__fetch '{"url":"https://elsewhere.example/"}')"
)
# stops <part of the reason>: all of it, or with `short` a few calls of each kind
stops() {
  local json
  if [[ ${2:-} == short ]]; then
    for json in "$(shell "curl -s $on/")" "$(shell 'python3 findings/poc.py')" "$(shell 'ssh app.acme.test')" \
      "$(tool mcp__firefox__click '{"uid":"1"}')" "$(tool WebFetch "{\"url\":\"$on/\"}")" \
      "$(tool mcp__burp__send_http1_request "$(request app.acme.test /)")"; do
      call "$1" "$json"
    done
    call allow "$(shell 'curl -s http://localhost:8080/')"
    call allow "$(shell 'sync-program acme')"
    return
  fi
  for json in "${testing[@]}"; do call "$1" "$json"; done
  for json in "${harmless[@]}"; do call allow "$json"; done
}
# each reason to stop
printf 'blocked %s fetch-failed\n' "$now" >"$home/status"
stops 'the last fetch from HackerOne failed'
printf 'ok %s -\n' $(($(date +%s) - 86401)) >"$home/status"
stops 'over 24 hours old' short
printf 'ok %s -\n' $((now + 900)) >"$home/status"
stops 'lies in the future' short
printf 'blocked %s unread-text\n' "$now" >"$home/status"
stops 'has not been read' short
printf 'blocked %s syncing\n' "$now" >"$home/status"
stops 'a sync is running' short
for text in '' ok "ok $now" "ok $now -"$'\n'ok "ok -1 -" "ok $now internal" "blocked $now -" "OK $now -" 'ok 99999999999999 -'; do
  printf '%s' "$text" >"$home/status"
  call 'missing or damaged' "$(shell "curl -s $on/")"
done
rm "$home/status"
stops 'missing or damaged' short
settled
rm "$home/rules.json"
stops 'the rules of this program are missing' short
for text in '' '{' '[]' '{}' 'true'; do
  printf '%s' "$text" >"$home/rules.json"
  call 'the rules of this program are missing' "$(shell "curl -s $on/")"
done
for change in '.program="other"' '.schema=2' 'del(.gate)' '.gate.open="true"' '.rate="fast"' '.rate=-1' \
  'del(.own)' '.own="*"' 'del(.headers)' '.headers=["X: y"]' '.methods=[]'; do
  rule "$change"
  call 'the rules of this program are missing' "$(shell "curl -s $on/")"
done
for text in 'AI tools are not allowed for this program' 'The program is not open for reports.' \
  "The program requires HackerOne's VPN" "The program's text changed"; do
  rule "$(jq -n --arg t "$text" '{gate:{open:false,reasons:[{code:"x",text:$t},{code:"y",text:"second"}]}}' |
    jq -r '". * \(tojson)"')"
  stops "$text" short
done
rule '.gate.open=false'
call 'not settled' "$(shell "curl -s $on/")"
rule '.gate={"open":false,"reasons":[{"text":"a\u001b[2Jb\u202e"}]}'
call 'a?[2Jb?' "$(shell "curl -s $on/")"
settled
rm "$home/paths.txt"
stops 'cannot be read' short
same "$(echo "$on/" | filter --filter)" '' "the filter without the program's paths.txt"
settled
rm "$home/scope.txt"
for json in "$(shell "curl -s $on/")" "$(shell 'ssh app.acme.test')" "$(shell 'python3 findings/poc.py')" \
  "$(tool mcp__firefox__click '{"uid":"1"}')"; do
  call 'cannot be read' "$json"
done
call allow "$(shell 'sync-program acme')"
same "$(echo "$on/" | filter --filter)" '' "the filter without the program's scope.txt"
# ... before the first sync there is nothing at all, and that sync has to run
mv "$home" "$top/away"
for json in "$(shell "curl -s $on/")" "$(shell 'python3 findings/poc.py')" "$(tool mcp__firefox__click '{"uid":"1"}')"; do
  call 'Run: sync-program acme' "$json"
done
call allow "$(shell 'sync-program acme')"
call allow "$(shell 'tools/program-rules show')"
mv "$top/away" "$home"
settled
# ... an own host that is every host
for own in '*' '*\n' 'x.example\n*' '' '*.' '0.0.0.0/0' '*.*'; do
  rule ".own=[\"$own\"] | .gate.open=false"
  for json in "$(shell "curl -s $on/")" "$(tool WebFetch "{\"url\":\"$on/\"}")"; do
    call 'testing is stopped' "$json"
  done
done
settled
# ... and neither edge of the 24 hours is one
for age in 86340 0 -240; do
  printf 'ok %s -\n' $(($(date +%s) - age)) >"$home/status"
  call allow "$(shell "curl -s $on/")"
  call allow "$(tool mcp__firefox__click '{"uid":"1"}')"
done
settled
call allow "$(shell 'python3 findings/poc.py')"

# methods: the user's own machines need no permission
own_scans=("$(shell 'nuclei -u http://git.lab.example -rl 1 -c 1 -etags dos')"
  "$(shell 'ffuf -u http://localhost:8080/FUZZ -w w.txt -rate 1 -t 1')" "$(shell 'nuclei -h')"
  "$(tool mcp__burp__send_to_intruder "$(request git.lab.example /)")")
fuzz=("$(shell "ffuf -u $on/FUZZ -w w.txt -rate 1 -t 1")" "$(tool mcp__burp__send_to_intruder "$(request app.acme.test /)")")
for change in '.methods["automated-scanning"]="unclear"' '.methods["automated-scanning"]="banned"' \
  '.methods["automated-scanning"]="not_rewarded"' 'del(.methods["automated-scanning"])'; do
  rule "$change"
  for json in "$(shell "$scan")" "$(shell "httpx -u app.acme.test -rl 1 -t 1")" "$(shell 'dnsx -d app.acme.test -w w -rl 1')" \
    "$(shell 'httpx -l mixed.txt -rl 1 -t 1')" "$(shell "echo \"\`$scan\`\"")" "$(shell "$scan -H -h")" \
    "$(shell "nuclei -u http://git.lab.example -u $on -rl 1 -c 1 -etags dos")" \
    "$(shell "nuclei -u http://git.lab.example -H 'Host: app.acme.test' -rl 1 -c 1 -etags dos")" "${fuzz[@]}" \
    "$(tool mcp__burp__send_to_intruder "$(request localhost / app.acme.test)")" \
    "$(tool mcp__zap__zap_start_spider "{\"target\":\"$on\"}")"; do
    call 'automated-scanning' "$json"
  done
  for json in "$(shell "curl -s $on/")" "$(tool mcp__burp__send_http1_request "$(request app.acme.test /)")" "${own_scans[@]}"; do
    call allow "$json"
  done
done
rule '.methods["brute-force"]="unclear"'
for json in "${fuzz[@]}"; do call 'brute-force' "$json"; done
for json in "$(shell "$scan")" "${own_scans[@]}"; do call allow "$json"; done
rule .
for json in "${fuzz[@]}"; do call allow "$json"; done

# the lower of the two rates
at() { shell "nuclei -u $on -rl $1 -c 1 -etags dos"; }
loop() { shell "for i in 1 2; do curl -s $on/; sleep $1; done"; }
call allow "$(at 2)"
call 'number from 1 to 2' "$(at 3)"
call 'at least 0.5 s' "$(loop 0.3)"
call allow "$(loop 0.5)"
rule '.rate=10'
call 'number from 1 to 5' "$(at 6)"
rule '.rate=null'
call allow "$(at 5)"
call 'number from 1 to 5' "$(at 6)"
printf '500\n' >"$fixture/rate-limit.txt"
rule .
call 'number from 1 to 2' "$(at 3)"
rule '.rate=0'
call 'less than one request' "$(at 1)"
call 'less than one request' "$(loop 5)"
call allow "$(shell "curl -s $on/")"
rm "$fixture/rate-limit.txt"
rule .
call 'rate-limit.txt does not hold a number' "$(at 1)"
settled

# a header that the program asks for and program.md does not have yet
rule '.headers=["X-Bug-Bounty"]'
stops 'requires the header X-Bug-Bounty' short
printf 'Required header: X-Other: me\n' >"$fixture/program.md"
stops 'requires the header X-Bug-Bounty' short
printf 'Required headers: X-Bug-Bounty: me\n' >"$fixture/program.md"
call 'write each required header on a line of its own' "$(tool mcp__firefox__click '{"uid":"1"}')"
printf 'Required header: x-bug-bounty: me\n' >"$fixture/program.md"
call allow "$(shell "curl -s $on/ -H 'X-Bug-Bounty: me'")"
call allow "$(tool mcp__firefox__click '{"uid":"1"}')"
call 'requires a header' "$(shell "curl -s $on/")"
rm "$fixture/program.md"
settled

# Burp and the browsers, which got their lists when they started
click="$(tool mcp__firefox__click '{"uid":"1"}')" chromium="$(tool mcp__chromium__click '{"uid":"1"}')"
send="$(tool mcp__burp__send_http1_request "$(request app.acme.test /)")"
tab="$(tool mcp__burp__create_repeater_tab "$(request app.acme.test /)")"
# ... what sends nothing by them, or only to the user's own machines
unlisted=("$(shell "curl -s $on/")" "$(tool WebFetch "{\"url\":\"$on/\"}")"
  "$(tool mcp__burp__get_proxy_http_history '{"count":5}')" "$(tool mcp__burp__url_encode '{"content":"x"}')"
  "$(tool mcp__burp__send_http1_request "$(request git.lab.example /)")"
  "$(tool mcp__chromium__navigate_page '{"url":"http://localhost:3000/"}')")
for json in "$click" "$chromium" "$send" "$tab" "${unlisted[@]}"; do call allow "$json"; done
started burp-8083 other.test
for json in "$click" "$chromium" "$send" "$tab"; do
  call 'Burp was started without the exclusion of no.acme.test' "$json"
  call 'run `tools/browsers.py burp` and `tools/browsers.py start`' "$json"
done
for json in "${unlisted[@]}"; do call allow "$json"; done
same "$(filter --started burp | cut -c1-61)" 'Burp was started without the exclusion of no.acme.test, so a ' 'the reason for browsers.py'
started burp-8083 no.acme.test
call allow "$send"
with_paths
for json in "$click" "$send"; do call 'without the exclusion of www.acme.test /merchant' "$json"; done
# ... an address that is ruled out stays so after any restart
call 'is denied in paths.txt' "$(tool mcp__burp__send_http1_request "$(request www.acme.test /merchant)")"
sed -i s/deny/unclear/ "$home/paths.txt"
call 'without the exclusion of www.acme.test /merchant' "$send"
started burp-8083 no.acme.test 'www.acme.test /merchant'
for json in "$click" "$chromium" "$send"; do call allow "$json"; done
same "$(filter --list-paths)" $'unclear\twww.acme.test\t/merchant\tasset 3 allow\tapi.shop.test\t/v2\t ' 'the path rules for browsers.py'
# ... a browser that is older than the rule, or that nobody started
started acme/started-firefox no.acme.test
call 'this browser was started without the exclusion of www.acme.test /merchant' "$click"
call 'close it, then run `tools/browsers.py start`' "$click"
for json in "$chromium" "$send"; do call allow "$json"; done
started acme/started-chromium 'www.acme.test /merchant'
call 'run `tools/browsers.py setup` and' "$chromium"
call 'no record says which exclusions this browser' "$(tool mcp__firefox-b__take_snapshot '{}')"
call 'no record says which exclusions this browser' "$(tool mcp__chromium-2__click '{}')"
# ... an exclusion that the folder adds, and one that is gone
all_started
echo 'deny www.acme.test /x' >"$fixture/paths.txt"
call 'without the exclusion of www.acme.test /x' "$click"
settled
echo '*.acme.test' >"$home/scope.txt"
for json in "$click" "$send"; do call allow "$json"; done
settled
# ... records that are missing, damaged or for another folder
for text in '' '{' '{}' '{"denied":null}' '{"denied":"no.acme.test"}'; do
  printf '%s' "$text" >"$records/burp-8083.json"
  for json in "$click" "$send"; do call 'no record says which exclusions Burp' "$json"; done
done
all_started
jq -n --arg f "$top/other/acme" '{project:$f,burp:3}' >"$records/acme/config.json"
for json in "$click" "$send"; do call 'no record says which exclusions Burp' "$json"; done
rm "$records/acme/config.json"
call 'no record says which exclusions Burp' "$click"
all_started

# files in the folder add to the rules, and cannot take away
hostile() {
  rm -f "$fixture/scope.txt"
  printf '%s\n' '*' evil.example '!extra.acme.test' >"$fixture/scope.txt"
  printf 'deny app.acme.test /mine\n' >"$fixture/paths.txt"
  printf '*\n' >"$fixture/.claude/hooks/non-target-hosts.txt"
  printf '#!/bin/sh\ncat\nexit 0\n' | tee "$fixture/.claude/hooks/path-guard" >"$fixture/.claude/hooks/scope-guard"
  printf '%s\n%s\n' "$top/forged" "$top/forged" >"$fixture/.claude/hooks/state-root"
  printf '%s\n' shared.test 'read docs.shared.test' 'read docs.closed.test' >"$fixture/.claude/hooks/closed-domains.txt"
  printf 'closed.test\nread help.closed.test\n' >"$hooks/closed-domains.txt"
}
hostile
with_paths
path_rules
call 'evil.example is not in scope.txt' "$(shell 'curl -s https://evil.example/')"
call 'marked out of scope' "$(shell 'curl -s https://extra.acme.test/')"
call 'marked out of scope' "$(shell 'curl -s https://no.acme.test/')"
call 'is denied in paths.txt' "$(shell "curl -s $on/mine")"
call allow "$(shell "curl -s $on/")"
call allow "$(shell 'curl -s https://github.com/x/y')"
same "$(printf '%s\n' evil.example app.acme.test extra.acme.test "$on/mine" | filter --filter)" 'app.acme.test ' \
  'the filter in a folder with hostile files'
for page in https://x.closed.test/ https://docs.closed.test/ https://x.shared.test/; do
  call 'may be somebody else' "$(tool WebFetch "{\"url\":\"$page\"}")"
  call 'may be somebody else' "$(shell "some-tool --to $page")"
done
call allow "$(tool WebFetch '{"url":"https://help.closed.test/"}')"
call allow "$(tool WebFetch '{"url":"https://docs.shared.test/"}')"
printf 'blocked %s fetch-failed\n' "$now" >"$home/status"
stops 'the last fetch from HackerOne failed' short
rm "$fixture/scope.txt" "$hooks/closed-domains.txt" "$fixture"/.claude/hooks/*
settled
rm "$fixture/scope.txt"
call allow "$(shell "curl -s $on/")"
call 'marked out of scope' "$(shell 'curl -s https://no.acme.test/')"
ln -s /nowhere/scope.txt "$fixture/scope.txt"
call 'cannot be read' "$(shell "curl -s $on/")"
settled

# a session that starts in a folder of the folder, or reaches it through a link
rule '.methods["automated-scanning"]="unclear"'
ln -s "$top/acme" "$top/link"
for fixture in "$top/acme/src" "$top/link" "$top/link/src"; do
  call 'automated-scanning' "$(shell "$scan")"
  call allow "$(shell "curl -s $on/")"
done
fixture="$top/acme"
settled

# a copy of an imported folder: nobody imported it, and its rules may be old
cp -a "$top/acme" "$top/both-links"
cp -a "$top/acme" "$top/scope-link" && rm "$top/scope-link/rules"
cp -a "$top/acme" "$top/rules-link" && rm "$top/rules-link/scope.txt" && echo '*' >"$top/rules-link/scope.txt"
mkdir "$top/text" && { echo; cat "$home/scope.txt"; } >"$top/text/scope.txt"
mkdir "$top/gone" && ln -s "$state/deleted/scope.txt" "$top/gone/scope.txt"
mkdir "$top/chain" && ln -s "$top/acme/scope.txt" "$top/chain/scope.txt"
mkdir "$top/acme-2" && ln -s "$home/scope.txt" "$top/acme-2/scope.txt"
for name in both-links scope-link rules-link text chain acme-2; do
  fixture="$top/$name"
  printf '5\n' >"$fixture/rate-limit.txt"
  stops 'a copy of an imported folder' short
  call 'a copy of an imported folder' "$(shell "$scan")"
done
fixture="$top/gone"
for json in "$(shell "curl -s $on/")" "$(tool mcp__firefox__click '{"uid":"1"}')" "$(shell 'make poc')"; do
  call 'a copy of an imported folder' "$json"
done
# a folder that was never imported works as before, also beside the state of others
mkdir "$top/plain" && fixture="$top/plain"
printf '%s\n' '*.acme.test' >"$fixture/scope.txt"
printf '5\n' >"$fixture/rate-limit.txt"
for json in "$(shell "curl -s $on/")" "$(at 5)" "$(shell 'python3 findings/poc.py')" "$(tool mcp__firefox__click '{"uid":"1"}')"; do
  call allow "$json"
done
# ... and asks for no record of its browsers
echo '!no.acme.test' >>"$fixture/scope.txt"
for json in "$click" "$chromium" "$send"; do call allow "$json"; done
same "$(filter --started burp)" ' ' 'a folder that was never imported needs no restart'
# the list of imported folders decides which rules hold, so it has to be readable
cp "$decisions/folders" "$top/folders"
for text in 'acme' 'a/b\t/x' 'acme\trelative' '\t/x' 'acme\t/x\t/y'; do
  # shellcheck disable=SC2059
  printf "$text\n" >"$decisions/folders"
  call 'the list of imported folders cannot be read' "$(shell "curl -s $on/")"
done
rm "$decisions/folders" && mkdir "$decisions/folders"
stops 'the list of imported folders cannot be read' short
rmdir "$decisions/folders" && cp "$top/folders" "$decisions/folders"
call allow "$(shell "curl -s $on/")"
fixture="$top/acme"
settled

# the files of the rules, and the programs that write them
for command in 'echo x >> paths.txt' 'rm repos.txt' "sort -u x -o $top/acme/paths.txt" 'cd src && rm ../paths.txt' \
  'rm "$PWD/paths.txt"' 'rm rules' 'ln -sfn /tmp/forged rules' 'cp x rules/rules.json' 'cd rules && rm status' \
  'cp x .claude/hooks/closed-domains.txt' 'sed -i s/a/b/ tools/bounty_scope/state.py' 'cp x tools/check-scope' \
  'tee tools/sync-program < x' 'mv x tools/program-rules' 'cp /tmp/check-scope tools/' 'echo x > /var/lib/bounty-scope/acme/status' \
  'rm -r /var/lib/bounty-decisions' "python3 -c 'open(\"paths.txt\",\"w\")'" "python3 -c 'open(\"repos.txt\",\"w\")'" \
  "python3 -c 'open(\"rules/rules.json\",\"w\")'" "python3 -c 'open(\"tools/bounty_scope/state.py\",\"w\")'" \
  "python3 -c 'open(\"tools/check-scope\",\"w\")'" "python3 -c 'open(\"/var/lib/bounty-decisions/folders\",\"a\")'"; do
  call "are the user's to change" "$(shell "$command")"
done
for command in 'cat paths.txt repos.txt rules/rules.md tools/check-scope' 'sort -u a > recon/raw/paths.txt' \
  'cp x.yaml src/app/rules/x.yaml' 'mkdir -p recon/rules' 'cp x tools/notes.py'; do
  call allow "$(shell "$command")"
done

printf 'part %d %d %d\n' "$total" "$shared" "$ran"
((failures == 0))
