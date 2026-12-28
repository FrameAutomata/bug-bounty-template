# Recon commands

Run `mkdir -p recon/raw recon/scoped recon/triage recon/templates` once. The
numbers below assume `rate-limit.txt` says 5; use that file's number. Run one
scanning tool per command and one command at a time. Long runs go in the
background: 10,000 hosts at 5 requests per second is over half an hour.

## Passive (queries third parties, not the target)

Use the wildcard roots from `scope.txt`.

```bash
subfinder -silent -all -d example.com,example.io -o recon/raw/subfinder.txt
gau --subs --o recon/raw/gau.txt example.com
```

## Filter before any tool reads a list

```bash
bash .claude/hooks/scope-guard --filter < recon/raw/subfinder.txt > recon/scoped/hosts.txt
```

Write the list in one command and scan it in the next; the guard checks the file
as it stands.

`gau` repeats one path with many values. Before triage, drop static files, blank
the values (the parameter names stay) and filter:

```bash
grep -viE '\.(png|jpe?g|gif|svg|ico|css|woff2?)([?#]|$)' recon/raw/gau.txt | sed -E 's/=[^&#]*/=/g' | sort -u | bash .claude/hooks/scope-guard --filter > recon/scoped/urls.txt
```

## Resolve and probe

```bash
dnsx -silent -l recon/scoped/hosts.txt -rl 5 -o recon/scoped/resolved.txt
```

Inside `nix develop`, `httpx` is ProjectDiscovery's. Elsewhere the name can
belong to the Python library's client: `httpx -version` tells them apart, and the
full path of the right one works.

```bash
httpx -l recon/scoped/resolved.txt -rl 5 -t 5 -sc -title -td -j -o recon/raw/httpx.jsonl
```

Condense before triage:

```bash
jq -r '[.url, .status_code, .title, (.tech // [] | join(","))] | @tsv' recon/raw/httpx.jsonl > recon/raw/httpx.tsv
```

A host under a wildcard can point at a third-party service, which the program
excludes. Check the CNAME before testing anything on it.

## Crawl, check, discover

```bash
katana -u https://app.example.com -fs fqdn -d 2 -rl 5 -c 5 -o recon/raw/katana.txt
nuclei -u https://app.example.com -t recon/templates/check.yaml -rl 5 -c 5 -etags dos,fuzz,intrusive,bruteforce,default-login -ni -duc
ffuf -u https://app.example.com/FUZZ -w "$SECLISTS/Discovery/Web-Content/raft-small-words.txt" -rate 5 -t 5 -of json -o recon/raw/ffuf.json
arjun -u https://app.example.com/api/thing --rate-limit 5 -t 1 --stable
```

## HTTP history

Read Burp or ZAP history through their MCP servers, or from an export saved
under `recon/`. History holds our test accounts' tokens: redact them in anything
you write outside `recon/`.

## ZAP passive alerts (optional)

If the user has put ZAP behind Burp (README, "ZAP"), it checks the traffic the
browsers and Burp already send and adds no requests of its own.

- Browse the feature first, then read the resource `zap://alerts` with
  `zap_read_resource`, and `zap://alerts/<alertRef>` for one alert's instances. No
  alerts at all usually means that ZAP has no scope set or Burp is not sending to it.
- An alert is a lead, not a finding. Missing headers, cookie flags and version
  banners are usually excluded by the program: drop them unless they are part of a
  working attack. Take the rest through `validate-finding`.
- Do not start ZAP's spiders or active scan, or use its baseline and full scan
  prompts, which do. The guard cannot hold them to the rate limit. Crawl with
  `katana` and check with `nuclei` instead.

## What the guard refuses

No rate or concurrency flag, or one above the limit; two scanners at once;
redirect following; fuzzing a host name; targets piped or read from stdin; a
target list with an out-of-scope line, or one the same command could still
change; parallel or unpaced `curl`; a path that `paths.txt` lists, in any spelling;
`nuclei`, `katana` and `arjun` on a host with rules for paths; and in a folder with a
`rules` link every scanner, unless the program allows automated scanning. `ffuf` and
Burp Intruder also need brute force to be allowed.
