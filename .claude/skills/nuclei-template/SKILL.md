---
name: nuclei-template
description: Write and test a custom nuclei template that checks one specific hypothesis on in-scope hosts without breaking program rules. Use when the same check needs running on several hosts or paths.
---

# Custom nuclei templates

A template here tests one idea that came from recon, traffic or code. It finds
candidates; only `validate-finding` confirms one.

## Rules

- Read `program.md` first. Do not write a check for an excluded bug class:
  missing headers, version banners and CVE fingerprints without a working proof
  are usually excluded. In a folder with a `rules` link, ask
  `check-scope <url> <bug type> nuclei` first. On a host with rules for paths the
  guards refuse nuclei, because it picks its own paths.
- Read-only by default: `GET`, `HEAD`, `OPTIONS`. Anything that changes state,
  sends mail or creates records needs the user's approval.
- No `code`, `file` or `javascript` protocols, no payload lists, no `race`,
  `threads` or `pipeline` settings, no default or found credentials.
- Do not follow redirects off the host (`host-redirects`, never `redirects`).
- Keep `{{BaseURL}}` or `{{RootURL}}`. Never write a hostname into a template;
  the scope guard cannot see inside the file.
- Match on something that only the flaw produces: at least two matchers with
  `matchers-condition: and`. A status code alone is not evidence.
- Callbacks (`{{interactsh-url}}`) use a public third-party server. Use them only
  for a blind check the program allows, with nothing sensitive in the payload.

## Shape

```yaml
id: short-kebab-id
info:
  name: One line saying what it checks
  author: hunter
  severity: info
  tags: custom
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/example"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ['"internal_only_field"']
```

## Test, then run

Save under `recon/templates/`. Validate, try it on one host where you know the
answer, then run it on a filtered list.

```bash
nuclei -validate -t recon/templates/x.yaml
nuclei -u https://one-host.example.com -t recon/templates/x.yaml -rl 5 -c 5 -etags dos -ni -duc
nuclei -l recon/scoped/urls.txt -t recon/templates/x.yaml -rl 5 -c 5 -etags dos -ni -duc -o recon/raw/x.txt
```

Add `-debug` on the single-host run to read the request actually sent. Drop `-ni`
only for a template that uses a callback.
