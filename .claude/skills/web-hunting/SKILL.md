---
name: web-hunting
description: Bug-class playbooks (IDOR, auth bypass, OAuth, SAML, XSS, DOM, CSRF, SSRF, business logic, LLM features, WebSocket, GraphQL, file upload, subdomain takeover) for manual web testing. Use when choosing or testing a bug class on an in-scope target.
---

# Web hunting playbooks

The files in `references/` are third-party (Claude-BugHunter, MIT), written for
no particular program. Take ideas from them. Where they disagree with
`program.md`, `scope.txt`, `CLAUDE.md`, `validate-finding` or `report-writing`,
those win. In particular:

- **Object IDs.** Test with our own two accounts. Never sweep or guess IDs, even
  where a playbook shows ffuf or Intruder over a range.
- **No brute force, spraying, rate-limit stress or race-condition bursts.** Ask
  the user before any test that needs concurrent requests.
- **Rate flags** on every tool, as in the `hunt` skill's recon commands.
- **SSRF.** Stop at proof: a callback or a harmless metadata path. Do not fetch
  cloud credentials, and never use one that appears.
- **Subdomain takeover.** Report the dangling record. Claiming the resource is
  on third-party infrastructure and needs the user's explicit approval.
- **Excluded classes.** Check `program.md` before spending time.
- `target.com`, `victim` and the like are placeholders, never real targets.

| Bug class | File |
|---|---|
| Access control between users or tenants | [idor](references/idor.md) |
| Authentication bypass | [auth-bypass](references/auth-bypass.md) |
| OAuth and OIDC | [oauth](references/oauth.md) |
| SAML single sign-on | [saml](references/saml.md) |
| Cross-site scripting | [xss](references/xss.md) |
| DOM, `postMessage`, prototype pollution | [dom](references/dom.md) |
| CSRF | [csrf](references/csrf.md) |
| SSRF | [ssrf](references/ssrf.md) |
| Business logic | [business-logic](references/business-logic.md) |
| LLM and agent features | [llm-ai](references/llm-ai.md) |
| WebSocket | [websocket](references/websocket.md) |
| GraphQL | [graphql](references/graphql.md) |
| File upload | [file-upload](references/file-upload.md) |
| Subdomain takeover | [subdomain](references/subdomain.md) |

Read only the file for the class you are testing.
