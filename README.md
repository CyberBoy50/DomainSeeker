# DomainSeeker

One-command local domain security check in pure Python: security headers,
mail authentication (SPF / DMARC / DKIM via direct DNS TXT queries), and
AI-crawler visibility (robots.txt rules for GPTBot, ClaudeBot and friends,
plus llms.txt). Everything runs on your machine - no third-party endpoint
that can disappear, no API keys, no dependencies.

Inspired by singer0503/secu-check (MIT), a Node CLI whose checks run on a
third-party service. DomainSeeker is original code and removes that single
point of failure by doing every check locally.

## Quick start

Step 1 - clone and enter:
```bash
git clone https://github.com/CyberBoy50/DomainSeeker.git
cd DomainSeeker
```
Expected: a `DomainSeeker` folder with `domainseeker/`, `tests/`.

Step 2 - check a domain:
```bash
python3 -m domainseeker example.com
```
Expected: HTTPS status, header score with missing headers, SPF/DMARC/DKIM
result, AI-crawler blocks, llms.txt, and an overall score out of 100.

Step 3 - JSON output:
```bash
python3 -m domainseeker example.com --json
```
Expected: the same report as JSON.

Step 4 - CI gate:
```bash
python3 -m domainseeker example.com --ci --min-score 70
```
Expected: exit code 0 if the score passes, 2 if it fails the gate.

## What it checks

- Headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy
- Mail auth: SPF presence and include count, DMARC presence and policy,
  DKIM on common selectors (default, google, selector1/2, k1, mail)
- AI crawlers: robots.txt blocks for GPTBot, ClaudeBot, PerplexityBot,
  Google-Extended, CCBot; llms.txt presence

## Tests

```bash
python3 -m unittest discover -s tests -v
```
Expected: all tests pass.

## License

MIT - see LICENSE. Upstream inspiration credited above; no upstream code copied.
