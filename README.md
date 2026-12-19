# URL Safety Checker (Phishing Link Scanner)

URL Safety Checker scans a list of URLs for phishing and malware warning signs and returns a risk score, a verdict and the reasons for each URL, for US$0.001 per URL checked. It is also a phishing link checker and suspicious URL scanner that AI agents can call through MCP before they open or share a link.

The check is fully offline. It never visits the link and needs no API key.

## What it checks (link risk checker)

- Brand impersonation: paypal.com.secure-login.tk, paypa1.com, github.com.evil-login.xyz
- IP address hosts, `user@host` tricks and non-standard ports
- Punycode and non-ASCII (IDN homograph) hostnames
- URL shorteners that hide the destination
- Risky top-level domains, unknown TLDs, too many subdomains, hyphen-heavy hosts
- Login/verify/account style keywords, plain http, very long URLs
- `javascript:`, `data:`, `vbscript:` and `file:` links

Domain parsing uses the public suffix list bundled with tldextract, so results do not depend on the network.

## Input example

```json
{"urls": ["https://www.google.com/search?q=cats", "http://paypal.com.secure-login.tk/verify/account"]}
```

Accepted: 1 to 100 URLs per call, each up to 2048 characters, http or https. A URL without a scheme is treated as https.

## Output example

```json
{
  "url": "http://paypal.com.secure-login.tk/verify/account",
  "status": "ok",
  "verdict": "high_risk",
  "riskScore": 75,
  "signals": ["noHttps", "suspiciousKeywords", "suspiciousTld", "brandImpersonation"],
  "summary": "Flags: noHttps, suspiciousKeywords, suspiciousTld, brandImpersonation",
  "host": "paypal.com.secure-login.tk",
  "registeredDomain": "secure-login.tk",
  "scheme": "http",
  "impersonates": "paypal",
  "error": ""
}
```

`status` is `ok` or `invalid_input`. When it is `invalid_input`, `verdict` is `unknown`, `riskScore` is null and `error` explains why. Verdicts: `low_risk` (score below 30), `suspicious` (30 to 59), `high_risk` (60 and above). One row is returned per input URL, in input order.

## Pricing

US$0.001 per URL checked. One call with a single URL costs US$0.001; a call with 100 URLs costs US$0.10.

## Limits

- This is a heuristic scanner, not a reputation feed. It does not query Google Safe Browsing, PhishTank or URLhaus and does not fetch the page.
- `low_risk` does not mean the link is safe. A freshly registered phishing domain with a neutral name can pass.
- The brand list covers about 18 commonly impersonated brands.
- Shortened links are flagged, but their destination is not resolved.

## For AI agents (MCP)

Call this Actor through Apify's MCP server before opening or sharing a link. Copy-paste input:

```json
{"urls": ["http://paypal.com.secure-login.tk/verify/account"]}
```

Read `status` first, then `verdict`. Treat `high_risk` as do-not-open and `suspicious` as needs human review. One call checks up to 100 URLs and costs US$0.001 per URL (US$0.001 for the example above).

## Credits

Domain parsing is done with [tldextract](https://github.com/john-kurkowski/tldextract) (BSD-3-Clause license), which bundles the Mozilla Public Suffix List.


---
**Hosted version:** [Apify Store](https://apify.com/chun_yung_lo/url-safety-checker) · **Docs:** [https://chunyunglo.github.io/afw-tools/url-safety-checker/](https://chunyunglo.github.io/afw-tools/url-safety-checker/)
