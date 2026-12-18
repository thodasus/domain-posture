# domain-posture

Anyone can put your domain in a `From:` header. This checks the public DNS records that decide whether that mail gets rejected — SPF, DMARC, MTA-STS and TLS-RPT — and says plainly what is missing.

Built for the five-minute answer to "can someone spoof us?", and for a scheduled check that notices when a record disappears.

```console
$ domain-posture example.com

Domain      example.com
MX          mail.example.com (10)
NS          ns1.example.com, ns2.example.com
SPF         v=spf1 include:_spf.example.com -all
DMARC       p=reject pct=100 rua=mailto:dmarc@example.com
MTA-STS     present
TLS-RPT     present
Grade       A (100/100)

Checks
  PASS  SPF record             v=spf1 include:_spf.example.com -all
  PASS  SPF default policy     -all (reject)
  PASS  DMARC record           v=DMARC1 present
  PASS  DMARC enforcement      p=reject
  PASS  Mail exchangers        1 MX record(s)
  PASS  MTA-STS                present
  PASS  TLS-RPT                present
  PASS  Nameservers            2 NS record(s)
```

## Usage

```bash
# One domain
node bin/domain-posture.js example.com

# JSON, for a dashboard or a CI job
node bin/domain-posture.js example.com --json

# Check through a specific resolver
node bin/domain-posture.js example.com --resolver 1.1.1.1
```

No installation, no dependencies — Node 20 or newer.

## What is checked

| Check | Weight | Why |
|---|---|---|
| SPF record | 22 | Without it, receivers have nothing to compare the sender IP against |
| SPF default policy | 11 | `-all` rejects; `~all` merely marks; `+all` authorises everyone |
| DMARC record | 33 | Tells receivers what to do when SPF/DKIM fail |
| DMARC enforcement | 11 | `p=none` reports but does not block |
| MX | 11 | No MX usually means the domain does not receive mail |
| MTA-STS | 7 | Requires TLS for inbound SMTP |
| TLS-RPT | 5 | Makes TLS failures visible |

Score is the weighted share of passing checks; `warn` counts half. **A** ≥ 90, **B** ≥ 80, **C** ≥ 65, **D** ≥ 50, **F** below that.

SPF is checked for the failure modes that actually break it: more than one record, more than 10 DNS-lookup mechanisms (a `permerror`), and a `+all` that authorises the world.

## Honest limits

- **DKIM cannot be checked without the selector.** `s1._domainkey` only exists if you know to ask for it; pass one and this tool will not help. That is a gap, not an oversight.
- **MTA-STS is checked for the DNS TXT record only**, not the HTTPS policy file that carries the actual `mode:` value.
- **DNSSEC is not checked.** Node's resolver cannot query `DS` records, and shipping a check that always errors would be worse than omitting it.
- **No BIMI, no SPF flattening analysis, no blocklist lookups.** Scope is deliberately narrow.
- **DNS is public but visible.** Queries go to your configured resolver, so the operator of that resolver sees which domains you check.
- **A grade is not a guarantee.** A perfectly configured domain can still be spoofed through a lookalike, a compromised mailbox, or a provider that ignores policy.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Grade A or B |
| 1 | Grade C or lower |
| 2 | Usage or DNS lookup error |

## Tests

```bash
node --test test/
```

## License

MIT
