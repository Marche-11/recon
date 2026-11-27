# recon.py

A passive reconnaissance and web-surface mapping tool for authorised security
research. Python 3.9+, **standard library only** — nothing to install.

It automates the *reading* half of vulnerability research: enumerating
subdomains from public certificate logs, mapping an application's surface by
parsing its own JavaScript bundles, and checking whether a reflected input is
escaped. It does not exploit anything.

## Design constraints

These four rules are enforced in code, not documented as advice. They are the
difference between a research tool and a weapon:

**1. Scope gate.** Every command that sends a request to a target requires the
host to be present in `scope.json` with `activo: true`. An unlisted host is
refused *before any packet leaves the machine* — not warned about afterwards.

```python
def exigir_alcance(host: str) -> str:
    ok, motivo = autorizado(host)
    if not ok:
        sys.exit("fuera de alcance: " + motivo)
```

**2. Manual volume.** A delay between requests (`--pausa`, default 1s) and a
hard per-run request ceiling (`--max`, default 60). This is deliberately not a
scanner and must not become one: most bug bounty programs explicitly exclude
"automated scanner reports" and prohibit high-volume traffic.

**3. Read only.** No POST, no file upload, no credential testing.

**4. No personal data on the wire.** A generic User-Agent. The researcher's
name, email and platform handle never appear in a request. Attribution is
opt-in via the scope file, not a default.

## What it does

| command | what it does |
|---|---|
| `scope` | prints the authorised targets and refuses to run without them |
| `subs <domain>` | enumerates subdomains from Certificate Transparency logs (certspotter, crt.sh), resolves DNS, flags subdomain-takeover signatures by CNAME fingerprint |
| `surface <url>` | fetches the page, parses its JavaScript bundles for routes, endpoints and leaked environment variables, and reads the Content-Security-Policy |
| `reflect <url with FUZZ>` | substitutes a marker and reports whether the reflection is escaped, and in which HTML context |
| `h1` | triages public program metadata to decide where effort is worth spending |

## Usage

```bash
cp scope.example.json scope.json     # then fill it from the program's policy
python recon.py scope
python recon.py subs example.com
python recon.py surface https://app.example.com/
python recon.py reflect "https://app.example.com/search?q=FUZZ"
```

## Why it exists

It was written after doing 45 requests by hand against a single program and
discarding five hypotheses. Every function in it exists because it saved real
time that day — not because it seemed like a good feature.

Two things in it came from being wrong:

- **TLS verification is explicit.** The certificate context checks the
  `serverAuth` extended-key-usage OID (`1.3.6.1.5.5.7.3.1`) rather than
  trusting the default chain, because a certificate valid for something else
  is not a certificate valid for this.

- **A pagination defect was under-reporting results by a factor of seven.**
  The tool returned clean, plausible, wrong output. The fix was a rule I now
  apply everywhere: *a count that lands on an exact multiple of the page size
  is truncated, not complete.* A uniformly negative result needs a positive
  control before it is believed.

## Scope and limitations

- Enumeration is from **public** sources (Certificate Transparency, DNS). It
  does not brute-force names.
- Findings are leads, not vulnerabilities. A reflected marker is a reason to
  read the code, not a report.
- `scope.json` is gitignored on purpose: it names the programs a given
  researcher is authorised against, and that is not public information.

## Legal

Use only against targets you are explicitly authorised to test, under the
terms of a published bug bounty policy or a written engagement. The scope gate
exists to make unauthorised use require a deliberate act; it is not a licence.

MIT.
