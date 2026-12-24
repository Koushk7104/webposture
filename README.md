# webposture

Grade a website's visible security: HTTPS, certificate, security headers and cookies.

[![tests](https://github.com/Koushk7104/webposture/actions/workflows/tests.yml/badge.svg)](https://github.com/Koushk7104/webposture/actions/workflows/tests.yml)

```text
$ webposture example.com
https://example.com
  Grade F (25/100)
  TLSv1.3, certificate valid for 60 more days
  -20  No Content-Security-Policy
       Start with: Content-Security-Policy: default-src 'self'
  -15  No HSTS header
       Strict-Transport-Security: max-age=31536000; includeSubDomains
  -10  HTTP visitors are not sent to HTTPS
       Redirect port 80 to HTTPS
  ...
```

Every problem comes with the header that fixes it.

## Install

Needs Python 3.10 or newer and nothing else. Works on Windows and Linux.

```sh
pip install git+https://github.com/Koushk7104/webposture
```

Or download `webposture.py` and run `python webposture.py`. If Windows blocks the `webposture` command, `python -m webposture` does the same.

## Use

```sh
webposture example.com
webposture example.com shop.example.com --json
webposture https://staging.example.com --fail-under B     # exits with 1 below a B, for CI
```

## What it checks

HTTPS and the redirect to it, certificate expiry, TLS version, HSTS, Content-Security-Policy (including `unsafe-inline` and wildcards), framing, MIME sniffing, Referrer-Policy, Permissions-Policy and cookie flags.

It only makes ordinary requests, the same as a visitor's browser. It does not probe for vulnerabilities.

## Limits

- It checks the one page you give it, not the whole site.
- A good grade means the visible settings are sound. It says nothing about bugs in the site's own code.
- The weights are a judgement call. Read the findings, not only the letter.
- A strict Content-Security-Policy can break a page, so test one before you deploy it.

## Tests

```sh
python -m unittest discover -s tests
```

## License

[MIT](LICENSE)
