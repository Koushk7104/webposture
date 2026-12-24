"""Grade a website's visible security: HTTPS, certificate, security headers and cookies."""

import argparse
import http.client
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

__version__ = "1.0.0"
GRADES = [(90, "A"), (80, "B"), (65, "C"), (50, "D"), (0, "F")]


class SiteError(Exception):
    pass


def fetch(url, timeout):
    """Make one ordinary request, follow redirects, and return (final_url, headers, cookies)."""
    request = urllib.request.Request(url, headers={"User-Agent": f"webposture/{__version__}"})
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error  # An error page still carries the site's headers.
    except urllib.error.URLError as error:
        if isinstance(error.reason, ssl.SSLCertVerificationError):
            raise SiteError(f"certificate is not trusted: {error.reason.verify_message}") from None
        raise SiteError(str(error.reason)) from None
    except (OSError, http.client.HTTPException) as error:
        raise SiteError(str(error) or type(error).__name__) from None
    with response:
        headers = {name.lower(): value for name, value in response.headers.items()}
        return response.url, headers, response.headers.get_all("Set-Cookie") or []


def tls_details(host, port, timeout):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw, context.wrap_socket(raw, server_hostname=host) as secure:
        expires = ssl.cert_time_to_seconds(secure.getpeercert()["notAfter"])
        return {"version": secure.version(), "days_left": int((expires - time.time()) // 86400)}


def http_redirects(host, timeout):
    """True if port 80 sends visitors to HTTPS, False if it does not, None if port 80 is closed."""
    connection = http.client.HTTPConnection(host, 80, timeout=timeout)
    try:
        connection.request("GET", "/", headers={"User-Agent": f"webposture/{__version__}"})
        reply = connection.getresponse()
        return reply.status in (301, 302, 303, 307, 308) and (reply.getheader("Location") or "").lower().startswith("https://")
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def evaluate(https, headers, cookies, tls=None, redirects=None):
    """Return a list of (points_lost, problem, fix)."""
    found = []
    if not https:
        found.append((40, "The site does not use HTTPS", "Get a certificate and serve every page over HTTPS"))
    else:
        age = re.search(r"max-age\s*=\s*\"?(\d+)", headers.get("strict-transport-security", ""), re.I)
        if not age or int(age.group(1)) == 0:
            found.append((15, "No HSTS header", "Strict-Transport-Security: max-age=31536000; includeSubDomains"))
        elif int(age.group(1)) < 15_552_000:
            found.append((5, "HSTS lasts less than 180 days", "Raise max-age to 31536000"))
    if redirects is False:
        found.append((10, "HTTP visitors are not sent to HTTPS", "Redirect port 80 to HTTPS"))
    if tls:
        if tls["days_left"] < 14:
            found.append((15, f"Certificate expires in {tls['days_left']} days", "Renew it now and automate renewals"))
        if tls["version"] in ("TLSv1", "TLSv1.1"):
            found.append((20, f"Old encryption in use ({tls['version']})", "Allow only TLS 1.2 and 1.3"))

    policy = headers.get("content-security-policy", "")
    directives = {}
    for part in policy.split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    if not policy:
        found.append((20, "No Content-Security-Policy", "Start with: Content-Security-Policy: default-src 'self'"))
    else:
        scripts = directives.get("script-src", directives.get("default-src"))
        # Browsers ignore 'unsafe-inline' when a nonce or hash is present.
        strict = scripts and any(w.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for w in scripts)
        if scripts is None or "*" in scripts or ("'unsafe-inline'" in scripts and not strict):
            found.append((10, "Content-Security-Policy still allows injected scripts", "Limit script-src and drop 'unsafe-inline'"))
    if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        found.append((10, "Browsers may guess file types", "X-Content-Type-Options: nosniff"))
    if "frame-ancestors" not in directives and headers.get("x-frame-options", "").strip().lower() not in ("deny", "sameorigin"):
        found.append((10, "Other sites can frame this page", "Content-Security-Policy: frame-ancestors 'none'"))
    if not headers.get("referrer-policy"):
        found.append((5, "No Referrer-Policy", "Referrer-Policy: strict-origin-when-cross-origin"))
    if not headers.get("permissions-policy"):
        found.append((5, "No Permissions-Policy", "Permissions-Policy: camera=(), microphone=(), geolocation=()"))

    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip()
        flags = {part.split("=")[0].strip().lower() for part in cookie.split(";")[1:]}
        missing = [label for flag, label in (("secure", "Secure"), ("httponly", "HttpOnly"), ("samesite", "SameSite")) if flag not in flags]
        if missing:
            found.append((5, f"Cookie '{name}' is missing {', '.join(missing)}", "Add the missing flags unless the page's scripts need the cookie"))
    return sorted(found, key=lambda item: -item[0])


def grade(found):
    score = max(0, 100 - sum(item[0] for item in found))
    return score, next(letter for floor, letter in GRADES if score >= floor)


def check(url, timeout):
    if "://" not in url:
        url = "https://" + url
    if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
        raise SiteError("give a web address, such as example.com")
    final, headers, cookies = fetch(url, timeout)
    parts = urlsplit(final)
    https, tls, redirects = parts.scheme == "https", None, None
    if https:
        try:
            tls = tls_details(parts.hostname, parts.port or 443, timeout)
        except OSError as error:
            raise SiteError(f"could not read the certificate: {error}") from None
        if parts.port in (None, 443):
            redirects = http_redirects(parts.hostname, timeout)
    found = evaluate(https, headers, cookies, tls, redirects)
    score, letter = grade(found)
    return {"url": final, "grade": letter, "score": score, "tls": tls,
            "findings": [{"points": p, "problem": problem, "fix": fix} for p, problem, fix in found]}


def show(result):
    print(f"{result['url']}\n  Grade {result['grade']} ({result['score']}/100)")
    if result["tls"]:
        print(f"  {result['tls']['version']}, certificate valid for {result['tls']['days_left']} more days")
    for item in result["findings"]:
        print(f"  -{item['points']:<3} {item['problem']}\n       {item['fix']}")
    print()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="webposture", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("sites", nargs="+", metavar="URL")
    parser.add_argument("--timeout", type=float, default=10, help="seconds to wait for each request (default 10)")
    parser.add_argument("--fail-under", choices=[letter for _, letter in GRADES], metavar="GRADE", help="exit with 1 if any site grades below this, for use in CI")
    parser.add_argument("--json", action="store_true", help="print one JSON object per site")
    args = parser.parse_args(argv)
    code = 0
    for site in args.sites:
        try:
            result = check(site, args.timeout)
        except SiteError as error:
            print(f"webposture: {site}: {error}", file=sys.stderr)
            code = 2
            continue
        print(json.dumps(result)) if args.json else show(result)
        if args.fail_under and result["grade"] > args.fail_under:
            code = code or 1
    return code


if __name__ == "__main__":
    sys.exit(main())
