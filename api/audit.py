from http.server import BaseHTTPRequestHandler
from html.parser import HTMLParser
from urllib.parse import urlparse, parse_qs
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.request


SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", "Forces HTTPS connections across browsers."),
    ("content-security-policy", "CSP", "Mitigates XSS and unauthorized script injection."),
    ("x-frame-options", "X-Frame-Options", "Protects against clickjacking in iframes."),
    ("x-content-type-options", "X-Content-Type-Options", "Prevents MIME-type sniffing."),
    ("referrer-policy", "Referrer-Policy", "Controls referrer leakage to external origins."),
    ("permissions-policy", "Permissions-Policy", "Restricts browser APIs (camera, mic, geo)."),
]


class PageInspector(HTMLParser):
    def __init__(self, base_host: str):
        super().__init__()
        self.base_host = base_host
        self.in_title = False
        self.title_parts = []
        self.h1_count = 0
        self.meta = {}
        self.canonical = ""
        self.images_total = 0
        self.images_missing_alt = 0
        self.links_internal = 0
        self.links_external = 0
        self.html_markers = []

    def handle_starttag(self, tag, attrs):
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "title":
            self.in_title = True
        elif t == "h1":
            self.h1_count += 1
        elif t == "meta":
            name = (attr_map.get("name") or attr_map.get("property") or "").lower()
            content = attr_map.get("content", "").strip()
            if name and content:
                self.meta[name] = content
        elif t == "link":
            rel = attr_map.get("rel", "").lower()
            href = attr_map.get("href", "").strip()
            if "canonical" in rel and href:
                self.canonical = href
            if "wp-content" in href or "wp-includes" in href:
                self.html_markers.append("WordPress")
            if "bootstrap" in href.lower():
                self.html_markers.append("Bootstrap")
        elif t == "script":
            src = attr_map.get("src", "").lower()
            if "wp-content" in src or "wp-includes" in src:
                self.html_markers.append("WordPress")
            if "/_next/" in src:
                self.html_markers.append("Next.js")
            if "bootstrap" in src:
                self.html_markers.append("Bootstrap")
        elif t == "img":
            self.images_total += 1
            if not attr_map.get("alt", "").strip():
                self.images_missing_alt += 1
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href.startswith(("http://", "https://")):
                link_host = urlparse(href).hostname or ""
                if link_host == self.base_host or link_host.endswith("." + self.base_host):
                    self.links_internal += 1
                else:
                    self.links_external += 1
            elif href.startswith("/"):
                self.links_internal += 1

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)

    @property
    def title(self):
        return " ".join("".join(self.title_parts).split()).strip()


def validate_public_url(raw_url: str):
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("URL is required.")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid HTTP/HTTPS URL.")

    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(".local"):
        raise ValueError("Local or private hosts are not permitted.")

    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
            ):
                raise ValueError("Resolved IP belongs to a restricted network range.")
    except socket.gaierror:
        raise ValueError(f"Could not resolve hostname: {host}")

    return url


def detect_stack(headers_lower: dict, inspector: PageInspector, body_text: str):
    detected = set(inspector.html_markers)
    server = headers_lower.get("server", "").lower()
    powered = headers_lower.get("x-powered-by", "").lower()
    set_cookie = headers_lower.get("set-cookie", "").lower()

    if "x-vercel-id" in headers_lower or "vercel" in server:
        detected.add("Vercel")
    if "cloudflare" in server or "cf-ray" in headers_lower:
        detected.add("Cloudflare")
    if "nginx" in server:
        detected.add("Nginx")
    if "apache" in server:
        detected.add("Apache")
    if "php" in powered or "phpsessid" in set_cookie:
        detected.add("PHP")
    if "laravel_session" in set_cookie or "xsrf-token" in set_cookie:
        detected.add("Laravel")
    if "wordpress" in inspector.meta.get("generator", "").lower() or "wp-json" in body_text[:15000]:
        detected.add("WordPress")
    if "python" in powered or "uvicorn" in server or "gunicorn" in server:
        detected.add("Python")

    return sorted(detected) if detected else ["HTML5 / Standard Web"]


def run_audit(raw_url: str) -> dict:
    target_url = validate_public_url(raw_url)
    req = urllib.request.Request(
        target_url,
        headers={
            "User-Agent": "PyAuditBot/1.0 (+https://github.com/juandh3107/pyaudit-web)",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        },
    )

    ssl_ctx = ssl.create_default_context()
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=8, context=ssl_ctx) as resp:
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
            status_code = resp.getcode()
            final_url = resp.geturl()
            raw_headers = dict(resp.headers.items())
            raw_bytes = resp.read(512 * 1024)
    except urllib.error.HTTPError as err:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        status_code = err.code
        final_url = err.geturl() or target_url
        raw_headers = dict(err.headers.items()) if err.headers else {}
        raw_bytes = err.read(128 * 1024) if err.fp else b""
    except Exception as exc:
        raise RuntimeError(f"Request failed: {exc}")

    headers_lower = {k.lower(): v for k, v in raw_headers.items()}
    content_type = headers_lower.get("content-type", "unknown")
    body_text = raw_bytes.decode("utf-8", errors="replace")
    parsed_final = urlparse(final_url)

    inspector = PageInspector(parsed_final.hostname or "")
    if "html" in content_type.lower() or "<html" in body_text[:800].lower():
        inspector.feed(body_text)

    security_checks = []
    sec_present = 0
    for header_key, label, hint in SECURITY_HEADERS:
        val = headers_lower.get(header_key)
        present = bool(val)
        if present:
            sec_present += 1
        security_checks.append({
            "header": label,
            "key": header_key,
            "present": present,
            "value": (val[:120] + "…") if val and len(val) > 120 else (val or ""),
            "hint": hint,
        })

    title = inspector.title
    description = inspector.meta.get("description", "")
    og_title = inspector.meta.get("og:title", "")
    og_image = inspector.meta.get("og:image", "")

    # Compute weighted score (0-100)
    score = 0
    recommendations = []

    if 200 <= status_code < 300:
        score += 20
    else:
        recommendations.append(f"HTTP status returned {status_code}; verify endpoint availability.")

    if parsed_final.scheme == "https":
        score += 15
    else:
        recommendations.append("Enable HTTPS with automatic HTTP->HTTPS redirection.")

    if elapsed_ms <= 600:
        score += 15
    elif elapsed_ms <= 1400:
        score += 9
    else:
        score += 4
        recommendations.append(f"Response latency is {elapsed_ms} ms; optimize caching or server response.")

    if title:
        score += 10 if 15 <= len(title) <= 68 else 6
        if len(title) < 15 or len(title) > 68:
            recommendations.append(f"Optimize <title> length ({len(title)} chars); ideal range is 15–68 chars.")
    else:
        recommendations.append("Add a descriptive <title> tag for SEO.")

    if description:
        score += 10 if 50 <= len(description) <= 165 else 6
    else:
        recommendations.append("Add a <meta name='description'> tag for search snippets.")

    if inspector.h1_count == 1:
        score += 5
    elif inspector.h1_count == 0:
        recommendations.append("Include a single primary <h1> heading for semantic hierarchy.")
    else:
        score += 2
        recommendations.append(f"Found {inspector.h1_count} <h1> headings; keep one primary <h1> per page.")

    if og_title and og_image:
        score += 5
    else:
        recommendations.append("Add OpenGraph tags (og:title, og:image) for rich LinkedIn/social previews.")

    score += round((sec_present / len(SECURITY_HEADERS)) * 20)
    if sec_present < len(SECURITY_HEADERS):
        missing = [c["header"] for c in security_checks if not c["present"]]
        recommendations.append("Consider adding security headers: " + ", ".join(missing[:3]) + ".")

    return {
        "inputUrl": raw_url,
        "finalUrl": final_url,
        "statusCode": status_code,
        "https": parsed_final.scheme == "https",
        "latencyMs": elapsed_ms,
        "sizeKb": round(len(raw_bytes) / 1024, 2),
        "contentType": content_type,
        "score": min(100, score),
        "stack": detect_stack(headers_lower, inspector, body_text),
        "seo": {
            "title": title,
            "titleLength": len(title),
            "description": description,
            "descriptionLength": len(description),
            "canonical": inspector.canonical,
            "h1Count": inspector.h1_count,
            "ogTitle": og_title,
            "ogImage": og_image,
            "imagesTotal": inspector.images_total,
            "imagesMissingAlt": inspector.images_missing_alt,
            "linksInternal": inspector.links_internal,
            "linksExternal": inspector.links_external,
        },
        "security": security_checks,
        "recommendations": recommendations,
    }


class handler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        target = params.get("url", [""])[0]

        if not target:
            self._send_json(200, {
                "service": "PyAudit Serverless API",
                "runtime": "Python 3 Standard Library",
                "usage": "/api/audit?url=https://example.com",
            })
            return

        try:
            report = run_audit(target)
            self._send_json(200, report)
        except ValueError as err:
            self._send_json(400, {"error": str(err)})
        except RuntimeError as err:
            self._send_json(502, {"error": str(err)})
