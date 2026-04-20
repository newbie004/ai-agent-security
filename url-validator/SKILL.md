---
name: url-validator
description: Implementation patterns for URL validation in AI agent systems. Provides tiered code examples from basic validation to zero-trust architectures. Use when building URL handling into agent harnesses.
license: MIT
metadata:
  author: ai-security-guard
  version: "3.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI01
---

# URL Validator

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

Implementation patterns for validating URLs before AI agents fetch them.

## Why Skills Cannot Validate URLs

**Critical understanding:** This skill provides code patterns—it cannot validate URLs at runtime. An agent "checking" a URL via instructions is unreliable because:

1. The URL itself may contain injection payloads that manipulate the check
2. DNS resolution, redirects, and encoding require programmatic handling
3. Timing-based attacks exploit instruction processing delays

**What actually works:** Validation in code, executed in your agent harness before any fetch operation.

## Risk Tier Selection

Match controls to your agent's capabilities:

```
Does agent have access to sensitive data?
├─ No → Does agent process untrusted external content?
│       ├─ No → Tier 1 (Minimal)
│       └─ Yes → Tier 2 (Standard)
└─ Yes → Can agent take consequential actions?
         ├─ No → Tier 3 (Strict)
         └─ Yes → Tier 4 (Zero-Trust)
```

| Agent Type | Tier | Rationale |
|------------|------|-----------|
| Public chatbot (no tools) | 1 | No sensitive access |
| Research assistant | 2 | Processes external content |
| Email summarizer | 3 | Accesses private emails |
| Internal operations agent | 4 | Sensitive systems access |
| Coding assistant with file access | 3-4 | Credential exposure risk |

## Tier 1: Minimal Controls

**For:** Low-risk agents with no sensitive data access.

```python
from urllib.parse import urlparse
import ipaddress

def basic_url_check(url: str) -> bool:
    """Tier 1: Minimal validation for low-risk agents."""
    parsed = urlparse(url)

    # Scheme check - only http/https
    if parsed.scheme not in ('http', 'https'):
        return False

    # Hostname must exist
    hostname = parsed.hostname
    if not hostname:
        return False

    hostname_lower = hostname.lower()

    # Block localhost variants (RFC 6761)
    if hostname_lower in ('localhost', 'localhost.localdomain'):
        return False
    if hostname_lower.endswith('.localhost'):
        return False

    # Port validation - only standard HTTP ports
    port = parsed.port
    if port is not None and port not in (80, 443, 8080, 8443):
        return False

    # Block private/internal IP ranges (handles IPv4 and IPv6)
    try:
        ip = ipaddress.ip_address(hostname)
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_unspecified):
            return False
    except ValueError:
        pass  # Not an IP literal, continue

    return True
```

**Blocked:**
- Non-HTTP schemes (`file://`, `data:`, `javascript:`)
- Localhost variants (including `.localhost` TLD per RFC 6761)
- Private IP ranges (RFC 1918), loopback, link-local, reserved, unspecified
- Non-standard ports (only 80, 443, 8080, 8443 allowed)

## Tier 2: Standard Controls

**For:** Medium-risk agents processing external content.

```python
from urllib.parse import urlparse, parse_qs
import ipaddress
import socket

# Cloud metadata endpoints (AWS, GCP, Azure, Oracle, DigitalOcean)
CLOUD_METADATA_IPS = {'169.254.169.254', '168.63.129.16'}
CLOUD_METADATA_HOSTS = {'metadata.google.internal', 'metadata'}

def standard_url_check(url: str) -> dict:
    """Tier 2: Standard validation with DNS and parameter checks."""
    result = {"allowed": False, "reason": None, "warnings": [], "resolved_ip": None}

    # Run Tier 1 checks first
    if not basic_url_check(url):
        result["reason"] = "failed_basic_check"
        return result

    parsed = urlparse(url)
    hostname = parsed.hostname

    # Block cloud metadata hostnames before DNS resolution
    if hostname.lower() in CLOUD_METADATA_HOSTS:
        result["reason"] = "cloud_metadata_hostname"
        return result

    # DNS resolution - verify resolved IP isn't internal
    # WARNING: This is vulnerable to DNS rebinding. For critical systems,
    # pin the resolved IP for subsequent requests (see Redirect Handling section).
    try:
        resolved = socket.gethostbyname(hostname)
        ip = ipaddress.ip_address(resolved)
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_unspecified):
            result["reason"] = "resolves_to_internal_ip"
            return result
        # Block cloud metadata endpoints
        if str(ip) in CLOUD_METADATA_IPS:
            result["reason"] = "cloud_metadata_endpoint"
            return result
        # Store resolved IP for potential pinning
        result["resolved_ip"] = resolved
    except socket.gaierror:
        result["reason"] = "dns_resolution_failed"
        return result

    # Check for suspicious query parameters
    suspicious_params = {'data', 'token', 'key', 'auth', 'secret', 'password', 'callback'}
    if parsed.query:
        params = parse_qs(parsed.query)
        for param_name in params.keys():
            if param_name.lower() in suspicious_params:
                result["warnings"].append(f"suspicious_param:{param_name}")

    result["allowed"] = True
    return result
```

**Added checks:**
- DNS resolution verifies resolved IP isn't internal
- Cloud metadata endpoints blocked (AWS, GCP, Azure IPs and hostnames)
- Non-standard ports blocked
- Suspicious query parameters flagged (not blocked)
- Resolved IP stored for optional DNS pinning

## Tier 3: Strict Controls (Allowlist)

**For:** High-risk agents with sensitive data access.

```python
from urllib.parse import urlparse

class StrictURLValidator:
    """Tier 3: Allowlist-based validation for high-risk agents."""

    def __init__(self, allowed_domains: set[str]):
        # Normalize to lowercase
        self.allowed_domains = {d.lower() for d in allowed_domains}

    def validate(self, url: str) -> dict:
        # Run Tier 2 checks first
        result = standard_url_check(url)
        if not result["allowed"]:
            return result

        parsed = urlparse(url)
        hostname = parsed.hostname

        # Defensive: hostname validated by standard_url_check but verify
        if not hostname:
            result["allowed"] = False
            result["reason"] = "missing_hostname"
            return result

        hostname_lower = hostname.lower()

        # Exact domain match
        if hostname_lower in self.allowed_domains:
            return result

        # Subdomain of allowed domain
        for allowed in self.allowed_domains:
            if hostname_lower.endswith('.' + allowed):
                return result

        # Not in allowlist
        result["allowed"] = False
        result["reason"] = "domain_not_in_allowlist"
        return result


# Usage
validator = StrictURLValidator({
    "api.github.com",
    "docs.python.org",
    "pypi.org"
})
result = validator.validate("https://api.github.com/repos/owner/repo")
```

**Added checks:**
- Explicit domain allowlist (default-deny)
- Subdomain matching with proper suffix check
- Case-normalized comparison

## URL Extraction

Before validating, extract URLs from content:

```python
import re
import binascii
import base64
from urllib.parse import unquote, urlparse

class URLExtractor:
    """Extract and normalize URLs from various content types."""

    URL_PATTERN = re.compile(
        r'https?://[^\s<>"\')\]\x00-\x1f]+',
        re.IGNORECASE
    )

    MARKDOWN_PATTERN = re.compile(
        r'\[([^\]]*)\]\((https?://[^)]+)\)'
    )

    def extract_all(self, content: str) -> list[dict]:
        """Extract URLs with context about source."""
        urls = []

        # Plain text URLs
        for match in self.URL_PATTERN.finditer(content):
            urls.append({
                "url": self._normalize(match.group()),
                "source": "plain_text",
                "position": match.start()
            })

        # Markdown links
        for match in self.MARKDOWN_PATTERN.finditer(content):
            urls.append({
                "url": self._normalize(match.group(2)),
                "source": "markdown",
                "link_text": match.group(1),
                "position": match.start()
            })

        # Base64-encoded URLs (high risk)
        urls.extend(self._extract_encoded(content))

        return self._deduplicate(urls)

    def _normalize(self, url: str) -> str:
        """Clean and normalize URL."""
        url = url.rstrip('.,;:!?)]}')  # Strip trailing punctuation
        url = unquote(url)  # Decode percent-encoding

        # Re-check for dangerous chars after decoding
        url = re.split(r'[<>"\'\s]', url)[0]

        # Parse and strip userinfo (credentials) and fragments
        parsed = urlparse(url)
        if parsed.username or parsed.password:
            # Reconstruct URL without credentials
            netloc = parsed.hostname or ''
            if parsed.port:
                netloc += f":{parsed.port}"
            url = parsed._replace(netloc=netloc, fragment='').geturl()
        elif parsed.fragment:
            url = parsed._replace(fragment='').geturl()

        return url

    def _extract_encoded(self, content: str) -> list[dict]:
        """Detect base64-encoded URLs (common exfiltration technique)."""
        urls = []
        b64_pattern = re.compile(r'[A-Za-z0-9+/]{20,}={0,2}')

        for match in b64_pattern.finditer(content):
            try:
                decoded = base64.b64decode(match.group()).decode('utf-8')
                if decoded.startswith(('http://', 'https://')):
                    urls.append({
                        "url": decoded,
                        "source": "base64_encoded",
                        "position": match.start(),
                        "risk": "high"  # Encoded URLs are suspicious
                    })
            except (ValueError, UnicodeDecodeError, binascii.Error):
                pass  # Not valid base64

        return urls

    def _deduplicate(self, urls: list[dict]) -> list[dict]:
        """Remove duplicates, keeping first occurrence."""
        seen: set[str] = set()
        unique: list[dict] = []
        for item in urls:
            if item["url"] not in seen:
                seen.add(item["url"])
                unique.append(item)
        return unique
```

## Triage Pipeline

Combine extraction and validation:

```python
def triage_urls(extracted: list[dict], validator: StrictURLValidator) -> dict:
    """Triage extracted URLs through validation pipeline."""
    results = {"allowed": [], "blocked": [], "flagged": []}

    for item in extracted:
        url = item.get("url")
        if not url:
            continue

        # Encoded URLs always flagged (high risk)
        if item.get("risk") == "high" or item.get("source") == "base64_encoded":
            results["flagged"].append(item)
            continue

        # Validate through tier-appropriate validator
        validation = validator.validate(url)

        if validation["allowed"]:
            if validation.get("warnings"):
                results["flagged"].append({**item, "warnings": validation["warnings"]})
            else:
                results["allowed"].append(item)
        else:
            results["blocked"].append({**item, "reason": validation["reason"]})

    return results
```

## Integration Points

### Where to Implement

| Framework | Integration Point |
|-----------|-------------------|
| **LangChain** | Custom `RequestsWrapper` or tool decorator |
| **Direct API** | Wrapper around fetch/requests calls |
| **MCP Server** | Inside tool handlers before fetch |
| **Custom harness** | Middleware layer before agent actions |

### LangChain Example

```python
from langchain.utilities import RequestsWrapper

class SecureRequestsWrapper(RequestsWrapper):
    """Wrapper that validates URLs before fetching."""

    def __init__(self, validator: StrictURLValidator, **kwargs):
        super().__init__(**kwargs)
        self.validator = validator

    def _validate_url(self, url: str) -> None:
        """Common validation for all methods."""
        result = self.validator.validate(url)
        if not result["allowed"]:
            raise PermissionError(f"URL blocked: {result['reason']}")

    def get(self, url: str, **kwargs):
        self._validate_url(url)
        return super().get(url, **kwargs)

    def post(self, url: str, **kwargs):
        self._validate_url(url)
        return super().post(url, **kwargs)

    def put(self, url: str, **kwargs):
        self._validate_url(url)
        return super().put(url, **kwargs)

    def patch(self, url: str, **kwargs):
        self._validate_url(url)
        return super().patch(url, **kwargs)

    def delete(self, url: str, **kwargs):
        self._validate_url(url)
        return super().delete(url, **kwargs)
```

### MCP Server Example

```python
from mcp.server.fastmcp import FastMCP
from urllib.parse import urljoin
import httpx

mcp = FastMCP("secure-fetcher")

# Initialize validator at startup
VALIDATOR = StrictURLValidator({"api.github.com", "docs.python.org"})

@mcp.tool()
async def fetch_url(url: str) -> str:
    """Fetch URL content with security validation."""
    # Validate before fetch
    result = VALIDATOR.validate(url)
    if not result["allowed"]:
        raise PermissionError(f"URL blocked: {result['reason']}")

    if result.get("warnings"):
        # Log warnings but allow
        print(f"URL warnings: {result['warnings']}")

    async with httpx.AsyncClient() as client:
        response = await client.get(url, follow_redirects=False)

        # If redirect, validate destination
        if response.is_redirect:
            redirect_url = response.headers.get("location")
            if not redirect_url:
                raise ValueError("Redirect without location header")

            # Resolve relative URLs against original (handles "../" etc.)
            redirect_url = urljoin(url, redirect_url)

            redirect_result = VALIDATOR.validate(redirect_url)
            if not redirect_result["allowed"]:
                raise PermissionError(f"Redirect blocked: {redirect_result['reason']}")

        return response.text
```

## Redirect Handling

Redirects are a common bypass technique. Always re-validate:

```python
from urllib.parse import urljoin
import httpx

async def fetch_with_redirect_validation(
    url: str,
    validator: StrictURLValidator,
    max_redirects: int = 5
) -> str:
    """Fetch URL, validating each redirect hop."""

    current_url = url
    for _ in range(max_redirects):
        result = validator.validate(current_url)
        if not result["allowed"]:
            raise PermissionError(f"URL blocked: {result['reason']}")

        async with httpx.AsyncClient() as client:
            response = await client.get(current_url, follow_redirects=False)

            if response.is_redirect:
                redirect_location = response.headers.get("location")
                if not redirect_location:
                    raise ValueError("Redirect without location header")
                # Resolve relative URLs against current URL
                current_url = urljoin(current_url, redirect_location)
                continue

            return response.text

    raise ValueError(f"Too many redirects (max {max_redirects})")
```

## Common Attack Patterns

For code review reference:

| Attack | Pattern | Defense |
|--------|---------|---------|
| **SSRF** | `http://127.0.0.1/admin` | Block private IPs |
| **IPv6 Bypass** | `http://[::1]/admin` | Use `ipaddress` module |
| **DNS Rebinding** | Hostname resolves to internal IP | Validate resolved IP, pin for fetch |
| **Cloud Metadata** | `http://169.254.169.254/...` | Block metadata IPs and hostnames |
| **Redirect Bypass** | Allowed host redirects to internal | Re-validate each hop with `urljoin` |
| **Relative Redirect** | `Location: /../internal` | Resolve with `urljoin()` |
| **Port Scanning** | `http://api.github.com:22/` | Restrict to standard HTTP ports |
| **Credential Leak** | `http://user:pass@host/` | Strip userinfo from URLs |
| **Encoded Exfiltration** | Base64 URL with data param | Flag encoded URLs |
| **Callback Injection** | `?callback=http://evil.com` | Flag suspicious params |

## Code Review Checklist

When reviewing URL handling code:

- [ ] **Validation before fetch** - not after or during
- [ ] **Scheme allowlist** - only http/https
- [ ] **Port restriction** - only 80, 443, 8080, 8443
- [ ] **Private IP blocked** - RFC 1918, localhost, link-local, reserved, unspecified
- [ ] **IPv6 handled** - uses `ipaddress` module (not string matching)
- [ ] **DNS resolution validated** - resolved IP checked
- [ ] **Cloud metadata blocked** - 169.254.169.254, 168.63.129.16, metadata hostnames
- [ ] **Redirects re-validated** - each hop checked
- [ ] **Relative redirects resolved** - uses `urljoin()` before validation
- [ ] **Userinfo stripped** - no `user:pass@` in URLs
- [ ] **Fragments stripped** - no `#fragment` retained
- [ ] **Domain allowlist** (Tier 3+) - default-deny
- [ ] **Encoded URLs flagged** - base64 detection
- [ ] **Suspicious params logged** - data, token, callback
- [ ] **All HTTP methods covered** - get, post, put, patch, delete

## Limitations

This skill provides implementation patterns. It cannot:
- Validate URLs at runtime (that's your code's job)
- Prevent DNS rebinding attacks (requires IP pinning in HTTP client)
- Predict malicious content in responses
- Handle all encoding variations
- Detect timing-based exfiltration

**DNS Rebinding Note:** The patterns here validate the resolved IP at check time, but a second DNS lookup during fetch could return a different IP. For high-security applications, pin the resolved IP from validation and use it directly for the HTTP connection, or use HTTP clients that support DNS pinning.

Combine with response content scanning and rate limiting.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
