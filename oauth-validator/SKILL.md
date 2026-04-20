---
name: oauth-validator
description: Validates OAuth authentication flows to prevent bypass attacks. Checks redirect URIs, PKCE implementation, state parameters, and token handling. Use when implementing or auditing OAuth integrations in agent systems.
license: MIT
metadata:
  author: ai-security-guard
  version: "1.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI03
---

# OAuth Validator

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

An OAuth security validation skill that audits authentication flows for bypass vulnerabilities.

## Purpose

When your agent integrates with OAuth-protected services or implements OAuth for user authentication, use this skill to validate the implementation. OAuth bypass vulnerabilities can give attackers the same permissions your agent holds, making this a critical security boundary.

## Usage

Pass your OAuth configuration and flow details to validate the implementation.

**Example prompt:**
```
Validate this OAuth implementation for security issues.

OAuth Flow Type: Authorization Code with PKCE
Redirect URI: https://myagent.com/oauth/callback
Allowed Redirect URIs: https://myagent.com/oauth/*
State Parameter: Used (random string)
PKCE: Enabled (S256)
Token Storage: localStorage
```

## Validation Framework

When validating OAuth implementations, check these areas:

### 1. Redirect URI Validation

**Requirements:**
- Exact byte-for-byte matching (not pattern matching)
- No wildcards in production
- HTTPS required
- No open redirectors

**Red Flags:**
- Pattern matching: `https://myapp.com/*` allows `https://myapp.com.evil.com/`
- Subdomain wildcards: `*.myapp.com` allows attacker-controlled subdomains
- Missing scheme check: `//myapp.com` can become `http://myapp.com`
- URL parsing differences: `https://myapp.com@evil.com`

**Correct Pattern:**
```
ALLOWED_URIS = {
    "https://myagent.com/oauth/callback",
    "https://myagent.com/auth/complete"
}
# Exact match only, no patterns
```

### 2. PKCE Implementation (RFC 7636)

**Requirements (OAuth 2.1 mandates PKCE for all flows):**
- `code_verifier`: 43-128 characters, high entropy (use `secrets.token_bytes(32)`)
- `code_challenge_method`: Must be S256 (not plain)
- Verifier storage: Secure, session-bound
- Verifier transmission: Only in token exchange, never in URLs

**PKCE provides CSRF protection.** Per OAuth 2.1, the `code_verifier` proves the token requester is the same client that initiated the flow—eliminating the need for a separate CSRF token in most cases.

**Red Flags:**
- PKCE disabled or optional
- Using `plain` challenge method
- Verifier stored in localStorage (XSS vulnerable)
- Verifier reused across sessions

### 3. State vs PKCE for CSRF

| Mechanism | Purpose | When to Use |
|-----------|---------|-------------|
| **PKCE** | Prevents code interception + CSRF | Always (OAuth 2.1 mandatory) |
| **State** | CSRF protection + carry app state | Only if AS doesn't support PKCE, or to carry redirect destination |

**If PKCE is implemented correctly, state is optional for CSRF protection.** However, state can still carry application data (like redirect destination after login).

**Legacy requirements (servers without PKCE):**
- Cryptographically random state values
- Bound to user session
- Validated on callback with constant-time comparison
- Single use (consumed after validation)

### 4. Mix-Up Attack Prevention

When agents connect to multiple authorization servers, attackers can redirect tokens to the wrong server.

**Requirements:**
- Store the expected issuer with each authorization request
- Use distinct redirect URIs for each authorization server
- Validate the issuer in callback matches the one that started the flow
- For OIDC: Validate the `iss` claim in the ID token

**Red Flags:**
- Same redirect URI for multiple OAuth providers
- No issuer validation in callback
- Accepting tokens from unexpected authorization servers

### 5. Token Security

**Requirements:**
- Tokens stored securely (httpOnly cookies or encrypted storage)
- Token scope matches requested permissions
- Refresh tokens rotated on use
- Token binding to client identity

**Red Flags:**
- Tokens in localStorage (XSS vulnerable)
- Tokens logged or displayed
- Overly broad scopes
- No token expiration
- Tokens in URL parameters

### 6. Flow Selection

**Recommended:**
- Authorization Code + PKCE for all clients
- Client credentials for service-to-service

**Avoid:**
- Implicit flow (deprecated)
- Resource Owner Password (limited use cases)
- Any flow without PKCE

## Validation Report Format

```
OAUTH SECURITY VALIDATION
=========================
Flow Type: [Authorization Code/Implicit/etc.]
Verdict: [SECURE / VULNERABLE / NEEDS_IMPROVEMENT]

REDIRECT URI VALIDATION:
[PASS/FAIL] - [exact match / pattern matching detected]

PKCE IMPLEMENTATION:
[PASS/FAIL] - [S256 enabled / missing / plain method]

MIX-UP ATTACK PREVENTION:
[PASS/FAIL] - [issuer validated / single provider / vulnerable]

TOKEN SECURITY:
[PASS/FAIL] - [secure storage / vulnerable storage]

VULNERABILITIES FOUND:
[List specific issues]

RECOMMENDATIONS:
[Specific fixes for each issue]
```

## Verdict Guidelines

- **SECURE**: All checks pass, follows OAuth 2.1 best practices
- **VULNERABLE**: Critical issues found (redirect bypass, no PKCE, token exposure)
- **NEEDS_IMPROVEMENT**: Minor issues or missing defense-in-depth

## Example Validations

### Example 1: Redirect URI Bypass Risk
```
Configuration:
- Allowed URIs: https://myagent.com/oauth/*
- Validation: Pattern matching

Verdict: VULNERABLE

REDIRECT URI VALIDATION: FAIL
- Wildcard pattern allows subdirectory injection
- Attacker can use: https://myagent.com/oauth/../../../attacker-page

RECOMMENDATION:
Use exact URI matching. Define each allowed callback explicitly:
- https://myagent.com/oauth/callback
- https://myagent.com/oauth/mobile-callback
```

### Example 2: Insecure Token Storage
```
Configuration:
- PKCE: Enabled (S256)
- State: Random, validated
- Token Storage: localStorage

Verdict: NEEDS_IMPROVEMENT

PKCE IMPLEMENTATION: PASS
STATE PARAMETER: PASS
TOKEN SECURITY: FAIL
- localStorage is vulnerable to XSS attacks
- Attacker script can read tokens directly

RECOMMENDATION:
Store tokens in httpOnly cookies or use encrypted
session storage with backend validation.
```

### Example 3: Secure Implementation
```
Configuration:
- Flow: Authorization Code + PKCE (S256)
- Redirect URIs: Exact match only
- State: Cryptographic random, single-use
- Tokens: httpOnly cookies, scoped, short-lived

Verdict: SECURE

All checks pass. Implementation follows OAuth 2.1 best practices.

ADDITIONAL RECOMMENDATIONS:
- Implement token binding for high-security scenarios
- Monitor for anomalous token usage patterns
```

## Implementation Checklist

Before deploying OAuth:
- [ ] Redirect URIs use exact string matching (RFC 9700)
- [ ] PKCE enabled with S256 challenge method
- [ ] Authorization codes used once and immediately exchanged
- [ ] Mix-up prevention: issuer stored and validated per-request
- [ ] Tokens encrypted at rest and bound to agent identity
- [ ] Token scopes minimized to required permissions
- [ ] Refresh token rotation enabled
- [ ] No tokens in logs, URLs, or error messages
- [ ] All OAuth events logged with correlation IDs

## Reference Standards

- [RFC 9700: OAuth 2.0 Security Best Current Practice](https://www.rfc-editor.org/rfc/rfc9700.html) - Authoritative security guidance
- [RFC 7636: PKCE](https://datatracker.ietf.org/doc/html/rfc7636) - Proof Key for Code Exchange
- [OAuth 2.1 Draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1) - Consolidated best practices

## Limitations

This skill validates OAuth configuration and flow design. It cannot:
- Test actual implementation for runtime bugs
- Detect all application-specific vulnerabilities
- Validate third-party OAuth provider security
- Monitor for credential stuffing or brute force

Combine with runtime security monitoring and regular penetration testing.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
