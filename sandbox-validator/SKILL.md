---
name: sandbox-validator
description: Validates sandbox configurations for code execution environments. Checks for escape vectors, module restrictions, and isolation boundaries. Use when deploying workflow automation or code execution nodes that run untrusted code.
license: MIT
metadata:
  author: ai-security-guard
  version: "1.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI05
---

# Sandbox Validator

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

A sandbox security validation skill that audits code execution environments for escape vulnerabilities.

## Purpose

When your agent architecture includes sandboxed code execution—whether through workflow automation platforms like n8n, custom Python runners, or code interpreter tools—use this skill to validate the sandbox configuration. Sandbox escapes can give attackers full control of your infrastructure.

## Infrastructure Isolation Tiers

Before validating sandbox configuration, understand that **Docker alone is insufficient for untrusted code**. Match your isolation technology to your threat model:

| Use Case | Docker Adequate? | Recommendation |
|----------|------------------|----------------|
| Trusted internal code | Yes | Hardened Docker is fine |
| CI/CD build agents | Usually | Add seccomp + network isolation |
| User-uploaded scripts | No | Use gVisor or microVM |
| LLM-generated code | Depends | gVisor recommended |
| High-security environments | No | Firecracker microVMs required |

**Isolation Technologies (strongest to weakest):**

1. **MicroVMs (Firecracker, Kata Containers)** - Dedicated kernel per workload, ≤125ms startup
2. **gVisor** - User-space kernel, syscall filtering, 50-100ms startup
3. **Docker + hardening** - Shared kernel with restrictions (requires seccompProfile, capabilities drop)
4. **Module-level restrictions** - RestrictedPython, import blocking (additional layer only)

**Kubernetes Agent Sandbox**: The [Kubernetes Agent Sandbox](https://agent-sandbox.sigs.k8s.io/) subproject provides production-ready gVisor/Kata isolation for AI agent workloads.

## Usage

Pass your sandbox configuration and execution environment details for security assessment.

**Example prompt:**
```
Validate this sandbox configuration for escape vulnerabilities.

Platform: n8n workflow automation
Execution node: Python Code node
Python modules available: All standard library
Network access: Unrestricted
File system: Read/write to /data
User context: Running as root in container
Container privileges: Default Docker settings
```

## Validation Framework

When validating sandbox configurations, check these areas:

### 1. Module/Import Restrictions

**High-risk modules to restrict:**
- `os` - File system and process operations
- `subprocess` - Shell command execution
- `socket` - Network connections
- `ctypes` - C library access
- `multiprocessing` - Process spawning
- `importlib` - Dynamic imports
- `builtins` - Access to built-in functions
- `sys` - System configuration access

**Escape techniques to block:**
- `__import__()` builtin
- `importlib.import_module()`
- `__builtins__` manipulation
- `getattr()` on restricted objects

### 2. Network Isolation

**Requirements:**
- Explicit egress allowlist (not blocklist)
- No access to internal services
- Block cloud metadata endpoints (169.254.169.254)
- Block localhost and private ranges from code

**Red Flags:**
- Unrestricted outbound network
- Access to Docker socket
- Access to Kubernetes API
- No network policy enforcement

### 3. File System Restrictions

**Requirements:**
- Read-only mounts where possible
- No access to sensitive paths (/etc, /root, /home)
- No access to container runtime sockets
- Separate storage per execution

**Red Flags:**
- Write access to /tmp (can write scripts)
- Access to /proc or /sys
- Shared volumes between users
- Access to host filesystem

### 4. Process Isolation

**Requirements:**
- Non-root user execution
- Dropped Linux capabilities
- Seccomp profile applied
- Resource limits (CPU, memory, PIDs)

**Red Flags:**
- Running as root
- Privileged container mode
- Host PID/network namespace
- No resource limits

### 5. Input Validation for Executed Code

**Requirements:**
- AST analysis before execution
- Blocklist of dangerous function calls
- Maximum execution time
- Output size limits

### 6. Environment Variable Scrubbing

**Environment variables are the biggest security blind spot.** Even a properly isolated sandbox can exfiltrate secrets if env vars are passed through.

**Requirements:**
- Explicit allowlist of safe variables (PATH, HOME, LANG, TZ)
- Never pass all env vars to sandbox
- No API keys, credentials, or tokens in sandbox env

**Red Flags:**
- `env=os.environ` passed to subprocess/sandbox
- Cloud credentials (AWS_*, AZURE_*, GCP_*) accessible
- Database URLs or API keys in environment
- .env files mounted into sandbox

**Safe pattern:**
```python
SAFE_ENV_VARS = {"PATH", "HOME", "LANG", "TZ"}
safe_env = {k: v for k, v in os.environ.items() if k in SAFE_ENV_VARS}
sandbox.run(code, env=safe_env)
```

## Validation Report Format

```
SANDBOX SECURITY ASSESSMENT
===========================
Platform: [n8n/custom/E2B/gVisor/etc.]
Execution Context: [Python/Node/etc.]
Isolation Tier: [MicroVM / gVisor / Docker+hardening / Module-only]
Verdict: [SECURE / VULNERABLE / NEEDS_HARDENING]

INFRASTRUCTURE ISOLATION:
[PASS/FAIL] - [gVisor/microVM / hardened Docker / raw Docker]

MODULE RESTRICTIONS:
[PASS/FAIL] - [restricted / unrestricted imports]

NETWORK ISOLATION:
[PASS/FAIL] - [isolated / unrestricted access]

FILESYSTEM ACCESS:
[PASS/FAIL] - [restricted / dangerous access]

PROCESS ISOLATION:
[PASS/FAIL] - [non-root / privileged]

ENVIRONMENT SCRUBBING:
[PASS/FAIL] - [allowlisted vars only / all env vars passed]

ESCAPE VECTORS FOUND:
[List specific vulnerabilities]

RECOMMENDATIONS:
[Specific hardening steps]
```

## Verdict Guidelines

- **SECURE**: All isolation layers in place, minimal attack surface
- **VULNERABLE**: Known escape vectors present, immediate risk
- **NEEDS_HARDENING**: Basic isolation but missing defense in depth

## Example Assessments

### Example 1: Vulnerable n8n Configuration
```
Configuration:
- Platform: n8n with Python Code node
- Python: Full standard library access
- Network: Unrestricted egress
- User: Running as root
- Container: Default privileges

Verdict: VULNERABLE

MODULE RESTRICTIONS: FAIL
- os, subprocess, socket all available
- Can spawn processes and shells

NETWORK ISOLATION: FAIL
- Can connect to any external host
- Can reach internal services
- Cloud metadata endpoint accessible

PROCESS ISOLATION: FAIL
- Running as root
- No capability dropping
- No seccomp profile

ESCAPE VECTORS:
1. Import os and execute shell commands
2. Use socket to connect to internal services
3. Access Docker socket at /var/run/docker.sock
4. Read secrets from environment variables

RECOMMENDATIONS:
1. Restrict Python to safe modules only
2. Apply network policy limiting egress
3. Run as non-root user with dropped capabilities
4. Mount filesystems read-only where possible
```

### Example 2: Hardened Configuration
```
Configuration:
- Platform: Custom Python sandbox
- Python: Restricted imports (math, json, datetime only)
- Network: Egress blocked entirely
- Filesystem: Read-only, no /proc or /sys
- User: Non-root, minimal capabilities
- Container: Seccomp profile, resource limits

Verdict: SECURE

MODULE RESTRICTIONS: PASS
- Only safe modules available
- __import__ and importlib blocked

NETWORK ISOLATION: PASS
- No egress network access
- Cannot reach internal services

FILESYSTEM ACCESS: PASS
- Read-only mounts
- No sensitive path access

PROCESS ISOLATION: PASS
- Non-root execution
- Capabilities dropped
- Seccomp profile active
- Resource limits enforced

ADDITIONAL RECOMMENDATIONS:
- Consider gVisor or Firecracker for stronger isolation
- Implement execution time limits
- Log all code execution for audit
```

## Hardening Checklist

Before deploying sandboxed execution:

**Infrastructure Isolation:**
- [ ] Use gVisor, Firecracker, or Kata for untrusted code (NOT raw Docker)
- [ ] Apply seccomp profile (RuntimeDefault minimum)
- [ ] Run as non-root user
- [ ] Drop all Linux capabilities

**Environment Security:**
- [ ] Scrub environment variables (allowlist PATH, HOME, LANG, TZ only)
- [ ] Never pass cloud credentials to sandbox
- [ ] Block access to /proc, /sys, and runtime sockets
- [ ] Mount filesystems read-only where possible

**Network Isolation:**
- [ ] Apply network policy with explicit egress allowlist
- [ ] Block cloud metadata (169.254.169.254) and internal services
- [ ] Restrict DNS to kube-dns only (Kubernetes)

**Execution Controls:**
- [ ] Restrict imports to explicitly allowed modules
- [ ] Block `__import__`, `importlib`, `eval`, and similar
- [ ] Set CPU, memory, and PID limits
- [ ] Implement execution timeout
- [ ] Log all executions with full context

## Platform-Specific Notes

**n8n:**
- Disable Python/JavaScript code nodes if not needed
- Use Task Runners with restricted permissions
- Apply Kubernetes NetworkPolicy for pod isolation

**Custom Python Runners:**
- Use RestrictedPython or similar libraries
- Implement AST validation before execution
- Run in separate processes with timeout

**Jupyter/Notebooks:**
- Disable shell commands (!command)
- Restrict kernel capabilities
- Use JupyterHub with container isolation

## Limitations

This skill validates sandbox configuration. It cannot:
- Detect zero-day sandbox escape techniques
- Test all possible escape vectors
- Validate complex custom sandbox implementations
- Monitor runtime behavior for escape attempts

Combine with runtime monitoring and regular security updates.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
