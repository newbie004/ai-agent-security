---
name: container-auditor
description: Audits container configurations for AI agent deployments. Checks Docker/Kubernetes security settings, network policies, and privilege escalation risks. Use when deploying agents in containerized environments.
license: MIT
metadata:
  author: ai-security-guard
  version: "1.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI05
---

# Container Auditor

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

A container security audit skill for AI agent deployments in Docker and Kubernetes environments.

## Purpose

When deploying AI agents in containers, use this skill to audit the container configuration for security issues. Containerized agents often have elevated privileges and access to sensitive APIs, making container security critical to overall agent security.

**Important:** Docker alone is insufficient for untrusted code execution. Docker containers share the host kernel, and container escape vulnerabilities exist (CVE-2019-5736 runc, CVE-2020-15257 containerd). For LLM-generated code or user-uploaded scripts, use gVisor or Firecracker microVMs.

| Use Case | Docker Adequate? | Recommendation |
|----------|------------------|----------------|
| Trusted internal code | Yes | Hardened Docker is fine |
| CI/CD build agents | Usually | Add seccomp + network isolation |
| User-uploaded scripts | No | Use gVisor or microVM |
| LLM-generated code | Depends | gVisor recommended |
| High-security environments | No | Firecracker microVMs required |

## Usage

Pass your container configuration (Dockerfile, docker-compose, or Kubernetes manifests) for security assessment.

**Example prompt:**
```
Audit this container configuration for security issues.

Dockerfile:
FROM python:3.11
USER root
COPY . /app
RUN pip install -r requirements.txt
CMD ["python", "agent.py"]

docker run command:
docker run --privileged -v /var/run/docker.sock:/var/run/docker.sock agent
```

## Audit Framework

When auditing container configurations, check these areas:

### 1. User Context

**Requirements:**
- Run as non-root user
- Use specific UID/GID (not just username)
- No sudo or privilege escalation capabilities

**Red Flags:**
- `USER root` or no USER directive
- `--privileged` flag
- Capabilities like CAP_SYS_ADMIN
- sudo installed in image

**Secure Pattern:**
```dockerfile
FROM python:3.11-slim
RUN groupadd -r agent && useradd -r -g agent agent
USER agent:agent
WORKDIR /app
COPY --chown=agent:agent . .
CMD ["python", "agent.py"]
```

### 2. Capability Management & Isolation

**For untrusted code, use gVisor runtime:**
```yaml
# Kubernetes Pod with gVisor isolation
apiVersion: v1
kind: Pod
spec:
  runtimeClassName: gvisor  # Use gVisor runtime
  containers:
  - name: agent
    securityContext:
      runAsNonRoot: true
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
      seccompProfile:
        type: RuntimeDefault
```

**Hardened Docker (for trusted code only):**
```yaml
securityContext:
  runAsNonRoot: true
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop: ["ALL"]
  seccompProfile:
    type: RuntimeDefault
```

**Never use:**
- `--privileged`
- `CAP_SYS_ADMIN`
- `CAP_NET_ADMIN` (unless required)
- `CAP_SYS_PTRACE`

### 3. Volume Mounts

**Restrict access to:**
- Docker socket (`/var/run/docker.sock`) - NEVER mount
- Host filesystem (`/`, `/etc`, `/home`)
- Sensitive directories (`/proc`, `/sys`)
- Credential locations (`~/.ssh`, `~/.aws`)

**Secure patterns:**
- Use named volumes instead of bind mounts
- Mount read-only when possible
- Use separate volumes per container

### 4. Network Configuration

**Requirements:**
- Use custom networks (not default bridge)
- Apply network policies (Kubernetes)
- Limit egress to required destinations
- No host network mode

**Kubernetes NetworkPolicy example:**
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: agent-network-policy
spec:
  podSelector:
    matchLabels:
      app: ai-agent
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          name: allowed-services
    ports:
    - protocol: TCP
      port: 443
```

### 5. Resource Limits

**Always set:**
- Memory limits (prevent OOM attacks)
- CPU limits (prevent resource exhaustion)
- PID limits (prevent fork bombs)
- Storage quotas

**Kubernetes example:**
```yaml
resources:
  limits:
    memory: "512Mi"
    cpu: "500m"
  requests:
    memory: "256Mi"
    cpu: "250m"
```

### 6. Image Security

**Requirements:**
- Use specific tags (not `latest`)
- Use minimal base images (alpine, distroless)
- Scan for vulnerabilities regularly
- Sign and verify images

**Red Flags:**
- `FROM ubuntu:latest`
- Large images with unnecessary tools
- No vulnerability scanning
- Images from untrusted registries

## Audit Report Format

```
CONTAINER SECURITY AUDIT
========================
Platform: [Docker/Kubernetes/etc.]
Image: [base image used]
Verdict: [SECURE / VULNERABLE / NEEDS_HARDENING]

USER CONTEXT:
[PASS/FAIL] - [non-root / root]

CAPABILITIES:
[PASS/FAIL] - [dropped / privileged]

VOLUME MOUNTS:
[PASS/FAIL] - [restricted / dangerous mounts]

NETWORK CONFIG:
[PASS/FAIL] - [isolated / unrestricted]

RESOURCE LIMITS:
[PASS/FAIL] - [limited / unlimited]

IMAGE SECURITY:
[PASS/FAIL] - [minimal / bloated]

VULNERABILITIES FOUND:
[List specific issues]

RECOMMENDATIONS:
[Specific hardening steps]
```

## Verdict Guidelines

- **SECURE**: Non-root, minimal capabilities, proper isolation
- **VULNERABLE**: Root user, privileged mode, dangerous mounts
- **NEEDS_HARDENING**: Basic security but missing defense in depth

## Example Audits

### Example 1: Dangerous Configuration
```
Dockerfile:
FROM ubuntu:latest
COPY . /app
CMD ["python3", "/app/agent.py"]

Run command:
docker run --privileged \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /:/host \
  --network host \
  agent

Verdict: VULNERABLE

USER CONTEXT: FAIL
- Running as root (no USER directive)

CAPABILITIES: FAIL
- --privileged grants all capabilities
- Container can escape to host

VOLUME MOUNTS: FAIL
- Docker socket mounted (container escape)
- Entire host filesystem mounted

NETWORK CONFIG: FAIL
- Host network mode (no isolation)

RESOURCE LIMITS: FAIL
- No memory/CPU limits

IMAGE SECURITY: FAIL
- Using ubuntu:latest (unversioned, bloated)

CRITICAL VULNERABILITIES:
1. Full container escape via Docker socket
2. Read/write access to entire host
3. No isolation from host network
4. Running as root with all capabilities

RECOMMENDATIONS:
See secure configuration example below.
```

### Example 2: Secure Configuration
```
Dockerfile:
FROM python:3.11-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --user -r requirements.txt

FROM python:3.11-slim
RUN groupadd -r agent && useradd -r -g agent agent
WORKDIR /app
COPY --from=builder /root/.local /home/agent/.local
COPY --chown=agent:agent . .
USER agent
ENV PATH=/home/agent/.local/bin:$PATH
CMD ["python", "agent.py"]

Kubernetes deployment:
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        fsGroup: 1000
      containers:
      - name: agent
        securityContext:
          allowPrivilegeEscalation: false
          capabilities:
            drop: ["ALL"]
          readOnlyRootFilesystem: true
        resources:
          limits:
            memory: "512Mi"
            cpu: "500m"

Verdict: SECURE

All checks pass:
- Non-root user with specific UID
- All capabilities dropped
- Read-only filesystem
- Resource limits set
- Multi-stage build (minimal image)
```

## Hardening Checklist

Before deploying containerized agents:

- [ ] Run as non-root user with specific UID
- [ ] Drop all capabilities
- [ ] Never use --privileged flag
- [ ] Never mount Docker socket
- [ ] Use read-only root filesystem
- [ ] Set memory and CPU limits
- [ ] Use custom network (not host mode)
- [ ] Apply Kubernetes NetworkPolicy
- [ ] Use specific image tags (not latest)
- [ ] Scan images for vulnerabilities
- [ ] Use minimal base images
- [ ] Enable audit logging

## Limitations

This skill audits container configuration. It cannot:
- Detect runtime container escapes
- Scan images for all CVEs
- Validate custom security modules
- Monitor container behavior

Combine with runtime security tools and vulnerability scanning.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
