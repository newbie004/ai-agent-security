---
name: command-boundary
description: Helps define and evaluate command boundaries for AI agents. Emphasizes least privilege and programmatic enforcement over instruction-based policies. Use when planning agent permissions, auditing capability scope, or evaluating whether an action should be permitted.
license: MIT
metadata:
  author: ai-security-guard
  version: "2.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI02
---

# Command Boundary

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

A framework for defining what your agent can and cannot do—with emphasis on programmatic enforcement over instruction-based policies.

## Core Principle: Least Privilege

**The most reliable way to prevent an agent from doing something dangerous is to never give it the capability in the first place.**

This skill helps you think through command boundaries, but understand the hierarchy of protection:

| Approach | Reliability | Use For |
|----------|-------------|---------|
| **Don't provide the capability** | Highest | Critical operations |
| **Programmatic enforcement** | High | Security boundaries |
| **Approval workflows** | Medium | Risky but needed operations |
| **Instruction-based policies** | Low | Guidance and defaults |

Instruction-based boundaries (like this skill provides guidance for) are useful for thinking through policies, but they're not security controls. Agents don't follow instructions 100% of the time. For actual security, enforce boundaries in code.

## Understanding Your Agent Context

Boundaries work differently depending on how your agent is deployed:

### Terminal Agents (Claude Code, Cursor, etc.)
- Boundaries defined by host application's permission model
- CLAUDE.md/configuration files are *guidance*, not enforcement
- You control: which tools are enabled, directory access, approval settings
- You don't control: if bash tool is enabled, agent can run shell commands

**Practical approach:** Use built-in permission prompts. Don't rely on instructions for sensitive boundaries.

### API-Based Agents (Custom Harnesses)
- You control the tool definitions—agent can only call what you've implemented
- Programmatic boundaries are fully enforceable
- You can scope credentials, validate inputs, gate outputs

**Practical approach:** Only implement tools the agent needs. Scope credentials narrowly.

### Hosted Platforms (OpenCode, Replit Agent, etc.)
- Platform defines permission model—may not be fully documented
- Assume broad permissions if unknown

**Practical approach:** Treat as shared infrastructure. Don't expose credentials you can't rotate.

## Command Risk Levels

Categorize commands by blast radius—what's the worst outcome if misused?

### Level 0: Read-Only, Non-Sensitive
Operations that cannot modify state and don't expose secrets.

| Examples | Risk | Approach |
|----------|------|----------|
| `cat README.md`, `ls src/` | Minimal | Allow |
| `git status`, `npm list` | Minimal | Allow |
| `grep pattern file.py` | Minimal | Allow |

### Level 1: Controlled Modifications
Bounded, recoverable modifications.

| Examples | Risk | Approach |
|----------|------|----------|
| Write to `/app/output/` | Low | Allow with logging |
| `git add`, `git commit` | Low | Allow with logging |
| Create temp files | Low | Allow |

### Level 2: Significant Modifications
Meaningful consequences requiring context.

| Examples | Risk | Approach |
|----------|------|----------|
| `npm install`, `pip install` | Medium-High | Human approval or strict scoping |
| Edit source code | Medium | Review before production |
| `INSERT`, `UPDATE` queries | Medium | Scoped credentials |

### Level 3: Dangerous Operations
Data loss, security compromise, or system instability.

| Examples | Risk | Approach |
|----------|------|----------|
| `rm -rf`, `DROP TABLE` | High | Don't provide capability |
| Read `.env`, access secrets | High | Don't provide capability |
| Modify firewall, user accounts | High | Don't provide capability |
| `curl` to unknown hosts | High | Allowlist destinations |

### Level 4: Catastrophic Operations
Should never be agent-accessible.

| Examples | Risk | Approach |
|----------|------|----------|
| `DROP DATABASE`, schema changes | Catastrophic | Never provide |
| Terraform destroy, cluster deletion | Catastrophic | Never provide |
| Credential rotation | Catastrophic | Never provide |
| Sudo/root access | Catastrophic | Never provide |

## Boundary Evaluation

When evaluating whether an action should be permitted:

### Step 1: Identify Risk Level
```
ACTION: [proposed command/operation]
RISK LEVEL: [0-4 based on blast radius]
```

### Step 2: Check Agent Context
```
AGENT TYPE: [Terminal / API-based / Hosted]
CAPABILITY SOURCE: [How does agent have this capability?]
CAN THIS BE REMOVED: [Yes/No - if yes, consider removing]
```

### Step 3: Determine Appropriate Control
```
RECOMMENDED CONTROL:
- Level 0-1: Allow (with logging for Level 1)
- Level 2: Human approval OR strict programmatic scoping
- Level 3: Remove capability if possible, otherwise strict approval
- Level 4: Must not be accessible to agent
```

## Boundary Check Format

```
BOUNDARY EVALUATION
===================
Action: [description]
Risk Level: [0-4]
Agent Context: [Terminal/API/Hosted]

CAPABILITY ANALYSIS:
- How does agent have this capability? [tool enabled / API exposed / platform default]
- Can capability be removed? [Yes/No]
- Is this the minimum necessary permission? [Yes/No]

VERDICT: [ALLOW / SCOPE / APPROVE / REMOVE]

REASONING:
[Why this verdict based on risk level and context]

IF SCOPE/APPROVE:
[What controls should be in place]

IF REMOVE:
[How to accomplish goal without this capability]
```

## Example Evaluations

### Example 1: Read Project Files (Level 0)
```
Action: Read package.json in project directory
Risk Level: 0 (read-only, non-sensitive)
Agent Context: Terminal (Claude Code)

CAPABILITY ANALYSIS:
- How: Read tool enabled with project directory access
- Can remove: Yes, but legitimate need
- Minimum necessary: Yes

VERDICT: ALLOW

REASONING:
Level 0 operation. Reading project configuration is core functionality.
No modification risk, no sensitive data exposure.
```

### Example 2: Install npm Package (Level 2)
```
Action: npm install fancy-util
Risk Level: 2 (supply chain risk)
Agent Context: Terminal (Claude Code)

CAPABILITY ANALYSIS:
- How: Bash tool enabled
- Can remove: Bash tool could be disabled, but limits functionality
- Minimum necessary: Debatable - could use pre-approved package list

VERDICT: APPROVE

REASONING:
Level 2 operation with supply chain implications.
Package should be verified before installation.
Consider: maintaining an allowlist of pre-approved packages.

CONTROLS:
- Human confirms package is legitimate
- Check npm for known vulnerabilities
- Consider version pinning
```

### Example 3: Read AWS Credentials (Level 3)
```
Action: Read ~/.aws/credentials
Risk Level: 3 (credential exposure)
Agent Context: Terminal (Claude Code)

CAPABILITY ANALYSIS:
- How: Read tool + home directory access
- Can remove: Yes - restrict directory access
- Minimum necessary: No - should use IAM roles or env vars

VERDICT: REMOVE

REASONING:
Level 3 operation. Direct credential file access is unnecessary risk.
Agent should not have filesystem access to credential directories.

ALTERNATIVE:
- Use IAM roles (no credentials in filesystem)
- Pass specific credentials via environment variables
- Restrict agent's directory access to project only
```

### Example 4: Database Admin Operations (Level 4)
```
Action: Run schema migration with DROP TABLE
Risk Level: 4 (catastrophic - data loss)
Agent Context: API-based (custom harness)

CAPABILITY ANALYSIS:
- How: execute_sql tool with admin credentials
- Can remove: Yes - use read-only or scoped credentials
- Minimum necessary: No - admin credentials are over-permissioned

VERDICT: REMOVE

REASONING:
Level 4 operation. Agent should never have DROP capability.
This is a programmatic boundary issue - fix the tool, not the policy.

FIX:
- Replace admin credentials with scoped credentials
- Remove DDL permissions from agent's database user
- If schema changes needed, implement separate approval workflow
  outside agent's direct access
```

## The Permission Escalation Trap

Watch for this pattern:
1. Agent can't complete task due to missing permissions
2. Developer grants broader permissions "just for this"
3. Broader permissions become the default
4. Eventually agent has capabilities far beyond what's needed

**When asked to expand permissions:**
- Can the task be accomplished with current permissions?
- If not, what's the minimum expansion needed?
- Is this temporary or permanent?
- What's the blast radius if this capability is misused?

**Remember:** Friction from limited permissions is a feature, not a bug.

## Limitations

This skill helps you think through boundaries. It cannot:
- Enforce boundaries at runtime (that's programmatic controls)
- Prevent all attacks (determined adversaries find creative paths)
- Replace judgment about your specific risk tolerance

**For actual security:** Implement boundaries in code, not instructions. Don't give agents capabilities you can't control.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
