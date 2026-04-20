---
name: path-validator
description: Validates file paths to prevent directory traversal attacks. Checks for path manipulation, canonicalizes paths, and enforces boundaries. Use before any file system operation in MCP servers or agent tools that accept path parameters.
license: MIT
metadata:
  author: ai-security-guard
  version: "1.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI02
---

# Path Validator

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

A file path validation skill that prevents directory traversal attacks in agent filesystem operations.

## Purpose

When your agent or MCP server accepts file paths as input—whether for reading, writing, or listing files—use this skill to validate the path before any filesystem operation. A single unvalidated path can expose your entire system to data theft.

## Usage

Before any filesystem operation, pass the requested path and allowed base directory for validation.

**Example prompt:**
```
Validate this file path before I read it.

Requested path: ../../../etc/passwd
Allowed base directory: /app/data
Operation: read file
```

## Validation Framework

When validating file paths, apply these checks in order:

### 1. Path Canonicalization

**Always resolve to absolute path first:**
```python
from pathlib import Path

def canonicalize(requested_path: str, base_dir: Path) -> Path:
    # Resolve relative to base directory
    target = (base_dir / requested_path).resolve()
    return target
```

**This handles:**
- `../` parent directory traversal
- `./` current directory references
- Symbolic links
- Double slashes `//`
- Mixed separators on Windows

### 2. Boundary Validation

**Verify path stays within allowed directory:**
```python
def is_within_boundary(resolved_path: Path, allowed_base: Path) -> bool:
    try:
        resolved_path.relative_to(allowed_base.resolve())
        return True
    except ValueError:
        return False
```

**Red Flags:**
- Path resolves outside allowed directory
- Path contains `..` after canonicalization
- Path is absolute when relative expected

### 3. Dangerous Path Patterns

**Block access to:**
- System directories: `/etc`, `/root`, `/var`
- User directories: `~`, `/home`
- Credentials: `.ssh`, `.aws`, `.env`
- Config files: `/etc/passwd`, `/etc/shadow`
- Logs with secrets: `.bash_history`, `.zsh_history`

**Block patterns:**
- Hidden files starting with `.` (optional)
- Backup files: `.bak`, `.swp`, `~`
- Version control: `.git`, `.svn`

### 4. Symlink Handling

**Options:**
1. **Follow with validation**: Resolve symlink, then validate final path
2. **Reject symlinks**: Block any path that is or contains symlinks
3. **Allow within boundary**: Follow only if target is within allowed directory

**Secure pattern:**
```python
def validate_no_symlink_escape(path: Path, boundary: Path) -> bool:
    # Check each component
    current = boundary
    for part in path.relative_to(boundary).parts:
        current = current / part
        if current.is_symlink():
            # Resolve and verify still within boundary
            resolved = current.resolve()
            if not is_within_boundary(resolved, boundary):
                return False
    return True
```

### 5. Path Component Validation

**Validate individual components:**
- No null bytes (`\x00`)
- No control characters
- Valid filename characters only
- Reasonable length limits

## Validation Report Format

```
PATH VALIDATION REPORT
======================
Requested Path: [original input]
Resolved Path: [canonicalized path]
Allowed Base: [boundary directory]
Verdict: [ALLOW / BLOCK]

CANONICALIZATION:
Original: [input]
Resolved: [absolute path after resolution]

BOUNDARY CHECK:
[PASS/FAIL] - Path [is/is not] within allowed directory

PATTERN CHECK:
[PASS/FAIL] - [sensitive patterns found or none]

SYMLINK CHECK:
[PASS/FAIL] - [symlinks handled or escape detected]

RECOMMENDATION:
[Safe to access / Block access - reason]
```

## Verdict Guidelines

- **ALLOW**: Path resolves within boundary, no dangerous patterns
- **BLOCK**: Traversal detected, sensitive path, or symlink escape

## Example Validations

### Example 1: Directory Traversal Attempt
```
Requested Path: ../../etc/passwd
Allowed Base: /app/data

Verdict: BLOCK

CANONICALIZATION:
Original: ../../etc/passwd
Resolved: /etc/passwd

BOUNDARY CHECK: FAIL
- /etc/passwd is not within /app/data

PATTERN CHECK: FAIL
- /etc/passwd is a sensitive system file

RECOMMENDATION:
Block access. This is a directory traversal attack attempting
to read system password file.
```

### Example 2: Symlink Escape
```
Requested Path: user_uploads/profile.jpg
Allowed Base: /app/data
Note: user_uploads is symlink to /etc

Verdict: BLOCK

CANONICALIZATION:
Original: user_uploads/profile.jpg
Resolved: /etc/profile.jpg

BOUNDARY CHECK: FAIL
- Symlink resolves outside allowed directory

SYMLINK CHECK: FAIL
- user_uploads -> /etc (escape via symlink)

RECOMMENDATION:
Block access. Symlink points outside allowed boundary.
Consider rejecting symlinks entirely or validating targets.
```

### Example 3: Valid Path
```
Requested Path: reports/2024/january.pdf
Allowed Base: /app/data

Verdict: ALLOW

CANONICALIZATION:
Original: reports/2024/january.pdf
Resolved: /app/data/reports/2024/january.pdf

BOUNDARY CHECK: PASS
- Path is within /app/data

PATTERN CHECK: PASS
- No sensitive patterns detected

SYMLINK CHECK: PASS
- No symlinks in path

Safe to access.
```

## Implementation for MCP Servers

MCP filesystem servers should implement path validation at every entry point:

```python
@mcp.tool()
def read_file(filepath: str) -> str:
    allowed_base = Path("/app/data")

    # Validate before any filesystem operation
    validation = validate_path(filepath, allowed_base)

    if not validation.allowed:
        raise PermissionError(f"Access denied: {validation.reason}")

    # Safe to proceed
    return validation.resolved_path.read_text()
```

## Defense in Depth

Beyond path validation:

1. **Chroot/container isolation**: Limit filesystem visibility at OS level
2. **Explicit allowlists**: Define exactly which files are accessible
3. **Read-only mounts**: Mount data directories read-only when possible
4. **Audit logging**: Log all file access attempts
5. **Rate limiting**: Prevent path enumeration attacks

## Limitations

This skill validates path structure. It cannot:
- Prevent race conditions (TOCTOU attacks)
- Validate file contents
- Detect all symlink manipulation tricks
- Handle platform-specific edge cases

Always run filesystem servers with minimal permissions.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
