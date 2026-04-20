---
name: python-cmd-guard
description: Validates command execution patterns in Python applications serving AI agents. Covers subprocess usage, input validation, and framework-specific patterns (Django, FastAPI, Flask). Use when implementing or reviewing code that runs system operations based on user input.
license: MIT
metadata:
  author: ai-security-guard
  version: "2.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI02
---

# Python Command Guard

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

Validates command execution patterns across Python applications and frameworks.

## Purpose

When your Python application executes system operations—file processing, CLI tool invocation, administration tasks—use this skill to validate the implementation. AI agents translating natural language into system operations are especially vulnerable because user intent becomes shell commands.

## Usage

Pass command execution code for validation:

```
Validate this Python command execution for injection vulnerabilities.

Code:
def process_file(filename: str):
    result = subprocess.run(f"cat {filename}", shell=True, capture_output=True)
    return result.stdout

User input source: filename parameter from API request
Operation: cat with user-supplied filename
```

## The Core Defense: Lists, Not Strings

The primary defense against command injection is passing commands as **argument lists** with `shell=False`:

```python
import subprocess

user_input = "file.txt"

# SAFE: Argument list, shell=False
subprocess.run(["cat", user_input], shell=False, capture_output=True)

# DANGEROUS: String with shell=True
# subprocess.run(f"cat {user_input}", shell=True)  # NEVER DO THIS
```

When you pass a list with `shell=False`:
- Each element is a separate argument
- No shell is invoked
- Special characters (`;`, `&&`, `|`, `$()`) are literals, not operators

## Validation Framework

### 1. Dangerous Execution Patterns

**Flag as VULNERABLE:**
- String command with `shell=True`
- `os.system()` with any user input (always uses shell - AVOID ENTIRELY)
- `subprocess.Popen()` with string commands and shell=True
- Any f-string or string concatenation building shell commands

**Flag as SECURE:**
```python
# Argument list with shell=False (explicit)
subprocess.run(["grep", pattern, filename], shell=False)

# Argument list (shell=False is default)
subprocess.run(["cat", validated_path])
```

### 2. Shell Metacharacter Detection

**Block these in user input:**
- Command separators: `;`, `&&`, `||`, `\n`
- Pipes: `|`
- Redirects: `>`, `>>`, `<`
- Command substitution: `` ` ``, `$()`
- Wildcards: `*`, `?`, `[]`
- Variable expansion: `$VAR`, `${VAR}`

### 3. Path Validation Pattern

```python
from pathlib import Path

def validate_path(user_input: str, base_dir: str = "/app/data") -> str:
    """Validate path before use in subprocess."""
    if not user_input or not user_input.strip():
        raise ValueError("Empty path")
    if ".." in user_input:
        raise ValueError("Path traversal detected")
    if user_input.startswith("/") or user_input.startswith("~"):
        raise ValueError("Absolute paths not allowed")

    base = Path(base_dir).resolve(strict=True)
    target = (base / user_input).resolve()

    # Include separator to prevent /app/data-malicious bypass
    if not (str(target).startswith(str(base) + "/") or target == base):
        raise ValueError("Path escapes allowed directory")

    return str(target)
```

### 4. Allowlist Command Pattern

```python
def safe_run(cmd_base: list, path: str):
    """Execute with validated path and flag injection protection."""
    validated = validate_path(path)
    if validated.startswith("-"):
        raise SecurityError("Path cannot start with dash")
    # "--" marks end of options
    return subprocess.run(cmd_base + ["--", validated], shell=False, capture_output=True)

ALLOWED_OPERATIONS = {
    "list_files": lambda p: safe_run(["ls", "-la"], p),
    "read_file": lambda p: safe_run(["cat"], p),
    "disk_usage": lambda p: safe_run(["du", "-sh"], p),
}
```

## Framework-Specific Patterns

### Django Form Validation

```python
from django import forms
from django.core.validators import RegexValidator

class FileAnalysisForm(forms.Form):
    filename = forms.CharField(
        max_length=100,
        validators=[
            RegexValidator(
                regex=r'^[a-zA-Z0-9_\-\.]+$',
                message='Invalid filename characters'
            )
        ]
    )

    def clean_filename(self):
        filename = self.cleaned_data['filename']
        if '..' in filename or filename.startswith('/'):
            raise forms.ValidationError('Path traversal detected')
        return filename
```

### FastAPI with Pydantic

```python
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, field_validator
import re

class FileRequest(BaseModel):
    filename: str

    @field_validator('filename')
    @classmethod
    def validate_filename(cls, v):
        if not re.match(r'^[a-zA-Z0-9_\-\.]+$', v):
            raise ValueError('Invalid characters')
        if '..' in v or v.startswith('/'):
            raise ValueError('Path traversal detected')
        return v

@app.post("/analyze")
async def analyze_file(request: FileRequest):
    # filename already validated by Pydantic
    result = subprocess.run(
        ["cat", "--", f"/app/data/{request.filename}"],
        shell=False,
        capture_output=True
    )
    return {"content": result.stdout.decode()}
```

### Flask with Manual Validation

```python
from flask import Flask, request, abort
import re

app = Flask(__name__)

def validate_input(value: str, pattern: str = r'^[a-zA-Z0-9_\-\.]+$') -> str:
    if not re.match(pattern, value):
        abort(400, "Invalid input characters")
    if '..' in value or value.startswith('/'):
        abort(400, "Path traversal detected")
    return value

@app.route('/analyze', methods=['POST'])
def analyze_file():
    filename = validate_input(request.form.get('filename', ''))
    result = subprocess.run(
        ["cat", "--", f"/app/data/{filename}"],
        shell=False,
        capture_output=True
    )
    return result.stdout.decode()
```

## Validation Report Format

```
COMMAND INJECTION ASSESSMENT
============================
Framework: [Django / FastAPI / Flask / None]
Execution Method: [subprocess.run / Popen / etc.]
User Input Source: [request param / API body / CLI arg / etc.]
Shell Mode: [enabled / disabled / implicit]
Verdict: [SECURE / VULNERABLE / NEEDS_IMPROVEMENT]

EXECUTION METHOD:
[SAFE/UNSAFE] - [description]

INPUT VALIDATION:
[PASS/FAIL] - [validation present/missing, type]

SHELL METACHARACTERS:
[BLOCKED/ALLOWED] - [specific characters at risk]

PATH HANDLING:
[SAFE/UNSAFE] - [traversal protection / flag injection / symlink handling]

COMMAND CONSTRUCTION:
[SAFE/UNSAFE] - [argument list / string interpolation]

VULNERABILITIES FOUND:
- [Specific injection vectors]

RECOMMENDATIONS:
- [Specific fixes with code patterns]
```

## Verdict Guidelines

**SECURE:**
- `subprocess.run()` with argument list and `shell=False`
- Input validated against strict allowlist
- Path traversal protection with proper base directory checks
- Flag injection protection (`--` separator, dash check)
- Fixed or allowlisted command targets

**VULNERABLE:**
- `shell=True` with any user-influenced input
- Shell-invoking functions with user input
- String formatting/concatenation for command building
- No input validation before command construction

**NEEDS_IMPROVEMENT:**
- `shell=False` but missing input validation
- Validation present but incomplete (e.g., missing path traversal check)
- Allowlist but missing flag injection protection

## Native Python Alternatives

Often the safest approach is avoiding subprocess entirely:

```python
from pathlib import Path
import shutil
import os

# Instead of subprocess cat:
content = Path(file).read_text()

# Instead of subprocess cp:
shutil.copy(src, dst)

# Instead of subprocess rm -rf:
shutil.rmtree(directory)

# Instead of subprocess ls:
files = os.listdir(directory)
```

## Defense in Depth

Beyond input validation:

1. **Least privilege**: Run with minimal permissions
2. **Containerization**: Isolate in containers with restricted access
3. **Mandatory access controls**: SELinux/AppArmor policies
4. **Audit logging**: Log all command executions
5. **Rate limiting**: Prevent automated exploitation
6. **Timeout**: Always set subprocess timeout

## Limitations

This skill identifies common command injection patterns. It cannot:
- Analyze complex script logic or indirect flows
- Detect injection through configuration files
- Validate custom wrapper behavior
- Test actual runtime behavior

Combine with automated SAST tools (Semgrep, Bandit) and penetration testing.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
