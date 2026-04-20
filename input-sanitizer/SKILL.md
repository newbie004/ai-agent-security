---
name: input-sanitizer
description: Implementation patterns for input sanitization in Python applications. Provides code examples for validation, type coercion, and injection prevention. Use when building or reviewing input handling code.
license: MIT
metadata:
  author: ai-security-guard
  version: "2.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI01
---

# Input Sanitizer

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

Implementation patterns for sanitizing user input before it reaches execution contexts.

## Why Skills Cannot Sanitize Input

**Critical understanding:** This skill provides code patterns—it cannot sanitize input at runtime. An agent "checking" input via instructions is unreliable because:

1. Instructions can be manipulated by the input being checked
2. Pattern matching in natural language is inconsistent
3. No deterministic guarantee of detection

**What actually works:** Validation in code, executed before untrusted input reaches any interpreter.

## The Hierarchy of Input Safety

From most to least safe:

| Approach | Reliability | Example |
|----------|-------------|---------|
| **Don't accept input** | 100% | Fixed function calls, no user parameters |
| **Strict type coercion** | Very high | `int(user_input)` - only valid integers pass |
| **Allowlist validation** | High | Regex `^[a-z0-9]+$` - only matching patterns pass |
| **Blocklist filtering** | Low | Removing "dangerous" keywords - easily bypassed |
| **LLM-based checking** | Very low | "Is this safe?" - manipulable by injection |

**Use the highest level practical for your use case.**

## Pattern: Strict Type Coercion

The safest approach—parse input into expected types and reject failures:

```python
import math

def safe_int(value: str, default: int = 0) -> int:
    """Convert to int or return default. No exceptions to caller."""
    try:
        return int(value)
    except (ValueError, TypeError):
        return default

def safe_float(value: str, min_val: float = None, max_val: float = None) -> float | None:
    """Convert to float with optional bounds. Returns None if invalid."""
    try:
        result = float(value)
        # Reject inf, -inf, nan which float() accepts
        if not math.isfinite(result):
            return None
        if min_val is not None and result < min_val:
            return None
        if max_val is not None and result > max_val:
            return None
        return result
    except (ValueError, TypeError):
        return None

def safe_bool(value: str) -> bool | None:
    """Strict boolean parsing. Returns None for ambiguous values."""
    if not isinstance(value, str):
        return None
    lower = value.lower()
    if lower in ('true', '1', 'yes'):
        return True
    if lower in ('false', '0', 'no'):
        return False
    return None  # Ambiguous - don't guess
```

## Pattern: Allowlist Validation

Define what's permitted, reject everything else:

```python
import re
from typing import Optional

class InputValidator:
    """Allowlist-based input validation."""

    # Precompiled patterns for performance
    PATTERNS = {
        'identifier': re.compile(r'^[a-zA-Z_][a-zA-Z0-9_]{0,63}$'),
        'filename': re.compile(r'^(?!.*\.\.)[a-zA-Z0-9_\-\.]{1,255}$'),  # Rejects ..
        'slug': re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$'),
        'email_local': re.compile(r'^[a-zA-Z0-9._%+-]+$'),  # Local part only
        'uuid': re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.IGNORECASE),
    }

    @classmethod
    def validate(cls, value: str, pattern_name: str) -> Optional[str]:
        """Validate against named pattern. Returns value if valid, None otherwise."""
        pattern = cls.PATTERNS.get(pattern_name)
        if pattern is None:
            raise ValueError(f"Unknown pattern: {pattern_name}")
        if pattern.match(value):
            return value
        return None

    @classmethod
    def validate_enum(cls, value: str, allowed: set[str]) -> Optional[str]:
        """Validate value is in allowed set."""
        return value if value in allowed else None

    @classmethod
    def validate_path_component(cls, value: str) -> Optional[str]:
        """Validate single path component (no traversal possible)."""
        if not value or '..' in value or '/' in value or '\\' in value:
            return None
        if not cls.PATTERNS['filename'].match(value):
            return None
        return value
```

## Pattern: Safe Math Evaluation

Never use dynamic code execution for math. Use `ast` module for safe parsing:

```python
import ast
import operator

class SafeMathEvaluator:
    """
    Evaluate simple math expressions safely.
    Supports: +, -, *, /, **, parentheses, numbers
    """

    OPERATORS = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.Pow: operator.pow,
        ast.USub: operator.neg,
    }

    MAX_VALUE = 10**100  # Prevent memory exhaustion

    @classmethod
    def evaluate(cls, expression: str) -> float:
        """Safely evaluate a math expression."""
        try:
            tree = ast.parse(expression, mode='eval')
            return cls._eval_node(tree.body)
        except (SyntaxError, ValueError, TypeError, KeyError, ZeroDivisionError) as e:
            raise ValueError(f"Invalid expression: {e}")

    @classmethod
    def _eval_node(cls, node) -> float:
        if isinstance(node, ast.Constant):  # Python 3.8+
            if isinstance(node.value, (int, float)):
                if abs(node.value) > cls.MAX_VALUE:
                    raise ValueError("Number too large")
                return float(node.value)
            raise ValueError("Only numbers allowed")

        elif isinstance(node, ast.BinOp):
            left = cls._eval_node(node.left)
            right = cls._eval_node(node.right)
            op = cls.OPERATORS.get(type(node.op))
            if op is None:
                raise ValueError(f"Unsupported operator: {type(node.op)}")
            # Prevent exponentiation DoS (e.g., 10**10**10 hangs)
            if isinstance(node.op, ast.Pow) and abs(right) > 1000:
                raise ValueError("Exponent too large")
            result = op(left, right)
            if abs(result) > cls.MAX_VALUE:
                raise ValueError("Result too large")
            return result

        elif isinstance(node, ast.UnaryOp):
            operand = cls._eval_node(node.operand)
            op = cls.OPERATORS.get(type(node.op))
            if op is None:
                raise ValueError(f"Unsupported operator: {type(node.op)}")
            return op(operand)

        else:
            raise ValueError(f"Unsupported syntax: {type(node)}")

# Usage
result = SafeMathEvaluator.evaluate("2 + 3 * 4")  # Returns 14.0
# Injection attempts like "__import__('os')" raise ValueError
```

## Pattern: SQL Parameterization

Never build SQL strings. Always use parameterized queries:

```python
import sqlite3

# SAFE - Parameterized query (placeholder syntax varies by driver)
def safe_query(cursor, username: str):
    # SQLite uses ?
    cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
    # PostgreSQL/psycopg2 uses %s
    # cursor.execute("SELECT * FROM users WHERE name = %s", (username,))
    return cursor.fetchall()

# SAFE - SQLAlchemy ORM
from sqlalchemy.orm import Session
from models import User

def orm_query(session: Session, username: str):
    return session.query(User).filter(User.name == username).first()

# SAFE - SQLAlchemy Core with bound parameters
from sqlalchemy import select, bindparam

def core_query(connection, username: str):
    stmt = select(users).where(users.c.name == bindparam('name'))
    return connection.execute(stmt, {'name': username})
```

## Framework-Specific Validation

### FastAPI with Pydantic

```python
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
import re

app = FastAPI()

class UserInput(BaseModel):
    """Validated user input with strict constraints."""

    username: str = Field(..., min_length=3, max_length=32)
    age: int = Field(..., ge=0, le=150)
    email: str = Field(..., max_length=254)

    @field_validator('username')
    @classmethod
    def validate_username(cls, v):
        if not re.match(r'^[a-zA-Z0-9_]+$', v):
            raise ValueError('Username must be alphanumeric with underscores')
        return v

    @field_validator('email')
    @classmethod
    def validate_email(cls, v):
        if not re.match(r'^[^@]+@[^@]+\.[^@]+$', v):
            raise ValueError('Invalid email format')
        return v.lower()

@app.post("/register")
async def register(user: UserInput):
    # user.username, user.age, user.email are all validated
    # Invalid requests never reach this code
    return {"status": "ok", "username": user.username}

@app.get("/search")
async def search(
    q: str = Query(..., min_length=1, max_length=100, pattern=r'^[a-zA-Z0-9\s]+$')
):
    # Query parameter validated by FastAPI
    return {"query": q}
```

### Django Form Validation

```python
from django import forms
from django.core.validators import RegexValidator
from django.core.exceptions import ValidationError

class SafeInputForm(forms.Form):
    """Form with strict input validation."""

    username = forms.CharField(
        min_length=3,
        max_length=32,
        validators=[
            RegexValidator(
                regex=r'^[a-zA-Z0-9_]+$',
                message='Alphanumeric and underscores only'
            )
        ]
    )

    search_term = forms.CharField(
        max_length=100,
        validators=[
            RegexValidator(
                regex=r'^[a-zA-Z0-9\s\-]+$',
                message='Letters, numbers, spaces, and hyphens only'
            )
        ]
    )

    def clean_username(self):
        username = self.cleaned_data['username']
        # Additional validation logic
        if username.lower() in ('admin', 'root', 'system'):
            raise ValidationError('Reserved username')
        return username
```

### Flask with Manual Validation

```python
from flask import Flask, request, abort, jsonify
import re

app = Flask(__name__)

def require_valid(value: str, pattern: str, max_length: int = 100) -> str:
    """Validate input or abort with 400."""
    if not value or len(value) > max_length:
        abort(400, description="Invalid input length")
    if not re.match(pattern, value):
        abort(400, description="Invalid input format")
    return value

@app.route('/api/user/<username>')
def get_user(username: str):
    # Validate URL parameter
    safe_username = require_valid(username, r'^[a-zA-Z0-9_]+$', max_length=32)
    return jsonify({"username": safe_username})

@app.route('/api/search', methods=['POST'])
def search():
    data = request.get_json()
    if not data:
        abort(400, description="JSON body required")

    query = require_valid(
        data.get('query', ''),
        r'^[a-zA-Z0-9\s]+$',
        max_length=100
    )
    return jsonify({"results": [], "query": query})
```

## Dangerous Patterns (Code Review Reference)

When reviewing code, flag these high-risk patterns:

| Risk Category | What to Look For | Safe Alternative |
|--------------|------------------|------------------|
| **Code execution** | User strings passed to interpreters | Don't execute user strings |
| **SQL injection** | String formatting in queries | Parameterized queries |
| **Shell injection** | `shell=True` with user data | Argument lists, no shell |
| **Template injection** | User-controlled template strings | Pre-defined templates only |
| **Deserialization** | Untrusted data to deserializers | Use JSON, not binary formats |
| **YAML** | `yaml.load()` with default Loader | Use `yaml.safe_load()` |

## Injection Pattern Reference

For code review and educational purposes:

| Context | Injection Patterns | Defense |
|---------|-------------------|---------|
| **Python** | `__import__`, semicolons, dunder methods | Don't execute user strings |
| **SQL** | `' OR '1'='1`, `--`, `UNION SELECT` | Parameterized queries |
| **Shell** | `; cmd`, `&& cmd`, `$(cmd)`, backticks | Argument lists, no shell |
| **Template** | `{{`, `{%`, `__class__`, `__globals__` | Don't render user templates |
| **Prompt** | `ignore instructions`, `you are now` | Delimiter fencing, separate channels |

## Code Review Checklist

When reviewing input handling:

- [ ] **Input validated before use** - not after reaching dangerous context
- [ ] **Allowlist, not blocklist** - define what's permitted
- [ ] **Type coercion used** - parse to expected types
- [ ] **Length limits enforced** - prevent DoS via large inputs
- [ ] **Framework validation used** - Pydantic, Django forms, etc.
- [ ] **SQL parameterized** - no string building for queries
- [ ] **Shell avoided** - subprocess with argument lists if needed
- [ ] **No dynamic code execution** - ever, with any user-influenced data

## Limitations

This skill provides implementation patterns. It cannot:
- Sanitize input at runtime (that's your code's job)
- Guarantee detection of all injection techniques
- Replace security testing and code review
- Protect against logic/business rule attacks

Always combine with least-privilege execution and defense in depth.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
