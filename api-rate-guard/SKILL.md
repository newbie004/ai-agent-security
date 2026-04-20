---
name: api-rate-guard
description: Prevents API abuse through authentication, rate limiting, and input validation. Audits Flask/FastAPI configurations for common vulnerabilities. Use when building or reviewing APIs that serve AI agents.
license: MIT
metadata:
  author: ai-security-guard
  version: "1.0.0"
  homepage: https://aisecurityguard.io
  owasp_category: ASI04
---

# API Rate Guard

> **⚠️ Code Examples Disclaimer:** The code in this document is for informational and educational purposes. Review, test, and adapt before production use.

An API security audit skill that validates authentication, rate limiting, and abuse prevention controls.

## Purpose

When your agent relies on APIs—or when you're building APIs that serve agents—use this skill to audit the security configuration. Agents often operate with elevated permissions and can be coerced into making rapid requests, making API abuse prevention critical.

## Usage

Pass your API configuration for security assessment.

**Example prompt:**
```
Audit this API configuration for abuse vulnerabilities.

Framework: Flask
Authentication: None (public endpoint)
Rate limiting: Not implemented
Input validation: Basic type checking only
Endpoints exposed: /agent/execute (POST)
Expected traffic: Agent tool calls
```

## Audit Framework

When auditing API configurations, check these areas:

### 1. Authentication

**Requirements:**
- All non-public endpoints require authentication
- Use token-based auth (JWT) for stateless validation
- Implement proper token expiration
- Support token revocation

**Implementation patterns:**

**Flask:**
```python
from flask_jwt_extended import jwt_required, get_jwt_identity

@app.route('/api/agent/execute', methods=['POST'])
@jwt_required()
def execute_tool():
    current_agent = get_jwt_identity()
    if not has_permission(current_agent, request.json.get('tool')):
        return {'error': 'Insufficient permissions'}, 403
    # Process request
```

**FastAPI:**
```python
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

async def get_current_agent(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        agent_id: str = payload.get("sub")
        if agent_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return agent_id
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

@app.post("/api/agent/execute")
async def execute_tool(
    request: ToolRequest,
    current_agent: str = Depends(get_current_agent)
):
    if not has_permission(current_agent, request.tool):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    # Process request
```

**Red Flags:**
- No authentication on sensitive endpoints
- API keys in URL parameters
- Shared credentials between agents
- No token expiration

### 2. Rate Limiting

**Requirements:**
- Per-identity rate limits
- Per-IP rate limits for unauthenticated traffic
- Per-endpoint limits for expensive operations
- Graduated limits based on trust level

**Flask:**
```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

@app.route('/api/expensive-operation')
@limiter.limit("10 per minute")
def expensive_operation():
    pass
```

**FastAPI (using slowapi):**
```python
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

@app.get("/api/expensive-operation")
@limiter.limit("10/minute")
async def expensive_operation(request: Request):
    pass

# Per-user rate limiting (when authenticated)
def get_user_identifier(request: Request) -> str:
    # Extract from JWT or return IP as fallback
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        try:
            payload = jwt.decode(auth[7:], SECRET_KEY, algorithms=[ALGORITHM])
            return payload.get("sub", get_remote_address(request))
        except JWTError:
            pass
    return get_remote_address(request)

user_limiter = Limiter(key_func=get_user_identifier)
```

**Response requirements:**
- Return HTTP 429 for rate limit exceeded
- Include `Retry-After` header
- Don't leak rate limit details to attackers

### 3. Input Validation

**Requirements:**
- Schema validation for all inputs
- Type checking and coercion
- Length limits on all string fields
- Range validation for numeric fields

**Flask (Marshmallow):**
```python
from marshmallow import Schema, fields, validate, ValidationError

class ToolExecutionSchema(Schema):
    tool_name = fields.String(
        required=True,
        validate=validate.Length(max=64)
    )
    parameters = fields.Dict(required=True)
    timeout = fields.Integer(
        validate=validate.Range(min=1, max=300)
    )

@app.route('/api/execute', methods=['POST'])
@jwt_required()
def execute():
    schema = ToolExecutionSchema()
    try:
        data = schema.load(request.json)
    except ValidationError as err:
        return {'errors': err.messages}, 400
```

**FastAPI (Pydantic - built-in):**
```python
from pydantic import BaseModel, Field, field_validator
from typing import Any
from enum import Enum

class AllowedTools(str, Enum):
    search = "search"
    read_file = "read_file"
    write_file = "write_file"

class ToolExecutionRequest(BaseModel):
    tool_name: AllowedTools  # Enum restricts to known tools
    parameters: dict[str, Any] = Field(..., max_length=50)  # Limit keys
    timeout: int = Field(default=30, ge=1, le=300)

    @field_validator('parameters')
    @classmethod
    def validate_parameters(cls, v):
        # Additional validation - limit total size
        import json
        if len(json.dumps(v)) > 10000:
            raise ValueError("Parameters too large")
        return v

@app.post("/api/execute")
async def execute(
    request: ToolExecutionRequest,  # Automatic validation
    current_agent: str = Depends(get_current_agent)
):
    # Pydantic has already validated - safe to use
    return await process_tool(request.tool_name, request.parameters)
```

**Red Flags:**
- No input validation
- Accepting arbitrary JSON without schema
- No payload size limits
- Missing type validation

### 4. Error Handling

**Requirements:**
- Generic error messages (don't leak internals)
- Consistent error format
- No stack traces in production
- Log errors with correlation IDs

**Flask:**
```python
@app.errorhandler(Exception)
def handle_exception(e):
    correlation_id = generate_correlation_id()
    app.logger.error(f"[{correlation_id}] {str(e)}", exc_info=True)
    return {
        'error': 'Internal server error',
        'correlation_id': correlation_id
    }, 500
```

**FastAPI:**
```python
from fastapi import Request
from fastapi.responses import JSONResponse
import uuid
import logging

logger = logging.getLogger(__name__)

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    correlation_id = str(uuid.uuid4())
    logger.error(
        f"[{correlation_id}] {type(exc).__name__}: {exc}",
        exc_info=True,
        extra={"path": request.url.path, "method": request.method}
    )
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "correlation_id": correlation_id
        }
    )

# Override default validation error handler to not leak schema details
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={"error": "Invalid request data"}  # Generic, not detailed
    )
```

### 5. Request Logging

**Log these fields:**
- Timestamp
- Client identity (if authenticated)
- IP address
- Endpoint and method
- Request size
- Response status
- Processing time
- Correlation ID

**Never log:**
- Passwords or tokens
- Full request bodies with sensitive data
- PII without proper handling

## Audit Report Format

```
API SECURITY AUDIT
==================
Framework: [Flask/FastAPI/etc.]
Endpoints: [count and types]
Verdict: [SECURE / VULNERABLE / NEEDS_IMPROVEMENT]

AUTHENTICATION:
[PASS/FAIL] - [method used / missing]

RATE LIMITING:
[PASS/FAIL] - [limits configured / missing]

INPUT VALIDATION:
[PASS/FAIL] - [schema validation / missing]

ERROR HANDLING:
[PASS/FAIL] - [secure / leaks information]

LOGGING:
[PASS/FAIL] - [comprehensive / missing]

VULNERABILITIES FOUND:
[List specific issues]

RECOMMENDATIONS:
[Specific fixes]
```

## Verdict Guidelines

- **SECURE**: Auth + rate limiting + validation + secure errors
- **VULNERABLE**: No auth or no rate limiting on sensitive endpoints
- **NEEDS_IMPROVEMENT**: Partial protection, missing defense in depth

## Example Audits

### Example 1: Unprotected API
```
Configuration:
- Framework: Flask
- Authentication: None
- Rate limiting: None
- Validation: None
- Endpoint: POST /api/execute (runs agent tools)

Verdict: VULNERABLE

AUTHENTICATION: FAIL
- No authentication on tool execution endpoint
- Anyone can invoke agent capabilities

RATE LIMITING: FAIL
- No rate limits
- Vulnerable to resource exhaustion

INPUT VALIDATION: FAIL
- No schema validation
- Accepts arbitrary JSON

RECOMMENDATIONS:
1. Add JWT authentication immediately
2. Implement rate limiting (start with 100/hour)
3. Add Marshmallow/Pydantic schema validation
4. Set MAX_CONTENT_LENGTH in Flask config
```

### Example 2: Secure Configuration
```
Configuration:
- Framework: FastAPI
- Authentication: JWT with RS256
- Rate limiting: 100/hour per user, 10/min for expensive ops
- Validation: Pydantic models with constraints
- Errors: Generic messages, correlation IDs
- Logging: Structured JSON, no sensitive data

Verdict: SECURE

AUTHENTICATION: PASS
- JWT required on all endpoints
- RS256 algorithm (asymmetric)
- Token expiration: 1 hour

RATE LIMITING: PASS
- User-based limits configured
- Expensive operations have stricter limits
- 429 responses include Retry-After

INPUT VALIDATION: PASS
- Pydantic models on all endpoints
- String length limits
- Enum validation for tool names

ERROR HANDLING: PASS
- Generic error messages
- Correlation IDs for debugging
- No stack traces exposed

LOGGING: PASS
- Structured logging
- Sensitive fields redacted
```

## Agent-Specific Considerations

APIs serving AI agents should additionally:

1. **Rotate agent credentials**: Regular rotation, different from user credentials
2. **Scope permissions**: Minimum necessary access per agent
3. **Monitor for anomalies**: Unusual request patterns may indicate compromise
4. **Never log prompts**: Agent prompts may contain sensitive data
5. **Implement circuit breakers**: Protect downstream services from agent loops

## Limitations

This skill audits API configuration. It cannot:
- Test for all OWASP vulnerabilities
- Detect business logic flaws
- Validate custom authentication schemes
- Monitor runtime behavior

Combine with penetration testing and security scanning.

---

## About

Part of the [AI Agent Security Action Pack](https://aisecurityguard.io/action-pack). For comprehensive agent security, see [AI Security Guard](https://aisecurityguard.io).
