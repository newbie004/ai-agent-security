# AI Agent Security Skills

Implementation patterns and code examples for securing AI agents. Each skill provides programmatic patterns your developers can integrate—**not runtime security controls**.

> **⚠️ Code Examples Disclaimer:** Code in these skills is for informational and educational purposes. Review, test, and adapt before production use.

## Important: What These Skills Are (and Aren't)

**These skills provide:**
- Implementation patterns for secure code
- Code review checklists
- Framework-specific examples (LangChain, MCP, FastAPI, etc.)
- Understanding of attack patterns to defend against

**These skills do NOT provide:**
- Runtime security enforcement (that requires code in your harness)
- Automatic validation (agents following instructions is probabilistic)
- Security guarantees (only code enforcement is deterministic)

## Compatible Tools

- **Coding Assistants:** Claude Code, Cursor, Windsurf, GitHub Copilot
- **Agent Frameworks:** LangChain, AutoGPT, CrewAI, OpenAI Assistants
- **Custom Agents:** Any AI agent that supports custom instructions or system prompts

## Installation

1. Copy the desired skill folder(s) to your project or agent configuration
2. Load the SKILL.md content into your agent's system prompt or instructions
3. Use the patterns when implementing security-sensitive functionality

**Coding Assistants (Claude Code, Cursor):** Place skills in your commands or rules directory.

**Agent Frameworks (LangChain, CrewAI):** Include skill content in agent system prompts or tool descriptions.

**Custom Agents:** Append skill content to your system prompt or retrieve dynamically via RAG.

## Available Skills

| Skill | Description | OWASP Category |
|-------|-------------|----------------|
| `command-filter` | Implementation patterns for command injection prevention | ASI02 - Tool Misuse |
| `command-boundary` | Framework for defining agent permission boundaries | ASI02 - Tool Misuse |
| `url-validator` | Tiered URL validation patterns (basic to zero-trust) | ASI01 - Prompt Injection |
| `path-validator` | Directory traversal prevention in file operations | ASI02 - Tool Misuse |
| `api-rate-guard` | Rate limiting and abuse prevention for Flask/FastAPI | ASI04 - Insecure Output |
| `container-auditor` | Docker/Kubernetes security for agent deployments | ASI05 - Insufficient Access Controls |
| `config-validator` | Protecting agent configuration from injection | ASI01 - Prompt Injection |
| `input-sanitizer` | Input validation patterns (type coercion, allowlists) | ASI01 - Prompt Injection |
| `oauth-validator` | OAuth bypass prevention (PKCE, redirect validation) | ASI03 - Excessive Agency |
| `xss-guard` | XSS prevention for FastAPI applications | ASI01 - Prompt Injection |
| `python-cmd-guard` | Secure subprocess patterns (Django, FastAPI, Flask) | ASI02 - Tool Misuse |
| `sandbox-validator` | Code sandbox escape prevention | ASI05 - Insufficient Access Controls |

## Usage

These skills are reference materials for implementation, not runtime filters. Use them when:

**Building new functionality:**
```
I'm implementing URL fetching for my agent. Use the url-validator skill
patterns to ensure I handle SSRF, redirects, and cloud metadata correctly.
```

**Reviewing existing code:**
```
Review this subprocess call against the command-filter skill patterns.
Does it follow the safe practices for argument handling?
```

**Understanding threats:**
```
Explain how DNS rebinding attacks work against URL validation,
using the url-validator skill as reference.
```

## License

MIT License - See individual skill files for details.

## More Information

- [AI Security Guard](https://aisecurityguard.io)
- [OWASP Top 10 for Agentic Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
