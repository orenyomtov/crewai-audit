# Finding 06: A2A Server Exposed Without Authentication by Default

## Severity: HIGH

## Component
`lib/crewai/src/crewai/a2a/config.py` - `A2AServerConfig`

## Description

The A2A (Agent-to-Agent) protocol allows CrewAI agents to be exposed as HTTP/gRPC servers that accept tasks from remote clients. The `A2AServerConfig.auth` field defaults to `None`, meaning no authentication is applied to the server by default. Despite the docstring claiming "Defaults to SimpleTokenAuth using AUTH_TOKEN env var", the actual default is `None`.

## Vulnerable Code

**a2a/config.py:672-675:**
```python
auth: ServerAuthScheme | None = Field(
    default=None,
    description="Authentication scheme for A2A endpoints. Defaults to SimpleTokenAuth using AUTH_TOKEN env var.",
)
```

The description is misleading - it says it defaults to SimpleTokenAuth but the actual `default=None` means no authentication is enforced.

## Attack Vector

1. Developer sets up an A2A agent server with default configuration
2. The server listens on a network port without authentication
3. Any network-reachable client can:
   - Send arbitrary tasks to the agent
   - Trigger tool execution (file reads, web scrapes, code execution)
   - Extract data from agent responses
   - Consume LLM API credits

## Impact

- Unauthorized task submission to exposed agents
- Tool execution with the agent's full privilege set
- Data exfiltration through crafted tasks
- LLM API credit theft/abuse
- Potential for chaining with other vulnerabilities (e.g., SSRF, file read)

## Remediation

1. Change the default to require authentication (SimpleTokenAuth at minimum)
2. Require explicit `auth=None` to disable authentication, with a clear security warning
3. Fix the misleading docstring to match actual behavior
4. Log a prominent warning when A2A server starts without authentication
