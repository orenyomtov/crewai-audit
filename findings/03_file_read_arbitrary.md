# Finding 03: Arbitrary File Read via FileReadTool (No Path Restrictions)

## Severity: HIGH

## Component
`lib/crewai-tools/src/crewai_tools/tools/file_read_tool/file_read_tool.py`

## Description

The `FileReadTool._run()` method accepts a `file_path` parameter from LLM tool invocation and passes it directly to `open(file_path, "r")` with zero path validation, no allowlist, no directory restriction, and no checks for absolute paths, `..`, or symlinks.

## Vulnerable Code

**file_read_tool.py:80:**
```python
with open(file_path, "r") as file:
```

The `file_path` parameter comes from the `FileReadToolSchema` which defines it as a simple `str` field with no validation. At runtime, the LLM agent provides this value.

## Attack Vector

An LLM agent (potentially influenced by prompt injection) can read any file on the filesystem that the process user has access to:
- `/etc/passwd`, `/etc/shadow`
- `~/.ssh/id_rsa`, `~/.ssh/id_ed25519`
- `~/.aws/credentials`
- `.env` files with API keys
- Application source code and configuration

This is exacerbated by the `DirectoryReadTool` which similarly has no path restrictions and can enumerate any directory via `os.walk()`, allowing the LLM to discover files before reading them.

## Impact

- Sensitive file disclosure (credentials, private keys, configuration)
- Full filesystem enumeration when combined with DirectoryReadTool
- Chain with other tools for data exfiltration

## Contrast with FileWriterTool

Notably, the `FileWriterTool` (file_writer_tool.py:39-53) **does** implement proper path traversal protection using `Path.resolve()` and `is_relative_to()`. This inconsistency suggests the security check was added to the write tool but not applied to the read tool.

## Remediation

1. Add path validation consistent with FileWriterTool's approach
2. Restrict reads to a configurable base directory using `Path.resolve()` and `is_relative_to()`
3. Block reading from sensitive paths (e.g., `~/.ssh/`, `~/.aws/`, `/etc/shadow`)
