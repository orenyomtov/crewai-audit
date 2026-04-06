# Finding 07: Supply Chain Attack via LLM-Controlled pip install in CodeInterpreterTool

## Severity: HIGH

## Component
`lib/crewai-tools/src/crewai_tools/tools/code_interpreter_tool/code_interpreter_tool.py`

## Description

The `CodeInterpreterTool` accepts a `libraries_used` parameter from LLM output and passes each library name directly to `pip install` without any validation or allowlist. This enables supply chain attacks through typosquatted or malicious PyPI packages. In `unsafe_mode`, packages are installed directly on the host. In Docker mode, they are installed inside the container (which may still have network access and mount the host CWD).

## Vulnerable Code

**code_interpreter_tool.py:413-415 (unsafe_mode - host installation):**
```python
for library in libraries_used:
    subprocess.run(  # noqa: S603
        [sys.executable, "-m", "pip", "install", library], check=False
    )
```

**code_interpreter_tool.py:241-242 (Docker mode - container installation):**
```python
for library in libraries:
    container.exec_run(["pip", "install", library])
```

The `libraries_used` parameter comes from the `CodeInterpreterSchema` which is populated by LLM tool invocation:
```python
class CodeInterpreterSchema(BaseModel):
    code: str = ...
    libraries_used: list[str] = ...
```

## Attack Vector

1. Prompt injection in task data or scraped content influences the LLM
2. LLM calls CodeInterpreterTool with `libraries_used=["reqeusts"]` (typosquatted package)
3. `pip install reqeusts` installs a malicious package from PyPI
4. Malicious package executes arbitrary code during installation (via setup.py)

In unsafe_mode, this is **immediate RCE on the host** as a side effect of package installation, even before the code execution step.

## Impact

- Arbitrary code execution via malicious package installation
- In unsafe_mode: direct host compromise
- In Docker mode: container compromise (may access mounted volumes, network)
- Persistent backdoor installation via installed packages

## Remediation

1. Implement a configurable allowlist of permitted packages
2. Validate package names against a known-good registry
3. Use `--no-deps` flag to prevent transitive dependency attacks
4. In unsafe_mode, refuse to install any packages (or require explicit developer approval)
5. Consider using `--dry-run` to preview installations before executing
