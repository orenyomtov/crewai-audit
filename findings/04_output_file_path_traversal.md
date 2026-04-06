# Finding 04: Path Traversal in Task output_file via Template Interpolation Bypass

## Severity: HIGH

## Component
`lib/crewai/src/crewai/task.py` - `output_file_validation` and `interpolate_inputs`

## Description

The `output_file` field validator blocks `..` path traversal and strips leading `/` in regular paths. However, when the path contains template variables (e.g., `{var}`), the leading slash is **preserved** and the path is returned without modification. After validation, `interpolate_inputs()` substitutes user-provided values into these templates. The interpolated result is **not re-validated**, allowing attackers who control kickoff inputs to inject path traversal sequences.

## Vulnerable Code

**task.py:462-469 (validator skips template paths):**
```python
# Don't strip leading slash if it's a template path with variables
if "{" in value or "}" in value:
    # Validate template variable format
    template_vars = [part.split("}")[0] for part in value.split("{")[1:]]
    for var in template_vars:
        if not var.isidentifier():
            raise ValueError(f"Invalid template variable name: {var}")
    return value  # <-- Returns unmodified, including leading /
```

**task.py:961 (interpolation without re-validation):**
```python
self.output_file = interpolate_only(
    input_string=self._original_output_file, inputs=inputs
)
```

**string_utils.py:148-152 (simple string replacement, no sanitization):**
```python
for var in variables:
    if var in inputs:
        placeholder = "{" + var + "}"
        value = str(inputs[var])
        result = result.replace(placeholder, value)
```

**task.py:1108-1112 (file write with mkdir):**
```python
resolved_path = Path(self.output_file).expanduser().resolve()
directory = resolved_path.parent
if self.create_directory and not directory.exists():
    directory.mkdir(parents=True, exist_ok=True)
with resolved_path.open("w", encoding="utf-8") as file:
```

## Attack Vector

A developer creates a task with a templated output path:
```python
task = Task(
    description="Generate report for {client_name}",
    output_file="reports/{client_name}/output.txt",
    ...
)
crew.kickoff(inputs={"client_name": "../../tmp/malicious"})
```

The validator passes because `reports/{client_name}/output.txt` contains no `..` at validation time. After interpolation, the path becomes `reports/../../tmp/malicious/output.txt`, which resolves to `/tmp/malicious/output.txt`. With `create_directory=True`, the parent directory is also created.

In multi-tenant or API-facing deployments where `inputs` come from end users, this enables arbitrary file write anywhere on the filesystem.

## Impact

- Arbitrary file write to any location the process can access
- Directory creation with `mkdir(parents=True)`
- Task output (LLM-generated content) written to attacker-chosen path
- Potential for cron job injection, SSH authorized_keys manipulation, etc.

## Remediation

Re-validate the output file path **after** template interpolation, applying the same `..` and absolute path checks to the final resolved path.
