# Finding 08: SQL Injection with Bypassable Validation in SingleStore Search Tool

## Severity: HIGH

## Component
`lib/crewai-tools/src/crewai_tools/tools/singlestore_search_tool/singlestore_search_tool.py`

## Description

The SingleStore search tool has two SQL injection vectors:

1. **F-string SQL injection** (line 323): Table names from user config are interpolated directly into SQL via f-string
2. **Bypassable query validation** (lines 387-396, 419): LLM-generated SQL queries are "validated" by checking `query_lower.startswith(("select", "show"))`, which is trivially bypassable with multi-statement injection

## Vulnerable Code

**singlestore_search_tool.py:323 (f-string interpolation):**
```python
cursor.execute(f"SHOW COLUMNS FROM {table}")
```

**singlestore_search_tool.py:387-396 (bypassable validation):**
```python
query_lower = search_query.strip().lower()
if not query_lower.startswith(("select", "show")):
    return "Error: Only SELECT and SHOW queries are allowed..."
```

**singlestore_search_tool.py:419 (direct execution):**
```python
cursor.execute(search_query)
```

## Attack Vector

The `startswith` check is trivially bypassed with:
- `SELECT 1; DROP TABLE users; --` (multi-statement)
- `SELECT * FROM users INTO OUTFILE '/tmp/dump'` (data exfiltration)

A prompt-injected LLM generates a query starting with SELECT that includes destructive operations after a semicolon.

## Impact

- Full database read/write/delete via SQL injection
- Data exfiltration
- Potential OS command execution via database-specific features

## Remediation

1. Use parameterized queries for the SHOW COLUMNS query
2. Implement proper SQL statement parsing (not string prefix check) or use a read-only database role
3. Disallow multi-statement queries at the connection level
