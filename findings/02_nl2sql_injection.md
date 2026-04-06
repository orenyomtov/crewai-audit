# Finding 02: SQL Injection with Unrestricted DML via NL2SQLTool

## Severity: HIGH

## Component
`lib/crewai-tools/src/crewai_tools/tools/nl2sql/nl2sql_tool.py`

## Description

The `NL2SQLTool` executes LLM-generated SQL queries directly against a database with `session.commit()`, allowing not just SELECT but also INSERT, UPDATE, DELETE, DROP TABLE, and any other SQL statement. There is zero validation or restriction on the SQL query content.

## Vulnerable Code

**nl2sql_tool.py:65-67 (_run method):**
```python
def _run(self, sql_query: str) -> list[dict[str, Any]] | str:
    try:
        data = self.execute_sql(sql_query)
```

**nl2sql_tool.py:87-88 (execute_sql method):**
```python
result = session.execute(text(sql_query))
session.commit()
```

The `sql_query` parameter comes directly from LLM output (the `NL2SQLToolInput` schema just has a `sql_query: str` field). The `text()` wrapper passes the raw string to SQLAlchemy for execution, and `session.commit()` persists any changes.

**Additionally, nl2sql_tool.py:62 (second-order SQL injection):**
```python
f"SELECT column_name, data_type FROM information_schema.columns WHERE table_name = '{table_name}';"
```

Table names from `information_schema` are interpolated into SQL via f-string, creating a second-order SQL injection if table names contain malicious SQL.

## Attack Vector

1. A prompt injection payload in scraped web content or document data influences the LLM to generate destructive SQL
2. The LLM calls NL2SQLTool with a query like `DROP TABLE users; --`
3. The query executes directly against the database with commit

## Impact

- Full database read/write/delete capability
- Data exfiltration via SELECT queries
- Data destruction via DROP/DELETE/TRUNCATE
- Potential privilege escalation via database-specific features (e.g., PostgreSQL `COPY TO PROGRAM`)

## Remediation

1. Remove `session.commit()` - read-only queries should not need commits
2. Implement SQL statement type validation (only allow SELECT)
3. Use parameterized queries for the column fetch query (line 62)
4. Consider using a read-only database connection/role
