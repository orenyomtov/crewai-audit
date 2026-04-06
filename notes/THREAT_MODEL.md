# CrewAI Threat Model

## Project Overview

CrewAI is an open-source multi-agent AI orchestration framework written in Python (MIT License, 90k+ GitHub stars). It enables developers to create "crews" of AI agents that collaborate to solve tasks using LLM-powered reasoning and tool invocation.

**Repository structure:**
- `lib/crewai/` - Core framework: agents, tasks, crews, flows, memory, tools, A2A, MCP, telemetry
- `lib/crewai-tools/` - Tool library: file tools, web scrapers, SQL tools, code interpreter, RAG loaders
- `lib/crewai-files/` - File handling for multimodal LLM inputs
- `lib/devtools/` - CLI developer tools

## Deployment Model

- **Primary**: Python library imported into developer applications
- **A2A Server**: Can expose agents as HTTP/gRPC servers (agent-to-agent protocol)
- **Cloud**: CrewAI offers a hosted control plane (app.crewai.com) but the OSS framework runs locally

## Trust Boundaries & Actors

### 1. Developer (TRUSTED)
- Writes crew definitions, agent configs, task descriptions
- Selects tools, configures MCP servers, sets up A2A
- Controls which LLM provider is used

### 2. LLM (SEMI-TRUSTED)
- Generates reasoning, selects tools, provides tool arguments
- **Critical boundary**: LLM output controls tool invocation parameters (file paths, URLs, SQL queries, code)
- Can be influenced by prompt injection from external data sources

### 3. External Data Sources (UNTRUSTED)
- Web pages scraped by agents (can contain prompt injection payloads)
- Documents loaded via RAG (PDF, DOCX, etc.)
- Database query results
- A2A remote agent responses
- MCP server responses

### 4. End Users (PARTIALLY TRUSTED)
- Provide inputs via `crew.kickoff(inputs={...})`
- In multi-tenant/API deployments, these are untrusted
- Inputs are interpolated into task descriptions and output file paths

### 5. Network Peers (UNTRUSTED)
- A2A clients connecting to exposed agent servers
- MCP servers that agents connect to

## Critical Trust Boundary: LLM -> Tool Execution

The most important trust boundary in CrewAI is between LLM output and tool execution. The LLM decides:
- Which tool to call
- What arguments to pass (file paths, URLs, SQL queries, code, etc.)

These arguments flow directly into dangerous operations (file I/O, HTTP requests, SQL execution, code execution) with minimal or no validation. Since the LLM can be influenced by prompt injection in scraped content, document data, or A2A responses, this creates a transitive trust violation:

```
Untrusted Web Content -> Prompt Injection -> LLM -> Tool Arguments -> Dangerous Operation
```

## Key Threat Vectors

1. **LLM-controlled file paths** -> Arbitrary file read/write
2. **LLM-controlled URLs** -> SSRF against internal services
3. **LLM-controlled SQL** -> Database destruction/exfiltration
4. **LLM-controlled code** -> RCE via code interpreter
5. **LLM-controlled package names** -> Supply chain attacks via pip install
6. **Pickle deserialization** -> RCE via malicious training data files
7. **Unauthenticated A2A** -> Unauthorized agent invocation
8. **User-controlled template inputs** -> Path traversal in output files
