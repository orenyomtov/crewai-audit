# Finding 05: SSRF via LLM-Controlled URLs in Web Scraping Tools

## Severity: HIGH

## Component
Multiple tools in `lib/crewai-tools/src/crewai_tools/tools/`:
- `scrape_website_tool/scrape_website_tool.py`
- `scrape_element_from_website/scrape_element_from_website.py`
- `jina_scrape_website_tool/jina_scrape_website_tool.py`
- `serper_scrape_website_tool/serper_scrape_website_tool.py`
- `brightdata_tool/brightdata_unlocker.py`

Also in RAG loaders:
- `rag/loaders/webpage_loader.py`
- `rag/loaders/pdf_loader.py`
- `rag/loaders/docx_loader.py`
- `crewai-files/src/crewai_files/core/sources.py` (FileUrl)

## Description

All web scraping tools pass LLM-provided URLs directly to `requests.get()` with no validation for internal/private IP ranges, no scheme restriction, and no URL allowlist. An LLM agent (possibly influenced by prompt injection in previously scraped content) can instruct tools to fetch internal network resources.

## Vulnerable Code

**scrape_website_tool.py:72-81:**
```python
website_url: str | None = kwargs.get("website_url", self.website_url)
if website_url is None:
    raise ValueError("Website URL must be provided.")
page = requests.get(
    website_url,
    timeout=15,
    headers=self.headers,
    cookies=self.cookies if self.cookies else {},
)
```

The `website_url` comes from `kwargs` which is populated by LLM tool invocation. No URL validation occurs.

**sources.py (FileUrl) additionally uses `follow_redirects=True`:**
```python
httpx.get(self.url, follow_redirects=True)
```
This enables redirect-based SSRF bypass (attacker-controlled URL redirects to internal address).

## Attack Vector

1. Agent scrapes a web page containing prompt injection payload
2. Payload instructs the LLM to scrape `http://169.254.169.254/latest/meta-data/` (AWS instance metadata)
3. LLM calls ScrapeWebsiteTool with the internal URL
4. Tool fetches the URL from the server's network position
5. Cloud credentials, instance metadata, or internal service data is returned to the LLM
6. LLM includes the data in its response or exfiltrates it via subsequent tool calls

## Impact

In cloud deployments (AWS, GCP, Azure):
- Instance metadata endpoint access (IAM credentials, tokens)
- Internal service enumeration and data access
- Cloud credential theft via metadata service

In corporate network deployments:
- Internal service scanning and data exfiltration
- Access to admin panels, databases, monitoring systems

## Contrast with SeleniumScrapingTool

The `SeleniumScrapingTool` (selenium_scraping_tool.py:26-48) includes URL validation (scheme check, length check, urlparse validation). All other scraping tools have zero validation, highlighting the inconsistency.

## Remediation

1. Implement a URL validation utility shared across all scraping tools
2. Block requests to RFC1918 addresses (10.x, 172.16-31.x, 192.168.x), link-local (169.254.x), and localhost
3. Restrict schemes to https:// only (or http+https with explicit opt-in)
4. Disable redirect following or validate redirect targets
5. Consider a configurable URL allowlist for production deployments
