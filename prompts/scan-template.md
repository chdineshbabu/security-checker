Analyze the following code changes for security vulnerabilities.

## Context

{CONTEXT}

## Instructions

1. Review each file diff for security vulnerabilities
2. Consider the file's role, security relevance, and sensitive patterns listed above
3. Check for OWASP Top 10 issues, hardcoded secrets, injection flaws, auth bypasses
4. Consider the ripple effect on files that import the changed files

Respond ONLY with a valid JSON array of findings. No other text, no markdown fences.
If no vulnerabilities are found, respond with: []

Each finding object must have these fields:
{
  "filePath": "path/to/file",
  "lineStart": <number>,
  "lineEnd": <number>,
  "severity": "critical|high|medium|low|info",
  "category": "<vulnerability-category>",
  "description": "Clear explanation of the vulnerability",
  "recommendation": "Specific remediation steps",
  "confidence": "high|medium|low",
  "cweId": "CWE-<number>"
}
