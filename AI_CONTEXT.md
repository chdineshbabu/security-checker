# Repo Sentinel — AI IDE Context File
<!-- Load this file into Cursor (.cursorrules), Windsurf (rules), or Copilot (copilot-instructions.md) -->
<!-- This file is the single source of truth for all AI code generation in this project -->

## Project identity

Name: repo-sentinel
Purpose: GitHub security vulnerability scanner — analyzes commits, builds a compressed AI knowledge base, reports findings per push.
Stack: Node.js (ESM) · Express · MongoDB (Mongoose) · Claude API (@anthropic-ai/sdk) · BullMQ · Octokit
Runtime: Node 20+, ES modules only (`"type": "module"` in package.json)

---

## Architecture in one paragraph

On first run, `scanner.js` (CLI) walks the entire GitHub repo tree via Octokit, hashes every file, and for security-relevant files calls the Claude API (Haiku model) to generate a ~150-token compressed summary stored as a `KbChunk` document in MongoDB. A `DepGraph` collection maps npm packages to known CVEs via OSV. On every subsequent git push to the target branch, a GitHub webhook fires at `POST /webhook` in `webhook.js` (Express), which validates the HMAC signature and enqueues a BullMQ job. The worker calls `processDiff` to fetch only the changed file patches and look up affected `KbChunk` documents, then passes a minimal assembled context (diff + KB summaries, not full files) to `ai-analyzer.js` which calls Claude. Results are stored as `ScanResult` documents and posted as GitHub PR comments. A `TokenCache` collection (TTL 30 days) maps file content hashes to prior analysis results so unchanged files are never re-analyzed.

---

## File map

```
src/
  scanner.js          CLI — initial full KB build, run once
  webhook.js          Express + BullMQ worker — webhook receiver and scan orchestrator
  kb-builder.js       Builds and incrementally updates KbChunk + DepGraph collections
  diff-processor.js   Parses GitHub diff objects, resolves affected KB chunks + importers
  token-optimizer.js  Content hashing, cache lookup, context assembly, model routing
  ai-analyzer.js      Claude API calls with p-limit concurrency, result caching
  reporter.js         Formats findings as Markdown, posts to GitHub PR / Issues / Slack
  utils/
    github.js         Octokit wrapper (getRepoTree, getFileContent, getCommitDiff, etc.)
    osv.js            OSV vulnerability DB REST client
    semgrep.js        Semgrep subprocess runner for pre-filtering
    logger.js         pino logger instance

models/
  KbChunk.js          Per-file knowledge base document
  ScanResult.js       Per-commit scan result with findings array
  DepGraph.js         Per-package dependency + CVE document
  TokenCache.js       content hash → analysis result, TTL 30d

prompts/
  system.md           Claude system prompt — security analyst persona
  scan-template.md    Per-commit analysis prompt with {CONTEXT} placeholder
  summary-template.md KB summary generation prompt

config/
  index.js            dotenv load + validation, exports `config` object
```

---

## Environment variables

```
GITHUB_TOKEN              GitHub personal access token or app token
GITHUB_WEBHOOK_SECRET     Secret used to verify webhook HMAC signatures
TARGET_REPO_OWNER         GitHub org or user name
TARGET_REPO_NAME          Repository name
TARGET_BRANCH             Branch to watch (e.g. main)
MONGODB_URI               MongoDB connection string
REDIS_URL                 Redis connection string (for BullMQ)
ANTHROPIC_API_KEY         Claude API key
AI_MODEL_TRIAGE           Fast/cheap model (claude-haiku-4-5-20251001)
AI_MODEL_DEEP             High-accuracy model (claude-sonnet-4-6)
GITHUB_REPORT_MODE        pr_comment | issue | both
SLACK_WEBHOOK_URL         Optional Slack incoming webhook URL
WEBHOOK_PORT              Port for Express server (default 3000)
MAX_CONCURRENT_AI_CALLS   p-limit ceiling (default 5)
TOKEN_CACHE_TTL_DAYS      Days before cache entries expire (default 30)
SEMGREP_ENABLED           true | false
```

---

## MongoDB collections and schemas

### KbChunk
One document per file. Updated incrementally when a file changes.
```
repoFullName        String   "owner/repo"
filePath            String   "src/auth/jwt.js"
language            String   "js"
contentHash         String   SHA256 of file content — cache key
lastCommit          String   commit SHA
summary             String   ≤20-word role description (AI-generated)
securityRelevance   String   "high" | "medium" | "low" | "none"
trustBoundaries     [String] ["auth", "db-write", "external-input", ...]
sensitivePatterns   [String] ["jwt", "sql-query", "env-access", ...]
importsFrom         [String] other filePaths this file imports
importedBy          [String] filePaths that import this file
summaryTokenCount   Number
```
Indexes: `{ repoFullName, filePath }` unique · `contentHash` · `securityRelevance`

### ScanResult
One document per commit scan.
```
repoFullName        String
commitSha           String
branch              String
pushedBy            String
prNumber            Number
findings            [Finding]
findingCount        Number
highestSeverity     String   "critical"|"high"|"medium"|"low"|"info"|"none"
tokensUsed          Number
cacheHits           Number
filesScanned        Number
filesSkipped        Number
scanDurationMs      Number
status              String   "pending"|"running"|"complete"|"failed"
error               String
```
Finding subdocument: `{ filePath, lineStart, lineEnd, severity, category, description, recommendation, confidence, cweId, cvssScore }`

### DepGraph
One document per npm/pip package.
```
repoFullName        String
packageName         String
ecosystem           String   "npm" | "pypi"
currentVersion      String
latestVersion       String
isOutdated          Boolean
vulns               [{ id, severity, summary, fixedIn }]
usedInFiles         [String]
lastChecked         Date
```

### TokenCache
Content-hash keyed result cache with TTL auto-expiry.
```
contentHash         String   unique index
filePath            String
analysisResult      Mixed    finding array from prior AI call
model               String
tokensUsed          Number
expiresAt           Date     TTL index — auto-deletes at this time
```

---

## Key functions and their contracts

### `buildFullKnowledgeBase(owner, repo, branch)`
- Fetches full repo tree via Octokit
- Skips non-code files (`.md`, `.lock`, `.png`, etc.)
- For high-priority files (auth, crypto, db, routes) calls `summarizeFile()`
- Upserts KbChunk documents by `{ repoFullName, filePath }`
- Also calls `buildDepGraph()` to populate DepGraph from package.json
- Returns: void, logs progress

### `updateKbForFiles(owner, repo, branch, changedFiles)`
- Called after every commit scan to keep KB current
- Handles `status === 'removed'` (deletes KbChunk)
- Re-summarizes changed files only

### `processDiff(repoFullName, changedFiles)`
- Input: `changedFiles` array from GitHub API (`{ filename, patch, status, additions, deletions }`)
- Looks up KbChunk for each changed file
- Also fetches KbChunks where `importsFrom` contains any changed file (ripple effect)
- Returns `{ changedFilePaths, affectedKbChunks, affectedDeps, packageJsonChanged, patchByFile }`

### `buildAnalysisContext(diffInfo, repoSnapshot)`
- Assembles minimal prompt context: repo posture + per-file diff + importer summaries + vuln deps
- Each file section: role summary + security relevance + sensitive patterns + diff patch (max 2000 chars)
- Never includes full file content — diffs only
- Returns assembled string for insertion into prompt

### `getCachedAnalysis(contentHash)` / `setCachedAnalysis(...)`
- Checks TokenCache before any AI call
- If hit: returns cached finding array immediately (0 tokens)
- If miss: returns null, caller runs AI and then calls set

### `analyzeCommit(repoFullName, diffInfo, repoSnapshot)`
- Separates changed files into cached vs uncached
- Batches uncached files into groups (≤3000 estimated tokens each)
- Routes each batch to triage or deep model based on highest `securityRelevance`
- Runs batches in parallel via `Promise.all` + `p-limit`
- Returns `{ findings, tokensUsed, cacheHits }`

### `routeModel(chunk)`
- `securityRelevance === 'high'` → `AI_MODEL_DEEP`
- `securityRelevance === 'medium'` → `AI_MODEL_TRIAGE`
- `securityRelevance === 'low' | 'none'` → `AI_MODEL_TRIAGE`

### `report(owner, repo, commitSha, findings, metrics)`
- Formats findings as Markdown with severity grouping and emoji
- Posts PR comment if PR exists for commit + mode allows
- Creates GitHub Issue if Critical/High findings exist + mode allows
- Sends Slack summary if `SLACK_WEBHOOK_URL` configured

---

## Claude API usage rules

- Always use `@anthropic-ai/sdk` Anthropic client — never raw fetch to Claude
- Always set `max_tokens: 300` for KB summaries, `max_tokens: 1000` for security scans
- System prompt lives in `prompts/system.md` — read via `readFileSync`, do not inline
- AI must always return JSON only — include this in every user prompt: `"Respond ONLY with valid JSON, no preamble, no markdown fences"`
- Parse AI responses with try/catch — models occasionally return malformed JSON
- Strip markdown fences before JSON.parse: `text.replace(/\`\`\`json|\`\`\`/g, '').trim()`

---

## Token optimization rules — enforce in all AI-calling code

1. Check `getCachedAnalysis(contentHash)` BEFORE every AI call. Skip if hit.
2. Never send full file content — send only the diff patch (`file.patch` from GitHub API)
3. Limit patch per file to 2000 characters: `patch.slice(0, 2000)`
4. Include KB summary context (≤20 words) instead of raw code for context-only files
5. Route to `AI_MODEL_TRIAGE` (Haiku) unless `securityRelevance === 'high'`
6. Batch multiple files into single API calls where possible
7. Always use `p-limit(MAX_CONCURRENT_AI_CALLS)` — never unbounded `Promise.all`
8. Store all results with `setCachedAnalysis()` immediately after successful AI call

---

## Security patterns that always trigger deep analysis

Files matching these patterns always get `securityRelevance = 'high'` and use `AI_MODEL_DEEP`:
```
/auth/i, /jwt/i, /token/i, /session/i, /password/i, /secret/i,
/crypto/i, /encrypt/i, /hash/i, /login/i, /oauth/i,
/database/i, /db\./i, /query/i, /sql/i, /mongo/i,
/middleware/i, /route/i, /handler/i, /controller/i,
/env/i, /config/i, /\.env/
```

---

## Webhook security rules — always enforce

- Verify `x-hub-signature-256` header using `crypto.timingSafeEqual` — reject if missing or invalid
- Use `express.json({ verify: (req, _, buf) => { req.rawBody = buf; } })` — rawBody needed for HMAC
- Respond `202 Accepted` immediately — do all processing in BullMQ worker, never in the request handler
- Filter events: only process `x-github-event: push` on `TARGET_BRANCH`
- BullMQ job: 3 retry attempts with exponential backoff

---

## Finding severity definitions

```
critical   Auth bypass, RCE, hardcoded production secret, SQL injection with full data access
high       XSS with session theft, SSRF, path traversal, insecure deserialization
medium     Missing auth check on non-sensitive route, weak crypto, verbose error messages
low        Insecure direct object reference (low impact), deprecated API usage
info       Code smell with potential security implication, informational only
```

---

## Error handling conventions

- All AI calls wrapped in try/catch — on parse failure, log and return empty findings array
- All GitHub API calls wrapped in try/catch — on 404 skip, on 403/429 throw (let BullMQ retry)
- All Mongoose operations use lean() for read queries (returns plain objects, faster)
- `updateKbForFiles` is fire-and-forget after scan completes — errors logged but not thrown
- Worker job failures update `ScanResult.status = 'failed'` with error message before rethrowing

---

## Code style conventions

- ES modules only: always `import/export`, never `require()`
- Async/await everywhere — no callbacks, no `.then()` chains
- Named exports only — no default exports except in entry point files
- Config values always from `config/index.js` — never `process.env.X` inline in business logic
- Log with `logger.info()` / `logger.error()` — never `console.log` in production code paths
- Mongoose: always `{ upsert: true, new: true }` on findOneAndUpdate for KB writes
- Batch sizes in tokens, not file counts — estimate tokens as `Math.ceil(text.length / 4)`

---

## What this project does NOT do

- Does not store raw file content in MongoDB — summaries and hashes only
- Does not re-analyze files whose content hash has not changed
- Does not run full repo scan on every commit — only diff-affected files
- Does not block the webhook HTTP response — all processing is async via queue
- Does not retry on 401 from GitHub — invalid token is a fatal config error
- Does not support multiple repos in one instance — one `.env`, one target repo
