# Repo Sentinel — End-to-End Implementation Plan

> **Stack:** Node.js · Express · MongoDB (Mongoose) · Claude API · GitHub API (Octokit)  
> **Purpose:** AI-powered GitHub security vulnerability scanner with compressed knowledge base, commit-level reporting, and aggressive token optimization.

---

## Project Overview

Repo Sentinel connects to a GitHub repository, performs a one-time full analysis to build a compressed AI-readable knowledge base stored in MongoDB, then listens for commit webhooks on a target branch. On every push, it fetches only the diff, assembles a minimal context window from the KB, runs an AI security analysis via Claude, and posts findings as GitHub PR comments or Issues.

### Core Design Goals
- Token cost under 1,000 tokens per average commit scan
- Zero AI calls for unchanged files (content-hash cache)
- Sub-30-second turnaround from push to report
- Self-updating knowledge base (incremental, not full re-scan)

---

## Repository Structure

```
repo-sentinel/
├── src/
│   ├── scanner.js              # CLI entry point — full initial scan
│   ├── webhook.js              # Express server — GitHub webhook receiver
│   ├── kb-builder.js           # Builds & updates MongoDB knowledge base
│   ├── diff-processor.js       # Parses diffs, resolves affected KB chunks
│   ├── token-optimizer.js      # Context assembly, caching, model routing
│   ├── ai-analyzer.js          # Claude API integration, parallel analysis
│   ├── reporter.js             # GitHub + Slack output layer
│   └── utils/
│       ├── github.js           # Octokit wrapper, rate-limit handling
│       ├── semgrep.js          # Static pre-filter runner
│       ├── osv.js              # OSV vulnerability DB lookup
│       └── logger.js           # Structured logging (pino)
├── models/
│   ├── KbChunk.js              # Mongoose: per-file KB document
│   ├── ScanResult.js           # Mongoose: per-commit findings
│   ├── DepGraph.js             # Mongoose: dependency + vuln map
│   └── TokenCache.js           # Mongoose: hash → result cache (TTL 30d)
├── prompts/
│   ├── system.md               # AI system prompt (security analyst persona)
│   ├── scan-template.md        # Per-commit analysis prompt template
│   └── summary-template.md     # KB summary generation prompt
├── config/
│   └── index.js                # Env validation, constants
├── tests/
│   ├── unit/
│   └── integration/
├── .env.example
├── .gitignore
├── package.json
├── docker-compose.yml          # MongoDB + Redis for local dev
└── README.md
```

---

## Phase 1 — Project Bootstrap

### 1.1 Initialize project

```bash
mkdir repo-sentinel && cd repo-sentinel
npm init -y
npm install express mongoose @anthropic-ai/sdk @octokit/rest \
  @octokit/webhooks dotenv p-limit pino pino-pretty \
  node-fetch crypto bullmq ioredis
npm install --save-dev nodemon jest @types/node eslint
```

### 1.2 Environment variables (`.env.example`)

```env
# GitHub
GITHUB_TOKEN=ghp_xxxxxxxxxxxx
GITHUB_WEBHOOK_SECRET=your_webhook_secret
TARGET_REPO_OWNER=your-org
TARGET_REPO_NAME=your-repo
TARGET_BRANCH=main

# MongoDB
MONGODB_URI=mongodb://localhost:27017/repo-sentinel

# Redis (for job queue)
REDIS_URL=redis://localhost:6379

# Claude API
ANTHROPIC_API_KEY=sk-ant-xxxxxxxxxxxx
AI_MODEL_TRIAGE=claude-haiku-4-5-20251001
AI_MODEL_DEEP=claude-sonnet-4-6

# Reporting
GITHUB_REPORT_MODE=pr_comment        # pr_comment | issue | both
SLACK_WEBHOOK_URL=https://hooks.slack.com/...

# Scanner config
WEBHOOK_PORT=3000
MAX_CONCURRENT_AI_CALLS=5
TOKEN_CACHE_TTL_DAYS=30
SEMGREP_ENABLED=true
```

### 1.3 Config validation (`config/index.js`)

```js
import dotenv from 'dotenv';
dotenv.config();

const required = [
  'GITHUB_TOKEN', 'GITHUB_WEBHOOK_SECRET', 'TARGET_REPO_OWNER',
  'TARGET_REPO_NAME', 'TARGET_BRANCH', 'MONGODB_URI', 'ANTHROPIC_API_KEY'
];

for (const key of required) {
  if (!process.env[key]) throw new Error(`Missing required env var: ${key}`);
}

export const config = {
  github: {
    token: process.env.GITHUB_TOKEN,
    webhookSecret: process.env.GITHUB_WEBHOOK_SECRET,
    owner: process.env.TARGET_REPO_OWNER,
    repo: process.env.TARGET_REPO_NAME,
    branch: process.env.TARGET_BRANCH,
  },
  mongodb: { uri: process.env.MONGODB_URI },
  redis: { url: process.env.REDIS_URL || 'redis://localhost:6379' },
  ai: {
    apiKey: process.env.ANTHROPIC_API_KEY,
    modelTriage: process.env.AI_MODEL_TRIAGE || 'claude-haiku-4-5-20251001',
    modelDeep: process.env.AI_MODEL_DEEP || 'claude-sonnet-4-6',
  },
  reporting: {
    mode: process.env.GITHUB_REPORT_MODE || 'pr_comment',
    slackWebhook: process.env.SLACK_WEBHOOK_URL,
  },
  scanner: {
    port: parseInt(process.env.WEBHOOK_PORT) || 3000,
    maxConcurrentAiCalls: parseInt(process.env.MAX_CONCURRENT_AI_CALLS) || 5,
    tokenCacheTtlDays: parseInt(process.env.TOKEN_CACHE_TTL_DAYS) || 30,
    semgrepEnabled: process.env.SEMGREP_ENABLED === 'true',
  }
};
```

---

## Phase 2 — MongoDB Schemas

### 2.1 `models/KbChunk.js`

```js
import mongoose from 'mongoose';

const KbChunkSchema = new mongoose.Schema({
  // Identity
  repoFullName: { type: String, required: true, index: true },
  filePath:     { type: String, required: true },
  language:     { type: String },

  // Content tracking
  contentHash:  { type: String, required: true },   // SHA256 of file content
  lastCommit:   { type: String },                   // SHA of commit that last changed this file
  lastUpdated:  { type: Date, default: Date.now },

  // AI-generated knowledge (compressed)
  summary:          { type: String },   // ~150 token role description
  securityRelevance: { type: String, enum: ['high', 'medium', 'low', 'none'], default: 'none' },
  trustBoundaries:  [String],           // e.g. ['auth', 'external-input', 'db-write']
  sensitivePatterns:[String],           // patterns found: 'jwt', 'sql-query', 'env-access'

  // Dependency links
  importsFrom:  [String],               // other filePaths this file imports
  importedBy:   [String],               // filePaths that import this file

  // Token tracking
  summaryTokenCount: { type: Number, default: 0 },
}, {
  timestamps: true
});

KbChunkSchema.index({ repoFullName: 1, filePath: 1 }, { unique: true });
KbChunkSchema.index({ contentHash: 1 });
KbChunkSchema.index({ securityRelevance: 1 });

export const KbChunk = mongoose.model('KbChunk', KbChunkSchema);
```

### 2.2 `models/ScanResult.js`

```js
import mongoose from 'mongoose';

const FindingSchema = new mongoose.Schema({
  filePath:       String,
  lineStart:      Number,
  lineEnd:        Number,
  severity:       { type: String, enum: ['critical', 'high', 'medium', 'low', 'info'] },
  category:       String,   // e.g. 'sql-injection', 'hardcoded-secret', 'auth-bypass'
  description:    String,
  recommendation: String,
  confidence:     { type: String, enum: ['high', 'medium', 'low'] },
  cweId:          String,   // e.g. 'CWE-89'
  cvssScore:      Number,
}, { _id: false });

const ScanResultSchema = new mongoose.Schema({
  repoFullName: { type: String, required: true, index: true },
  commitSha:    { type: String, required: true },
  branch:       { type: String, required: true, index: true },
  pushedBy:     String,
  prNumber:     Number,

  findings:     [FindingSchema],
  findingCount: { type: Number, default: 0 },
  highestSeverity: { type: String, enum: ['critical', 'high', 'medium', 'low', 'info', 'none'] },

  // Performance metrics
  tokensUsed:     { type: Number, default: 0 },
  cacheHits:      { type: Number, default: 0 },
  filesScanned:   { type: Number, default: 0 },
  filesSkipped:   { type: Number, default: 0 },
  scanDurationMs: { type: Number, default: 0 },

  // Status
  status: { type: String, enum: ['pending', 'running', 'complete', 'failed'], default: 'pending' },
  error:  String,
  reportedAt: Date,
}, {
  timestamps: true
});

ScanResultSchema.index({ repoFullName: 1, commitSha: 1 }, { unique: true });
ScanResultSchema.index({ branch: 1, createdAt: -1 });
ScanResultSchema.index({ highestSeverity: 1 });

export const ScanResult = mongoose.model('ScanResult', ScanResultSchema);
```

### 2.3 `models/DepGraph.js`

```js
import mongoose from 'mongoose';

const VulnSchema = new mongoose.Schema({
  id:          String,    // OSV ID e.g. 'GHSA-xxxx-xxxx'
  severity:    String,
  summary:     String,
  fixedIn:     String,
}, { _id: false });

const DepGraphSchema = new mongoose.Schema({
  repoFullName: { type: String, required: true, index: true },
  packageName:  { type: String, required: true },
  ecosystem:    { type: String },   // 'npm', 'pypi', 'maven'
  currentVersion: String,
  latestVersion:  String,
  isOutdated:   Boolean,
  vulns:        [VulnSchema],
  usedInFiles:  [String],           // filePaths that import this package
  lastChecked:  { type: Date, default: Date.now },
}, {
  timestamps: true
});

DepGraphSchema.index({ repoFullName: 1, packageName: 1 }, { unique: true });
DepGraphSchema.index({ 'vulns.0': 1 });  // fast filter: has any vulns

export const DepGraph = mongoose.model('DepGraph', DepGraphSchema);
```

### 2.4 `models/TokenCache.js`

```js
import mongoose from 'mongoose';

const TokenCacheSchema = new mongoose.Schema({
  contentHash:    { type: String, required: true, unique: true },
  filePath:       String,
  analysisResult: mongoose.Schema.Types.Mixed,   // raw finding array from AI
  model:          String,
  tokensUsed:     Number,
  expiresAt:      { type: Date, index: { expireAfterSeconds: 0 } },  // TTL index
}, {
  timestamps: true
});

// TTL: documents auto-delete when expiresAt is reached
// Set expiresAt = Date.now() + (30 * 24 * 60 * 60 * 1000) on insert

export const TokenCache = mongoose.model('TokenCache', TokenCacheSchema);
```

---

## Phase 3 — GitHub Utility (`utils/github.js`)

```js
import { Octokit } from '@octokit/rest';
import { config } from '../config/index.js';

const octokit = new Octokit({ auth: config.github.token });

export async function getRepoTree(owner, repo, branch) {
  const { data: ref } = await octokit.git.getRef({
    owner, repo, ref: `heads/${branch}`
  });
  const sha = ref.object.sha;
  const { data: tree } = await octokit.git.getTree({
    owner, repo, tree_sha: sha, recursive: 'true'
  });
  return tree.tree.filter(f => f.type === 'blob');
}

export async function getFileContent(owner, repo, path, ref) {
  const { data } = await octokit.repos.getContent({ owner, repo, path, ref });
  return Buffer.from(data.content, 'base64').toString('utf-8');
}

export async function getCommitDiff(owner, repo, commitSha) {
  const { data } = await octokit.repos.getCommit({ owner, repo, ref: commitSha });
  return data.files || [];  // array of { filename, patch, status, additions, deletions }
}

export async function postPrComment(owner, repo, prNumber, body) {
  return octokit.issues.createComment({ owner, repo, issue_number: prNumber, body });
}

export async function createIssue(owner, repo, title, body, labels) {
  return octokit.issues.create({ owner, repo, title, body, labels });
}

export async function getPrForCommit(owner, repo, commitSha) {
  const { data } = await octokit.repos.listPullRequestsAssociatedWithCommit({
    owner, repo, commit_sha: commitSha
  });
  return data[0] || null;
}
```

---

## Phase 4 — Knowledge Base Builder (`kb-builder.js`)

This is the most important module. It runs once on initial scan, then incrementally on each commit.

```js
import crypto from 'crypto';
import pLimit from 'p-limit';
import Anthropic from '@anthropic-ai/sdk';
import { KbChunk } from './models/KbChunk.js';
import { DepGraph } from './models/DepGraph.js';
import { getRepoTree, getFileContent } from './utils/github.js';
import { lookupVulns } from './utils/osv.js';
import { config } from './config/index.js';

const client = new Anthropic({ apiKey: config.ai.apiKey });
const limit = pLimit(config.scanner.maxConcurrentAiCalls);

// Files to skip entirely (not security-relevant, saves tokens)
const SKIP_EXTENSIONS = new Set([
  '.md', '.txt', '.png', '.jpg', '.svg', '.ico',
  '.lock', '.sum', '.mod', '.toml'
]);

// Files that always get deep AI summarization
const HIGH_PRIORITY_PATTERNS = [
  /auth/i, /jwt/i, /token/i, /session/i, /password/i, /secret/i,
  /crypto/i, /encrypt/i, /hash/i, /login/i, /oauth/i,
  /database/i, /db\./i, /query/i, /sql/i, /mongo/i,
  /middleware/i, /route/i, /handler/i, /controller/i,
  /env/i, /config/i, /\.env/
];

function isHighPriority(filePath) {
  return HIGH_PRIORITY_PATTERNS.some(p => p.test(filePath));
}

function getExtension(filePath) {
  return '.' + filePath.split('.').pop().toLowerCase();
}

function hashContent(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

async function summarizeFile(filePath, content, language) {
  const prompt = `You are a security-focused code analyst. Analyze this ${language} file and respond with ONLY a JSON object, no other text:

File: ${filePath}
Content:
\`\`\`${language}
${content.slice(0, 4000)}
\`\`\`

Respond with exactly this JSON structure:
{
  "summary": "one sentence describing what this file does (max 20 words)",
  "securityRelevance": "high|medium|low|none",
  "trustBoundaries": ["list", "of", "applicable", "tags"],
  "sensitivePatterns": ["jwt", "sql-query", "env-access", "file-io", "external-api", "crypto", "auth-check"]
}

trustBoundaries options: auth, external-input, db-write, db-read, file-io, network-out, crypto, session, env-access
Only include sensitivePatterns that are actually present in the code.`;

  const response = await client.messages.create({
    model: config.ai.modelTriage,
    max_tokens: 300,
    messages: [{ role: 'user', content: prompt }]
  });

  try {
    return JSON.parse(response.content[0].text);
  } catch {
    return { summary: 'Could not parse', securityRelevance: 'none', trustBoundaries: [], sensitivePatterns: [] };
  }
}

export async function buildFullKnowledgeBase(owner, repo, branch) {
  console.log(`[KB] Starting full scan of ${owner}/${repo} @ ${branch}`);
  const startTime = Date.now();

  const tree = await getRepoTree(owner, repo, branch);
  const repoFullName = `${owner}/${repo}`;

  let processed = 0, skipped = 0, aiCalls = 0;

  await Promise.all(tree.map(file => limit(async () => {
    const ext = getExtension(file.path);
    if (SKIP_EXTENSIONS.has(ext)) { skipped++; return; }

    try {
      const content = await getFileContent(owner, repo, file.path, branch);
      const contentHash = hashContent(content);

      // Check if already in KB with same hash
      const existing = await KbChunk.findOne({ repoFullName, filePath: file.path });
      if (existing && existing.contentHash === contentHash) { skipped++; return; }

      // Only summarize high-priority or previously flagged files
      let aiData = { summary: `${file.path} — not analyzed`, securityRelevance: 'none', trustBoundaries: [], sensitivePatterns: [] };
      const language = ext.replace('.', '');

      if (isHighPriority(file.path) || content.length < 8000) {
        aiData = await summarizeFile(file.path, content, language);
        aiCalls++;
      }

      await KbChunk.findOneAndUpdate(
        { repoFullName, filePath: file.path },
        {
          repoFullName, filePath: file.path, language, contentHash,
          lastUpdated: new Date(),
          ...aiData,
          summaryTokenCount: aiData.summary.split(' ').length
        },
        { upsert: true, new: true }
      );
      processed++;
    } catch (err) {
      console.error(`[KB] Error processing ${file.path}:`, err.message);
    }
  })));

  // Build dependency graph
  await buildDepGraph(owner, repo, branch, repoFullName);

  const duration = Date.now() - startTime;
  console.log(`[KB] Complete. Processed: ${processed}, Skipped: ${skipped}, AI calls: ${aiCalls}, Time: ${duration}ms`);
}

export async function updateKbForFiles(owner, repo, branch, changedFiles) {
  const repoFullName = `${owner}/${repo}`;
  for (const file of changedFiles) {
    if (file.status === 'removed') {
      await KbChunk.deleteOne({ repoFullName, filePath: file.filename });
      continue;
    }
    try {
      const content = await getFileContent(owner, repo, file.filename, branch);
      const contentHash = hashContent(content);
      const ext = getExtension(file.filename);
      const language = ext.replace('.', '');
      const aiData = await summarizeFile(file.filename, content, language);
      await KbChunk.findOneAndUpdate(
        { repoFullName, filePath: file.filename },
        { repoFullName, filePath: file.filename, language, contentHash, lastUpdated: new Date(), ...aiData },
        { upsert: true, new: true }
      );
    } catch (err) {
      console.error(`[KB] Update error for ${file.filename}:`, err.message);
    }
  }
}

async function buildDepGraph(owner, repo, branch, repoFullName) {
  try {
    const pkgContent = await getFileContent(owner, repo, 'package.json', branch);
    const pkg = JSON.parse(pkgContent);
    const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };

    for (const [name, version] of Object.entries(allDeps)) {
      const cleanVersion = version.replace(/[\^~>=<]/g, '');
      const vulns = await lookupVulns(name, cleanVersion, 'npm');
      await DepGraph.findOneAndUpdate(
        { repoFullName, packageName: name },
        { repoFullName, packageName: name, ecosystem: 'npm', currentVersion: cleanVersion, vulns, lastChecked: new Date() },
        { upsert: true }
      );
    }
  } catch {
    // No package.json or parse error — skip
  }
}
```

---

## Phase 5 — Diff Processor (`diff-processor.js`)

```js
import { KbChunk } from './models/KbChunk.js';
import { DepGraph } from './models/DepGraph.js';

export async function processDiff(repoFullName, changedFiles) {
  const result = {
    changedFilePaths: [],
    affectedKbChunks: [],
    affectedDeps: [],
    packageJsonChanged: false,
    patchByFile: {}
  };

  for (const file of changedFiles) {
    result.changedFilePaths.push(file.filename);
    if (file.patch) result.patchByFile[file.filename] = file.patch;
    if (file.filename === 'package.json' || file.filename === 'requirements.txt') {
      result.packageJsonChanged = true;
    }
  }

  // Fetch KB chunks for changed files
  result.affectedKbChunks = await KbChunk.find({
    repoFullName,
    filePath: { $in: result.changedFilePaths }
  }).lean();

  // Also find files that IMPORT the changed files (ripple effect)
  const importerChunks = await KbChunk.find({
    repoFullName,
    importsFrom: { $in: result.changedFilePaths }
  }).lean();

  // Merge, deduplicate
  const seen = new Set(result.affectedKbChunks.map(c => c.filePath));
  for (const chunk of importerChunks) {
    if (!seen.has(chunk.filePath)) {
      result.affectedKbChunks.push({ ...chunk, _isImporter: true });
      seen.add(chunk.filePath);
    }
  }

  // Fetch vulnerable deps if package.json changed
  if (result.packageJsonChanged) {
    result.affectedDeps = await DepGraph.find({ repoFullName, 'vulns.0': { $exists: true } }).lean();
  }

  return result;
}
```

---

## Phase 6 — Token Optimizer (`token-optimizer.js`)

```js
import crypto from 'crypto';
import { TokenCache } from './models/TokenCache.js';
import { config } from './config/index.js';

export function hashContent(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

export async function getCachedAnalysis(contentHash) {
  const cached = await TokenCache.findOne({ contentHash });
  return cached ? cached.analysisResult : null;
}

export async function setCachedAnalysis(contentHash, filePath, result, model, tokensUsed) {
  const ttlMs = config.scanner.tokenCacheTtlDays * 24 * 60 * 60 * 1000;
  await TokenCache.findOneAndUpdate(
    { contentHash },
    {
      contentHash, filePath, analysisResult: result, model, tokensUsed,
      expiresAt: new Date(Date.now() + ttlMs)
    },
    { upsert: true }
  );
}

export function routeModel(chunk) {
  // Use cheap model for low/none risk files, expensive model for high risk
  if (chunk.securityRelevance === 'high') return config.ai.modelDeep;
  if (chunk.securityRelevance === 'medium') return config.ai.modelTriage;
  return config.ai.modelTriage;
}

export function buildAnalysisContext(diffInfo, repoSnapshot) {
  // Assemble minimal prompt context — only what the AI needs
  const parts = [];

  // 1. Repo posture (global context, ~200 tokens)
  parts.push(`## Repository security posture\n${repoSnapshot}`);

  // 2. Changed files with their patches (diff only, not full file)
  for (const [filePath, patch] of Object.entries(diffInfo.patchByFile)) {
    const chunk = diffInfo.affectedKbChunks.find(c => c.filePath === filePath);
    const role = chunk?.summary || 'unknown role';
    const relevance = chunk?.securityRelevance || 'unknown';
    const patterns = chunk?.sensitivePatterns?.join(', ') || 'none';

    parts.push(`## File: ${filePath}
Role: ${role}
Security relevance: ${relevance}
Sensitive patterns: ${patterns}
Diff:
\`\`\`diff
${patch.slice(0, 2000)}
\`\`\``);
  }

  // 3. Importer context (brief — just summaries, no patches)
  const importers = diffInfo.affectedKbChunks.filter(c => c._isImporter);
  if (importers.length > 0) {
    parts.push(`## Files that import changed files (context only)\n` +
      importers.map(c => `- ${c.filePath}: ${c.summary}`).join('\n'));
  }

  // 4. Vulnerable deps (if package.json changed)
  if (diffInfo.affectedDeps.length > 0) {
    parts.push(`## Known vulnerable dependencies\n` +
      diffInfo.affectedDeps.map(d =>
        `- ${d.packageName}@${d.currentVersion}: ${d.vulns.map(v => v.id).join(', ')}`
      ).join('\n'));
  }

  return parts.join('\n\n---\n\n');
}
```

---

## Phase 7 — AI Analyzer (`ai-analyzer.js`)

```js
import Anthropic from '@anthropic-ai/sdk';
import pLimit from 'p-limit';
import { getCachedAnalysis, setCachedAnalysis, hashContent, routeModel, buildAnalysisContext } from './token-optimizer.js';
import { config } from './config/index.js';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const systemPrompt = readFileSync(join(__dirname, '../prompts/system.md'), 'utf-8');
const client = new Anthropic({ apiKey: config.ai.apiKey });
const limit = pLimit(config.scanner.maxConcurrentAiCalls);

const ANALYSIS_PROMPT = `Analyze the following code diff for security vulnerabilities.

{CONTEXT}

Respond ONLY with a JSON array of findings. If no vulnerabilities found, respond with [].
Each finding must follow this exact structure:
{
  "filePath": "path/to/file.js",
  "lineStart": 42,
  "lineEnd": 45,
  "severity": "critical|high|medium|low|info",
  "category": "sql-injection|xss|hardcoded-secret|auth-bypass|path-traversal|ssrf|insecure-dependency|crypto-weakness|data-exposure|command-injection|other",
  "description": "What the vulnerability is and why it is dangerous",
  "recommendation": "Specific fix recommendation",
  "confidence": "high|medium|low",
  "cweId": "CWE-XX"
}`;

export async function analyzeCommit(repoFullName, diffInfo, repoSnapshot) {
  const allFindings = [];
  let totalTokens = 0;
  let cacheHits = 0;

  // Check cache for each changed file individually
  const uncachedFiles = [];
  for (const filePath of diffInfo.changedFilePaths) {
    const patch = diffInfo.patchByFile[filePath];
    if (!patch) continue;

    const contentHash = hashContent(patch);
    const cached = await getCachedAnalysis(contentHash);

    if (cached) {
      allFindings.push(...cached);
      cacheHits++;
    } else {
      uncachedFiles.push({ filePath, patch, contentHash });
    }
  }

  // Batch uncached files into groups (to stay under context window)
  const batches = batchFiles(uncachedFiles, diffInfo.affectedKbChunks);

  await Promise.all(batches.map(batch => limit(async () => {
    const batchDiffInfo = {
      ...diffInfo,
      patchByFile: Object.fromEntries(batch.map(f => [f.filePath, f.patch])),
      affectedKbChunks: diffInfo.affectedKbChunks.filter(c =>
        batch.some(f => f.filePath === c.filePath)
      )
    };

    const context = buildAnalysisContext(batchDiffInfo, repoSnapshot);
    const prompt = ANALYSIS_PROMPT.replace('{CONTEXT}', context);

    // Route to appropriate model based on highest-risk file in batch
    const maxRisk = batch.reduce((max, f) => {
      const chunk = diffInfo.affectedKbChunks.find(c => c.filePath === f.filePath);
      if (!chunk) return max;
      const rankMap = { high: 3, medium: 2, low: 1, none: 0 };
      return (rankMap[chunk.securityRelevance] || 0) > (rankMap[max] || 0) ? chunk.securityRelevance : max;
    }, 'none');

    const modelChunk = { securityRelevance: maxRisk };
    const model = routeModel(modelChunk);

    try {
      const response = await client.messages.create({
        model,
        max_tokens: 1000,
        system: systemPrompt,
        messages: [{ role: 'user', content: prompt }]
      });

      const text = response.content[0].text;
      const findings = JSON.parse(text.replace(/```json|```/g, '').trim());
      totalTokens += response.usage.input_tokens + response.usage.output_tokens;

      // Cache results per file
      for (const f of batch) {
        const fileFi = findings.filter(fn => fn.filePath === f.filePath);
        await setCachedAnalysis(f.contentHash, f.filePath, fileFi, model, 0);
      }

      allFindings.push(...findings);
    } catch (err) {
      console.error('[Analyzer] Error:', err.message);
    }
  })));

  return { findings: allFindings, tokensUsed: totalTokens, cacheHits };
}

function batchFiles(files, kbChunks, maxTokensPerBatch = 3000) {
  // Simple greedy batching by estimated token count
  const batches = [];
  let current = [];
  let currentTokens = 0;

  for (const file of files) {
    const estTokens = Math.ceil(file.patch.length / 4);
    if (current.length > 0 && currentTokens + estTokens > maxTokensPerBatch) {
      batches.push(current);
      current = [];
      currentTokens = 0;
    }
    current.push(file);
    currentTokens += estTokens;
  }
  if (current.length > 0) batches.push(current);
  return batches;
}
```

---

## Phase 8 — Reporter (`reporter.js`)

```js
import { postPrComment, createIssue, getPrForCommit } from './utils/github.js';
import { config } from './config/index.js';

const SEVERITY_EMOJI = {
  critical: '🔴',
  high: '🟠',
  medium: '🟡',
  low: '🔵',
  info: '⚪'
};

function formatFindingsMarkdown(findings, commitSha, metrics) {
  const critical = findings.filter(f => f.severity === 'critical');
  const high = findings.filter(f => f.severity === 'high');
  const medium = findings.filter(f => f.severity === 'medium');
  const low = findings.filter(f => ['low', 'info'].includes(f.severity));

  let md = `## 🛡️ Repo Sentinel Security Report\n\n`;
  md += `**Commit:** \`${commitSha.slice(0, 8)}\` | `;
  md += `**Findings:** ${findings.length} | `;
  md += `**Tokens used:** ${metrics.tokensUsed} (${metrics.cacheHits} cache hits)\n\n`;

  if (findings.length === 0) {
    md += `✅ No security vulnerabilities detected in this commit.\n`;
    return md;
  }

  const renderGroup = (label, items) => {
    if (!items.length) return '';
    let s = `### ${label} (${items.length})\n\n`;
    for (const f of items) {
      s += `**${SEVERITY_EMOJI[f.severity]} ${f.category}** in \`${f.filePath}\``;
      if (f.lineStart) s += ` (line ${f.lineStart}–${f.lineEnd})`;
      s += `\n> ${f.description}\n\n`;
      s += `**Fix:** ${f.recommendation}\n\n`;
      if (f.cweId) s += `*${f.cweId} · Confidence: ${f.confidence}*\n\n`;
      s += `---\n\n`;
    }
    return s;
  };

  md += renderGroup('🔴 Critical', critical);
  md += renderGroup('🟠 High', high);
  md += renderGroup('🟡 Medium', medium);
  if (low.length) md += `<details><summary>🔵 Low / Info (${low.length})</summary>\n\n${renderGroup('', low)}</details>\n\n`;

  return md;
}

export async function report(owner, repo, commitSha, findings, metrics) {
  const body = formatFindingsMarkdown(findings, commitSha, metrics);
  const mode = config.reporting.mode;

  if (mode === 'pr_comment' || mode === 'both') {
    const pr = await getPrForCommit(owner, repo, commitSha);
    if (pr) {
      await postPrComment(owner, repo, pr.number, body);
      console.log(`[Reporter] Posted PR comment on #${pr.number}`);
    }
  }

  if (mode === 'issue' || mode === 'both') {
    const hasHighSeverity = findings.some(f => ['critical', 'high'].includes(f.severity));
    if (hasHighSeverity) {
      const title = `[Security] ${findings.filter(f => ['critical','high'].includes(f.severity)).length} high+ findings in ${commitSha.slice(0,8)}`;
      await createIssue(owner, repo, title, body, ['security', 'automated']);
      console.log(`[Reporter] Created security issue`);
    }
  }

  if (config.reporting.slackWebhook) {
    const summary = findings.length === 0
      ? `✅ Clean commit \`${commitSha.slice(0,8)}\``
      : `${SEVERITY_EMOJI[findings[0].severity]} ${findings.length} findings in \`${commitSha.slice(0,8)}\``;
    await fetch(config.reporting.slackWebhook, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: summary })
    });
  }
}
```

---

## Phase 9 — Webhook Server (`webhook.js`)

```js
import express from 'express';
import crypto from 'crypto';
import mongoose from 'mongoose';
import { Queue, Worker } from 'bullmq';
import IORedis from 'ioredis';
import { config } from './config/index.js';
import { getCommitDiff } from './utils/github.js';
import { processDiff } from './diff-processor.js';
import { analyzeCommit } from './ai-analyzer.js';
import { updateKbForFiles } from './kb-builder.js';
import { report } from './reporter.js';
import { ScanResult } from './models/ScanResult.js';

const app = express();
app.use(express.json({ verify: (req, _, buf) => { req.rawBody = buf; } }));

await mongoose.connect(config.mongodb.uri);
console.log('[DB] MongoDB connected');

const redis = new IORedis(config.redis.url, { maxRetriesPerRequest: null });
const scanQueue = new Queue('scans', { connection: redis });

// Verify GitHub webhook HMAC signature
function verifySignature(req) {
  const sig = req.headers['x-hub-signature-256'];
  if (!sig) return false;
  const expected = 'sha256=' + crypto
    .createHmac('sha256', config.github.webhookSecret)
    .update(req.rawBody)
    .digest('hex');
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

app.post('/webhook', async (req, res) => {
  if (!verifySignature(req)) return res.status(401).json({ error: 'Invalid signature' });

  const event = req.headers['x-github-event'];
  if (event !== 'push') return res.status(200).json({ ignored: true });

  const payload = req.body;
  const branch = payload.ref?.replace('refs/heads/', '');
  if (branch !== config.github.branch) return res.status(200).json({ ignored: true });

  const commitSha = payload.after;
  const pushedBy = payload.pusher?.name;

  // Enqueue — respond immediately to GitHub
  await scanQueue.add('scan', {
    owner: config.github.owner,
    repo: config.github.repo,
    branch,
    commitSha,
    pushedBy
  }, {
    attempts: 3,
    backoff: { type: 'exponential', delay: 5000 }
  });

  res.status(202).json({ queued: commitSha });
});

app.get('/health', (_, res) => res.json({ status: 'ok' }));

// Worker processes scan jobs
const worker = new Worker('scans', async (job) => {
  const { owner, repo, branch, commitSha, pushedBy } = job.data;
  const repoFullName = `${owner}/${repo}`;
  const startTime = Date.now();

  const scanDoc = await ScanResult.create({
    repoFullName, commitSha, branch, pushedBy, status: 'running'
  });

  try {
    // 1. Get diff
    const changedFiles = await getCommitDiff(owner, repo, commitSha);

    // 2. Process diff against KB
    const diffInfo = await processDiff(repoFullName, changedFiles);

    // 3. Get repo snapshot for context
    const { KbChunk } = await import('./models/KbChunk.js');
    const highRiskChunks = await KbChunk.find({ repoFullName, securityRelevance: 'high' }).lean();
    const repoSnapshot = highRiskChunks.map(c => `${c.filePath}: ${c.summary}`).join('\n');

    // 4. Run AI analysis
    const { findings, tokensUsed, cacheHits } = await analyzeCommit(repoFullName, diffInfo, repoSnapshot);

    // 5. Update KB for changed files
    await updateKbForFiles(owner, repo, branch, changedFiles);

    // 6. Determine highest severity
    const severityRank = { critical: 5, high: 4, medium: 3, low: 2, info: 1, none: 0 };
    const highestSeverity = findings.reduce((max, f) =>
      (severityRank[f.severity] || 0) > (severityRank[max] || 0) ? f.severity : max
    , 'none');

    // 7. Save results
    await ScanResult.findByIdAndUpdate(scanDoc._id, {
      findings,
      findingCount: findings.length,
      highestSeverity,
      tokensUsed,
      cacheHits,
      filesScanned: diffInfo.changedFilePaths.length - cacheHits,
      filesSkipped: cacheHits,
      scanDurationMs: Date.now() - startTime,
      status: 'complete'
    });

    // 8. Report findings
    await report(owner, repo, commitSha, findings, { tokensUsed, cacheHits });

  } catch (err) {
    console.error('[Worker] Scan failed:', err);
    await ScanResult.findByIdAndUpdate(scanDoc._id, { status: 'failed', error: err.message });
    throw err;
  }
}, { connection: redis });

app.listen(config.scanner.port, () => {
  console.log(`[Webhook] Listening on port ${config.scanner.port}`);
});
```

---

## Phase 10 — CLI Scanner (`scanner.js`)

```js
#!/usr/bin/env node
import mongoose from 'mongoose';
import { config } from './config/index.js';
import { buildFullKnowledgeBase } from './kb-builder.js';

await mongoose.connect(config.mongodb.uri);
console.log('[DB] MongoDB connected');

const { owner, repo, branch } = config.github;
console.log(`\nStarting full knowledge base build for ${owner}/${repo} @ ${branch}\n`);

await buildFullKnowledgeBase(owner, repo, branch);

await mongoose.disconnect();
console.log('\n[Done] Knowledge base ready. Start webhook server with: npm start');
process.exit(0);
```

---

## Phase 11 — AI System Prompt (`prompts/system.md`)

```markdown
You are an expert application security engineer specializing in code vulnerability detection.
Your role is to analyze code diffs and identify security vulnerabilities.

Core responsibilities:
- Detect OWASP Top 10 vulnerabilities in code changes
- Identify hardcoded secrets, credentials, and sensitive data exposure
- Flag insecure cryptographic implementations
- Detect injection vulnerabilities (SQL, command, LDAP, XPath, NoSQL)
- Identify broken authentication and authorization patterns
- Spot SSRF, path traversal, and open redirect vulnerabilities
- Flag insecure dependencies and supply chain risks

Output rules:
- ALWAYS respond with valid JSON only — no prose, no markdown, no preamble
- Only report genuine vulnerabilities with high or medium confidence
- Do not report style issues, performance problems, or non-security concerns
- Include CWE ID when applicable
- Line numbers refer to the post-patch state of the file
- If the diff does not introduce or expose any vulnerability, return an empty array []
```

---

## Phase 12 — Docker Compose (local dev)

```yaml
version: '3.8'
services:
  mongodb:
    image: mongo:7
    ports:
      - "27017:27017"
    volumes:
      - mongo_data:/data/db

  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"

volumes:
  mongo_data:
```

---

## Phase 13 — package.json scripts

```json
{
  "name": "repo-sentinel",
  "version": "1.0.0",
  "type": "module",
  "scripts": {
    "scan":    "node src/scanner.js",
    "start":   "node src/webhook.js",
    "dev":     "nodemon src/webhook.js",
    "test":    "jest",
    "docker":  "docker-compose up -d"
  }
}
```

---

## Build Order (recommended)

| Step | Action | Validates |
|------|---------|-----------|
| 1 | `npm install` + `.env` setup | Config loads cleanly |
| 2 | `npm run docker` | MongoDB + Redis running |
| 3 | Implement `models/` | Schemas connect, indexes create |
| 4 | Implement `utils/github.js` | Can fetch repo tree + file content |
| 5 | Implement `kb-builder.js` | `npm run scan` populates `kb_chunks` |
| 6 | Implement `token-optimizer.js` | Cache reads/writes work |
| 7 | Implement `ai-analyzer.js` | Test single-file analysis |
| 8 | Implement `reporter.js` | PR comment posts correctly |
| 9 | Implement `webhook.js` | End-to-end test with ngrok |
| 10 | Load test | 10 rapid commits, verify queue handles them |

---

## Token Cost Reference

| Scan type | Files changed | Cache state | Estimated tokens |
|-----------|---------------|-------------|-----------------|
| Hotfix (1 file) | 1 | cold | ~400 |
| Normal commit | 3–5 | warm | ~200–600 |
| Normal commit | 3–5 | cold | ~800–1,500 |
| Large PR | 20+ | mixed | ~3,000–6,000 |
| Full initial scan (summary only) | all | n/a | ~15,000–50,000 (one-time) |
