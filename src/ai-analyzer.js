import pLimit from 'p-limit';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { getCachedAnalysis, setCachedAnalysis, hashContent, routeModel, buildAnalysisContext } from './token-optimizer.js';
import { getAIClient } from './utils/ai-client.js';
import { getFileContent } from './utils/github.js';
import { ScanResult } from '../models/ScanResult.js';
import { config } from '../config/index.js';
import { logger } from './utils/logger.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const systemPrompt = readFileSync(join(__dirname, '../prompts/system.md'), 'utf-8');

const ANALYSIS_PROMPT = `Analyze the following code diff for security vulnerabilities.

{CONTEXT}

Respond ONLY with a JSON array of findings. If no vulnerabilities found, respond with [].
Each finding must follow this exact structure:
{
  "type": "Vulnerability Name (e.g. SQL Injection)",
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

/**
 * Analyze a commit for security vulnerabilities.
 * Uses caching, batching, and model routing for token optimization.
 *
 * @param {string} repoFullName  "owner/repo"
 * @param {object} diffInfo      from processDiff()
 * @param {string} repoSnapshot  high-risk file summaries for context
 * @param {string} scanId        ScanResult ID for progress tracking
 * @returns {{ findings, tokensUsed, cacheHits }}
 */
export async function analyzeCommit(repoFullName, diffInfo, repoSnapshot, scanId) {
    const ai = getAIClient();
    const limit = pLimit(config.scanner.maxConcurrentAiCalls);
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
    const batches = batchFiles(uncachedFiles);

    await Promise.all(batches.map(batch => limit(async () => {
        const batchDiffInfo = {
            ...diffInfo,
            patchByFile: Object.fromEntries(batch.map(f => [f.filePath, f.patch])),
            affectedKbChunks: diffInfo.affectedKbChunks.filter(c =>
                batch.some(f => f.filePath === c.filePath)
            ),
        };

        const context = buildAnalysisContext(batchDiffInfo, repoSnapshot);
        const prompt = ANALYSIS_PROMPT.replace('{CONTEXT}', context);

        // Route to appropriate model based on highest-risk file in batch
        const severityRank = { high: 3, medium: 2, low: 1, none: 0 };
        const maxRisk = batch.reduce((max, f) => {
            const chunk = diffInfo.affectedKbChunks.find(c => c.filePath === f.filePath);
            if (!chunk) return max;
            return (severityRank[chunk.securityRelevance] || 0) > (severityRank[max] || 0)
                ? chunk.securityRelevance : max;
        }, 'none');

        const model = routeModel({ securityRelevance: maxRisk });

        try {
            const response = await ai.chat({
                model,
                systemPrompt,
                userPrompt: prompt,
                maxTokens: 1000,
            });

            const text = response.text.replace(/```json|```/g, '').trim();
            const findings = JSON.parse(text);
            totalTokens += response.inputTokens + response.outputTokens;

            // Increment processed files
            if (scanId) {
                await ScanResult.updateOne({ _id: scanId }, {
                    $inc: { processedFiles: batch.length }
                });
            }

            // Cache results per file
            for (const f of batch) {
                const fileFindings = findings.filter(fn => fn.filePath === f.filePath);
                await setCachedAnalysis(f.contentHash, f.filePath, fileFindings, model, 0);
            }

            allFindings.push(...findings);
        } catch (err) {
            logger.error({ err: err.message, batchSize: batch.length }, 'AI analysis batch failed');
            throw err; // Fail the whole scan if a batch fails
        }
    })));

    logger.info({
        findings: allFindings.length,
        tokensUsed: totalTokens,
        cacheHits,
        uncachedFiles: uncachedFiles.length,
    }, 'Commit analysis complete');

    return { findings: allFindings, tokensUsed: totalTokens, cacheHits };
}

/**
 * Token-efficient verification of previous findings against updated file content.
 * Instead of re-scanning entire files (~2000 tokens each), sends a minimal
 * verification prompt (~200 tokens) asking only "is this specific finding still present?"
 *
 * Findings are grouped by file to minimize API calls.
 *
 * @param {string} repoFullName   "owner/repo"
 * @param {Array}  findings       previous findings to verify
 * @param {Array}  changedFiles   changed files from diff [{ filename, patch, ... }]
 * @param {string} token          GitHub token for fetching file content
 * @param {string} scanId         ScanResult ID for progress tracking
 * @returns {{ resolved: Array, stillPresent: Array, tokensUsed: number }}
 */
export async function verifyFindings(repoFullName, findings, changedFiles, token, scanId) {
    const ai = getAIClient();
    const resolved = [];
    const stillPresent = [];
    let tokensUsed = 0;

    // Group findings by file path for batch verification
    const byFile = new Map();
    for (const f of findings) {
        if (!byFile.has(f.filePath)) byFile.set(f.filePath, []);
        byFile.get(f.filePath).push(f);
    }

    // Check each file's findings
    for (const [filePath, fileFindings] of byFile) {
        const changedFile = changedFiles.find(cf => cf.filename === filePath);

        // If file was deleted, all its findings are resolved
        if (changedFile?.status === 'removed') {
            resolved.push(...fileFindings);
            continue;
        }

        // Build a compact verification prompt — much cheaper than full scan
        const findingSummaries = fileFindings.map((f, i) =>
            `[${i}] ${f.type} in ${f.filePath}:${f.lineStart || '?'} — ${f.description?.slice(0, 120)}`
        ).join('\n');

        // Use the diff patch (already available, no extra API call)
        const patch = changedFile?.patch || '';

        const verifyPrompt = `You are verifying whether previously-found security issues are STILL PRESENT after code changes.

Here is the diff for \`${filePath}\`:
\`\`\`diff
${patch.slice(0, 3000)}
\`\`\`

Previously found issues:
${findingSummaries}

For EACH issue, determine if it is still present or resolved based on the diff.
Respond with ONLY a JSON array of objects:
[{"index": 0, "resolved": true}, {"index": 1, "resolved": false}, ...]`;

        try {
            // Always use cheap triage model for verification
            const response = await ai.chat({
                model: config.ai.modelTriage,
                systemPrompt: 'You are a security auditor verifying if previously found issues are fixed. Be precise. Respond only with JSON.',
                userPrompt: verifyPrompt,
                maxTokens: 500,
            });

            tokensUsed += (response.inputTokens || 0) + (response.outputTokens || 0);

            let text = response.text.trim();
            const firstBracket = text.indexOf('[');
            const lastBracket = text.lastIndexOf(']');
            if (firstBracket !== -1 && lastBracket !== -1) {
                text = text.substring(firstBracket, lastBracket + 1);
            }

            const results = JSON.parse(text);

            for (const result of results) {
                const finding = fileFindings[result.index];
                if (!finding) continue;

                if (result.resolved) {
                    resolved.push(finding);
                } else {
                    stillPresent.push(finding);
                }
            }

            // Handle any findings not covered in the AI response (assume still present)
            const coveredIndices = new Set(results.map(r => r.index));
            for (let i = 0; i < fileFindings.length; i++) {
                if (!coveredIndices.has(i)) {
                    stillPresent.push(fileFindings[i]);
                }
            }

        } catch (err) {
            logger.warn({ filePath, error: err.message }, 'Verification failed for file — assuming findings still present');
            stillPresent.push(...fileFindings);
        }
    }

    logger.info({
        resolved: resolved.length,
        stillPresent: stillPresent.length,
        tokensUsed,
    }, 'Finding verification complete');

    return { resolved, stillPresent, tokensUsed };
}

/**
 * Greedy batching by estimated token count.
 * Groups files into batches of ~3000 tokens max.
 */
function batchFiles(files, maxTokensPerBatch = 3000) {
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
