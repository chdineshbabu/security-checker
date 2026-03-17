import pLimit from 'p-limit';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { getCachedAnalysis, setCachedAnalysis, hashContent, routeModel, buildAnalysisContext } from './token-optimizer.js';
import { getAIClient } from './utils/ai-client.js';
import { ScanResult } from '../models/ScanResult.js';
import { config } from '../config/index.js';
import { logger } from './utils/logger.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const systemPrompt = readFileSync(join(__dirname, '../prompts/system.md'), 'utf-8');
// Concurrency limit moved inside analyzeCommit function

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
