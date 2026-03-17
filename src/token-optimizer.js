import crypto from 'crypto';
import { TokenCache } from '../models/TokenCache.js';
import { config } from '../config/index.js';

/**
 * SHA256 hash of content — used as cache key.
 */
export function hashContent(content) {
    return crypto.createHash('sha256').update(content).digest('hex');
}

/**
 * Check cache for a prior analysis result by content hash.
 * Returns the finding array or null if not cached.
 */
export async function getCachedAnalysis(contentHash) {
    const cached = await TokenCache.findOne({ contentHash });
    return cached ? cached.analysisResult : null;
}

/**
 * Store an analysis result in the cache with TTL.
 */
export async function setCachedAnalysis(contentHash, filePath, result, model, tokensUsed) {
    const ttlMs = config.scanner.tokenCacheTtlDays * 24 * 60 * 60 * 1000;
    await TokenCache.findOneAndUpdate(
        { contentHash },
        {
            contentHash, filePath, analysisResult: result, model, tokensUsed,
            expiresAt: new Date(Date.now() + ttlMs),
        },
        { upsert: true, returnDocument: 'after' }
    );
}

/**
 * Route to appropriate model based on security relevance.
 * High-risk files → expensive deep model, everything else → cheap triage model.
 */
export function routeModel(chunk) {
    if (chunk.securityRelevance === 'high') return config.ai.modelDeep;
    return config.ai.modelTriage;
}

/**
 * Assemble minimal prompt context from diff info.
 * Only includes diffs (not full files), KB summaries, and vuln deps.
 */
export function buildAnalysisContext(diffInfo, repoSnapshot) {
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
    if (diffInfo.affectedDeps?.length > 0) {
        parts.push(`## Known vulnerable dependencies\n` +
            diffInfo.affectedDeps.map(d =>
                `- ${d.packageName}@${d.currentVersion}: ${d.vulns.map(v => v.id).join(', ')}`
            ).join('\n'));
    }

    return parts.join('\n\n---\n\n');
}
