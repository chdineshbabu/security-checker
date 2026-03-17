import crypto from 'crypto';
import pLimit from 'p-limit';
import { KbChunk } from '../models/KbChunk.js';
import { DepGraph } from '../models/DepGraph.js';
import { getRepoTree, getFileContent } from './utils/github.js';
import { lookupVulns } from './utils/osv.js';
import { getAIClient } from './utils/ai-client.js';
import { config } from '../config/index.js';
import { logger } from './utils/logger.js';

// Limit is now created per-run to respect dynamic config changes
// const limit = pLimit(config.scanner.maxConcurrentAiCalls);

// Files to skip entirely (not security-relevant, saves tokens)
const SKIP_EXTENSIONS = new Set([
    '.md', '.txt', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
    '.lock', '.sum', '.mod', '.toml', '.yaml', '.yml', '.css', '.scss',
    '.map', '.woff', '.woff2', '.ttf', '.eot',
    '.docx', '.pdf', '.zip', '.gz', '.tar', '.exe', '.bin', '.xlsx',
]);

// Files that always get deep AI summarization
const HIGH_PRIORITY_PATTERNS = [
    /auth/i, /jwt/i, /token/i, /session/i, /password/i, /secret/i,
    /crypto/i, /encrypt/i, /hash/i, /login/i, /oauth/i,
    /database/i, /db\./i, /query/i, /sql/i, /mongo/i,
    /middleware/i, /route/i, /handler/i, /controller/i,
    /env/i, /config/i, /\.env/,
];

function isHighPriority(filePath) {
    return HIGH_PRIORITY_PATTERNS.some(p => p.test(filePath));
}

function getExtension(filePath) {
    const parts = filePath.split('.');
    return parts.length > 1 ? '.' + parts.pop().toLowerCase() : '';
}

function extractImports(content, language) {
    const imports = new Set();
    if (['js', 'jsx', 'ts', 'tsx'].includes(language)) {
        // Simple regex for import/require
        const esmRegex = /from\s+['"]([^'"]+)['"]/g;
        const cjsRegex = /require\(['"]([^'"]+)['"]\)/g;
        let match;
        while ((match = esmRegex.exec(content)) !== null) imports.add(match[1]);
        while ((match = cjsRegex.exec(content)) !== null) imports.add(match[1]);
    }
    return Array.from(imports);
}

function hashContent(content) {
    return crypto.createHash('sha256').update(content).digest('hex');
}

/**
 * Use the unified AI client to summarize a single file for the KB.
 */
async function summarizeFile(filePath, content, language) {
    const ai = getAIClient();

    const systemPrompt = `You are a security-focused code analyst. 
Your task is to summarize code files for a knowledge base.
You MUST respond ONLY with a valid JSON object.
NO markdown formatting, NO preamble, NO explanations.`;

    const userPrompt = `File: ${filePath}
Language: ${language}
Content (first 4KB):
\`\`\`${language}
${content.slice(0, 4000)}
\`\`\`

Respond with this exact JSON structure:
{
  "summary": "one sentence describing what this file does (max 20 words)",
  "securityRelevance": "high|medium|low|none",
  "trustBoundaries": ["auth", "external-input", "db-write", "db-read", "file-io", "network-out", "crypto", "session", "env-access"],
  "sensitivePatterns": ["jwt", "sql-query", "env-access", "file-io", "external-api", "crypto", "auth-check"]
}

Rule: Only include elements from trustBoundaries and sensitivePatterns that are actually present in the provided code.`;

    const response = await ai.chat({
        model: config.ai.modelTriage,
        systemPrompt,
        userPrompt,
        maxTokens: 500,
    });

    try {
        let text = response.text.trim();

        // Robust JSON extraction: Find the first { and last }
        const firstBrace = text.indexOf('{');
        const lastBrace = text.lastIndexOf('}');
        if (firstBrace !== -1 && lastBrace !== -1) {
            text = text.substring(firstBrace, lastBrace + 1);
        }

        return JSON.parse(text);
    } catch (err) {
        logger.warn({ filePath, error: err.message, raw: response.text.slice(0, 100) }, 'Failed to parse AI summary response');
        return { summary: 'Analysis failed (parse error)', securityRelevance: 'none', trustBoundaries: [], sensitivePatterns: [] };
    }
}

/**
 * Build the full knowledge base by scanning the entire repo tree.
 * Run once on initial setup via UI.
 */
export async function buildFullKnowledgeBase(projectId, owner, repo, branch, token) {
    logger.info({ projectId, owner, repo, branch }, 'Starting full KB build');
    const startTime = Date.now();

    const tree = await getRepoTree(owner, repo, branch, token);
    const repoFullName = `${owner}/${repo}`;
    const limit = pLimit(config.scanner.maxConcurrentAiCalls);

    let processed = 0, skipped = 0, aiCalls = 0;

    await Promise.all(tree.map(file => limit(async () => {
        const ext = getExtension(file.path);
        if (SKIP_EXTENSIONS.has(ext)) { skipped++; return; }

        try {
            const content = await getFileContent(owner, repo, file.path, branch, token);
            if (!content) return;
            const contentHash = hashContent(content);

            // Check if already in KB with same hash — skip if unchanged
            const existing = await KbChunk.findOne({ projectId, filePath: file.path });
            if (existing && existing.contentHash === contentHash) { skipped++; return; }

            // Only summarize high-priority or small files
            let aiData = {
                summary: `${file.path} — not analyzed`,
                securityRelevance: 'none',
                trustBoundaries: [],
                sensitivePatterns: [],
            };
            const language = ext.replace('.', '');
            const importsFrom = extractImports(content, language);

            if (isHighPriority(file.path) || content.length < 8000) {
                aiData = await summarizeFile(file.path, content, language);
                aiCalls++;
            }

            await KbChunk.findOneAndUpdate(
                { projectId, filePath: file.path },
                {
                    projectId, repoFullName, filePath: file.path, language, contentHash,
                    lastUpdated: new Date(),
                    ...aiData,
                    importsFrom,
                    summaryTokenCount: Math.ceil((aiData.summary || '').length / 4),
                },
                { upsert: true, returnDocument: 'after' }
            );
            processed++;
        } catch (err) {
            logger.error({ filePath: file.path, err: err.message }, 'Error processing file');
        }
    })));

    // Build dependency graph
    await buildDepGraph(owner, repo, branch, repoFullName, token);

    const duration = Date.now() - startTime;
    logger.info({ processed, skipped, aiCalls, durationMs: duration }, 'Full KB build complete');
}

/**
 * Incrementally update KB for files changed in a commit.
 * Called after every scan to keep KB current.
 */
export async function updateKbForFiles(projectId, owner, repo, branch, changedFiles, token) {
    const repoFullName = `${owner}/${repo}`;

    for (const file of changedFiles) {
        if (file.status === 'removed') {
            await KbChunk.deleteOne({ projectId, filePath: file.filename });
            logger.info({ filePath: file.filename }, 'KB chunk removed');
            continue;
        }

        try {
            const content = await getFileContent(owner, repo, file.filename, branch, token);
            if (!content) continue;
            const contentHash = hashContent(content);
            const ext = getExtension(file.filename);
            const language = ext.replace('.', '');
            const aiData = await summarizeFile(file.filename, content, language);

            await KbChunk.findOneAndUpdate(
                { projectId, filePath: file.filename },
                {
                    projectId, repoFullName, filePath: file.filename, language, contentHash,
                    lastUpdated: new Date(),
                    ...aiData,
                    summaryTokenCount: Math.ceil((aiData.summary || '').length / 4),
                },
                { upsert: true, returnDocument: 'after' }
            );
        } catch (err) {
            logger.error({ filePath: file.filename, err: err.message }, 'KB update error');
        }
    }
}

/**
 * Build dependency graph from package.json, checking OSV for known vulns.
 */
async function buildDepGraph(owner, repo, branch, repoFullName, token) {
    try {
        const pkgContent = await getFileContent(owner, repo, 'package.json', branch, token);
        const pkg = JSON.parse(pkgContent);
        const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };

        for (const [name, version] of Object.entries(allDeps)) {
            const cleanVersion = version.replace(/[\^~>=<]/g, '');
            const vulns = await lookupVulns(name, cleanVersion, 'npm');

            await DepGraph.findOneAndUpdate(
                { repoFullName, packageName: name },
                {
                    repoFullName, packageName: name, ecosystem: 'npm',
                    currentVersion: cleanVersion, vulns, lastChecked: new Date(),
                },
                { upsert: true }
            );
        }

        logger.info({ depCount: Object.keys(allDeps).length }, 'Dependency graph built');
    } catch (err) {
        logger.warn({ err: err.message }, 'Could not build dependency graph (no package.json?)');
    }
}
