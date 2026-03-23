import pLimit from 'p-limit';
import { getRepoTree, getFileContent } from './utils/github.js';
import { getAIClient } from './utils/ai-client.js';
import { Project } from '../models/Project.js';
import { ScanResult } from '../models/ScanResult.js';
import { config } from '../config/index.js';
import { logger } from './utils/logger.js';

// Files to skip (not security-relevant)
const SKIP_EXTENSIONS = new Set([
    '.md', '.txt', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
    '.lock', '.sum', '.mod', '.toml', '.yaml', '.yml', '.css', '.scss',
    '.map', '.woff', '.woff2', '.ttf', '.eot',
    '.docx', '.pdf', '.zip', '.gz', '.tar', '.exe', '.bin', '.xlsx',
    '.mp4', '.mp3', '.wav', '.avi', '.mov',
]);

// Files that deserve deeper security analysis
const HIGH_PRIORITY_PATTERNS = [
    /auth/i, /jwt/i, /token/i, /session/i, /password/i, /secret/i,
    /crypto/i, /encrypt/i, /hash/i, /login/i, /oauth/i,
    /database/i, /db\./i, /query/i, /sql/i, /mongo/i,
    /middleware/i, /route/i, /handler/i, /controller/i,
    /env/i, /config/i, /\.env/, /\.sol/,
    /payment/i, /stripe/i, /webhook/i, /api/i,
];

function isHighPriority(filePath) {
    return HIGH_PRIORITY_PATTERNS.some(p => p.test(filePath));
}

function getExtension(filePath) {
    const parts = filePath.split('.');
    return parts.length > 1 ? '.' + parts.pop().toLowerCase() : '';
}

const SECURITY_SYSTEM_PROMPT = `You are an expert application security engineer.
Your job is to analyze source code files for security vulnerabilities.

You MUST detect:
- OWASP Top 10 vulnerabilities
- Hardcoded secrets, credentials, API keys, passwords
- SQL/NoSQL injection, command injection, XSS
- Broken authentication and authorization
- Insecure cryptographic implementations
- SSRF, path traversal, open redirect
- Insecure file operations
- Missing input validation
- Exposed sensitive data in logs or responses
- Smart contract vulnerabilities (reentrancy, overflow, etc.)

Rules:
- ONLY report genuine security vulnerabilities
- Do NOT report style issues, performance problems, or best practices
- Respond ONLY with a valid JSON array
- If NO vulnerabilities found, respond with exactly: []`;

/**
 * Analyze a single file for security vulnerabilities.
 */
async function analyzeFileForSecurity(ai, filePath, content, language) {
    const model = isHighPriority(filePath) ? config.ai.modelDeep : config.ai.modelTriage;

    const userPrompt = `Analyze this ${language} file for security vulnerabilities.

File: ${filePath}
\`\`\`${language}
${content.slice(0, 6000)}
\`\`\`

Respond with a JSON array of findings. Each finding must follow this exact structure:
{
  "type": "Vulnerability Name (e.g. Broken Authentication)",
  "filePath": "${filePath}",
  "lineStart": <number>,
  "lineEnd": <number>,
  "severity": "critical|high|medium|low|info",
  "category": "sql-injection|xss|hardcoded-secret|auth-bypass|path-traversal|ssrf|insecure-dependency|crypto-weakness|data-exposure|command-injection|reentrancy|missing-validation|other",
  "description": "What the vulnerability is and why it is dangerous",
  "recommendation": "Specific fix recommendation",
  "confidence": "high|medium|low",
  "cweId": "CWE-XX"
}

If NO vulnerabilities, respond with: []`;

    const response = await ai.chat({
        model,
        systemPrompt: SECURITY_SYSTEM_PROMPT,
        userPrompt,
        maxTokens: 2000,
    });

    try {
        let text = response.text.trim();
        // Extract JSON array from response
        const firstBracket = text.indexOf('[');
        const lastBracket = text.lastIndexOf(']');
        if (firstBracket !== -1 && lastBracket !== -1) {
            text = text.substring(firstBracket, lastBracket + 1);
        }
        const findings = JSON.parse(text);
        return {
            findings: Array.isArray(findings) ? findings : [],
            tokensUsed: (response.inputTokens || 0) + (response.outputTokens || 0),
        };
    } catch (err) {
        logger.warn({ filePath, error: err.message, raw: response.text?.slice(0, 80) }, 'Failed to parse security analysis');
        return { findings: [], tokensUsed: 0 };
    }
}

/**
 * Runs a full security scan on the entire repository.
 * This is used during the initial project bootstrap.
 */
export async function runFullSecurityScan(projectId, owner, repo, branch, token) {
    logger.info({ projectId, owner, repo, branch }, 'Starting full security scan');
    const startTime = Date.now();
    const repoFullName = `${owner}/${repo}`;

    // Create a pending scan document
    const scanDoc = await ScanResult.create({
        projectId,
        repoFullName,
        commitSha: `full-scan-${Date.now()}`,
        branch,
        pushedBy: 'manual-scan',
        status: 'running',
    });

    // Update Project status
    await Project.findByIdAndUpdate(projectId, { kbStatus: 'building' });

    try {
        // 1. Get the full repository tree
        const tree = await getRepoTree(owner, repo, branch, token);
        const ai = getAIClient();
        const limit = pLimit(config.scanner.maxConcurrentAiCalls);

        const allFindings = [];
        let filesScanned = 0, filesSkipped = 0, totalTokens = 0;
        const totalFiles = tree.length;

        // Update scan with total files
        await ScanResult.findByIdAndUpdate(scanDoc._id, { totalFiles });

        // 2. Analyze each file sequentially (respecting rate limits)
        for (const file of tree) {
            const ext = getExtension(file.path);

            // Skip non-code files
            if (SKIP_EXTENSIONS.has(ext)) {
                filesSkipped++;
                continue;
            }

            // Skip very large files
            if (file.size && file.size > 50000) {
                filesSkipped++;
                continue;
            }

            try {
                // Fetch file content
                const content = await getFileContent(owner, repo, file.path, branch, token);

                // Skip empty or tiny files
                if (!content || content.length < 50) {
                    filesSkipped++;
                    continue;
                }

                const language = ext.replace('.', '') || 'text';

                logger.info({ filePath: file.path, priority: isHighPriority(file.path) ? 'HIGH' : 'normal' }, 'Scanning file');

                const result = await analyzeFileForSecurity(ai, file.path, content, language);

                if (result.findings.length > 0) {
                    allFindings.push(...result.findings.map(f => ({ ...f, status: 'new' })));
                    logger.warn({ filePath: file.path, count: result.findings.length }, 'Vulnerabilities found!');
                }

                totalTokens += result.tokensUsed;
                filesScanned++;

                // Update progress after each file
                await ScanResult.findByIdAndUpdate(scanDoc._id, {
                    processedFiles: filesScanned + filesSkipped
                });

            } catch (err) {
                logger.error({ filePath: file.path, err: err.message }, 'Error scanning file');
            }
        }

        // 3. Determine highest severity
        const severityRank = { critical: 5, high: 4, medium: 3, low: 2, info: 1, none: 0 };
        const highestSeverity = allFindings.reduce((max, f) =>
            (severityRank[f.severity] || 0) > (severityRank[max] || 0) ? f.severity : max
            , 'none');

        // 4. Save the scan result
        await ScanResult.findByIdAndUpdate(scanDoc._id, {
            findings: allFindings,
            resolvedFindings: [],
            findingCount: allFindings.length,
            newCount: allFindings.length,
            pendingCount: 0,
            resolvedCount: 0,
            highestSeverity,
            tokensUsed: totalTokens,
            filesScanned,
            filesSkipped,
            scanDurationMs: Date.now() - startTime,
            status: 'complete',
        });

        // 5. Update Project status
        await Project.findByIdAndUpdate(projectId, {
            kbStatus: 'complete',
            lastScanAt: new Date()
        });

        logger.info({
            findings: allFindings.length,
            highestSeverity,
            filesScanned,
            filesSkipped,
            tokensUsed: totalTokens,
            durationMs: Date.now() - startTime,
        }, '🛡️ SECURITY SCAN COMPLETE');

        return {
            scanId: scanDoc._id,
            findings: allFindings,
            highestSeverity,
            filesScanned,
            filesSkipped,
        };

    } catch (err) {
        logger.error({ err: err.message }, 'Security scan failed');
        await ScanResult.findByIdAndUpdate(scanDoc._id, {
            status: 'failed',
            error: err.message,
            scanDurationMs: Date.now() - startTime,
        });
        throw err;
    }
}
