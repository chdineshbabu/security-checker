import { getCommitDiff } from './utils/github.js';
import { processDiff } from './diff-processor.js';
import { analyzeCommit, verifyFindings } from './ai-analyzer.js';
import { updateKbForFiles } from './kb-builder.js';
import { report } from './reporter.js';
import { ScanResult } from '../models/ScanResult.js';
import { KbChunk } from '../models/KbChunk.js';
import { User } from '../models/User.js';
import { Project } from '../models/Project.js';
import { logger } from './utils/logger.js';

/**
 * Core Incremental Scan Processor
 * Analyzes a specific commit against the project's Knowledge Base.
 *
 * Flow:
 *   1. Get diff → identify changed files
 *   2. Partition previous findings: changed-file findings vs untouched-file findings
 *   3. Verify changed-file findings with minimal AI prompt (token-efficient)
 *   4. AI-analyze changed files for NEW issues
 *   5. Categorize: resolved / pending / new
 *   6. Report with all three categories
 */
export async function processScan(data) {
    const { projectId, owner, repo, branch, commitSha, pushedBy } = data;
    const repoFullName = `${owner}/${repo}`;
    const startTime = Date.now();

    const project = await Project.findById(projectId);
    const user = await User.findById(project?.owner);
    const token = user?.githubToken;

    // Check for existing scan record or create one
    let scanDoc = await ScanResult.findOne({ projectId, commitSha });

    if (!scanDoc) {
        scanDoc = await ScanResult.create({
            projectId, repoFullName, commitSha, branch, pushedBy, status: 'running',
        });
    } else {
        scanDoc.status = 'running';
        scanDoc.error = undefined;
        await scanDoc.save();
    }

    try {
        // 1. Get diff from GitHub
        const changedFiles = await getCommitDiff(owner, repo, commitSha, token);
        logger.info({ commitSha, filesChanged: changedFiles.length }, 'Fetched commit diff');

        await ScanResult.findByIdAndUpdate(scanDoc._id, {
            totalFiles: changedFiles.length, processedFiles: 0,
        });

        // 2. Process diff against KB
        const diffInfo = await processDiff(projectId, changedFiles);

        // 3. Get repo snapshot (high-risk file summaries) for context
        const highRiskChunks = await KbChunk.find({
            projectId, securityRelevance: 'high',
        }).lean();
        const repoSnapshot = highRiskChunks
            .map(c => `${c.filePath}: ${c.summary}`)
            .join('\n');

        // --- CATEGORIZE PREVIOUS FINDINGS ---
        const changedPathsSet = new Set(diffInfo.changedFilePaths);
        let resolvedFindings = [];
        let pendingFindings = [];
        let verificationTokens = 0;

        const prevScan = await ScanResult.findOne({
            projectId,
            status: 'complete',
            commitSha: { $ne: commitSha },
        }).sort({ createdAt: -1 });

        if (prevScan) {
            // All previous active findings (both "new" and "pending" carry forward)
            const prevFindings = prevScan.findings || [];

            // Split: findings in changed files vs untouched files
            const findingsInChangedFiles = prevFindings.filter(f => changedPathsSet.has(f.filePath));
            const findingsInUntouchedFiles = prevFindings.filter(f => !changedPathsSet.has(f.filePath));

            // Carry forward untouched-file findings as "pending" (zero AI cost)
            pendingFindings = findingsInUntouchedFiles.map(f => ({
                ...f, status: 'pending',
            }));

            if (findingsInChangedFiles.length > 0) {
                logger.info({
                    count: findingsInChangedFiles.length,
                    files: [...new Set(findingsInChangedFiles.map(f => f.filePath))].length,
                }, 'Verifying previous findings in changed files');

                // Token-efficient verification: minimal AI prompt per file
                const verification = await verifyFindings(
                    repoFullName, findingsInChangedFiles, changedFiles, token, scanDoc._id,
                );

                resolvedFindings = verification.resolved.map(f => ({
                    ...f, status: 'resolved',
                }));
                const stillPresent = verification.stillPresent.map(f => ({
                    ...f, status: 'pending',
                }));
                pendingFindings = [...pendingFindings, ...stillPresent];
                verificationTokens = verification.tokensUsed;

                logger.info({
                    resolved: resolvedFindings.length,
                    stillPresent: stillPresent.length,
                    verificationTokens,
                }, 'Finding verification complete');
            }

            if (pendingFindings.length > 0 || resolvedFindings.length > 0) {
                logger.info({
                    pending: pendingFindings.length,
                    resolved: resolvedFindings.length,
                    fromCommit: prevScan.commitSha,
                }, 'Categorized previous findings');
            }
        }

        // 4. Run AI analysis for NEW issues (ONLY for uncached or modified files)
        const { findings: rawNewFindings, tokensUsed: analysisTokens, cacheHits } = await analyzeCommit(
            repoFullName, diffInfo, repoSnapshot, scanDoc._id,
        );

        // Tag new findings with status
        const newFindings = rawNewFindings.map(f => ({ ...f, status: 'new' }));

        // 5. Merge active findings (new + pending)
        const activeFindings = [...newFindings, ...pendingFindings];
        const totalTokens = analysisTokens + verificationTokens;

        // 6. Update KB for changed files (fire-and-forget)
        updateKbForFiles(projectId, owner, repo, branch, changedFiles, token).catch(err => {
            logger.error({ err: err.message }, 'KB update after scan failed (non-fatal)');
        });

        // 7. Determine highest severity from active findings
        const severityRank = { critical: 5, high: 4, medium: 3, low: 2, info: 1, none: 0 };
        const highestSeverity = activeFindings.reduce((max, f) =>
            (severityRank[f.severity] || 0) > (severityRank[max] || 0) ? f.severity : max
            , 'none');

        // 8. Save results with full categorization
        await ScanResult.findByIdAndUpdate(scanDoc._id, {
            findings: activeFindings,
            resolvedFindings,
            findingCount: activeFindings.length,
            newCount: newFindings.length,
            pendingCount: pendingFindings.length,
            resolvedCount: resolvedFindings.length,
            highestSeverity,
            tokensUsed: totalTokens,
            cacheHits,
            filesScanned: diffInfo.changedFilePaths.length - cacheHits,
            filesSkipped: cacheHits,
            scanDurationMs: Date.now() - startTime,
            status: 'complete',
        });

        // Update project last scan commit
        await Project.findByIdAndUpdate(projectId, {
            lastScanCommitSha: commitSha,
            lastScanAt: new Date(),
        });

        // 9. Report findings with categories
        await report(owner, repo, commitSha, {
            newFindings,
            pendingFindings,
            resolvedFindings,
            all: activeFindings,
        }, { tokensUsed: totalTokens, cacheHits }, token);

        logger.info({
            commitSha,
            new: newFindings.length,
            pending: pendingFindings.length,
            resolved: resolvedFindings.length,
            highestSeverity,
            tokensUsed: totalTokens,
            durationMs: Date.now() - startTime,
        }, 'Scan complete');

        return scanDoc;

    } catch (err) {
        logger.error({ err: err.message, commitSha }, 'Scan job failed');
        await ScanResult.findByIdAndUpdate(scanDoc._id, {
            status: 'failed', error: err.message,
        });
        throw err;
    }
}
