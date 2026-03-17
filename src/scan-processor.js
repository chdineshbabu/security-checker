import { getCommitDiff } from './utils/github.js';
import { processDiff } from './diff-processor.js';
import { analyzeCommit } from './ai-analyzer.js';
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
 */
export async function processScan(data) {
    const { projectId, owner, repo, branch, commitSha, pushedBy } = data;
    const repoFullName = `${owner}/${repo}`;
    const startTime = Date.now();

    const project = await Project.findById(projectId);
    const user = await User.findById(project?.owner);
    const token = user?.githubToken;

    // Check for existing scan record or create one
    // Note: If retrying, we might already have a ScanResult
    let scanDoc = await ScanResult.findOne({ projectId, commitSha });

    if (!scanDoc) {
        scanDoc = await ScanResult.create({
            projectId, repoFullName, commitSha, branch, pushedBy, status: 'running',
        });
    } else {
        // Reset status for retry
        scanDoc.status = 'running';
        scanDoc.error = undefined;
        await scanDoc.save();
    }

    try {
        // 1. Get diff from GitHub
        const changedFiles = await getCommitDiff(owner, repo, commitSha, token);
        logger.info({ commitSha, filesChanged: changedFiles.length }, 'Fetched commit diff');

        // Update scan with total files for progress tracking
        await ScanResult.findByIdAndUpdate(scanDoc._id, { totalFiles: changedFiles.length, processedFiles: 0 });

        // 2. Process diff against KB
        const diffInfo = await processDiff(projectId, changedFiles);

        // 3. Get repo snapshot (high-risk file summaries) for context
        const highRiskChunks = await KbChunk.find({
            projectId, securityRelevance: 'high',
        }).lean();
        const repoSnapshot = highRiskChunks
            .map(c => `${c.filePath}: ${c.summary}`)
            .join('\n');

        // --- NEW: INHERIT PREVIOUS FINDINGS ---
        let inheritedFindings = [];
        // Look for the latest successful scan to inherit from
        const prevScan = await ScanResult.findOne({
            projectId,
            status: 'complete',
            commitSha: { $ne: commitSha } // Don't inherit from self
        }).sort({ createdAt: -1 });

        if (prevScan) {
            // Keep findings from files that were NOT touched in this commit
            const changedPathsSet = new Set(diffInfo.changedFilePaths);
            inheritedFindings = prevScan.findings.filter(f => !changedPathsSet.has(f.filePath));

            if (inheritedFindings.length > 0) {
                logger.info({
                    inheritedCount: inheritedFindings.length,
                    fromCommit: prevScan.commitSha
                }, 'Inherited findings from history');
            }
        }
        // --------------------------------------

        // 4. Run AI analysis (ONLY for uncached or modified files)
        const { findings: newFindings, tokensUsed, cacheHits } = await analyzeCommit(
            repoFullName, diffInfo, repoSnapshot, scanDoc._id
        );

        // Merge inherited and new findings
        const findings = [...inheritedFindings, ...newFindings];

        // 5. Update KB for changed files (fire-and-forget)
        updateKbForFiles(projectId, owner, repo, branch, changedFiles, token).catch(err => {
            logger.error({ err: err.message }, 'KB update after scan failed (non-fatal)');
        });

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
            status: 'complete',
        });

        // Update project last scan commit
        await Project.findByIdAndUpdate(projectId, {
            lastScanCommitSha: commitSha,
            lastScanAt: new Date()
        });

        // 8. Report findings
        await report(owner, repo, commitSha, findings, { tokensUsed, cacheHits }, token);

        logger.info({
            commitSha,
            findings: findings.length,
            highestSeverity,
            tokensUsed,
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
