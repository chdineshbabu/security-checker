import { Project } from '../models/Project.js';
import { User } from '../models/User.js';
import { getLatestCommitSha } from './utils/github.js';
import { processScan } from './scan-processor.js';
import { scanQueue } from './queue.js';
import { logger } from './utils/logger.js';

let pollingInterval = null;

/**
 * Main polling logic: checks all projects for new commits.
 */
export async function pollGitHubForChanges() {
    logger.info('🛰️ Starting background polling cycle...');

    try {
        const projects = await Project.find({ status: 'active', kbStatus: 'complete' });

        for (const project of projects) {
            try {
                const user = await User.findById(project.owner);
                if (!user || !user.githubToken) {
                    logger.warn({ projectId: project._id }, 'Skipping poll: No user token found');
                    continue;
                }

                const [owner, repo] = project.githubRepoName.split('/');
                const branch = project.defaultBranch;

                const latestSha = await getLatestCommitSha(owner, repo, branch, user.githubToken);

                // If SHA is different from what we last scanned, trigger a scan
                if (latestSha !== project.lastScanCommitSha) {
                    logger.info({
                        repo: project.githubRepoName,
                        oldSha: project.lastScanCommitSha,
                        newSha: latestSha
                    }, '✨ New commit detected via polling');

                    // Update project immediately to prevent duplicate triggers
                    project.lastScanCommitSha = latestSha;
                    project.lastPolledAt = new Date();
                    await project.save();

                    // Queue the scan
                    scanQueue.enqueue(async () => {
                        return processScan({
                            projectId: project._id,
                            owner,
                            repo,
                            branch,
                            commitSha: latestSha,
                            pushedBy: 'poller',
                        });
                    }, { commitSha: latestSha, repo: project.githubRepoName }).catch(err => {
                        logger.error({ err: err.message, latestSha }, 'Polled scan job failed in queue');
                    });
                } else {
                    // Just update the last polled timestamp
                    project.lastPolledAt = new Date();
                    await project.save();
                }

            } catch (err) {
                logger.error({
                    projectId: project._id,
                    repo: project.githubRepoName,
                    err: err.message
                }, 'Failed to poll project');
            }
        }
    } catch (err) {
        logger.error({ err: err.message }, 'Global polling cycle failed');
    }
}

/**
 * Starts the polling service.
 * @param {number} intervalMs - Frequency of polling (default 5 minutes)
 */
export function startPoller(intervalMs = 5 * 60 * 1000) {
    if (pollingInterval) return;

    logger.info({ intervalMs }, '🛰️ Polling service activated');

    // Run immediately on start
    pollGitHubForChanges();

    // Then set interval
    pollingInterval = setInterval(pollGitHubForChanges, intervalMs);
}

export function stopPoller() {
    if (pollingInterval) {
        clearInterval(pollingInterval);
        pollingInterval = null;
    }
}
