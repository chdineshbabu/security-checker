import { buildFullKnowledgeBase } from './kb-builder.js';
import { runFullSecurityScan } from './security-scanner.js';
import { Project } from '../models/Project.js';
import { User } from '../models/User.js';
import { logger } from './utils/logger.js';

/**
 * Bootstraps a new project:
 * 1. Builds the Knowledge Base (Story of the project)
 * 2. Performs the initial Full Security Scan
 */
export async function bootstrapProject(projectId) {
    const startTime = Date.now();

    try {
        const project = await Project.findById(projectId);
        if (!project) throw new Error('Project not found');

        const user = await User.findById(project.owner);
        const token = user?.githubToken;

        logger.info({ projectId, repo: project.githubRepoName }, '🚀 STARTING PROJECT BOOTSTRAP');

        // Step 1: Update status to building
        await Project.findByIdAndUpdate(projectId, { kbStatus: 'building' });

        const [owner, repo] = project.githubRepoName.split('/');
        const branch = project.defaultBranch;

        // Step 2: Build Knowledge Base
        logger.info({ projectId }, 'Building Knowledge Base...');
        await buildFullKnowledgeBase(projectId, owner, repo, branch, token);

        // Step 3: Run Initial Full Security Scan
        logger.info({ projectId }, 'Running Initial Security Scan...');
        await runFullSecurityScan(projectId, owner, repo, branch, token);

        // Step 4: Finalize
        await Project.findByIdAndUpdate(projectId, {
            kbStatus: 'complete',
            lastScanAt: new Date()
        });

        logger.info({
            projectId,
            durationMs: Date.now() - startTime
        }, '✅ PROJECT BOOTSTRAP COMPLETE');

    } catch (err) {
        logger.error({ projectId, err: err.message }, '❌ Project bootstrap failed');
        await Project.findByIdAndUpdate(projectId, {
            kbStatus: 'none',
            error: err.message,
            errorStack: err.stack
        });
    }
}
