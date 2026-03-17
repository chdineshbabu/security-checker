import express from 'express';
import { Project } from '../models/Project.js';
import { User } from '../models/User.js';
import { ScanResult } from '../models/ScanResult.js';
import { config, loadSettings } from '../config/index.js';
import { listRepos, listBranches } from './utils/github.js';
import { logger } from './utils/logger.js';
import { processScan } from './scan-processor.js';
import { scanQueue } from './queue.js';
import { KbChunk } from '../models/KbChunk.js';

export const apiRouter = express.Router();

// ─── Settings API ─────────────────────────────────────────────────────

// ─── Project Management API ───────────────────────────────────────────

apiRouter.get('/projects', async (req, res) => {
    try {
        const userId = req.cookies?.userId;
        if (!userId) return res.status(401).json({ error: 'Unauthorized' });

        const projects = await Project.find({ owner: userId }).sort({ updatedAt: -1 }).lean();
        res.json(projects);
    } catch (err) {
        logger.error({ err }, 'Failed to fetch projects');
        res.status(500).json({ error: 'Failed to fetch projects' });
    }
});

apiRouter.post('/projects', async (req, res) => {
    try {
        const userId = req.cookies?.userId;
        const payload = req.body;
        if (!userId) return res.status(401).json({ error: 'Unauthorized' });

        const project = await Project.create({
            name: payload.name,
            owner: userId,
            githubRepoId: payload.githubRepoId,
            githubRepoName: payload.githubRepoName,
            installationId: payload.installationId,
            defaultBranch: payload.defaultBranch || 'main',
            ai: payload.ai,
        });

        // Trigger bootstrap in background
        import('./bootstrapper.js').then(m => {
            m.bootstrapProject(project._id).catch(err => {
                logger.error({ err: err.message }, 'Bootstrap trigger failed');
            });
        });

        res.json(project);
    } catch (err) {
        logger.error({ err }, 'Failed to create project');
        res.status(500).json({ error: 'Failed to create project' });
    }
});

// 🚀 Trigger Full Rescan & KB Rebuild
apiRouter.post('/projects/:id/full-scan', async (req, res) => {
    try {
        const userId = req.cookies?.userId;
        const { id } = req.params;
        if (!userId) return res.status(401).json({ error: 'Unauthorized' });

        const project = await Project.findOne({ _id: id, owner: userId });
        if (!project) return res.status(404).json({ error: 'Project not found' });

        // Trigger bootstrap process (KB build + Full Scan) in background
        import('./bootstrapper.js').then(m => {
            m.bootstrapProject(project._id).catch(err => {
                logger.error({ err: err.message }, 'Full scan and KB rebuild trigger failed');
            });
        });

        res.json({ message: 'Full scan and KB rebuild initiated', projectId: project._id });
    } catch (err) {
        logger.error({ err }, 'Failed to trigger full scan and KB rebuild');
        res.status(500).json({ error: 'Failed to trigger full scan and KB rebuild' });
    }
});

apiRouter.post('/projects/:id/retry', async (req, res) => {
    try {
        const userId = req.cookies?.userId;
        const { id } = req.params;
        if (!userId) return res.status(401).json({ error: 'Unauthorized' });

        const project = await Project.findOne({ _id: id, owner: userId });
        if (!project) return res.status(404).json({ error: 'Project not found' });

        // Reset status and clear errors
        project.kbStatus = 'none';
        project.error = undefined;
        project.errorStack = undefined;
        await project.save();

        // Trigger bootstrap in background
        import('./bootstrapper.js').then(m => {
            m.bootstrapProject(project._id).catch(err => {
                logger.error({ err: err.message }, 'Bootstrap retry trigger failed');
            });
        });

        res.json({ success: true, message: 'Bootstrap restarted' });
    } catch (err) {
        logger.error({ err }, 'Failed to retry project bootstrap');
        res.status(500).json({ error: 'Failed to retry project bootstrap' });
    }
});

apiRouter.delete('/projects/:id', async (req, res) => {
    try {
        const userId = req.cookies?.userId;
        const { id } = req.params;
        if (!userId) return res.status(401).json({ error: 'Unauthorized' });

        const project = await Project.findOne({ _id: id, owner: userId });
        if (!project) return res.status(404).json({ error: 'Project not found' });

        // Cleanup associated data
        await Project.deleteOne({ _id: id });
        await ScanResult.deleteMany({ projectId: id });
        await KbChunk.deleteMany({ projectId: id });

        res.json({ success: true, message: 'Project and all related data removed' });
    } catch (err) {
        logger.error({ err }, 'Failed to delete project');
        res.status(500).json({ error: 'Failed to delete project' });
    }
});

// ─── GitHub Discovery API ─────────────────────────────────────────────

apiRouter.get('/github/repos', async (req, res) => {
    try {
        const userId = req.cookies?.userId;
        if (!userId) return res.status(401).json({ error: 'Unauthorized' });

        const user = await User.findById(userId);
        if (!user || !user.githubToken) return res.status(400).json({ error: 'GitHub token missing' });

        const repos = await listRepos(user.githubToken);
        res.json(repos);
    } catch (err) {
        logger.error({ err: err.message }, 'GitHub Repo Discovery failed');
        res.status(500).json({ error: 'Failed to fetch repositories.' });
    }
});

apiRouter.get('/github/branches', async (req, res) => {
    try {
        const userId = req.cookies?.userId;
        const { owner, repo } = req.query;
        if (!userId || !owner || !repo) return res.status(400).json({ error: 'Unauthorized and owner/repo required' });

        const user = await User.findById(userId);
        if (!user || !user.githubToken) return res.status(400).json({ error: 'GitHub token missing' });

        const branches = await listBranches(user.githubToken, owner, repo);
        res.json(branches);
    } catch (err) {
        logger.error({ err: err.message }, 'GitHub Branch Discovery failed');
        res.status(500).json({ error: 'Failed to fetch branches.' });
    }
});


// ─── Scans API ────────────────────────────────────────────────────────

apiRouter.get('/scans', async (req, res) => {
    try {
        const { projectId } = req.query;
        if (!projectId) return res.status(400).json({ error: 'ProjectId required' });

        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 20;

        const scans = await ScanResult.find({ projectId })
            .select('-findings')
            .sort({ createdAt: -1 })
            .skip((page - 1) * limit)
            .limit(limit)
            .lean();

        const total = await ScanResult.countDocuments({ projectId });

        res.json({
            scans,
            total,
            page,
            totalPages: Math.ceil(total / limit),
        });
    } catch (err) {
        logger.error({ err }, 'Failed to fetch scans');
        res.status(500).json({ error: 'Failed to fetch scans' });
    }
});

apiRouter.post('/scans/run', async (req, res) => {
    try {
        const { projectId } = req.body;
        if (!projectId) return res.status(400).json({ error: 'ProjectId required' });

        const project = await Project.findById(projectId);
        if (!project) return res.status(404).json({ error: 'Project not found' });

        const [owner, repo] = project.githubRepoName.split('/');
        const branch = project.defaultBranch;

        // Trigger background initial scan
        import('./security-scanner.js').then(m => {
            m.runFullSecurityScan(project._id, owner, repo, branch).catch(err => {
                logger.error({ err: err.message }, 'Background security scan failed');
            });
        });

        res.json({ success: true, message: 'Security scan started in background' });
    } catch (err) {
        logger.error({ err }, 'Failed to trigger security scan');
        res.status(500).json({ error: 'Failed to trigger scan' });
    }
});

apiRouter.get('/scans/:id', async (req, res) => {
    try {
        const scan = await ScanResult.findById(req.params.id).lean();
        if (!scan) return res.status(404).json({ error: 'Scan not found' });
        res.json(scan);
    } catch (err) {
        logger.error({ err }, 'Failed to fetch scan details');
        res.status(500).json({ error: 'Failed to fetch scan details' });
    }
});

apiRouter.post('/scans/:id/retry', async (req, res) => {
    try {
        const userId = req.cookies?.userId;
        const { id } = req.params;
        if (!userId) return res.status(401).json({ error: 'Unauthorized' });

        const scan = await ScanResult.findById(id);
        if (!scan) return res.status(404).json({ error: 'Scan not found' });

        const project = await Project.findOne({ _id: scan.projectId, owner: userId });
        if (!project) return res.status(403).json({ error: 'Access denied' });

        const [owner, repo] = scan.repoFullName.split('/');

        // Re-enqueue for background processing
        scanQueue.enqueue(async () => {
            return processScan({
                projectId: project._id,
                owner,
                repo,
                branch: scan.branch,
                commitSha: scan.commitSha,
                pushedBy: scan.pushedBy
            });
        }, { commitSha: scan.commitSha, repo: scan.repoFullName }).catch(err => {
            logger.error({ err: err.message, commitSha: scan.commitSha }, 'Retried scan job failed in queue');
        });

        res.json({ success: true, message: 'Scan retry queued' });
    } catch (err) {
        logger.error({ err }, 'Failed to retry scan');
        res.status(500).json({ error: 'Failed to retry scan' });
    }
});
