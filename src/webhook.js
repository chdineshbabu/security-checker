import express from 'express';
import crypto from 'crypto';
import mongoose from 'mongoose';
import path from 'path';
import cookieParser from 'cookie-parser';
import { fileURLToPath } from 'url';
import { config, loadSettings } from '../config/index.js';
import { Project } from '../models/Project.js';
import { User } from '../models/User.js';
import { ScanResult } from '../models/ScanResult.js';
import { processScan } from './scan-processor.js';
import { apiRouter } from './api.js';
import { authRouter } from './auth.js';
import { logger } from './utils/logger.js';
import { recoverOrphanedScans } from './recovery.js';
import { scanQueue } from './queue.js';
import { startPoller } from './poller.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ─── Express app ──────────────────────────────────────────────────────
const app = express();

// Capture rawBody for HMAC verification
app.use(express.json({
    verify: (req, _res, buf) => { req.rawBody = buf; },
}));
app.use(cookieParser());

// ─── Database & Config ────────────────────────────────────────────────
async function connectWithRetry() {
    const options = {
        serverSelectionTimeoutMS: 5000,
        socketTimeoutMS: 45000,
    };

    let retries = 5;
    while (retries > 0) {
        try {
            await mongoose.connect(config.mongodb.uri, options);
            logger.info('✅ MongoDB connected');
            return;
        } catch (err) {
            retries -= 1;
            logger.error({ err: err.message, retriesLeft: retries }, '❌ MongoDB connection failed. Retrying...');
            if (retries === 0) throw err;
            await new Promise(res => setTimeout(res, 3000));
        }
    }
}

await connectWithRetry();
await loadSettings(); // Override env vars with DB settings if present


// ─── Webhook HMAC verification ────────────────────────────────────────
// In a SaaS, the secret might be per-installation or per-app.
// For simplicity, we'll use a shared app secret from env for now.
function verifySignature(req) {
    const secret = process.env.GITHUB_WEBHOOK_SECRET;
    const sig = req.headers['x-hub-signature-256'];

    if (!secret) {
        logger.warn('⚠️ GITHUB_WEBHOOK_SECRET is not set in .env. Skipping signature verification (DEVELOPMENT ONLY).');
        return true;
    }

    if (!sig) {
        logger.warn('❌ Missing x-hub-signature-256 header. Rejected.');
        return false;
    }

    const expected = 'sha256=' + crypto
        .createHmac('sha256', secret)
        .update(req.rawBody)
        .digest('hex');

    try {
        return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
    } catch {
        return false;
    }
}

// ─── Routes ───────────────────────────────────────────────────────────

// Expose Auth and API endpoints
app.use('/auth', authRouter);
app.use('/api', apiRouter);

app.get('/health', (_req, res) => {
    res.json({
        status: 'ok',
        provider: config.ai.provider,
        modelTriage: config.ai.modelTriage,
        modelDeep: config.ai.modelDeep,
    });
});

// Serve static assets (JS, CSS, images)
app.use(express.static(path.join(__dirname, 'frontend/dist')));

app.use((req, res, next) => {
    // If it's an API, Auth, or Health route that didn't match, let it 404
    if (req.path.startsWith('/api') || req.path.startsWith('/auth') || req.path.startsWith('/webhook') || req.path.startsWith('/health')) {
        return next();
    }
    // Otherwise serve the frontend index.html
    res.sendFile(path.join(__dirname, 'frontend/dist/index.html'));
});

app.post('/webhook', async (req, res) => {
    if (!verifySignature(req)) {
        logger.warn('Invalid webhook signature — rejected');
        return res.status(401).json({ error: 'Invalid signature' });
    }

    const event = req.headers['x-github-event'];
    const payload = req.body;

    // SaaS Lookup: Find project by repo ID
    const repoId = payload.repository?.id;
    const project = await Project.findOne({ githubRepoId: repoId });

    if (!project) {
        return res.status(200).json({ ignored: true, reason: 'project not registered' });
    }

    if (event !== 'push') {
        return res.status(200).json({ ignored: true, reason: 'not a push event' });
    }

    const branch = payload.ref?.replace('refs/heads/', '');
    if (branch !== project.defaultBranch) {
        return res.status(200).json({ ignored: true, reason: 'wrong branch' });
    }

    const commitSha = payload.after;
    const pushedBy = payload.pusher?.name;

    // Queue the scan job to prevent thundering herd
    scanQueue.enqueue(async () => {
        return processScan({
            projectId: project._id,
            owner: payload.repository.owner.login,
            repo: payload.repository.name,
            branch,
            commitSha,
            pushedBy,
            aiConfig: project.ai,
            kbStatus: project.kbStatus,
        });
    }, { commitSha, repo: payload.repository.name }).catch(err => {
        logger.error({ err: err.message, commitSha }, 'Background scan job failed in queue');
    });

    res.status(202).json({ queued: commitSha });
});

// ─── Start server ─────────────────────────────────────────────────────
app.listen(config.scanner.port, async () => {
    logger.info({
        port: config.scanner.port,
        aiProvider: config.ai.provider,
    }, 'Repo Sentinel webhook server started');

    // Run recovery service on startup
    await recoverOrphanedScans();

    // Start background poller (fallback for webhooks)
    startPoller();
});
