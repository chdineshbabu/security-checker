import express from 'express';
import axios from 'axios';
import { User } from '../models/User.js';
import { Project } from '../models/Project.js';
import { config } from '../config/index.js';
import { logger } from './utils/logger.js';

export const authRouter = express.Router();

// ─── GitHub App Manifest Flow ──────────────────────────────────────────
// This allows the user to click "Install" on our UI, and we redirect them 
// to GitHub with a manifest that pre-fills the app name, URL, and permissions.
authRouter.get('/github/manifest', (req, res) => {
    const baseUrl = `${req.protocol}://${req.get('host')}`;
    const manifest = {
        name: "Repo Sentinel SaaS",
        url: baseUrl,
        hook_attributes: {
            url: `${baseUrl}/webhook`,
            active: true,
        },
        redirect_url: `${baseUrl}/auth/github/app-callback`,
        public: false,
        default_permissions: {
            contents: "read",
            metadata: "read",
            pull_requests: "write",
            issues: "write",
            statuses: "write",
        },
        default_events: [
            "push",
            "pull_request",
        ],
    };

    res.send(`
        <html>
            <body>
                <form action="https://github.com/settings/apps/new" method="post">
                    <input type="hidden" name="manifest" value='${JSON.stringify(manifest)}'>
                    <button type="submit">Create & Install GitHub App</button>
                </form>
                <script>document.querySelector('form').submit();</script>
            </body>
        </html>
    `);
});

// Callback after GitHub creates the app from our manifest
authRouter.get('/github/app-callback', async (req, res) => {
    const { code } = req.query;
    if (!code) return res.status(400).send('No code provided');

    try {
        // Exchange code for app config (appId, client_id, client_secret, webhook_secret)
        const response = await axios.post(`https://api.github.com/app-manifests/${code}/conversions`, {}, {
            headers: { Accept: 'application/vnd.github+json' }
        });

        const appConfig = response.data;

        // In a real SaaS, we'd store these in a global or Org-level config.
        // For this demo, we'll store them in our memory config (and eventually DB)
        logger.info({ appId: appConfig.id }, 'GitHub App created via Manifest');

        // Notify user and redirect to installation
        res.redirect(`https://github.com/apps/${appConfig.slug}/installations/new`);
    } catch (err) {
        logger.error({ err: err.response?.data || err.message }, 'GitHub App conversion failed');
        res.status(500).send('Failed to convert GitHub App manifest');
    }
});

// ─── GitHub User OAuth Flow ─────────────────────────────────────────────
authRouter.get('/github/login', (req, res) => {
    const clientId = config.github.clientId;
    console.log('[DEBUG] /github/login - clientId:', clientId ? 'PRESENT' : 'MISSING');
    if (!clientId) return res.status(500).send('GITHUB_CLIENT_ID not configured. Please check your .env file.');

    // Add a state for basic CSRF and flow consistency
    const state = Math.random().toString(36).substring(7);
    res.cookie('oauthState', state, { maxAge: 600000, httpOnly: true });

    res.redirect(`https://github.com/login/oauth/authorize?client_id=${clientId}&scope=read:user,repo&state=${state}`);
});

authRouter.get('/github/callback', async (req, res) => {
    const { code, state } = req.query;
    console.log('[DEBUG] /github/callback - code:', code ? 'PRESENT' : 'MISSING', 'state:', state);

    // In a real app we'd verify state against res.cookies.oauthState

    try {
        // 1. Get Access Token
        const tokenRes = await axios.post('https://github.com/login/oauth/access_token', {
            client_id: config.github.clientId,
            client_secret: config.github.clientSecret,
            code,
        }, { headers: { Accept: 'application/json' } });

        const accessToken = tokenRes.data.access_token;

        // 2. Get User Profile
        const userRes = await axios.get('https://api.github.com/user', {
            headers: { Authorization: `token ${accessToken}` }
        });

        // 3. Find/Create User
        const userData = userRes.data;
        let user = await User.findOneAndUpdate(
            { githubId: userData.id },
            {
                username: userData.login,
                avatarUrl: userData.avatar_url,
                githubToken: accessToken // Store token to list repos later
            },
            { upsert: true, new: true }
        );

        // 4. Set Session (Mock session for now, just set a cookie)
        res.cookie('userId', user._id.toString());
        res.redirect('/');
    } catch (err) {
        logger.error({ err: err.message }, 'OAuth callback failed');
        res.status(500).send('Authentication failed');
    }
});

authRouter.get('/github/logout', (req, res) => {
    res.clearCookie('userId');
    res.redirect('/');
});
