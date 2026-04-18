# Repo Sentinel

AI-powered GitHub repository security scanner with a web dashboard, background scan queue, and AI-assisted vulnerability triage.

## Features

- Connect GitHub repositories through OAuth and manage them from a dashboard.
- Run full scans and incremental scan processing for repository changes.
- Detect and classify security issues with AI providers (Claude, Gemini, or OpenAI).
- Track issue lifecycle (`new`, `pending`, `resolved`) across scan history.
- Export security findings as PDF from the UI.
- Optional Semgrep integration and optional Slack/GitHub reporting hooks.

## Tech Stack

- Backend: Node.js, Express, Mongoose
- Frontend: React + Vite
- Database: MongoDB
- Integrations: GitHub API/webhooks, Anthropic/Google/OpenAI APIs

## Project Structure

```text
.
|-- config/                 # Runtime configuration loading
|-- models/                 # MongoDB models
|-- prompts/                # AI prompt templates
|-- public/                 # Shared static assets
|-- src/
|   |-- frontend/           # React dashboard app
|   |-- api.js              # REST API routes
|   |-- auth.js             # GitHub OAuth and auth routes
|   |-- webhook.js          # Main server + webhook entrypoint
|   |-- scanner.js          # CLI full-scan runner
|   `-- security-scanner.js # Scan orchestration
`-- .env.example            # Environment template
```

## Prerequisites

- Node.js 20+ (recommended)
- npm
- MongoDB (local or remote)
- A GitHub OAuth App / GitHub App credentials
- At least one AI provider API key

## Setup

1. Install dependencies:

```bash
npm install
cd src/frontend && npm install && cd ../..
```

2. Configure environment:

```bash
cp .env.example .env
```

3. Edit `.env` with your values, especially:

- `MONGODB_URI`
- `GITHUB_CLIENT_ID`
- `GITHUB_CLIENT_SECRET`
- `GITHUB_WEBHOOK_SECRET` (for webhook signature verification)
- `AI_PROVIDER` and matching provider API key

4. Build frontend assets:

```bash
npm run build:frontend
```

5. Start the server:

```bash
npm run start
```

Open [http://localhost:3000](http://localhost:3000).

## Available Scripts

- `npm run start` - Start webhook/API server.
- `npm run dev` - Start server with nodemon.
- `npm run scan` - Run CLI full repository scan.
- `npm run build:frontend` - Install frontend deps and build React app.
- `npm run test` - Run tests with Jest.

## Environment Variables

Use `.env.example` as the source of truth. Core groups:

- Server/session (`WEBHOOK_PORT`, `SESSION_SECRET`)
- Database (`MONGODB_URI`)
- GitHub auth/app credentials
- AI provider + model selection
- Scanner tuning (`MAX_CONCURRENT_AI_CALLS`, `AI_REQUEST_DELAY_MS`, `SEMGREP_ENABLED`)
- Reporting (`GITHUB_REPORT_MODE`, `SLACK_WEBHOOK_URL`)

## Security Notes

- Never commit `.env` or secret keys.
- Webhook signature verification is bypassed only when `GITHUB_WEBHOOK_SECRET` is empty; do not rely on that outside local development.
- Rotate credentials before exposing a publicly accessible deployment.

## Open Source Readiness

This repository is under the MIT License (`package.json`). If you are deploying this project:

- Use a dedicated GitHub App/OAuth app per environment.
- Store secrets in your deployment platform secret manager.
- Run scans with conservative AI rate limits first, then tune.

## Contributing

1. Fork the repository.
2. Create a feature branch.
3. Make changes with clear commit messages.
4. Open a pull request with test notes.

Issues and PRs are welcome.
