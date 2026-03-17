import dotenv from 'dotenv';
import { logger } from '../src/utils/logger.js';
import { resetAIClient } from '../src/utils/ai-client.js';

dotenv.config();
console.log('[DEBUG] Dotenv loaded. GITHUB_CLIENT_ID:', process.env.GITHUB_CLIENT_ID ? 'PRESENT' : 'MISSING');

// Provide sensible defaults for missing env vars so the server can boot and serve the UI
const AI_PROVIDER = (process.env.AI_PROVIDER || 'claude').toLowerCase().replace('google', 'gemini');
const VALID_PROVIDERS = ['claude', 'gemini', 'openai'];

if (!VALID_PROVIDERS.includes(AI_PROVIDER)) {
  console.warn(`Invalid AI_PROVIDER "${AI_PROVIDER}". Defaulting to claude.`);
}

const providerKeyMap = {
  claude: 'ANTHROPIC_API_KEY',
  gemini: 'GEMINI_API_KEY',
  openai: 'OPENAI_API_KEY',
};

// Default model names per provider
const defaultModels = {
  claude: { triage: 'claude-haiku-4-5-20251001', deep: 'claude-sonnet-4-6' },
  gemini: { triage: 'gemini-2.5-pro', deep: 'gemini-2.5-pro' },
  openai: { triage: 'gpt-4o-mini', deep: 'gpt-4o' },
};

export const config = {
  github: {
    token: process.env.GITHUB_TOKEN,
    webhookSecret: process.env.GITHUB_WEBHOOK_SECRET,
    owner: process.env.TARGET_REPO_OWNER,
    repo: process.env.TARGET_REPO_NAME,
    branch: process.env.TARGET_BRANCH,
    clientId: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
  },
  mongodb: { uri: process.env.MONGODB_URI || 'mongodb://localhost:27017/repo-sentinel' },
  ai: {
    provider: AI_PROVIDER,
    apiKey: process.env[providerKeyMap[AI_PROVIDER]] || '',
    modelTriage: process.env.AI_MODEL_TRIAGE || defaultModels[AI_PROVIDER || 'claude'].triage,
    modelDeep: process.env.AI_MODEL_DEEP || defaultModels[AI_PROVIDER || 'claude'].deep,
  },
  reporting: {
    mode: process.env.GITHUB_REPORT_MODE || 'pr_comment',
    slackWebhook: process.env.SLACK_WEBHOOK_URL || '',
  },
  scanner: {
    port: parseInt(process.env.WEBHOOK_PORT) || 3000,
    maxConcurrentAiCalls: parseInt(process.env.MAX_CONCURRENT_AI_CALLS) || 1,
    requestDelayMs: parseInt(process.env.AI_REQUEST_DELAY_MS) || (AI_PROVIDER === 'gemini' ? 5000 : 1000),
    tokenCacheTtlDays: parseInt(process.env.TOKEN_CACHE_TTL_DAYS) || 30,
    semgrepEnabled: process.env.SEMGREP_ENABLED === 'true',
  },
};

console.log('[DEBUG] Config initialized. github.clientId:', config.github.clientId ? 'PRESENT' : 'MISSING');

/**
 * Loads settings from the MongoDB Database into the global config object.
 * This overrides ENV variables if database settings are present.
 */
export async function loadSettings() {
  // Global settings loading is deprecated in favor of project-specific DB settings
  return true;
}

