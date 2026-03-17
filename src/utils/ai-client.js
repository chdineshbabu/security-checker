import Anthropic from '@anthropic-ai/sdk';
import { GoogleGenerativeAI } from '@google/generative-ai';
import OpenAI from 'openai';
import { config } from '../../config/index.js';
import { logger } from './logger.js';

/**
 * Unified AI client abstraction.
 */

const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

let lastRequestTime = 0;

async function withRetry(fn, providerName) {
    let retries = 0;
    const maxRetries = 3;
    let baseDelay = 5000;

    while (true) {
        // Apply a base delay before every request to respect free tier RPM limits
        // This is shared globally across calls to ensure serial pacing
        const delayMs = config.scanner.requestDelayMs || 0;
        const now = Date.now();
        const timeSinceLast = now - lastRequestTime;

        if (timeSinceLast < delayMs) {
            const waitTime = delayMs - timeSinceLast;
            await sleep(waitTime);
        }

        try {
            const result = await fn();
            lastRequestTime = Date.now();
            return result;
        } catch (err) {
            const isRateLimit = err.message?.includes('429') || err.message?.includes('Too Many Requests') || err.message?.includes('quota');

            if (isRateLimit && retries < maxRetries) {
                // If it's a daily limit, don't bother retrying aggressively
                if (err.message?.toLowerCase().includes('day') || err.message?.toLowerCase().includes('daily')) {
                    logger.error(`CRITICAL: Daily AI Quota Exceeded (${providerName}). You have hit the hard daily limit of your free tier. Please wait 24h or switch to a different model (e.g. gemini-1.5-flash) in Settings.`);
                    throw err; // Don't retry daily limits
                }

                retries++;

                // Try to parse "retryDelay" from the Gemini error body if available
                let waitTime = baseDelay * Math.pow(2, retries - 1);
                const match = err.message?.match(/retryDelay":"(\d+)s"/);
                if (match && match[1]) {
                    waitTime = (parseInt(match[1]) + 5) * 1000; // Add 5s safety buffer
                }

                logger.warn(`AI Rate Limit (${providerName}). Retrying in ${waitTime}ms... (Attempt ${retries}/${maxRetries})`);
                await sleep(waitTime);
                continue;
            }
            throw err;
        }
    }
}

// ─── Claude (Anthropic) ───────────────────────────────────────────────
function createClaudeClient(apiKey) {
    const client = new Anthropic({ apiKey });

    return {
        name: 'claude',

        async chat({ model, systemPrompt, userPrompt, maxTokens = 1000 }) {
            return withRetry(async () => {
                const response = await client.messages.create({
                    model,
                    max_tokens: maxTokens,
                    ...(systemPrompt ? { system: systemPrompt } : {}),
                    messages: [{ role: 'user', content: userPrompt }],
                });

                return {
                    text: response.content[0].text,
                    inputTokens: response.usage?.input_tokens || 0,
                    outputTokens: response.usage?.output_tokens || 0,
                };
            }, 'claude');
        },
    };
}

// ─── Gemini (Google) ──────────────────────────────────────────────────
function createGeminiClient(apiKey) {
    const genAI = new GoogleGenerativeAI(apiKey);

    return {
        name: 'gemini',

        async chat({ model, systemPrompt, userPrompt, maxTokens = 1000 }) {
            return withRetry(async () => {
                const isThinkingModel = model.includes('2.5');
                const genModel = genAI.getGenerativeModel({
                    model,
                    generationConfig: {
                        maxOutputTokens: isThinkingModel ? 4096 : maxTokens,
                        ...(isThinkingModel ? { thinkingConfig: { thinkingBudget: 1024 } } : {}),
                    },
                    ...(systemPrompt ? { systemInstruction: systemPrompt } : {}),
                });

                const result = await genModel.generateContent(userPrompt);
                const response = result.response;
                let text = '';
                try {
                    text = response.text();
                } catch (e) {
                    const candidates = response.candidates || [];
                    const first = candidates[0] || {};
                    logger.warn({
                        error: e.message,
                        finishReason: first.finishReason,
                        safetyRatings: first.safetyRatings,
                        promptFeedback: response.promptFeedback,
                    }, 'Gemini response.text() threw');
                }

                if (!text) {
                    const candidates = response.candidates || [];
                    const first = candidates[0] || {};
                    logger.warn({
                        model,
                        finishReason: first.finishReason,
                        candidateCount: candidates.length,
                        promptFeedback: response.promptFeedback,
                    }, 'Gemini returned empty text');
                }

                const usage = response.usageMetadata || {};

                return {
                    text: text || '',
                    inputTokens: usage.promptTokenCount || 0,
                    outputTokens: usage.candidatesTokenCount || 0,
                };
            }, 'gemini');
        },
    };
}

// ─── OpenAI ───────────────────────────────────────────────────────────
function createOpenAIClient(apiKey) {
    const client = new OpenAI({ apiKey });

    return {
        name: 'openai',

        async chat({ model, systemPrompt, userPrompt, maxTokens = 1000 }) {
            return withRetry(async () => {
                const messages = [];
                if (systemPrompt) messages.push({ role: 'system', content: systemPrompt });
                messages.push({ role: 'user', content: userPrompt });

                const response = await client.chat.completions.create({
                    model,
                    max_tokens: maxTokens,
                    messages,
                    response_format: { type: 'json_object' },
                });

                const choice = response.choices[0];
                return {
                    text: choice.message.content,
                    inputTokens: response.usage?.prompt_tokens || 0,
                    outputTokens: response.usage?.completion_tokens || 0,
                };
            }, 'openai');
        },
    };
}

// ─── Factory ──────────────────────────────────────────────────────────
const clientFactories = {
    claude: createClaudeClient,
    gemini: createGeminiClient,
    openai: createOpenAIClient,
};

/**
 * Create an AI client for the configured provider.
 */
export function createAIClient() {
    const provider = config.ai.provider;
    const apiKey = config.ai.apiKey;

    const factory = clientFactories[provider];
    if (!factory) {
        throw new Error(`Unsupported AI provider: "${provider}". Supported: ${Object.keys(clientFactories).join(', ')}`);
    }
    const client = factory(apiKey);
    logger.info(`AI client initialized: ${provider}`);
    return client;
}

let _client = null;

/**
 * Singleton — lazily created on first import usage.
 */
export function getAIClient(refresh = false) {
    if (!_client || refresh) {
        _client = createAIClient();
    }
    return _client;
}

/**
 * Force clear the cached AI client instance so the next getAIClient() call picks up new config.
 */
export function resetAIClient() {
    _client = null;
    logger.info('AI client singleton reset (prepared for new settings)');
}
