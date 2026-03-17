#!/usr/bin/env node
import mongoose from 'mongoose';
import { config, loadSettings } from '../config/index.js';
import { runFullSecurityScan } from './security-scanner.js';
import { logger } from './utils/logger.js';

await mongoose.connect(config.mongodb.uri);
logger.info('MongoDB connected');
await loadSettings();

logger.info({
    aiProvider: config.ai.provider,
    modelTriage: config.ai.modelTriage,
    modelDeep: config.ai.modelDeep,
}, 'Repo Sentinel Security Scanner');

const { owner, repo, branch } = config.github;
if (!owner || !repo || !config.ai.apiKey) {
    logger.error('CRITICAL: Missing configuration! Go to the UI dashboard (http://localhost:3000) and save your settings first.');
    process.exit(1);
}

logger.info({ owner, repo, branch }, 'Starting full security scan');

try {
    const result = await runFullSecurityScan(owner, repo, branch);

    if (result.findings.length === 0) {
        logger.info('✅ No security vulnerabilities found!');
    } else {
        logger.warn({
            totalFindings: result.findings.length,
            highestSeverity: result.highestSeverity,
        }, '⚠️ Security vulnerabilities detected!');

        // Print a summary table
        const bySeverity = {};
        for (const f of result.findings) {
            bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
        }
        console.log('\n═══════════════════════════════════════');
        console.log('  SECURITY SCAN RESULTS');
        console.log('═══════════════════════════════════════');
        console.log(`  Repository: ${owner}/${repo}`);
        console.log(`  Branch:     ${branch}`);
        console.log(`  Files:      ${result.filesScanned} scanned, ${result.filesSkipped} skipped`);
        console.log('───────────────────────────────────────');
        for (const [sev, count] of Object.entries(bySeverity).sort()) {
            const icon = sev === 'critical' ? '🔴' : sev === 'high' ? '🟠' : sev === 'medium' ? '🟡' : '🔵';
            console.log(`  ${icon} ${sev.toUpperCase()}: ${count}`);
        }
        console.log('───────────────────────────────────────');
        for (const f of result.findings) {
            const icon = f.severity === 'critical' ? '🔴' : f.severity === 'high' ? '🟠' : f.severity === 'medium' ? '🟡' : '🔵';
            console.log(`\n  ${icon} [${f.severity.toUpperCase()}] ${f.filePath}:${f.lineStart || '?'}`);
            console.log(`     ${f.category} (${f.cweId || 'N/A'})`);
            console.log(`     ${f.description}`);
            console.log(`     Fix: ${f.recommendation}`);
        }
        console.log('\n═══════════════════════════════════════');
        console.log(`  View full report at: http://localhost:3000`);
        console.log('═══════════════════════════════════════\n');
    }
} catch (err) {
    logger.error({ err: err.message }, 'Security scan failed');
}

await mongoose.disconnect();
process.exit(0);
