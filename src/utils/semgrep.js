import { execFile } from 'child_process';
import { promisify } from 'util';
import { logger } from './logger.js';
import { config } from '../../config/index.js';

const execFileAsync = promisify(execFile);

/**
 * Run Semgrep on a list of files for pre-filtering before AI analysis.
 * Returns array of raw Semgrep findings or empty array if disabled / not installed.
 *
 * @param {string[]} filePaths - Absolute paths to files to scan
 * @returns {Array<object>}
 */
export async function runSemgrep(filePaths) {
    if (!config.scanner.semgrepEnabled) {
        return [];
    }

    if (!filePaths || filePaths.length === 0) {
        return [];
    }

    try {
        const { stdout } = await execFileAsync('semgrep', [
            '--config', 'auto',
            '--json',
            '--quiet',
            ...filePaths,
        ], {
            timeout: 60_000,  // 60s timeout
            maxBuffer: 10 * 1024 * 1024,  // 10MB
        });

        const result = JSON.parse(stdout);
        const findings = (result.results || []).map(r => ({
            filePath: r.path,
            ruleId: r.check_id,
            message: r.extra?.message || r.check_id,
            severity: mapSemgrepSeverity(r.extra?.severity),
            lineStart: r.start?.line,
            lineEnd: r.end?.line,
        }));

        logger.info({ count: findings.length }, 'Semgrep pre-filter complete');
        return findings;
    } catch (err) {
        if (err.code === 'ENOENT') {
            logger.warn('Semgrep not installed — skipping pre-filter');
        } else {
            logger.error({ err: err.message }, 'Semgrep execution failed');
        }
        return [];
    }
}

function mapSemgrepSeverity(severity) {
    const map = { ERROR: 'high', WARNING: 'medium', INFO: 'low' };
    return map[severity?.toUpperCase()] || 'info';
}
