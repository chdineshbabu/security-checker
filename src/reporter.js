import { postPrComment, createIssue, getPrForCommit } from './utils/github.js';
import { config } from '../config/index.js';
import { logger } from './utils/logger.js';

const SEVERITY_EMOJI = {
    critical: '🔴',
    high: '🟠',
    medium: '🟡',
    low: '🔵',
    info: '⚪',
};

/**
 * Format findings as a Markdown security report.
 */
function formatFindingsMarkdown(findings, commitSha, metrics) {
    const critical = findings.filter(f => f.severity === 'critical');
    const high = findings.filter(f => f.severity === 'high');
    const medium = findings.filter(f => f.severity === 'medium');
    const low = findings.filter(f => ['low', 'info'].includes(f.severity));

    let md = `## 🛡️ Repo Sentinel Security Report\n\n`;
    md += `**Commit:** \`${commitSha.slice(0, 8)}\` | `;
    md += `**Findings:** ${findings.length} | `;
    md += `**Tokens used:** ${metrics.tokensUsed} (${metrics.cacheHits} cache hits)\n\n`;

    if (findings.length === 0) {
        md += `✅ No security vulnerabilities detected in this commit.\n`;
        return md;
    }

    const renderGroup = (label, items) => {
        if (!items.length) return '';
        let s = `### ${label} (${items.length})\n\n`;
        for (const f of items) {
            s += `**${SEVERITY_EMOJI[f.severity]} ${f.category}** in \`${f.filePath}\``;
            if (f.lineStart) s += ` (line ${f.lineStart}–${f.lineEnd})`;
            s += `\n> ${f.description}\n\n`;
            s += `**Fix:** ${f.recommendation}\n\n`;
            if (f.cweId) s += `*${f.cweId} · Confidence: ${f.confidence}*\n\n`;
            s += `---\n\n`;
        }
        return s;
    };

    md += renderGroup('🔴 Critical', critical);
    md += renderGroup('🟠 High', high);
    md += renderGroup('🟡 Medium', medium);
    if (low.length) {
        md += `<details><summary>🔵 Low / Info (${low.length})</summary>\n\n${renderGroup('', low)}</details>\n\n`;
    }

    return md;
}

/**
 * Post findings to configured output channels (PR comment, Issue, Slack).
 */
export async function report(owner, repo, commitSha, findings, metrics, token) {
    const body = formatFindingsMarkdown(findings, commitSha, metrics);
    const mode = config.reporting.mode;

    // PR comment
    if (mode === 'pr_comment' || mode === 'both') {
        const pr = await getPrForCommit(owner, repo, commitSha, token);
        if (pr) {
            await postPrComment(owner, repo, pr.number, body, token);
            logger.info({ prNumber: pr.number }, 'Posted PR comment');
        } else {
            logger.info('No PR found for commit — skipping PR comment');
        }
    }

    // GitHub Issue for high+ severity
    if (mode === 'issue' || mode === 'both') {
        const hasHighSeverity = findings.some(f => ['critical', 'high'].includes(f.severity));
        if (hasHighSeverity) {
            const highCount = findings.filter(f => ['critical', 'high'].includes(f.severity)).length;
            const title = `[Security] ${highCount} high+ findings in ${commitSha.slice(0, 8)}`;
            await createIssue(owner, repo, title, body, ['security', 'automated'], token);
            logger.info('Created security issue');
        }
    }

    // Slack notification
    if (config.reporting.slackWebhook) {
        try {
            const summary = findings.length === 0
                ? `✅ Clean commit \`${commitSha.slice(0, 8)}\``
                : `${SEVERITY_EMOJI[findings[0].severity]} ${findings.length} findings in \`${commitSha.slice(0, 8)}\``;

            await fetch(config.reporting.slackWebhook, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ text: summary }),
            });
            logger.info('Slack notification sent');
        } catch (err) {
            logger.error({ err: err.message }, 'Slack notification failed');
        }
    }
}
