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
 * Format findings as a Markdown security report with resolved/pending/new sections.
 *
 * @param {object} categorized   { newFindings, pendingFindings, resolvedFindings, all }
 * @param {string} commitSha
 * @param {object} metrics       { tokensUsed, cacheHits }
 */
function formatFindingsMarkdown(categorized, commitSha, metrics) {
    const { newFindings = [], pendingFindings = [], resolvedFindings = [], all = [] } = categorized;

    let md = `## 🛡️ Repo Sentinel Security Report\n\n`;
    md += `**Commit:** \`${commitSha.slice(0, 8)}\` | `;
    md += `**Active Issues:** ${all.length} | `;
    md += `**New:** ${newFindings.length} | **Pending:** ${pendingFindings.length} | **Resolved:** ${resolvedFindings.length}\n`;
    md += `**Tokens used:** ${metrics.tokensUsed} (${metrics.cacheHits} cache hits)\n\n`;

    if (all.length === 0 && resolvedFindings.length === 0) {
        md += `✅ No security vulnerabilities detected in this commit.\n`;
        return md;
    }

    const renderGroup = (label, items) => {
        if (!items.length) return '';
        let s = `### ${label} (${items.length})\n\n`;
        for (const f of items) {
            s += `**${SEVERITY_EMOJI[f.severity] || '⚪'} ${f.category}** in \`${f.filePath}\``;
            if (f.lineStart) s += ` (line ${f.lineStart}–${f.lineEnd})`;
            s += `\n> ${f.description}\n\n`;
            s += `**Fix:** ${f.recommendation}\n\n`;
            if (f.cweId) s += `*${f.cweId} · Confidence: ${f.confidence}*\n\n`;
            s += `---\n\n`;
        }
        return s;
    };

    // Resolved issues first (good news)
    if (resolvedFindings.length > 0) {
        md += `<details><summary>✅ Resolved Issues (${resolvedFindings.length})</summary>\n\n`;
        md += renderGroup('', resolvedFindings);
        md += `</details>\n\n`;
    }

    // New issues (needs immediate attention)
    if (newFindings.length > 0) {
        const newCritical = newFindings.filter(f => f.severity === 'critical');
        const newHigh = newFindings.filter(f => f.severity === 'high');
        const newMedium = newFindings.filter(f => f.severity === 'medium');
        const newLow = newFindings.filter(f => ['low', 'info'].includes(f.severity));

        md += `## 🆕 New Issues in This Commit\n\n`;
        md += renderGroup('🔴 Critical', newCritical);
        md += renderGroup('🟠 High', newHigh);
        md += renderGroup('🟡 Medium', newMedium);
        if (newLow.length) {
            md += `<details><summary>🔵 Low / Info (${newLow.length})</summary>\n\n${renderGroup('', newLow)}</details>\n\n`;
        }
    }

    // Pending issues (unresolved from previous scans)
    if (pendingFindings.length > 0) {
        const pendingCritical = pendingFindings.filter(f => f.severity === 'critical');
        const pendingHigh = pendingFindings.filter(f => f.severity === 'high');
        const pendingOther = pendingFindings.filter(f => !['critical', 'high'].includes(f.severity));

        md += `## ⚠️ Pending Issues (Unresolved)\n\n`;
        md += renderGroup('🔴 Critical', pendingCritical);
        md += renderGroup('🟠 High', pendingHigh);
        if (pendingOther.length) {
            md += `<details><summary>🟡🔵 Medium / Low (${pendingOther.length})</summary>\n\n${renderGroup('', pendingOther)}</details>\n\n`;
        }
    }

    return md;
}

/**
 * Post findings to configured output channels (PR comment, Issue, Slack).
 *
 * @param {string} owner
 * @param {string} repo
 * @param {string} commitSha
 * @param {object} categorized   { newFindings, pendingFindings, resolvedFindings, all }
 * @param {object} metrics       { tokensUsed, cacheHits }
 * @param {string} token
 */
export async function report(owner, repo, commitSha, categorized, metrics, token) {
    const body = formatFindingsMarkdown(categorized, commitSha, metrics);
    const mode = config.reporting.mode;
    const allFindings = categorized.all || [];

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

    // GitHub Issue for high+ severity (only for NEW findings)
    if (mode === 'issue' || mode === 'both') {
        const newHighSeverity = (categorized.newFindings || []).filter(f =>
            ['critical', 'high'].includes(f.severity)
        );
        if (newHighSeverity.length > 0) {
            const title = `[Security] ${newHighSeverity.length} new high+ findings in ${commitSha.slice(0, 8)}`;
            await createIssue(owner, repo, title, body, ['security', 'automated'], token);
            logger.info('Created security issue');
        }
    }

    // Slack notification
    if (config.reporting.slackWebhook) {
        try {
            const newCount = (categorized.newFindings || []).length;
            const resolvedCount = (categorized.resolvedFindings || []).length;
            const pendingCount = (categorized.pendingFindings || []).length;

            let summary;
            if (newCount === 0 && resolvedCount === 0) {
                summary = `✅ Clean commit \`${commitSha.slice(0, 8)}\` — ${pendingCount} pending issues unchanged`;
            } else {
                const parts = [];
                if (newCount > 0) parts.push(`🆕 ${newCount} new`);
                if (resolvedCount > 0) parts.push(`✅ ${resolvedCount} resolved`);
                if (pendingCount > 0) parts.push(`⚠️ ${pendingCount} pending`);
                summary = `Commit \`${commitSha.slice(0, 8)}\`: ${parts.join(' | ')}`;
            }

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
