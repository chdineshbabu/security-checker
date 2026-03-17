import { logger } from './logger.js';

const OSV_API = 'https://api.osv.dev/v1';

/**
 * Look up known vulnerabilities for a package via the OSV REST API.
 * @param {string} packageName  e.g. 'express'
 * @param {string} version      e.g. '4.18.2'
 * @param {string} ecosystem    e.g. 'npm'
 * @returns {Array<{ id, severity, summary, fixedIn }>}
 */
export async function lookupVulns(packageName, version, ecosystem = 'npm') {
    try {
        const response = await fetch(`${OSV_API}/query`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                version,
                package: { name: packageName, ecosystem },
            }),
        });

        if (!response.ok) {
            logger.warn({ status: response.status, packageName }, 'OSV API error');
            return [];
        }

        const data = await response.json();
        if (!data.vulns || data.vulns.length === 0) return [];

        return data.vulns.map(v => ({
            id: v.id,
            severity: extractSeverity(v),
            summary: v.summary || v.details?.slice(0, 120) || 'No summary',
            fixedIn: extractFixedVersion(v, ecosystem),
        }));
    } catch (err) {
        logger.error({ err: err.message, packageName }, 'OSV lookup failed');
        return [];
    }
}

function extractSeverity(vuln) {
    // Try CVSS from database_specific or severity array
    if (vuln.severity?.length) {
        const cvss = vuln.severity.find(s => s.type === 'CVSS_V3');
        if (cvss) {
            const score = parseFloat(cvss.score?.match(/[\d.]+/)?.[0] || '0');
            if (score >= 9.0) return 'critical';
            if (score >= 7.0) return 'high';
            if (score >= 4.0) return 'medium';
            return 'low';
        }
    }

    // Fallback to database_specific severity
    const dbSeverity = vuln.database_specific?.severity;
    if (dbSeverity) return dbSeverity.toLowerCase();

    return 'unknown';
}

function extractFixedVersion(vuln, ecosystem) {
    for (const affected of vuln.affected || []) {
        if (affected.package?.ecosystem?.toLowerCase() !== ecosystem) continue;
        for (const range of affected.ranges || []) {
            for (const event of range.events || []) {
                if (event.fixed) return event.fixed;
            }
        }
    }
    return null;
}
