import { ScanResult } from '../models/ScanResult.js';
import { Project } from '../models/Project.js';
import { logger } from './utils/logger.js';

/**
 * Recovery Service: 
 * Handles cleaning up or resuming scans that were interrupted by a server restart.
 */
export async function recoverOrphanedScans() {
    logger.info('🔄 Starting Scan Recovery Service...');

    try {
        // 1. Handle stuck ScanResults (Both running and pending)
        const stuckScans = await ScanResult.find({ status: { $in: ['running', 'pending'] } });
        if (stuckScans.length > 0) {
            logger.warn({ count: stuckScans.length }, 'Found orphaned scans in inconsistent state');

            await ScanResult.updateMany(
                { status: { $in: ['running', 'pending'] } },
                {
                    status: 'failed',
                    error: 'Scan interrupted by server restart'
                }
            );
        }

        // 2. Handle stuck Knowledge Base builds
        const stuckProjects = await Project.find({ kbStatus: 'building' });
        if (stuckProjects.length > 0) {
            logger.warn({ count: stuckProjects.length }, 'Found projects stuck in "building" KB state');

            await Project.updateMany(
                { kbStatus: 'building' },
                {
                    kbStatus: 'none',
                    error: 'Project setup was interrupted by a server restart. Please retry.'
                }
            );
            logger.info('✅ Stuck projects reset with error message');
        }

        logger.info('✨ Scan recovery complete');
    } catch (err) {
        logger.error({ err: err.message }, '❌ Recovery service encountered an error');
    }
}
