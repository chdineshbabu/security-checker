import { KbChunk } from '../models/KbChunk.js';
import { DepGraph } from '../models/DepGraph.js';
import { logger } from './utils/logger.js';

/**
 * Process a GitHub commit diff against the knowledge base.
 * Returns affected KB chunks (including ripple-effect importers) and vulnerable deps.
 *
 * @param {string} projectId     Project Object ID
 * @param {Array}  changedFiles  from GitHub API: [{ filename, patch, status, additions, deletions }]
 * @returns {{ changedFilePaths, affectedKbChunks, affectedDeps, packageJsonChanged, patchByFile }}
 */
export async function processDiff(projectId, changedFiles) {
    const result = {
        changedFilePaths: [],
        affectedKbChunks: [],
        affectedDeps: [],
        packageJsonChanged: false,
        patchByFile: {},
    };

    for (const file of changedFiles) {
        result.changedFilePaths.push(file.filename);
        if (file.patch) result.patchByFile[file.filename] = file.patch;
        if (file.filename === 'package.json' || file.filename === 'requirements.txt') {
            result.packageJsonChanged = true;
        }
    }

    // Fetch KB chunks for directly changed files
    result.affectedKbChunks = await KbChunk.find({
        projectId,
        filePath: { $in: result.changedFilePaths },
    }).lean();

    // Also find files that IMPORT the changed files (ripple effect)
    const importerChunks = await KbChunk.find({
        projectId,
        importsFrom: { $in: result.changedFilePaths },
    }).lean();

    // And find files that the changed files IMPORT (dependency context)
    const dependencyPaths = result.affectedKbChunks.flatMap(c => c.importsFrom || []);
    const dependencyChunks = dependencyPaths.length > 0 ? await KbChunk.find({
        projectId,
        filePath: { $in: dependencyPaths },
    }).lean() : [];

    // Merge, deduplicate
    const seen = new Set(result.affectedKbChunks.map(c => c.filePath));

    // Add importers
    for (const chunk of importerChunks) {
        if (!seen.has(chunk.filePath)) {
            result.affectedKbChunks.push({ ...chunk, _isImporter: true });
            seen.add(chunk.filePath);
        }
    }

    // Add dependencies
    for (const chunk of dependencyChunks) {
        if (!seen.has(chunk.filePath)) {
            result.affectedKbChunks.push({ ...chunk, _isDependency: true });
            seen.add(chunk.filePath);
        }
    }

    // Fetch vulnerable deps if package.json changed
    if (result.packageJsonChanged) {
        result.affectedDeps = await DepGraph.find({
            projectId,
            'vulns.0': { $exists: true },
        }).lean();
    }

    logger.info({
        changedFiles: result.changedFilePaths.length,
        kbChunks: result.affectedKbChunks.length,
        importers: importerChunks.length,
        vulnDeps: result.affectedDeps.length,
    }, 'Diff processed');

    return result;
}
