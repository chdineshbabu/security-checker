import mongoose from 'mongoose';

const KbChunkSchema = new mongoose.Schema({
    // Identity
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', required: true, index: true },
    repoFullName: { type: String, required: true, index: true },
    filePath: { type: String, required: true },
    language: { type: String },

    // Content tracking
    contentHash: { type: String, required: true },   // SHA256 of file content
    lastCommit: { type: String },                   // SHA of commit that last changed this file
    lastUpdated: { type: Date, default: Date.now },

    // AI-generated knowledge (compressed)
    summary: { type: String },   // ~150 token role description
    securityRelevance: { type: String, enum: ['high', 'medium', 'low', 'none'], default: 'none' },
    trustBoundaries: [String],           // e.g. ['auth', 'external-input', 'db-write']
    sensitivePatterns: [String],           // patterns found: 'jwt', 'sql-query', 'env-access'

    // Dependency links
    importsFrom: [String],                // other filePaths this file imports
    importedBy: [String],                // filePaths that import this file

    // Token tracking
    summaryTokenCount: { type: Number, default: 0 },
}, {
    timestamps: true,
});

KbChunkSchema.index({ projectId: 1, filePath: 1 }, { unique: true });
KbChunkSchema.index({ contentHash: 1 });
KbChunkSchema.index({ securityRelevance: 1 });

export const KbChunk = mongoose.model('KbChunk', KbChunkSchema);
