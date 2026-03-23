import mongoose from 'mongoose';

const FindingSchema = new mongoose.Schema({
    type: String,       // e.g. 'SQL Injection', 'Leaked API Key'
    filePath: String,
    lineStart: Number,
    lineEnd: Number,
    severity: { type: String, enum: ['critical', 'high', 'medium', 'low', 'info'] },
    category: String,   // e.g. 'sql-injection', 'hardcoded-secret', 'auth-bypass'
    description: String,
    recommendation: String,
    confidence: { type: String, enum: ['high', 'medium', 'low'] },
    cweId: String,   // e.g. 'CWE-89'
    cvssScore: Number,
    // Issue lifecycle status
    status: { type: String, enum: ['new', 'pending', 'resolved'], default: 'new' },
}, { _id: false });

const ScanResultSchema = new mongoose.Schema({
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: 'Project', required: true, index: true },
    repoFullName: { type: String, required: true, index: true },
    commitSha: { type: String, required: true },
    branch: { type: String, required: true, index: true },
    pushedBy: String,
    prNumber: Number,

    findings: [FindingSchema],           // active issues (new + pending)
    resolvedFindings: [FindingSchema],    // issues confirmed fixed in this scan
    findingCount: { type: Number, default: 0 },
    newCount: { type: Number, default: 0 },
    pendingCount: { type: Number, default: 0 },
    resolvedCount: { type: Number, default: 0 },
    highestSeverity: { type: String, enum: ['critical', 'high', 'medium', 'low', 'info', 'none'] },

    // Performance metrics
    tokensUsed: { type: Number, default: 0 },
    cacheHits: { type: Number, default: 0 },
    totalFiles: { type: Number, default: 0 },
    processedFiles: { type: Number, default: 0 },
    filesScanned: { type: Number, default: 0 },
    filesSkipped: { type: Number, default: 0 },
    scanDurationMs: { type: Number, default: 0 },

    // Status
    status: { type: String, enum: ['pending', 'running', 'complete', 'failed'], default: 'pending' },
    error: String,
    reportedAt: Date,
}, {
    timestamps: true,
});

ScanResultSchema.index({ projectId: 1, commitSha: 1 }, { unique: true });
ScanResultSchema.index({ repoFullName: 1, commitSha: 1 });
ScanResultSchema.index({ branch: 1, createdAt: -1 });
ScanResultSchema.index({ highestSeverity: 1 });

export const ScanResult = mongoose.model('ScanResult', ScanResultSchema);
