import mongoose from 'mongoose';

const ProjectSchema = new mongoose.Schema({
    name: { type: String, required: true },
    owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },

    // GitHub Identification
    githubRepoId: { type: Number, required: true, unique: true },
    githubRepoName: { type: String, required: true }, // e.g., "owner/repo"
    installationId: { type: Number, required: true },
    defaultBranch: { type: String, default: 'main' },

    // Scan Configuration (Overridable per project)
    ai: {
        provider: { type: String, enum: ['claude', 'gemini', 'openai'], default: 'claude' },
        modelTriage: String,
        modelDeep: String,
    },

    // SaaS Status
    status: { type: String, enum: ['active', 'archived'], default: 'active' },
    kbStatus: { type: String, enum: ['none', 'building', 'complete'], default: 'none' },
    error: String,
    errorStack: String,
    lastScanAt: Date,
    lastScanCommitSha: String,
    lastPolledAt: Date,

}, {
    timestamps: true,
});

export const Project = mongoose.model('Project', ProjectSchema);
