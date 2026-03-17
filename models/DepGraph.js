import mongoose from 'mongoose';

const VulnSchema = new mongoose.Schema({
    id: String,    // OSV ID e.g. 'GHSA-xxxx-xxxx'
    severity: String,
    summary: String,
    fixedIn: String,
}, { _id: false });

const DepGraphSchema = new mongoose.Schema({
    repoFullName: { type: String, required: true, index: true },
    packageName: { type: String, required: true },
    ecosystem: { type: String },   // 'npm', 'pypi', 'maven'
    currentVersion: String,
    latestVersion: String,
    isOutdated: Boolean,
    vulns: [VulnSchema],
    usedInFiles: [String],           // filePaths that import this package
    lastChecked: { type: Date, default: Date.now },
}, {
    timestamps: true,
});

DepGraphSchema.index({ repoFullName: 1, packageName: 1 }, { unique: true });
DepGraphSchema.index({ 'vulns.0': 1 });  // fast filter: has any vulns

export const DepGraph = mongoose.model('DepGraph', DepGraphSchema);
