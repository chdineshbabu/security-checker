import mongoose from 'mongoose';

const TokenCacheSchema = new mongoose.Schema({
    contentHash: { type: String, required: true, unique: true },
    filePath: String,
    analysisResult: mongoose.Schema.Types.Mixed,   // raw finding array from AI
    model: String,
    tokensUsed: Number,
    expiresAt: { type: Date, index: { expireAfterSeconds: 0 } },  // TTL index
}, {
    timestamps: true,
});

// TTL: documents auto-delete when expiresAt is reached
// Set expiresAt = Date.now() + (TOKEN_CACHE_TTL_DAYS * 24 * 60 * 60 * 1000) on insert

export const TokenCache = mongoose.model('TokenCache', TokenCacheSchema);
