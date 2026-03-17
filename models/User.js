import mongoose from 'mongoose';

const UserSchema = new mongoose.Schema({
    githubId: { type: Number, required: true, unique: true },
    username: { type: String, required: true },
    avatarUrl: String,
    githubToken: { type: String }, // Access token for repository discovery
    installations: [{
        id: { type: Number },
        account: { type: String },
    }],
}, {
    timestamps: true,
});

export const User = mongoose.model('User', UserSchema);
