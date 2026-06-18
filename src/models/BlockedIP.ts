// models/BlockedIP.ts
//
// Mongoose model for a blocked IP. The TTL index on `expiresAt` makes MongoDB
// automatically delete expired blocks — no cron job needed for cleanup.

import mongoose from "mongoose";

const BlockedIPSchema = new mongoose.Schema({
  ip: {
    type: String,
    required: true,
    unique: true,
    index: true,
  },
  reason: {
    type: String,
    required: true,
  },
  blockType: {
    type: String,
    enum: ['auto', 'manual'],
    default: 'auto',
  },
  severity: {
    type: String,
    enum: ['low', 'medium', 'high', 'critical'],
    default: 'high',
  },
  blockedAt: {
    type: Date,
    default: Date.now,
  },
  expiresAt: {
    type: Date,
    required: true,
  },
  requestCount: {
    type: Number,
    default: 0,
  },
  paths: [String],
  lastAttempt: {
    type: Date,
    default: Date.now,
  },
  attemptsSinceBlock: {
    type: Number,
    default: 0,
  },
  permanent: {
    type: Boolean,
    default: false,
  },
});

// Auto-cleanup: MongoDB removes the document once expiresAt is reached.
BlockedIPSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export default mongoose.models.BlockedIP || mongoose.model("BlockedIP", BlockedIPSchema);
