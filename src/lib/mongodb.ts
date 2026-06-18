// lib/mongodb.ts
//
// Cached Mongoose connection helper. The global cache prevents new connections
// being opened on every hot reload (dev) and on every serverless invocation (prod).

import mongoose from "mongoose";

/* eslint-disable @typescript-eslint/no-explicit-any */

const MONGODB_URI = process.env.MONGODB_URI as string;

interface MongooseCache {
  conn: typeof mongoose | null;
  promise: Promise<typeof mongoose> | null;
}

if (!MONGODB_URI) {
  throw new Error("❌ Please define the MONGODB_URI environment variable in .env");
}

const cached: MongooseCache = (global as any).mongoose ?? { conn: null, promise: null };
(global as any).mongoose = cached;

async function connectDB() {
  if (cached.conn) {
    return cached.conn;
  }

  if (!cached.promise) {
    cached.promise = mongoose.connect(MONGODB_URI, {
      bufferCommands: false,
    }).then((mongoose) => mongoose);
  }

  cached.conn = await cached.promise;
  return cached.conn;
}

export default connectDB;
