export const MIB = 1024 * 1024;

// Server-owned resource budgets; submitted repositories cannot override them.
export const REPOSITORY_LIMITS = Object.freeze({
  maxDownloadBytes: 100 * MIB,
  maxExpandedBytes: 512 * MIB,
  maxArchiveEntries: 25000,
  downloadTimeoutMs: 180000
});

export const WEB_SCAN_LIMITS = Object.freeze({
  maxFiles: 5000,
  maxFileBytes: MIB,
  maxTotalBytes: 32 * MIB,
  timeoutMs: 300000,
  aiTimeoutMs: 600000,
  workerHeapMb: 1024
});

// Shared by the browser and server. An oversized selection is rejected whole.
export const WEB_UPLOAD_LIMITS = Object.freeze({
  maxFiles: 25000,
  maxFileBytes: 32 * MIB,
  maxTotalBytes: 256 * MIB,
  maxPathLength: 512,
  maxDepth: 32,
  maxEntries: 50000,
  // Base64 plus worst-case escaped paths, JSON and optional report attachments.
  maxRequestBytes: 448 * MIB,
  timeoutMs: 300000
});
