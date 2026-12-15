import { postJson } from "./api.js";

export async function scanBatchUrls(urls) {
  if (!Array.isArray(urls) || urls.length === 0) {
    throw new Error("Please enter at least one URL.");
  }
  if (urls.length > 50) {
    throw new Error("A maximum of 50 URLs can be scanned at once.");
  }
  return postJson("/api/scan-batch", { urls });
}
