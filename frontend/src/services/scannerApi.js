import { postJson } from "./api.js";

export function scanUrl(url) {
  return postJson("/api/scan-url", { url });
}

export function scanBatch(urls) {
  return postJson("/api/scan-batch", { urls });
}

export function scanMessage({ text, subject = "", sender = "" }) {
  return postJson("/api/scan-message", { text, subject, sender });
}
