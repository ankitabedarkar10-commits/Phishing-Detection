const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  import.meta.env.VITE_SCANNER_API_URL ||
  "http://127.0.0.1:8000"
).replace(/\/$/, "");

export function getApiBaseUrl() {
  return API_BASE_URL;
}

export async function apiRequest(endpoint, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 60000);

  try {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
      ...options,
      signal: controller.signal,
    });

    const contentType = response.headers.get("content-type") || "";
    const data = contentType.includes("application/json")
      ? await response.json()
      : await response.text();

    if (!response.ok) {
      const detail = typeof data === "object"
        ? (typeof data?.detail === "string"
            ? data.detail
            : Array.isArray(data?.detail)
              ? data.detail.map((item) => item.msg || JSON.stringify(item)).join(", ")
              : data?.message)
        : data;

      throw new Error(detail || `Request failed (${response.status}).`);
    }

    return data;
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error("The backend request timed out. Please try again.");
    }
    if (error instanceof TypeError) {
      throw new Error("Cannot connect to the backend. Check that the API is running at " + API_BASE_URL);
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

export function postJson(endpoint, payload) {
  return apiRequest(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export async function scanFile(file) {
  const formData = new FormData();
  formData.append("file", file);
  return apiRequest("/api/scan-file", {
    method: "POST",
    body: formData,
  });
}
