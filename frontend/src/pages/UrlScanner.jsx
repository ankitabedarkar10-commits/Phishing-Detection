
import React, { useEffect, useMemo, useState } from "react";
import { jsPDF } from "jspdf";
import { scanUrl, scanBatch } from "../services/scannerApi.js";
import "../styles/UrlScanner.css";

const HISTORY_KEY = "Phishing Detection-url-history-v2";
const MAX_BATCH_URLS = 50;

function readHistory() {
  try {
    const data = JSON.parse(sessionStorage.getItem(HISTORY_KEY) || "[]");
    return Array.isArray(data) ? data : [];
  } catch {
    return [];
  }
}

function getHostname(value) {
  try {
    return new URL(value).hostname;
  } catch {
    return value || "";
  }
}

function formatDate(value) {
  if (!value) return "Unavailable";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function displayValue(value) {
  if (value === null || value === undefined || value === "") {
    return "Not checked";
  }
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function signalStatus(status) {
  const value = String(status || "").toLowerCase();

  if (
    ["warning", "invalid", "listed", "possible_match"].includes(value)
  ) {
    return { label: "Potential Risk", className: "status-warning" };
  }

  if (value === "present") {
    return { label: "Present", className: "status-info" };
  }

  if (value === "checked") {
    return { label: "Information Retrieved", className: "status-info" };
  }

  if (value === "clear") {
    return { label: "Clear", className: "status-ok" };
  }

  if (value === "not_detected") {
    return { label: "Not Detected", className: "status-ok" };
  }

  if (value === "not_listed") {
    return { label: "Not Listed", className: "status-ok" };
  }

  return { label: "Not Checked", className: "status-unknown" };
}

function getVerdict(result) {
  const score = Number(result?.risk_score ?? 0);
  const level = String(result?.risk_level || "").toLowerCase();

  if (level === "high" || score >= 50) {
    return {
      label: "HIGH RISK",
      className: "verdict-high",
      description: "Multiple risk indicators or a high risk score were reported.",
    };
  }

  if (level === "medium" || score >= 25) {
    return {
      label: "SUSPICIOUS",
      className: "verdict-medium",
      description: "Some risk indicators were found. Verify the website independently.",
    };
  }

  return {
    label: "LOW RISK",
    className: "verdict-low",
    description:
      "The configured checks returned a low heuristic score. This does not guarantee the website is safe.",
  };
}

function normalizeInput(value) {
  const input = value.trim();

  if (!input) throw new Error("Please enter a URL.");

  let parsed;

  try {
    parsed = new URL(
      /^[a-zA-Z][a-zA-Z\d+.-]*:\/\//.test(input)
        ? input
        : `https://${input}`
    );
  } catch {
    throw new Error(`Invalid website URL: ${input}`);
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }

  if (!parsed.hostname || !parsed.hostname.includes(".")) {
    throw new Error(`Please enter a valid domain name: ${input}`);
  }

  if (parsed.username || parsed.password) {
    throw new Error(
      "URLs containing embedded username or password are not supported."
    );
  }

  return parsed.href;
}

function saveHistory(result) {
  const oldHistory = readHistory();

  const item = {
    url: result.url,
    risk_score: result.risk_score,
    risk_level: result.risk_level,
    checked_at: result.checked_at || new Date().toISOString(),
  };

  const history = [
    item,
    ...oldHistory.filter((entry) => entry.url !== item.url),
  ].slice(0, 20);

  try {
    sessionStorage.setItem(HISTORY_KEY, JSON.stringify(history));
  } catch {
    // History is optional.
  }

  return history;
}

/*
 * Supports common batch response shapes:
 * { results: [...] }
 * { data: [...] }
 * { scans: [...] }
 * { results: { items: [...] } }
 *
 * The actual backend schema should be confirmed before relying
 * on any fallback field names.
 */
function extractBatchResults(data) {
  const candidates = [
    data?.results,
    data?.data,
    data?.scans,
    data?.items,
    data?.results?.items,
    data?.data?.results,
  ];

  return candidates.find(Array.isArray) || null;
}

function normalizeBatchItem(item) {
  const result = item?.result || item?.scan_result || item;

  const url =
    result?.url ||
    item?.url ||
    item?.input_url ||
    item?.scanned_url ||
    "";

  const success =
    item?.success === false ||
    item?.status === "failed" ||
    item?.error
      ? false
      : result?.success === false
        ? false
        : true;

  return {
    url,
    success,
    risk_score: result?.risk_score,
    risk_level: result?.risk_level,
    checked_at: result?.checked_at,
    error: item?.error || item?.detail || result?.detail || "",
    result,
  };
}

function downloadReport(result) {
  const pdf = new jsPDF();
  const verdict = getVerdict(result);
  let y = 18;

  const line = (text, gap = 7) => {
    const lines = pdf.splitTextToSize(String(text), 180);

    if (y + lines.length * 6 > 280) {
      pdf.addPage();
      y = 18;
    }

    pdf.text(lines, 15, y);
    y += lines.length * 6 + gap;
  };

  pdf.setFontSize(20);
  line("Phishing Detection - URL Scan Report", 5);

  pdf.setFontSize(10);
  line(`Scanned URL: ${result.url}`);
  line(`Domain: ${getHostname(result.url)}`);
  line(`Verdict: ${verdict.label}`);
  line(`Risk Score: ${result.risk_score}/100`);
  line(`Risk Level: ${result.risk_level}`);
  line(`Scan Time: ${formatDate(result.checked_at)}`);

  pdf.setFontSize(14);
  line("Detection Logic", 3);
  pdf.setFontSize(10);

  (result.signals || []).forEach((signal) => {
    line(`${signal.name}: ${signal.status} - ${signal.detail || ""}`, 3);
  });

  pdf.setFontSize(14);
  line("Risk Reasons", 3);
  pdf.setFontSize(10);

  if (result.reasons?.length) {
    result.reasons.forEach((reason) => line(`- ${reason}`, 3));
  } else {
    line("No risk reasons returned by configured heuristic checks.", 3);
  }

  pdf.setFontSize(14);
  line("Recommended Actions", 3);
  pdf.setFontSize(10);

  (result.recommendations || []).forEach((recommendation) => {
    line(`- ${recommendation}`, 3);
  });

  const summary = result.technical_summary || {};
  const website = summary.website_information || {};
  const ssl = summary.ssl_certificate || {};
  const threats = summary.threat_signals || {};

  pdf.setFontSize(14);
  line("Technical Summary", 3);
  pdf.setFontSize(10);

  Object.entries(website).forEach(([key, value]) => {
    line(`${key}: ${displayValue(value)}`, 2);
  });

  Object.entries(ssl).forEach(([key, value]) => {
    line(`SSL ${key}: ${displayValue(value)}`, 2);
  });

  Object.entries(threats).forEach(([key, value]) => {
    line(`Threat ${key}: ${displayValue(value)}`, 2);
  });

  pdf.setFontSize(9);
  line("Disclaimer: Heuristic indicators do not guarantee safety.");

  pdf.save("Phishing Detection-url-report.pdf");
}

function DetailRow({ label, value }) {
  return (
    <div className="pg-detail-row">
      <span>{label}</span>
      <strong>{displayValue(value)}</strong>
    </div>
  );
}

function BatchResults({ results }) {
  const successful = results.filter((item) => item.success);
  const failed = results.length - successful.length;

  const high = successful.filter(
    (item) => getVerdict(item).className === "verdict-high"
  ).length;

  const suspicious = successful.filter(
    (item) => getVerdict(item).className === "verdict-medium"
  ).length;

  return (
    <section className="pg-results" aria-live="polite">
      <div className="pg-results-header">
        <div>
          <div className="pg-eyebrow">BATCH SCAN RESULT</div>
          <h2>Batch security report</h2>
          <p className="pg-muted">
            {formatDate(new Date().toISOString())}
          </p>
        </div>
      </div>

      <div className="pg-batch-summary">
        <article className="pg-batch-stat">
          <span>Total URLs</span>
          <strong>{results.length}</strong>
        </article>
        <article className="pg-batch-stat">
          <span>Successful</span>
          <strong>{successful.length}</strong>
        </article>
        <article className="pg-batch-stat risk-high">
          <span>High risk</span>
          <strong>{high}</strong>
        </article>
        <article className="pg-batch-stat risk-medium">
          <span>Suspicious</span>
          <strong>{suspicious}</strong>
        </article>
      </div>

      <div className="pg-panel pg-section">
        <div className="pg-section-heading">
          <div>
            <h3>Individual URL Results</h3>
            <p>
              Failed: {failed}. A low score is not a guarantee of safety.
            </p>
          </div>
        </div>

        <div className="pg-batch-table-wrap">
          <table className="pg-batch-table">
            <thead>
              <tr>
                <th>URL</th>
                <th>Risk Score</th>
                <th>Risk Level</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {results.map((item, index) => {
                const verdict = item.success
                  ? getVerdict(item)
                  : null;

                return (
                  <tr key={`${item.url}-${index}`}>
                    <td>{item.url || "URL unavailable"}</td>
                    <td className="pg-batch-score">
                      {item.success && item.risk_score != null
                        ? `${item.risk_score}/100`
                        : "—"}
                    </td>
                    <td>
                      {verdict ? verdict.label : item.error || "Failed"}
                    </td>
                    <td>
                      <span
                        className={`pg-batch-status ${
                          item.success ? "success" : "failed"
                        }`}
                      >
                        {item.success ? "Completed" : "Failed"}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <p className="pg-batch-note">
          Batch mode may run fewer checks than the individual URL scanner.
          Only checks actually executed by the backend should be considered.
        </p>
      </div>
    </section>
  );
}

export default function URLScanner() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [previewExpanded, setPreviewExpanded] = useState(false);
  const [history, setHistory] = useState([]);
  const [situation, setSituation] = useState("not-clicked");
  const [showRaw, setShowRaw] = useState(false);

  const [scanMode, setScanMode] = useState("single");
  const [batchInput, setBatchInput] = useState("");
  const [batchResults, setBatchResults] = useState(null);
  const [batchLoading, setBatchLoading] = useState(false);
  const [batchError, setBatchError] = useState("");

  useEffect(() => {
    setHistory(readHistory());
  }, []);

  const verdict = useMemo(
    () => (result ? getVerdict(result) : null),
    [result]
  );

  const normalizedPreviewUrl = useMemo(() => {
    if (!result?.url) return "";

    try {
      const parsed = new URL(result.url);
      if (!["http:", "https:"].includes(parsed.protocol)) return "";
      return parsed.href;
    } catch {
      return "";
    }
  }, [result]);

  async function handleScan(event) {
    event?.preventDefault();

    setError("");
    setResult(null);
    setBatchResults(null);
    setPreviewExpanded(false);

    let normalized;

    try {
      normalized = normalizeInput(url);
    } catch (err) {
      setError(err.message);
      return;
    }

    setLoading(true);

    try {
      const data = await scanUrl(normalized);

      if (!data || data.success !== true) {
        throw new Error(
          data?.detail ||
            data?.message ||
            "The API did not return a successful scan."
        );
      }

      setResult(data);
      setUrl(data.url || normalized);
      setHistory(saveHistory(data));
    } catch (err) {
      setError(
        `${err.message || "Unable to scan this URL."} Check that the FastAPI backend is running at http://127.0.0.1:8000.`
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleBatchScan(event) {
    event?.preventDefault();

    setBatchError("");
    setBatchResults(null);
    setError("");
    setResult(null);

    const rawUrls = batchInput
      .split(/\r?\n/)
      .map((item) => item.trim())
      .filter(Boolean);

    if (!rawUrls.length) {
      setBatchError("Please enter at least one URL.");
      return;
    }

    if (rawUrls.length > MAX_BATCH_URLS) {
      setBatchError(`Maximum ${MAX_BATCH_URLS} URLs are allowed per batch.`);
      return;
    }

    let normalizedUrls;

    try {
      normalizedUrls = rawUrls.map(normalizeInput);
    } catch (err) {
      setBatchError(err.message);
      return;
    }

    const uniqueUrls = [...new Set(normalizedUrls)];

    setBatchLoading(true);

    try {
      const data = await scanBatch(uniqueUrls);

      if (!data || data.success !== true) {
        throw new Error(
          data?.detail ||
            data?.message ||
            "The batch API did not return a successful response."
        );
      }

      const items = extractBatchResults(data);

      if (!items) {
        throw new Error(
          "Batch request succeeded, but its result array was not recognized. Inspect the raw API response and update extractBatchResults() to match the backend schema."
        );
      }

      const normalizedResults = items.map(normalizeBatchItem);
      setBatchResults(normalizedResults);

      normalizedResults.forEach((item) => {
        if (item.success && item.result?.url) {
          setHistory((current) => saveHistory(item.result));
        }
      });
    } catch (err) {
      setBatchError(
        `${err.message || "Unable to run batch scan."} Check that the FastAPI backend is running at http://127.0.0.1:8000.`
      );
    } finally {
      setBatchLoading(false);
    }
  }

  function loadHistoryItem(item) {
    setScanMode("single");
    setUrl(item.url);
    setError("");
    setResult(null);
    setBatchResults(null);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function startNewScan() {
    setResult(null);
    setError("");
    setUrl("");
    setPreviewExpanded(false);
    setSituation("not-clicked");
    setShowRaw(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  async function copyScannedUrl() {
    if (!result?.url) return;

    try {
      await navigator.clipboard.writeText(result.url);
    } catch {
      setError("Could not copy the URL. You can select and copy it manually.");
    }
  }

  const situationAdvice = {
    "not-clicked": [
      "Link ko tab tak open mat karo jab tak domain ko independently verify na kar lo.",
      "Message ke link ke bajaye organisation ki official website manually open karo.",
    ],
    clicked: [
      "Page close kar do agar sender ya website par bharosa nahi hai.",
      "Koi file download hui ho to use open mat karo; security scan chalao.",
      "Agar credentials enter nahi kiye, to sirf click hone ka matlab account compromise hona nahi hai.",
    ],
    password: [
      "Official website ya app par jaakar password turant change karo.",
      "Same password kahin aur use kiya hai to wahan bhi change karo.",
      "Available ho to multifactor authentication enable karo aur active sessions review karo.",
    ],
    otp: [
      "Bank ya service ke official channel se turant contact karo.",
      "Transactions aur account activity check karo.",
      "Suspicious transaction ho to apne bank ko report karo; India mein cyber fraud ke liye 1930 bhi use kar sakte ho.",
    ],
    payment: [
      "Bank/payment provider ko official number ya app se contact karo.",
      "Transactions check karo aur suspicious payment report karo.",
      "India mein suspected cyber financial fraud ko 1930 par report kiya ja sakta hai.",
    ],
  };

  const website = result?.technical_summary?.website_information || {};
  const ssl = result?.technical_summary?.ssl_certificate || {};
  const threats = result?.technical_summary?.threat_signals || {};

  return (
    <main className="pg-scanner-page">
      <header className="pg-topbar">
        <a className="pg-brand" href="/" aria-label="Phishing Detection home">
          <span className="pg-brand-mark">P</span>
          <span>Phishing Detection</span>
        </a>
        <nav className="pg-top-links" aria-label="Main navigation">
          <a href="/">Home</a>
          <a href="/url-scan" aria-current="page">URL Scanner</a>
          <a href="/#learn">Learn</a>
        </nav>
      </header>

      <section className="pg-hero">
        <div className="pg-eyebrow">FREE URL SECURITY CHECKER</div>
        <h1>Check a link before you trust it.</h1>
        <p>
          Scan a website for URL-based risk indicators, domain registration
          information, TLS certificate details and available threat intelligence.
        </p>

        <div className="pg-scan-modes" role="tablist" aria-label="Scanner mode">
          <button
            type="button"
            role="tab"
            aria-selected={scanMode === "single"}
            className={`pg-scan-mode ${scanMode === "single" ? "active" : ""}`}
            onClick={() => {
              setScanMode("single");
              setBatchError("");
              setError("");
            }}
          >
            Single URL Scan
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={scanMode === "batch"}
            className={`pg-scan-mode ${scanMode === "batch" ? "active" : ""}`}
            onClick={() => {
              setScanMode("batch");
              setError("");
              setBatchError("");
            }}
          >
            Batch URL Scan
          </button>
        </div>

        {scanMode === "single" ? (
          <form className="pg-scan-form" onSubmit={handleScan}>
            <label htmlFor="pg-url-input">Enter website URL</label>
            <div className="pg-input-row">
              <input
                id="pg-url-input"
                type="text"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="https://example.com"
                autoComplete="url"
                spellCheck="false"
                disabled={loading}
                maxLength={4096}
              />
              <button type="submit" disabled={loading}>
                {loading ? "Scanning..." : "Scan URL"}
              </button>
            </div>
            <div className="pg-form-note">
              Only HTTP/HTTPS URLs are supported. Do not enter passwords, OTPs
              or other private information here.
            </div>
          </form>
        ) : (
          <form className="pg-scan-form" onSubmit={handleBatchScan}>
            <label htmlFor="pg-batch-input">
              Enter multiple website URLs — one URL per line
            </label>
            <textarea
              id="pg-batch-input"
              className="pg-batch-input"
              value={batchInput}
              onChange={(event) => setBatchInput(event.target.value)}
              placeholder={"https://example.com\nhttps://google.com\nhttps://another-site.com"}
              disabled={batchLoading}
              spellCheck="false"
              rows={7}
            />
            <div className="pg-form-note">
              Maximum {MAX_BATCH_URLS} URLs per batch. Duplicate URLs are removed.
            </div>
            <div className="pg-results-actions">
              <button
                type="submit"
                className="pg-button pg-button-primary"
                disabled={batchLoading}
              >
                {batchLoading ? "Scanning batch..." : "Scan All URLs"}
              </button>
              <button
                type="button"
                className="pg-button pg-button-secondary"
                disabled={batchLoading}
                onClick={() => {
                  setBatchInput("");
                  setBatchResults(null);
                  setBatchError("");
                }}
              >
                Clear URLs
              </button>
            </div>
          </form>
        )}

        {error && scanMode === "single" && (
          <div className="pg-error" role="alert">
            <strong>Scan issue</strong>
            <p>{error}</p>
          </div>
        )}

        {batchError && scanMode === "batch" && (
          <div className="pg-error" role="alert">
            <strong>Batch scan issue</strong>
            <p>{batchError}</p>
          </div>
        )}
      </section>

      {(loading || batchLoading) && (
        <section className="pg-loading" aria-live="polite">
          <span className="pg-spinner" />
          <div>
            <strong>{batchLoading ? "Scanning URL batch" : "Analyzing URL"}</strong>
            <p>
              {batchLoading
                ? "Processing the submitted URLs. Please wait."
                : "Checking configured risk indicators and available metadata."}
            </p>
          </div>
        </section>
      )}

      {scanMode === "batch" && batchResults && (
        <BatchResults results={batchResults} />
      )}

      {scanMode === "single" && result && verdict && (
        <section className="pg-results" aria-live="polite">
          <div className="pg-results-header">
            <div>
              <div className="pg-eyebrow">SCAN RESULT</div>
              <h2>Website security report</h2>
              <p className="pg-scanned-url">{result.url}</p>
              <p className="pg-muted">Scanned: {formatDate(result.checked_at)}</p>
            </div>
            <span className={`pg-verdict ${verdict.className}`}>
              {verdict.label}
            </span>
          </div>

          <div className="pg-overview-grid">
            <article className="pg-panel pg-score-panel">
              <span className="pg-panel-label">Heuristic risk score</span>
              <div className={`pg-score ${verdict.className}`}>
                {Number(result.risk_score ?? 0)}
                <small>/100</small>
              </div>
              <div className="pg-score-track">
                <div
                  className={`pg-score-fill ${verdict.className}`}
                  style={{
                    width: `${Math.max(0, Math.min(100, Number(result.risk_score ?? 0)))}%`,
                  }}
                />
              </div>
              <p>{verdict.description}</p>
            </article>

            <article className="pg-panel">
              <span className="pg-panel-label">Scanned domain</span>
              <h3 className="pg-domain">{getHostname(result.url)}</h3>
              <DetailRow label="HTTPS URL" value={result.is_https ? "Yes" : "No"} />
              <DetailRow label="Subdomain count" value={result.subdomain_count} />
              <DetailRow label="URL shortener" value={result.is_url_shortener} />
              <DetailRow label="Scan status" value={result.success ? "Completed" : "Failed"} />
            </article>
          </div>

          <section className="pg-panel pg-section">
            <div className="pg-section-heading">
              <div>
                <h3>Website Preview</h3>
                <p>Live embedded preview, if the target website permits it.</p>
              </div>
              <div className="pg-button-group">
                <button
                  type="button"
                  className="pg-button pg-button-secondary"
                  onClick={() => setPreviewExpanded((value) => !value)}
                >
                  {previewExpanded ? "Collapse" : "Expand"}
                </button>
                <a
                  className="pg-button pg-button-primary"
                  href={normalizedPreviewUrl || "#"}
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={(event) => {
                    if (!normalizedPreviewUrl) event.preventDefault();
                  }}
                >
                  Open in New Tab ↗
                </a>
              </div>
            </div>

            {normalizedPreviewUrl ? (
              <div className={`pg-preview-frame ${previewExpanded ? "is-expanded" : ""}`}>
                <iframe
                  title={`Website preview of ${getHostname(result.url)}`}
                  src={normalizedPreviewUrl}
                  loading="lazy"
                  referrerPolicy="no-referrer"
                  sandbox="allow-forms allow-scripts allow-same-origin allow-popups"
                />
              </div>
            ) : (
              <div className="pg-preview-unavailable">
                A preview URL could not be prepared.
              </div>
            )}

            <p className="pg-preview-note">
              Some sites block iframe previews. A blank preview does not mean
              the website is malicious. Visit the site only if you decide it is
              appropriate.
            </p>
          </section>

          <section className="pg-panel pg-section">
            <div className="pg-section-heading">
              <div>
                <h3>Detection Logic</h3>
                <p>
                  Findings returned by your backend. Heuristic indicators are
                  not proof of maliciousness.
                </p>
              </div>
              <span className="pg-count">{(result.signals || []).length} checks</span>
            </div>

            {result.reasons?.length > 0 && (
              <div className="pg-risk-reasons">
                <h4>Risk factors contributing to the score</h4>
                <ul>
                  {result.reasons.map((reason, index) => (
                    <li key={`${reason}-${index}`}>{reason}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="pg-signal-list">
              {(result.signals || []).map((signal, index) => {
                const state = signalStatus(signal.status);

                return (
                  <article className="pg-signal" key={`${signal.name}-${index}`}>
                    <div className="pg-signal-top">
                      <h4>{signal.name}</h4>
                      <span className={`pg-status ${state.className}`}>
                        {state.label}
                      </span>
                    </div>
                    <p>{signal.detail || "No further details returned."}</p>
                    <span className="pg-signal-raw">
                      Backend status: {signal.status || "not_checked"}
                    </span>
                  </article>
                );
              })}
            </div>
          </section>

          <section className="pg-panel pg-section">
            <div className="pg-section-heading">
              <div>
                <h3>Recommended Actions</h3>
                <p>Choose the advice that matches what happened to you.</p>
              </div>
            </div>

            <label className="pg-select-label" htmlFor="pg-situation">
              What happened with this link?
            </label>
            <select
              id="pg-situation"
              value={situation}
              onChange={(event) => setSituation(event.target.value)}
            >
              <option value="not-clicked">I have not clicked it</option>
              <option value="clicked">I clicked the link</option>
              <option value="password">I entered my password</option>
              <option value="otp">I entered an OTP</option>
              <option value="payment">I made a payment</option>
            </select>

            <ul className="pg-recommendations">
              {(result.recommendations || []).map((item, index) => (
                <li key={`api-${index}`}>{item}</li>
              ))}
              {(situationAdvice[situation] || []).map((item, index) => (
                <li key={`situation-${index}`}>{item}</li>
              ))}
            </ul>
          </section>

          <section className="pg-panel pg-section">
            <div className="pg-section-heading">
              <div>
                <h3>Technical Summary</h3>
                <p>Information actually returned by the backend.</p>
              </div>
              <button
                type="button"
                className="pg-button pg-button-primary"
                onClick={() => downloadReport(result)}
              >
                Download PDF
              </button>
            </div>

            <div className="pg-technical-grid">
              <article className="pg-technical-card">
                <h4>Website Information</h4>
                <DetailRow label="Domain" value={website.domain} />
                <DetailRow label="Hostname" value={website.hostname} />
                <DetailRow label="Domain age" value={website.domain_age} />
                <DetailRow label="Registrar" value={website.registrar} />
                <DetailRow label="Organization" value={website.organization} />
                <DetailRow label="Server IP" value={website.server_ip} />
                <DetailRow label="Subdomain count" value={website.subdomain_count} />
                <DetailRow label="TLD" value={website.tld} />
                <DetailRow label="RDAP status" value={website.rdap_status} />
              </article>

              <article className="pg-technical-card">
                <h4>SSL / TLS Certificate</h4>
                <DetailRow label="Status" value={ssl.status} />
                <DetailRow label="Issuer" value={ssl.issuer} />
                <DetailRow label="Issued" value={ssl.issued} />
                <DetailRow label="Expires" value={ssl.expires} />
                <DetailRow label="Certificate age" value={ssl.certificate_age} />
                <DetailRow label="Days until expiry" value={ssl.days_until_expiry} />
                <DetailRow label="Valid now" value={ssl.valid_now} />
              </article>

              <article className="pg-technical-card">
                <h4>Threat Signals</h4>
                <DetailRow label="Typosquatting" value={threats.typosquatting} />
                <DetailRow label="Typosquatting details" value={threats.typosquatting_detail} />
                <DetailRow label="Blacklist" value={threats.blacklist} />
                <DetailRow label="Blacklist details" value={threats.blacklist_detail} />
                <DetailRow label="New domain" value={threats.new_domain} />
                <DetailRow label="IP-based URL" value={threats.ip_based_url} />
                <DetailRow label="URL shortener" value={threats.url_shortener} />
                <DetailRow label="Homograph" value={threats.homograph} />
              </article>
            </div>
          </section>

          {result.limitations?.length > 0 && (
            <details className="pg-panel pg-limitations">
              <summary>Detection limitations</summary>
              <ul>
                {result.limitations.map((item, index) => (
                  <li key={`limitation-${index}`}>{item}</li>
                ))}
              </ul>
            </details>
          )}

          <details
            className="pg-panel pg-raw-response"
            open={showRaw}
            onToggle={(event) => setShowRaw(event.currentTarget.open)}
          >
            <summary>Raw API Response (Developer Details)</summary>
            <pre>{JSON.stringify(result, null, 2)}</pre>
          </details>

          <div className="pg-results-actions">
            <button
              type="button"
              className="pg-button pg-button-primary"
              onClick={startNewScan}
            >
              New Scan
            </button>
            <button
              type="button"
              className="pg-button pg-button-secondary"
              onClick={copyScannedUrl}
            >
              Copy Scanned URL
            </button>
          </div>

          <p className="pg-disclaimer">
            A low score does not guarantee safety. The backend may not crawl
            page content or follow redirects, and some threat-intelligence
            checks may be unavailable.
          </p>
        </section>
      )}

      <section className="pg-history">
        <div className="pg-section-heading">
          <div>
            <h2>Recent Scans</h2>
            <p>Stored for this browser session only.</p>
          </div>
          <button
            type="button"
            className="pg-button pg-button-secondary"
            onClick={() => {
              sessionStorage.removeItem(HISTORY_KEY);
              setHistory([]);
            }}
          >
            Clear History
          </button>
        </div>

        {history.length === 0 ? (
          <div className="pg-empty-history">
            Your recent scans will appear here.
          </div>
        ) : (
          <div className="pg-history-list">
            {history.map((item, index) => (
              <button
                type="button"
                className="pg-history-item"
                key={`${item.url}-${index}`}
                onClick={() => loadHistoryItem(item)}
              >
                <span className="pg-history-domain">
                  {getHostname(item.url)}
                </span>
                <span className="pg-history-score">
                  Score: {displayValue(item.risk_score)}/100
                </span>
                <span className="pg-history-date">
                  {formatDate(item.checked_at)}
                </span>
              </button>
            ))}
          </div>
        )}
      </section>

      <footer className="pg-footer">
        <strong>Phishing Detection</strong>
        <p>URL risk analysis for learning and security awareness.</p>
        <p>Always verify important results through independent trusted sources.</p>
      </footer>
    </main>
  );
}
