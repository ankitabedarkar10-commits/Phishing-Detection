
import { useMemo, useRef, useState } from "react";
import { scanBatchUrls } from "../services/batchScanApi";
import "../styles/BatchScan.css";

const MAX_URLS = 50;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

function extractUrls(text) {
  return text
    .split(/[\n\r,;]+/)
    .map((value) => value.trim())
    .filter(Boolean);
}

function downloadCsv(results) {
  const headers = [
    "URL",
    "Hostname",
    "Risk Score",
    "Risk Level",
    "Status",
    "Reasons",
    "Recommendations",
    "Error",
  ];

  const quote = (value) =>
    `"${String(value ?? "").replace(/"/g, '""')}"`;

  const rows = results.map((item) => [
    item.url,
    item.hostname,
    item.risk_score,
    item.risk_level,
    item.success ? "Scanned" : "Failed",
    (item.reasons || []).join("; "),
    (item.recommendations || []).join("; "),
    item.error || "",
  ]);

  const csv = [
    headers,
    ...rows,
  ]
    .map((row) => row.map(quote).join(","))
    .join("\r\n");

  const blob = new Blob(
    ["\uFEFF", csv],
    { type: "text/csv;charset=utf-8;" }
  );

  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");

  anchor.href = objectUrl;
  anchor.download = "Phishing Detection-batch-results.csv";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(objectUrl);
}

function RiskBadge({ level }) {
  const safeLevel = ["high", "medium", "low"].includes(level)
    ? level
    : "unknown";

  return (
    <span className={`batch-risk-badge risk-${safeLevel}`}>
      {level || "Unknown"}
    </span>
  );
}

export default function BatchScan() {
  const [input, setInput] = useState("");
  const [results, setResults] = useState([]);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [fileName, setFileName] = useState("");
  const fileInputRef = useRef(null);

  const urls = useMemo(() => extractUrls(input), [input]);

  const duplicateCount = useMemo(() => {
    const normalized = urls.map((url) => url.toLowerCase());
    return normalized.length - new Set(normalized).size;
  }, [urls]);

  function handleInputChange(event) {
    setInput(event.target.value);
    setError("");
  }

  async function handleFileChange(event) {
    const file = event.target.files?.[0];

    if (!file) return;

    setError("");
    setResults([]);
    setSummary(null);

    const extension = file.name.split(".").pop().toLowerCase();

    if (!["csv", "txt"].includes(extension)) {
      setError("Upload a CSV or TXT file.");
      event.target.value = "";
      return;
    }

    if (file.size > MAX_FILE_BYTES) {
      setError("The file must be smaller than 2 MB.");
      event.target.value = "";
      return;
    }

    try {
      const text = await file.text();
      setInput(text);
      setFileName(file.name);
    } catch {
      setError("Unable to read the selected file.");
    }

    event.target.value = "";
  }

  async function handleScan() {
    setError("");
    setResults([]);
    setSummary(null);

    const uniqueUrls = [
      ...new Map(
        urls.map((url) => [url.toLowerCase(), url])
      ).values(),
    ];

    if (uniqueUrls.length === 0) {
      setError("Paste URLs or upload a CSV/TXT file first.");
      return;
    }

    if (uniqueUrls.length > MAX_URLS) {
      setError(`You can scan a maximum of ${MAX_URLS} unique URLs at once.`);
      return;
    }

    setLoading(true);

    try {
      const data = await scanBatchUrls(uniqueUrls);
      setResults(data.results || []);
      setSummary(data.summary || null);

      if (!data.results?.length) {
        setError("The backend returned no scan results.");
      }
    } catch (err) {
      setError(err.message || "Batch scan failed.");
    } finally {
      setLoading(false);
    }
  }

  function clearAll() {
    setInput("");
    setResults([]);
    setSummary(null);
    setError("");
    setFileName("");

    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  }

  const successfulCount = results.filter(
    (item) => item.success
  ).length;

  const failedCount = results.length - successfulCount;

  return (
    <main className="batch-scan-page">
      <section className="batch-scan-header">
        <div>
          <p className="batch-eyebrow">Phishing Detection SECURITY TOOLS</p>
          <h1>Batch URL Scanner</h1>
          <p className="batch-description">
            Scan multiple website URLs in one request and review
            their heuristic phishing-risk indicators.
          </p>
        </div>

        <div className="batch-limit">
          <strong>{MAX_URLS}</strong>
          <span>URLs per batch</span>
        </div>
      </section>

      <section className="batch-panel">
        <div className="batch-panel-heading">
          <div>
            <h2>Input URLs</h2>
            <p>Paste one URL per line, or upload a CSV/TXT file.</p>
          </div>

          <span className="batch-counter">
            {urls.length}/{MAX_URLS}
          </span>
        </div>

        <textarea
          className="batch-url-input"
          value={input}
          onChange={handleInputChange}
          placeholder={
            "https://example.com\nhttps://example.org/login\nexample.net"
          }
          rows={9}
          aria-label="URLs to scan"
          spellCheck={false}
        />

        <div className="batch-input-footer">
          <div className="batch-file-controls">
            <input
              ref={fileInputRef}
              type="file"
              accept=".csv,.txt,text/csv,text/plain"
              onChange={handleFileChange}
              className="batch-file-input"
              id="batch-file"
            />

            <label htmlFor="batch-file" className="batch-upload-button">
              Upload CSV/TXT
            </label>

            {fileName && (
              <span className="batch-file-name">{fileName}</span>
            )}
          </div>

          <span className="batch-input-count">
            {urls.length} entries · {duplicateCount} duplicate(s)
          </span>
        </div>

        <p className="batch-hint">
          CSV/TXT parsing treats line breaks, commas and semicolons
          as separators. For CSV files, put one URL per cell or row;
          arbitrary quoted CSV fields are not fully parsed.
        </p>

        {error && (
          <div className="batch-error" role="alert">
            {error}
          </div>
        )}

        <div className="batch-actions">
          <button
            type="button"
            className="batch-primary-button"
            onClick={handleScan}
            disabled={loading || urls.length === 0}
          >
            {loading ? "Scanning..." : "Scan URLs"}
          </button>

          <button
            type="button"
            className="batch-secondary-button"
            onClick={clearAll}
            disabled={loading}
          >
            Clear
          </button>
        </div>
      </section>

      {summary && (
        <section className="batch-summary-grid" aria-label="Scan summary">
          <article className="batch-stat-card">
            <span>Total scanned</span>
            <strong>{successfulCount}</strong>
          </article>

          <article className="batch-stat-card stat-high">
            <span>High risk</span>
            <strong>{summary.high ?? 0}</strong>
          </article>

          <article className="batch-stat-card stat-medium">
            <span>Medium risk</span>
            <strong>{summary.medium ?? 0}</strong>
          </article>

          <article className="batch-stat-card stat-low">
            <span>Low risk</span>
            <strong>{summary.low ?? 0}</strong>
          </article>

          <article className="batch-stat-card stat-failed">
            <span>Failed</span>
            <strong>{failedCount}</strong>
          </article>
        </section>
      )}

      {results.length > 0 && (
        <section className="batch-panel batch-results-panel">
          <div className="batch-panel-heading">
            <div>
              <h2>Scan Results</h2>
              <p>
                Risk scores are heuristic estimates, not proof
                that a website is safe or malicious.
              </p>
            </div>

            <button
              type="button"
              className="batch-secondary-button"
              onClick={() => downloadCsv(results)}
            >
              Export CSV
            </button>
          </div>

          <div className="batch-table-wrapper">
            <table className="batch-results-table">
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Risk</th>
                  <th>Score</th>
                  <th>Indicators</th>
                  <th>Recommendations</th>
                </tr>
              </thead>

              <tbody>
                {results.map((item, index) => (
                  <tr
                    key={`${item.url || "invalid"}-${index}`}
                  >
                    <td className="batch-url-cell">
                      <span>{item.url || "Unknown URL"}</span>

                      {item.hostname && (
                        <small>{item.hostname}</small>
                      )}

                      {!item.success && (
                        <small className="batch-row-error">
                          {item.error || "Scan failed"}
                        </small>
                      )}
                    </td>

                    <td>
                      {item.success ? (
                        <RiskBadge level={item.risk_level} />
                      ) : (
                        <span className="batch-risk-badge risk-unknown">
                          Failed
                        </span>
                      )}
                    </td>

                    <td>
                      {item.success ? `${item.risk_score}/100` : "—"}
                    </td>

                    <td>
                      {item.reasons?.length ? (
                        <ul className="batch-detail-list">
                          {item.reasons.map((reason, reasonIndex) => (
                            <li key={`${reason}-${reasonIndex}`}>
                              {reason}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <span className="batch-muted">
                          No heuristic flags
                        </span>
                      )}
                    </td>

                    <td>
                      {item.recommendations?.length ? (
                        <ul className="batch-detail-list">
                          {item.recommendations.map((recommendation, recommendationIndex) => (
                            <li key={`${recommendation}-${recommendationIndex}`}>
                              {recommendation}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <span className="batch-muted">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <p className="batch-disclaimer">
            Batch mode skips live TLS, RDAP and Safe Browsing checks.
            A low score does not guarantee safety.
          </p>
        </section>
      )}
    </main>
  );
}
