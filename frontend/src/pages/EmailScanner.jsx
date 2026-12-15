
import React, { useState } from "react";
import { Link } from "react-router-dom";
import { scanMessage, scanUrl } from "../services/scannerApi";
import "../styles/EmailScanner.css";

export default function EmailScanner() {
  const [message, setMessage] = useState("");
  const [result, setResult] = useState(null);
  const [urlResults, setUrlResults] = useState([]);
  const [selectedUrl, setSelectedUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [linkLoading, setLinkLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleScan(event) {
    event.preventDefault();
    if (!message.trim()) return;

    setLoading(true);
    setError("");
    setResult(null);
    setUrlResults([]);
    setSelectedUrl("");

    try {
      const data = await scanMessage({ text: message.trim() });
      setResult(data);

      const urls = Array.isArray(data.urls) ? data.urls : [];
      setSelectedUrl(urls[0] || "");
    } catch (err) {
      setError(
        err.message ||
          "Scan failed. Check whether the backend is running."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleLinkScan() {
    if (!selectedUrl || linkLoading) return;

    setLinkLoading(true);
    setError("");

    try {
      const data = await scanUrl(selectedUrl);

      setUrlResults((previous) => [
        ...previous.filter((item) => item.url !== selectedUrl),
        { url: selectedUrl, data, error: "" },
      ]);
    } catch (err) {
      setUrlResults((previous) => [
        ...previous.filter((item) => item.url !== selectedUrl),
        {
          url: selectedUrl,
          data: null,
          error: err.message || "Link scan failed.",
        },
      ]);
    } finally {
      setLinkLoading(false);
    }
  }

  function clearScanner() {
    setMessage("");
    setResult(null);
    setUrlResults([]);
    setSelectedUrl("");
    setError("");
  }

  return (
    <main className="email-scanner-page">
      <header className="email-scanner-header">
        <Link to="/" className="email-back-link">
          ← Back to Home
        </Link>

        <span className="email-scanner-eyebrow">
          Phishing Detection · MESSAGE SECURITY
        </span>

        <h1>Email &amp; Message Scanner</h1>
        <p>
          Paste a complete email or message to check for spam,
          phishing indicators, spelling and grammar issues.
        </p>
      </header>

      <form className="email-scan-form" onSubmit={handleScan}>
        <label className="email-field-label" htmlFor="email-message">
          Paste complete email or message
        </label>

        <textarea
          id="email-message"
          value={message}
          onChange={(event) => setMessage(event.target.value)}
          maxLength={20000}
          required
          rows={10}
          placeholder="Paste the complete email or message here, including any links..."
        />

        <div className="email-form-footer">
          <span>{message.length}/20000 characters</span>
          <button
            className="email-analyze-button"
            type="submit"
            disabled={loading || !message.trim()}
          >
            {loading ? "Scanning..." : "Scan Message →"}
          </button>
        </div>
      </form>

      {error && (
        <div className="email-error" role="alert">
          <strong>Notice</strong>
          <p>{error}</p>
        </div>
      )}

      {result && (
        <section className="email-results" aria-live="polite">
          <div className="email-results-heading">
            <span className="email-scanner-eyebrow">
              ANALYSIS REPORT
            </span>
            <h2>Scan results</h2>
            <p>
              Automated indicators are not a guarantee that a message
              is safe or malicious.
            </p>
          </div>

          <div className="email-result-grid">
            <article className="email-result-card">
              <span className="email-result-label">Spam detection</span>
              <strong>{result.spam?.label || "Not available"}</strong>
              <span>Score: {result.spam?.score ?? 0}/100</span>
            </article>

            <article className="email-result-card">
              <span className="email-result-label">Phishing analysis</span>
              <strong>{result.phishing?.label || "Not available"}</strong>
              <span>
                Risk score: {result.phishing?.risk_score ?? 0}/100
              </span>
            </article>

            <article className="email-result-card">
              <span className="email-result-label">Spelling</span>
              <strong>
                {result.spelling?.error_count ?? 0} possible errors
              </strong>
            </article>

            <article className="email-result-card">
              <span className="email-result-label">Grammar</span>
              <strong>
                {result.grammar?.issue_count ?? 0} possible issues
              </strong>
            </article>
          </div>

          <ResultList title="Why was it flagged?" items={result.reasons} />

          <section className="email-detail-panel">
            <h3>Spelling suggestions</h3>
            {result.spelling?.errors?.length ? (
              <ul>
                {result.spelling.errors.map((item, index) => (
                  <li key={`${item.word}-${index}`}>
                    <strong>{item.word}</strong>
                    {" → "}
                    {(item.suggestions || []).join(", ") || "No suggestion"}
                  </li>
                ))}
              </ul>
            ) : (
              <p>No spelling issues detected by available checks.</p>
            )}
            <p className="email-muted">
              Names, brand names and Hinglish words may be flagged incorrectly.
            </p>
          </section>

          <section className="email-detail-panel">
            <h3>Grammar suggestions</h3>
            {result.grammar?.issues?.length ? (
              <ul>
                {result.grammar.issues.map((item, index) => (
                  <li key={`${item.position}-${index}`}>
                    <strong>{item.text}</strong>
                    {" — "}
                    {item.suggestion}
                  </li>
                ))}
              </ul>
            ) : (
              <p>No issues detected by basic grammar checks.</p>
            )}
          </section>

          <section className="email-detail-panel">
            <h3>Links found in message</h3>

            {!result.urls?.length ? (
              <p>No links were detected in this message.</p>
            ) : (
              <>
                <p>
                  Message mein {result.urls.length} link(s) mile.
                  Kya tum kisi link ko separately scan karna chahte ho?
                </p>

                <label
                  className="email-field-label"
                  htmlFor="email-link-choice"
                >
                  Select a link
                </label>

                <select
                  id="email-link-choice"
                  value={selectedUrl}
                  onChange={(event) => setSelectedUrl(event.target.value)}
                >
                  {result.urls.map((url, index) => (
                    <option key={`${url}-${index}`} value={url}>
                      {url}
                    </option>
                  ))}
                </select>

                <div className="email-form-footer">
                  <button
                    type="button"
                    className="email-analyze-button"
                    onClick={handleLinkScan}
                    disabled={linkLoading || !selectedUrl}
                  >
                    {linkLoading ? "Scanning link..." : "Yes, Scan Link"}
                  </button>

                  <button
                    type="button"
                    className="email-reset-button"
                    onClick={() => setSelectedUrl("")}
                  >
                    Skip
                  </button>
                </div>

                {urlResults.map((item, index) => (
                  <div key={`${item.url}-${index}`}>
                    <p className="email-url-text">{item.url}</p>

                    {item.data ? (
                      <>
                        <strong>
                          {item.data.risk_level?.toUpperCase() || "UNKNOWN"}
                        </strong>
                        <p>
                          Risk score: {item.data.risk_score ?? "N/A"}/100
                        </p>
                        {item.data.reasons?.length > 0 && (
                          <ul>
                            {item.data.reasons.map((reason, i) => (
                              <li key={i}>{reason}</li>
                            ))}
                          </ul>
                        )}
                      </>
                    ) : (
                      <p className="email-muted">
                        {item.error || "Link scan unavailable."}
                      </p>
                    )}
                  </div>
                ))}
              </>
            )}

            <p className="email-muted">
              Link scanning starts only when you click Yes, Scan Link.
              Links are not opened in a browser. This is URL analysis,
              not an isolated sandbox.
            </p>
          </section>

          <ResultList
            title="Recommended actions"
            items={result.recommendations}
          />

          <button
            type="button"
            className="email-reset-button"
            onClick={clearScanner}
          >
            Clear and start again
          </button>
        </section>
      )}
    </main>
  );
}

function ResultList({ title, items }) {
  return (
    <section className="email-detail-panel">
      <h3>{title}</h3>
      {Array.isArray(items) && items.length > 0 ? (
        <ul>
          {items.map((item, index) => (
            <li key={`${index}-${item}`}>{item}</li>
          ))}
        </ul>
      ) : (
        <p>No additional details available.</p>
      )}
    </section>
  );
}
