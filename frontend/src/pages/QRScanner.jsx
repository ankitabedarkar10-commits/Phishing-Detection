
import React, { useRef, useState } from "react";
import jsQR from "jsqr";
import { scanUrl } from "../services/scannerApi";
import "../styles/QRScanner.css";

function classifyContent(text) {
  const value = text.trim();

  if (/^https?:\/\//i.test(value)) {
    return { type: "url", value };
  }

  if (/^upi:\/\/pay\?/i.test(value)) {
    const params = new URLSearchParams(value.split("?")[1] || "");

    return {
      type: "upi",
      value,
      payee: params.get("pn") || "Not provided",
      upiId: params.get("pa") || "Not provided",
      amount: params.get("am") || "Not specified",
      currency: params.get("cu") || "INR",
    };
  }

  if (/^[\w.+-]+@[\w.-]+$/.test(value)) {
    return { type: "upi-id", value };
  }

  if (/^WIFI:/i.test(value)) {
    return { type: "wifi", value };
  }

  return { type: "text", value };
}

function getLocalWarnings(content) {
  const warnings = [];

  if (content.type === "url") {
    try {
      const url = new URL(content.value);
      const host = url.hostname.toLowerCase();

      if (url.protocol !== "https:") {
        warnings.push(
          "This link uses HTTP instead of encrypted HTTPS."
        );
      }

      if (url.username || url.password) {
        warnings.push(
          "The URL contains embedded login credentials."
        );
      }

      if (host.startsWith("xn--") || host.includes(".xn--")) {
        warnings.push(
          "The domain may contain punycode. Verify its spelling carefully."
        );
      }

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        warnings.push(
          "This link uses a direct IP address."
        );
      }

      if (host.split(".").length > 4) {
        warnings.push(
          "This URL contains multiple subdomains."
        );
      }

      if (url.href.includes("@")) {
        warnings.push(
          "The URL contains an @ symbol. Verify the destination carefully."
        );
      }
    } catch {
      warnings.push("The URL could not be parsed correctly.");
    }
  }

  if (content.type === "upi") {
    if (content.upiId === "Not provided") {
      warnings.push(
        "The UPI payment data is missing the recipient ID."
      );
    }

    if (content.amount === "Not specified") {
      warnings.push(
        "The payment amount is not specified in the QR code."
      );
    }
  }

  if (content.type === "upi-id") {
    warnings.push(
      "A UPI ID format was detected, but the recipient's authenticity has not been verified."
    );
  }

  return warnings;
}

function normalizeRisk(value) {
  const risk = String(value || "Unknown")
    .replace(/\s+risk$/i, "")
    .trim()
    .toLowerCase();

  if (risk === "high") return "High";
  if (risk === "medium") return "Medium";
  if (risk === "low") return "Low";

  return "Unknown";
}

function getSignals(result) {
  if (!result) return [];

  const source =
    result.signals ||
    result.checks ||
    result.detection_results ||
    [];

  if (Array.isArray(source)) {
    return source;
  }

  if (typeof source === "object" && source !== null) {
    return Object.entries(source).map(([name, value]) => ({
      name,
      ...(typeof value === "object" && value !== null
        ? value
        : { status: String(value) }),
    }));
  }

  return [];
}

function getSignalName(signal) {
  return signal.name || signal.title || signal.label || "Security Check";
}

function getSignalDetail(signal) {
  return (
    signal.description ||
    signal.detail ||
    signal.message ||
    signal.reason ||
    signal.status ||
    "No additional details available."
  );
}

function getSignalStatus(signal) {
  const status = String(
    signal.status || signal.result || signal.severity || ""
  ).toLowerCase();

  if (
    status.includes("detected") ||
    status.includes("suspicious") ||
    status.includes("malicious") ||
    status.includes("high") ||
    status.includes("warning") ||
    status.includes("failed")
  ) {
    return "warning";
  }

  if (
    status.includes("safe") ||
    status.includes("clear") ||
    status.includes("passed") ||
    status.includes("not_detected")
  ) {
    return "safe";
  }

  return "neutral";
}

export default function QRScanner() {
  const fileRef = useRef(null);

  const [content, setContent] = useState(null);
  const [result, setResult] = useState(null);
  const [warnings, setWarnings] = useState([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [history, setHistory] = useState([]);

  const risk = normalizeRisk(
    result?.risk_level || result?.risk
  );

  const rawScore = Number(result?.risk_score);

  const score =
    result?.risk_score !== undefined &&
    result?.risk_score !== null &&
    Number.isFinite(rawScore)
      ? Math.min(100, Math.max(0, rawScore))
      : null;

  const highRisk =
    risk === "High" ||
    (score !== null && score >= 50);

  const signals = getSignals(result);

  function addToHistory(detected) {
    setHistory((previous) =>
      [
        {
          type: detected.type,
          value: detected.value,
          time: new Date().toLocaleString(),
        },
        ...previous,
      ].slice(0, 10)
    );
  }

  function resetResult() {
    setContent(null);
    setResult(null);
    setWarnings([]);
    setError("");
    setConfirmed(false);

    if (fileRef.current) {
      fileRef.current.value = "";
    }
  }

  // QR decoding only. URL scanning does NOT happen here.
  function processContent(detected) {
    setContent(detected);
    setWarnings(getLocalWarnings(detected));
    setResult(null);
    setConfirmed(false);
    setError("");

    addToHistory(detected);
  }

  // Upload and decode QR image.
  function handleUpload(event) {
    const file = event.target.files?.[0];

    if (!file) return;

    resetResult();

    if (!file.type.startsWith("image/")) {
      setError("Please upload a QR code image.");
      return;
    }

    if (file.size > 8 * 1024 * 1024) {
      setError("Image size must be less than 8 MB.");
      return;
    }

    setLoading(true);

    const imageUrl = URL.createObjectURL(file);
    const image = new Image();

    image.onload = () => {
      try {
        const canvas = document.createElement("canvas");

        canvas.width = image.naturalWidth;
        canvas.height = image.naturalHeight;

        const ctx = canvas.getContext("2d", {
          willReadFrequently: true,
        });

        if (!ctx) {
          throw new Error("Canvas context unavailable.");
        }

        ctx.drawImage(image, 0, 0);

        const pixels = ctx.getImageData(
          0,
          0,
          canvas.width,
          canvas.height
        );

        const decoded = jsQR(
          pixels.data,
          pixels.width,
          pixels.height
        );

        if (!decoded?.data) {
          throw new Error(
            "No QR code found. Upload a clearer image and try again."
          );
        }

        const detected = classifyContent(decoded.data);

        processContent(detected);
      } catch (err) {
        setError(
          err?.message ||
            "Unable to decode this QR image."
        );
      } finally {
        URL.revokeObjectURL(imageUrl);
        setLoading(false);
      }
    };

    image.onerror = () => {
      URL.revokeObjectURL(imageUrl);
      setError("The image could not be loaded.");
      setLoading(false);
    };

    image.src = imageUrl;
  }

  // This function runs ONLY when the user clicks Scan Link.
  async function scanExtractedLink() {
    if (!content || content.type !== "url" || loading) {
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);
    setConfirmed(false);

    try {
      const parsed = new URL(content.value);

      if (!["http:", "https:"].includes(parsed.protocol)) {
        throw new Error("Only HTTP and HTTPS links are supported.");
      }

      const apiResult = await scanUrl(parsed.href);

      if (!apiResult || typeof apiResult !== "object") {
        throw new Error("Invalid response received from backend.");
      }

      setResult(apiResult);
    } catch (err) {
      console.error("QR URL scan error:", err);

      setError(
        err?.message ||
          "Unable to scan the extracted link. Check the backend connection."
      );
    } finally {
      setLoading(false);
    }
  }

  function openLink() {
    if (!content || content.type !== "url" || !confirmed) {
      return;
    }

    if (!result || loading) {
      setError("Complete the link scan before opening this URL.");
      return;
    }

    if (highRisk) {
      setError("Opening this high-risk link is blocked.");
      return;
    }

    try {
      const parsed = new URL(content.value);

      if (!["http:", "https:"].includes(parsed.protocol)) {
        setError("Unsupported link protocol.");
        return;
      }

      window.open(parsed.href, "_blank", "noopener,noreferrer");
    } catch {
      setError("This is not a valid URL.");
    }
  }

  return (
    <main className="qr-page">

      {/* HEADER */}
      <header className="qr-header">
        <div className="qr-brand-mark">PD</div>

        <div>
          <h1>Phishing Detection</h1>
          <p>QR Phishing &amp; Payment Protection</p>
        </div>
      </header>

      {/* UPLOAD SECTION */}
      <section className="qr-hero">
        <span className="qr-eyebrow">SECURITY ANALYSIS</span>

        <h2>Think before you trust a QR code.</h2>

        <p>
          Upload a QR code image to extract its hidden content.
          Scan the extracted website link separately before opening it.
        </p>

        <label className="qr-upload">
          <span className="qr-upload-icon">▦</span>

          <strong>
            {loading ? "Processing..." : "Upload QR Code Image"}
          </strong>

          <span>PNG, JPG or JPEG · Maximum 8 MB</span>

          <input
            ref={fileRef}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            onChange={handleUpload}
            disabled={loading}
          />
        </label>

        {error && (
          <p className="qr-error" role="alert">
            {error}
          </p>
        )}

        {loading && (
          <p className="qr-muted">
            Please wait while the operation completes...
          </p>
        )}
      </section>

      {/* DECODED CONTENT */}
      {content && (
        <section className="qr-card">

          <div className="qr-section-heading">
            <div>
              <span className="qr-eyebrow">QR DECODE RESULT</span>
              <h2>Extracted Content</h2>
            </div>

            <span className="qr-type">
              {content.type.toUpperCase()}
            </span>
          </div>

          <div className="qr-content-box">
            <p className="qr-muted">Extracted Data</p>
            <code>{content.value}</code>
          </div>

          {/* SEPARATE SCAN BUTTON */}
          {content.type === "url" && !result && (
            <div className="qr-scan-action">
              <h3>Website Link Extracted Successfully</h3>

              <p>
                The QR code contains a website link.
                Click below to check it using the Phishing Detection URL Scanner.
              </p>

              <button
                type="button"
                className="qr-primary"
                onClick={scanExtractedLink}
                disabled={loading}
              >
                {loading ? "Scanning Link..." : "Scan Link"}
              </button>
            </div>
          )}

          {/* URL SCAN RESULTS */}
          {content.type === "url" && result && (
            <div className="qr-risk-panel">

              <h3>
                {highRisk
                  ? "High Risk Detected"
                  : `${risk} Risk`}
              </h3>

              <div className="qr-risk-summary">

                <div className="qr-score-value">
                  <span>Risk Score</span>
                  <strong>
                    {score !== null ? `${score}/100` : "Unavailable"}
                  </strong>
                </div>

                <div className="qr-score-value">
                  <span>Risk Level</span>
                  <strong>{risk}</strong>
                </div>

                <div className="qr-score-value">
                  <span>Confidence</span>
                  <strong>
                    {result.confidence !== undefined &&
                    result.confidence !== null
                      ? `${result.confidence}${typeof result.confidence === "number" ? "%" : ""}`
                      : "Unavailable"}
                  </strong>
                </div>

              </div>

              {score !== null && (
                <div
                  className="qr-score-track"
                  role="progressbar"
                  aria-label="URL risk score"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={score}
                >
                  <div
                    className={`qr-score-fill ${risk.toLowerCase()}`}
                    style={{ width: `${score}%` }}
                  />
                </div>
              )}

              <p className="qr-muted">
                {highRisk
                  ? "High-risk indicators detected. Avoid opening this link."
                  : risk === "Medium"
                    ? "Suspicious indicators detected. Review the findings carefully."
                    : risk === "Low"
                      ? "Few or no configured risk indicators detected. This does not guarantee safety."
                      : "Risk assessment is incomplete or unavailable."}
              </p>

              {/* DETECTION SIGNALS */}
              {signals.length > 0 && (
                <div className="qr-detail-section">
                  <h3>Detection Logic / Security Checks</h3>

                  <ul className="qr-signals">
                    {signals.map((signal, index) => (
                      <li
                        key={`${getSignalName(signal)}-${index}`}
                        className={`qr-signal qr-signal-${getSignalStatus(signal)}`}
                      >
                        <strong>{getSignalName(signal)}</strong>
                        <p>{getSignalDetail(signal)}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {/* REASONS */}
              {Array.isArray(result.reasons) &&
                result.reasons.length > 0 && (
                  <div className="qr-detail-section">
                    <h3>Detection Reasons</h3>

                    <ul>
                      {result.reasons.map((reason, index) => (
                        <li key={index}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                )}

              {/* RECOMMENDATIONS */}
              {Array.isArray(result.recommendations) &&
                result.recommendations.length > 0 && (
                  <div className="qr-detail-section">
                    <h3>Recommended Actions</h3>

                    <ul>
                      {result.recommendations.map((item, index) => (
                        <li key={index}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}
            </div>
          )}

          {/* UPI PAYMENT */}
          {content.type === "upi" && (
            <div className="qr-payment-panel">
              <h3>Payment Details — Verify Before Paying</h3>

              <p><strong>Payee:</strong> {content.payee}</p>
              <p><strong>UPI ID:</strong> {content.upiId}</p>
              <p>
                <strong>Amount:</strong> {content.amount} {content.currency}
              </p>

              <p>
                The QR code does not confirm the recipient's authenticity.
                Verify the payee and amount in your UPI application.
              </p>
            </div>
          )}

          {/* UPI ID */}
          {content.type === "upi-id" && (
            <div className="qr-payment-panel">
              <h3>UPI ID Detected</h3>
              <p>{content.value}</p>
              <p>
                Independently verify the recipient before making a payment.
              </p>
            </div>
          )}

          {/* WIFI */}
          {content.type === "wifi" && (
            <div className="qr-warning">
              Wi-Fi configuration detected. Verify the network owner
              before connecting to an unfamiliar network.
            </div>
          )}

          {/* PLAIN TEXT */}
          {content.type === "text" && (
            <div className="qr-warning">
              Plain text detected. Verify this content independently.
            </div>
          )}

          {/* LOCAL WARNINGS */}
          {warnings.length > 0 && (
            <div className="qr-warning">
              <h3>Security Warnings</h3>

              <ul>
                {warnings.map((warning, index) => (
                  <li key={index}>{warning}</li>
                ))}
              </ul>
            </div>
          )}

          {/* OPEN LINK GATE */}
          {content.type === "url" && result && (
            <div className="qr-safe-gate">
              <h3>Before Opening This Link</h3>

              <p>
                Never enter passwords, OTPs, card details, or banking
                credentials on unfamiliar websites.
              </p>

              <label className="qr-confirm">
                <input
                  type="checkbox"
                  checked={confirmed}
                  onChange={(event) =>
                    setConfirmed(event.target.checked)
                  }
                />

                I understand the risks and want to continue.
              </label>

              <button
                type="button"
                className="qr-primary"
                onClick={openLink}
                disabled={!confirmed || highRisk || loading}
              >
                {highRisk
                  ? "Opening Blocked — High Risk"
                  : "Open Link in New Tab"}
              </button>

              {highRisk && (
                <p className="qr-error">
                  This high-risk link is blocked by the scanner.
                </p>
              )}
            </div>
          )}

          <button
            type="button"
            className="qr-secondary"
            onClick={resetResult}
            disabled={loading}
          >
            Scan Another QR Code
          </button>

        </section>
      )}

      {/* SCAN HISTORY */}
      <section className="qr-card">
        <h2>Recent Scan History</h2>

        {history.length === 0 ? (
          <p className="qr-muted">
            No QR codes have been scanned yet.
          </p>
        ) : (
          <ul className="qr-history">
            {history.map((item, index) => (
              <li key={`${item.time}-${index}`}>
                <strong>{item.type.toUpperCase()}</strong>
                <span>{item.value}</span>
                <small>{item.time}</small>
              </li>
            ))}
          </ul>
        )}
      </section>

      <footer className="qr-footer">
        Automated checks may miss new scams. Always verify recipients
        and websites independently.
      </footer>

    </main>
  );
}
