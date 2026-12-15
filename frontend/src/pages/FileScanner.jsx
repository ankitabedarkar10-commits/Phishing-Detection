
import React, { useRef, useState } from "react";
import "../styles/FileScanner.css";
import { scanFile } from "../services/api.js";

const MAX_FILE_SIZE = 20 * 1024 * 1024;
const SUPPORTED_TYPES = [".pdf", ".txt", ".docx", ".zip"];

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getExtension(filename = "") {
  const index = filename.lastIndexOf(".");
  return index >= 0 ? filename.slice(index).toLowerCase() : "";
}

function normalizeRisk(value) {
  const risk = String(value || "Inconclusive")
    .replace(/\s+risk$/i, "")
    .trim()
    .toLowerCase();

  if (risk === "high") return "High";
  if (risk === "medium") return "Medium";
  if (risk === "low") return "Low";

  return "Inconclusive";
}

function normalizeIndicators(indicators) {
  if (!Array.isArray(indicators)) return [];

  return indicators.map((item, index) => {
    const points = Number(item?.points ?? 0);

    let severity = "Info";

    if (points >= 30) severity = "High";
    else if (points >= 15) severity = "Medium";
    else if (points > 0) severity = "Low";

    const suppliedSeverity = String(item?.severity || "").toLowerCase();

    if (["high", "medium", "low", "info"].includes(suppliedSeverity)) {
      severity =
        suppliedSeverity.charAt(0).toUpperCase() +
        suppliedSeverity.slice(1);
    }

    return {
      title: item?.title || item?.name || "Indicator detected",
      detail:
        item?.detail ||
        item?.description ||
        "No additional details available.",
      severity,
      points: Number.isFinite(points) ? points : 0,
      id: index,
    };
  });
}

function RiskBadge({ risk }) {
  const safeRisk = normalizeRisk(risk);

  return (
    <span className={`file-risk-badge file-risk-${safeRisk.toLowerCase()}`}>
      {safeRisk === "Inconclusive" ? safeRisk : `${safeRisk} Risk`}
    </span>
  );
}

function getRiskMessage(score) {
  if (score >= 50) {
    return "High risk indicators detected. Further investigation is recommended.";
  }

  if (score >= 20) {
    return "Some suspicious indicators detected. Review the findings carefully.";
  }

  return "Few or no configured risk indicators detected. This does not guarantee file safety.";
}

export default function FileScanner() {
  const inputRef = useRef(null);

  const [selectedFile, setSelectedFile] = useState(null);
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [dragging, setDragging] = useState(false);

  function chooseFile(file) {
    setError("");
    setReport(null);
    setSelectedFile(null);

    if (!file) return;

    const extension = getExtension(file.name);

    if (!SUPPORTED_TYPES.includes(extension)) {
      setError("Only PDF, TXT, DOCX and ZIP files are supported.");
      return;
    }

    if (file.size === 0) {
      setError("This file is empty.");
      return;
    }

    if (file.size > MAX_FILE_SIZE) {
      setError("Maximum file size is 20 MB.");
      return;
    }

    setSelectedFile(file);
  }

  async function runScan() {
    if (!selectedFile || loading) return;

    setLoading(true);
    setError("");
    setReport(null);

    try {
      const data = await scanFile(selectedFile);

      if (!data || typeof data !== "object") {
        throw new Error("Invalid response received from the backend.");
      }

      const size = Number(
        data.file_size ?? data.size_bytes ?? selectedFile.size
      );

      const rawScore = Number(data.risk_score);
      const score = Number.isFinite(rawScore)
        ? Math.min(100, Math.max(0, rawScore))
        : 0;

      const risk = normalizeRisk(data.risk_level || data.risk);
      const indicators = normalizeIndicators(data.indicators);

      const signatureStatus = String(
        data.signature_status ||
        data.signature_check?.status ||
        ""
      ).toLowerCase();

      const signatureValid =
        signatureStatus === "passed" ||
        data.signature_check?.valid === true;

      setReport({
        fileName: data.file_name || selectedFile.name,

        extension: data.file_type
          ? `.${String(data.file_type).replace(".", "").toLowerCase()}`
          : data.extension || getExtension(selectedFile.name),

        size,
        sizeLabel: formatBytes(size),

        lastModified: selectedFile.lastModified
          ? new Date(selectedFile.lastModified).toLocaleString()
          : "—",

        hash: data.sha256 || "Not available",

        signatureValid,

        risk,
        score,
        indicators,

        antivirus:
          data.antivirus_status ||
          (data.antivirus?.status === "checked"
            ? "Checked"
            : "Not connected"),

        threatIntel:
          data.threat_intelligence_status ||
          (data.threat_intelligence?.status === "checked"
            ? "Checked"
            : "Not connected"),

        scannedAt: data.checked_at
          ? new Date(data.checked_at).toLocaleString()
          : new Date().toLocaleString(),

        note: [
          data.message || "",
          ...(Array.isArray(data.limitations) ? data.limitations : []),
          ...(Array.isArray(data.recommendations)
            ? data.recommendations
            : []),
        ]
          .filter(Boolean)
          .join(" "),

        archiveAnalysis: data.archive_analysis || null,
      });
    } catch (err) {
      console.error("File scan error:", err);

      setError(
        err?.message ||
          "Unable to analyze this file. Check the backend connection."
      );
    } finally {
      setLoading(false);
    }
  }

  function resetScanner() {
    setSelectedFile(null);
    setReport(null);
    setError("");
    setDragging(false);

    if (inputRef.current) {
      inputRef.current.value = "";
    }
  }

  function downloadReport() {
    if (!report) return;

    const reportText = [
      "PHISHING DETECTION - FILE ANALYSIS REPORT",
      "=========================================",
      `File: ${report.fileName}`,
      `Size: ${report.sizeLabel}`,
      `Extension: ${report.extension}`,
      `SHA-256: ${report.hash}`,
      `Signature check: ${report.signatureValid ? "Passed" : "Mismatch"}`,
      `Heuristic risk: ${report.risk}`,
      `Risk score: ${report.score}/100`,
      `Antivirus: ${report.antivirus}`,
      `Threat intelligence: ${report.threatIntel}`,
      `Last modified: ${report.lastModified}`,
      `Analyzed at: ${report.scannedAt}`,
      "",
      "INDICATORS",
      "==========",
      ...(report.indicators.length
        ? report.indicators.map(
            (item) =>
              `[${item.severity}] ${item.title} (+${item.points}): ${item.detail}`
          )
        : ["No configured indicators detected."]),
      "",
      "LIMITATIONS",
      "===========",
      report.note || "No additional information available.",
      "",
      "This heuristic result does not guarantee that the file is safe.",
    ].join("\n");

    const blob = new Blob([reportText], {
      type: "text/plain;charset=utf-8",
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "Phishing-Detection-file-report.txt";

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const features = [
    ["File validation", "Supported extension and basic header checks"],
    ["SHA-256", "Cryptographic file fingerprint"],
    ["Filename indicators", "Potential double-extension tricks"],
    ["Content heuristics", "Configured text patterns and suspicious indicators"],
    ["Risk assessment", "Preliminary risk score and findings"],
    [
      "Backend analysis",
      "File is sent to your local Phishing Detection API for heuristic checks",
    ],
  ];

  return (
    <main className="file-scanner-page">
      <header className="file-scanner-header">
        <a className="file-back-link" href="/">
          ← Back to Dashboard
        </a>

        <span className="file-scanner-eyebrow">
          Phishing Detection / FILE SECURITY
        </span>

        <h1>File &amp; Attachment Scanner</h1>

        <p>
          Check basic file indicators before opening suspicious downloads or
          email attachments.
        </p>
      </header>

      <section className="file-upload-panel">
        <h2>Upload a file</h2>

        <p className="file-muted">
          Supported: PDF, TXT, DOCX and ZIP · Maximum size: 20 MB
        </p>

        <div
          className={`file-dropzone${dragging ? " dragging" : ""}`}
          onDragOver={(event) => {
            event.preventDefault();
            setDragging(true);
          }}
          onDragLeave={(event) => {
            if (!event.currentTarget.contains(event.relatedTarget)) {
              setDragging(false);
            }
          }}
          onDrop={(event) => {
            event.preventDefault();
            setDragging(false);
            chooseFile(event.dataTransfer.files?.[0]);

            if (inputRef.current) {
              inputRef.current.value = "";
            }
          }}
        >
          <div className="file-upload-icon" aria-hidden="true">
            ↑
          </div>

          <h3>Drop your file here</h3>
          <p>or choose a file from your device</p>

          <input
            ref={inputRef}
            className="file-input"
            type="file"
            accept=".pdf,.txt,.docx,.zip"
            aria-label="Choose a file to scan"
            onChange={(event) => {
              chooseFile(event.target.files?.[0]);
              event.target.value = "";
            }}
          />
        </div>

        {selectedFile && (
          <div className="file-selected">
            <span className="file-result-label">Selected file</span>
            <strong>{selectedFile.name}</strong>
            <p className="file-muted">
              Size: {formatBytes(selectedFile.size)}
            </p>
          </div>
        )}

        {error && (
          <div className="file-error" role="alert">
            {error}
          </div>
        )}

        <div className="file-form-footer">
          <p className="file-muted">
            Your file is sent to your local Phishing Detection API for analysis.
          </p>

          <div className="file-button-group">
            <button
              type="button"
              className="file-primary-button"
              disabled={!selectedFile || loading}
              onClick={runScan}
            >
              {loading ? "Analyzing..." : "Analyze File"}
            </button>

            <button
              type="button"
              className="file-secondary-button"
              onClick={resetScanner}
              disabled={loading}
            >
              Reset
            </button>
          </div>
        </div>
      </section>

      <section className="file-info-section">
        <div className="file-results-heading">
          <span className="file-scanner-eyebrow">SCANNER CAPABILITIES</span>
          <h2>What this scanner checks</h2>
          <p>
            Basic validation and heuristic indicators to help you investigate
            suspicious files.
          </p>
        </div>

        <div className="file-result-grid">
          {features.map(([title, detail], index) => (
            <article className="file-result-card" key={title}>
              <span className="file-feature-number">
                {String(index + 1).padStart(2, "0")}
              </span>
              <strong>{title}</strong>
              <p className="file-muted">{detail}</p>
            </article>
          ))}
        </div>
      </section>

      {report && (
        <section className="file-results" aria-live="polite">
          <div className="file-results-heading">
            <span className="file-scanner-eyebrow">ANALYSIS REPORT</span>
            <h2>Scan results</h2>
            <p>Preliminary results for the selected file.</p>
          </div>

          <div className="file-upload-panel">
            <div className="file-report-header">
              <div className="file-report-title">
                <span className="file-result-label">Analyzed file</span>
                <h3>{report.fileName}</h3>
                <RiskBadge risk={report.risk} />
              </div>

              <button
                type="button"
                className="file-primary-button"
                onClick={downloadReport}
              >
                Download Report
              </button>
            </div>

            {/* PROMINENT RISK SCORE PANEL */}
            <div className="file-risk-score-panel">
              <div>
                <span className="file-result-label">
                  OVERALL RISK SCORE
                </span>

                <h2>
                  {report.score}
                  <span>/100</span>
                </h2>

                <RiskBadge risk={report.risk} />
              </div>

              <div
                className="file-risk-score-track"
                role="progressbar"
                aria-label="File risk score"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={report.score}
              >
                <div
                  className={`file-risk-score-fill file-risk-score-${report.risk.toLowerCase()}`}
                  style={{
                    width: `${report.score}%`,
                  }}
                />
              </div>

              <p className="file-muted">
                {getRiskMessage(report.score)}
              </p>
            </div>

            <div className="file-result-grid file-metrics-grid">
              {[
                ["File size", report.sizeLabel],
                ["File type", report.extension],
                ["Risk score", `${report.score}/100`],
                [
                  "Signature check",
                  report.signatureValid ? "Passed" : "Mismatch",
                ],
                ["Antivirus scan", report.antivirus],
                ["Threat intelligence", report.threatIntel],
              ].map(([label, value]) => (
                <article
                  className="file-result-card file-metric-card"
                  key={label}
                >
                  <span className="file-result-label">{label}</span>
                  <strong>{value}</strong>
                </article>
              ))}
            </div>

            <div className="file-detail-panel">
              <h3>SHA-256 hash</h3>
              <p className="file-hash">{report.hash}</p>
            </div>

            <div className="file-detail-panel">
              <h3>Indicators and findings</h3>

              {report.indicators.length === 0 ? (
                <p className="file-muted">
                  No configured heuristic indicators were triggered. This
                  does not mean the file is malware-free.
                </p>
              ) : (
                <ul className="file-indicator-list">
                  {report.indicators.map((item, index) => (
                    <li
                      className="file-indicator"
                      key={`${item.title}-${index}`}
                    >
                      <div className="file-indicator-header">
                        <strong>{item.title}</strong>

                        <span
                          className={`file-severity file-severity-${item.severity.toLowerCase()}`}
                        >
                          {item.severity}
                        </span>
                      </div>

                      <p>{item.detail}</p>

                      {item.points > 0 && (
                        <small>
                          Risk contribution: +{item.points} points
                        </small>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="file-detail-panel">
              <h3>Recommendations</h3>

              <ul className="file-recommendations">
                <li>
                  Do not open a file if you do not trust its source.
                </li>
                <li>
                  A signature mismatch or suspicious filename requires further
                  investigation.
                </li>
                <li>
                  For a stronger verdict, use an approved antivirus scanner and
                  a trusted threat-intelligence source.
                </li>
                <li>
                  Avoid uploading confidential files to public scanning
                  services.
                </li>
              </ul>
            </div>

            <div className="file-warning">
              <strong>Important limitation:</strong>{" "}
              {report.note ||
                "This is a heuristic scan, not a full antivirus scan. A Low Risk result does not guarantee that the file is safe."}
            </div>

            <p className="file-muted file-report-timestamp">
              Analyzed: {report.scannedAt} · Last modified:{" "}
              {report.lastModified}
            </p>
          </div>
        </section>
      )}
    </main>
  );
}
