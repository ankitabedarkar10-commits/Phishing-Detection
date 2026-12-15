
import React, { useState } from "react";
import { Link } from "react-router-dom";
import "../styles/MobileNumberScanner.css";
import { postJson } from "../services/api.js";

// --------------------------------------------------
// API GET HELPER
// --------------------------------------------------

async function getJson(path) {
  const baseUrl =
    import.meta.env.VITE_API_BASE_URL ||
    import.meta.env.VITE_SCANNER_API_URL ||
    "http://127.0.0.1:8000";

  const response = await fetch(`${baseUrl}${path}`, {
    method: "GET",
    headers: {
      Accept: "application/json",
    },
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      data.detail ||
      data.message ||
      `Request failed with status ${response.status}`
    );
  }

  return data;
}

// --------------------------------------------------
// RESPONSE NORMALIZER
// --------------------------------------------------

function normalizeResponse(data) {
  if (data?.result && typeof data.result === "object") {
    return { ...data, ...data.result };
  }

  return data || {};
}

// --------------------------------------------------
// OPERATOR INFORMATION
// --------------------------------------------------

function getOperator(data) {
  const candidates = [
    data?.operator_metadata,
    data?.operator,
    data?.operator_name,
    data?.carrier,
    data?.carrier_name,
    data?.network,
    data?.carrier_info?.operator,
    data?.carrier_info?.carrier,
    data?.carrier_info?.name,
    data?.network_info?.operator,
    data?.network_info?.name,
  ];

  const operator = candidates.find(
    (value) =>
      typeof value === "string" &&
      value.trim().length > 0
  );

  if (operator) return operator;

  const objectOperator =
    data?.operator && typeof data.operator === "object"
      ? data.operator
      : data?.carrier && typeof data.carrier === "object"
        ? data.carrier
        : data?.operator_metadata &&
            typeof data.operator_metadata === "object"
          ? data.operator_metadata
          : null;

  if (objectOperator) {
    return (
      objectOperator.name ||
      objectOperator.operator ||
      objectOperator.carrier ||
      objectOperator.network ||
      "Unknown"
    );
  }

  return "Unknown";
}

// --------------------------------------------------
// DISPLAY HELPER
// --------------------------------------------------

function displayValue(value, fallback = "Not available") {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }

  if (typeof value === "boolean") {
    return value ? "Yes" : "No";
  }

  if (typeof value === "object") {
    return (
      value.name ||
      value.label ||
      value.value ||
      JSON.stringify(value)
    );
  }

  return String(value);
}

// --------------------------------------------------
// COMMUNITY STATISTICS NORMALIZER
// --------------------------------------------------

function normalizeCommunity(data) {
  const spamVotes = Number(
    data.spam_votes ??
    data.report_counts?.spam ??
    data.report_counts?.scam ??
    0
  );

  const notSpamVotes = Number(
    data.not_spam_votes ??
    data.report_counts?.not_spam ??
    data.report_counts?.not_scam ??
    0
  );

  const totalReports = Number(
    data.total_reports ??
    spamVotes + notSpamVotes
  );

  return {
    spam_votes: spamVotes,
    not_spam_votes: notSpamVotes,
    total_reports: totalReports,
    community_status:
      data.community_status || "Insufficient reports",
  };
}

// --------------------------------------------------
// MAIN COMPONENT
// --------------------------------------------------

export default function MobileNumberScanner() {
  const [phone, setPhone] = useState("");
  const [region, setRegion] = useState("");

  const [result, setResult] = useState(null);

  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  // Community reporting
  const [reportReason, setReportReason] = useState(
    "unsolicited_calls"
  );

  const [reportLoading, setReportLoading] = useState(false);
  const [reportMessage, setReportMessage] = useState("");
  const [reportError, setReportError] = useState("");

  // --------------------------------------------------
  // SCAN PHONE NUMBER
  // --------------------------------------------------

  async function handleScan(event) {
    event.preventDefault();

    if (loading || reportLoading) return;

    setResult(null);
    setError("");
    setReportMessage("");
    setReportError("");

    if (!phone.trim()) {
      setError("Enter a phone number with its country code.");
      return;
    }

    setLoading(true);

    try {
      const data = await postJson("/api/scan-phone", {
        phone_number: phone.trim(),
        region: region || null,
      });

      console.log("Phone scan response:", data);

      const details = normalizeResponse(data);

      const community = normalizeCommunity(details);

      setResult({
        ...details,
        ...community,
        operator: getOperator(details),
      });
    } catch (err) {
      console.error("Phone scan error:", err);

      setError(
        err.message ||
        "Unable to connect to the Phishing Detection backend."
      );
    } finally {
      setLoading(false);
    }
  }

  // --------------------------------------------------
  // REFRESH COMMUNITY REPORTS
  // --------------------------------------------------

  async function refreshCommunityReports(phoneNumber) {
    const encodedPhone = encodeURIComponent(phoneNumber);

    const data = await getJson(
      `/api/phone-reports/${encodedPhone}`
    );

    const details = normalizeResponse(data);
    const community = normalizeCommunity(details);

    setResult((previous) => {
      if (!previous) return previous;

      return {
        ...previous,
        ...details,
        ...community,

        // Preserve the operator obtained from phone scan.
        operator: previous.operator,
      };
    });

    return community;
  }

  // --------------------------------------------------
  // SUBMIT COMMUNITY REPORT
  // --------------------------------------------------

  async function handleReport(category) {
    if (!result?.phone_number) {
      setReportError("Please scan a number first.");
      return;
    }

    if (reportLoading) return;

    setReportLoading(true);
    setReportMessage("");
    setReportError("");

    try {
      const data = await postJson("/api/report-phone", {
        phone_number: result.phone_number,
        region: region || null,
        category,
        reason: reportReason,
      });

      console.log("Report submission response:", data);

      const details = normalizeResponse(data);

      // Update immediately if POST response contains statistics.
      const community = normalizeCommunity(details);

      if (
        details.spam_votes !== undefined ||
        details.not_spam_votes !== undefined ||
        details.total_reports !== undefined
      ) {
        setResult((previous) => ({
          ...previous,
          ...community,
        }));
      }

      setReportMessage(
        details.message ||
        (category === "spam"
          ? "Spam report submitted successfully."
          : "Not Spam report submitted successfully.")
      );

      // Fetch latest statistics from backend.
      await refreshCommunityReports(result.phone_number);

    } catch (err) {
      console.error("Community report error:", err);

      setReportError(
        err.message ||
        "Unable to submit or refresh community report."
      );
    } finally {
      setReportLoading(false);
    }
  }

  // --------------------------------------------------
  // RENDER
  // --------------------------------------------------

  return (
    <main className="main-content phone-scanner">

      {/* PAGE HEADER */}

      <section className="page-heading">
        <span className="eyebrow">
          Phishing Detection · CALLER INTELLIGENCE
        </span>

        <h1>📞 Mobile Number Checker</h1>

        <p>
          Check country information, number validity,
          operator details and community caller reputation.
        </p>
      </section>

      {/* PHONE SCANNER */}

      <section className="panel phone-panel">

        <form onSubmit={handleScan}>

          <label htmlFor="phone-number">
            Mobile phone number
          </label>

          <input
            id="phone-number"
            type="tel"
            value={phone}
            onChange={(event) => setPhone(event.target.value)}
            placeholder="+91 9876543210"
            autoComplete="tel"
            required
          />

          <label htmlFor="phone-region">
            Region (optional)
          </label>

          <select
            id="phone-region"
            value={region}
            onChange={(event) => setRegion(event.target.value)}
          >
            <option value="">
              Detect from country code
            </option>

            <option value="IN">India (+91)</option>
            <option value="US">United States (+1)</option>
            <option value="GB">United Kingdom (+44)</option>
            <option value="AU">Australia (+61)</option>
            <option value="CA">Canada (+1)</option>
          </select>

          <button
            className="primary-button"
            type="submit"
            disabled={loading || reportLoading}
          >
            {loading ? "Checking..." : "Check Number"}
          </button>

        </form>

        {error && (
          <div className="phone-error" role="alert">
            {error}
          </div>
        )}

      </section>

      {/* SCAN RESULTS */}

      {result && (
        <section
          className="panel phone-results"
          aria-live="polite"
        >

          <span className="eyebrow">
            NUMBER CHECK RESULTS
          </span>

          <h2>
            {displayValue(result.phone_number, phone)}
          </h2>

          <div className="phone-result-grid">

            <div>
              <span>Country</span>
              <strong>
                {displayValue(result.country, "Unknown")}
              </strong>
            </div>

            <div>
              <span>Country code</span>
              <strong>
                {displayValue(result.country_code, "Unknown")}
              </strong>
            </div>

            <div>
              <span>Number valid</span>
              <strong>
                {result.number_valid === true
                  ? "Yes"
                  : result.number_valid === false
                    ? "No"
                    : "Unknown"}
              </strong>
            </div>

            <div>
              <span>Operator / Network</span>
              <strong>
                {displayValue(result.operator, "Unknown")}
              </strong>
            </div>

            <div>
              <span>Caller name</span>
              <strong>
                {displayValue(result.registered_name)}
              </strong>
            </div>

            <div>
              <span>Spam / scam status</span>
              <strong>
                {displayValue(result.spam_status, "Unknown")}
              </strong>
            </div>

          </div>

          <p className="phone-disclaimer">
            {displayValue(
              result.operator_note,
              result.message ||
                "Number validation does not confirm the caller's identity or safety."
            )}
          </p>

          {/* COMMUNITY REPORTING */}

          <section className="community-report">

            <span className="eyebrow">
              COMMUNITY INTELLIGENCE
            </span>

            <h3>Community Spam Reports</h3>

            <p>
              Help other users identify suspicious phone numbers
              by sharing your experience.
            </p>

            {/* REPORT REASON */}

            <label htmlFor="report-reason">
              Select report reason
            </label>

            <select
              id="report-reason"
              value={reportReason}
              onChange={(event) =>
                setReportReason(event.target.value)
              }
              disabled={reportLoading}
            >
              <option value="unsolicited_calls">
                Unsolicited calls
              </option>

              <option value="suspicious_sms">
                Suspicious SMS
              </option>

              <option value="fake_identity">
                Fake identity
              </option>

              <option value="money_request">
                Money request / financial fraud
              </option>

              <option value="legitimate_contact">
                Legitimate contact
              </option>

              <option value="other">
                Other
              </option>
            </select>

            {/* REPORT BUTTONS */}

            <div className="community-report-buttons">

              <button
                type="button"
                className="report-spam-button"
                disabled={reportLoading}
                onClick={() => handleReport("spam")}
              >
                {reportLoading
                  ? "Submitting..."
                  : "🚩 Report Spam"}
              </button>

              <button
                type="button"
                className="report-safe-button"
                disabled={reportLoading}
                onClick={() => handleReport("not_spam")}
              >
                {reportLoading
                  ? "Submitting..."
                  : "✓ Not Spam"}
              </button>

            </div>

            {reportMessage && (
              <p className="report-message" role="status">
                {reportMessage}
              </p>
            )}

            {reportError && (
              <p className="phone-error" role="alert">
                {reportError}
              </p>
            )}

            {/* COMMUNITY STATISTICS */}

            <h4>Community Statistics</h4>

            <div className="community-report-stats">

              <div>
                <span>Spam reports</span>
                <strong>
                  {result.spam_votes ?? 0}
                </strong>
              </div>

              <div>
                <span>Not spam reports</span>
                <strong>
                  {result.not_spam_votes ?? 0}
                </strong>
              </div>

              <div>
                <span>Total reports</span>
                <strong>
                  {result.total_reports ?? 0}
                </strong>
              </div>

            </div>

            <p>
              Community status:{" "}
              <strong>
                {displayValue(
                  result.community_status,
                  "Insufficient reports"
                )}
              </strong>
            </p>

            <small>
              Community reports are user-submitted and do not
              independently prove fraud. Reports may be subject
              to duplicate-report restrictions.
            </small>

          </section>

        </section>
      )}

      {/* BACK LINK */}

      <Link to="/" className="phone-back-link">
        ← Back to Home
      </Link>

    </main>
  );
}
