
import React, { useEffect } from "react";
import {
  Routes,
  Route,
  Link,
  useLocation,
} from "react-router-dom";

import URLScanner from "./pages/UrlScanner.jsx";
import QRScanner from "./pages/QRScanner.jsx";
import EmailScanner from "./pages/EmailScanner.jsx";
import MobileNumberScanner from "./pages/MobileNumberScanner.jsx";
import FileScanner from "./pages/FileScanner.jsx";

import "./App.css";

const categories = [
  {
    title: "URL Scanner",
    description:
      "Inspect website URLs for suspicious patterns and phishing indicators.",
    path: "/url-scan",
    icon: "⌕",
    number: "01",
    tag: "WEB ANALYSIS",
  },
  {
    title: "QR Code Scanner",
    description:
      "Upload a QR code image to inspect its link and identify potential phishing or payment risks.",
    path: "/qr-scan",
    icon: "▦",
    number: "02",
    tag: "QR SECURITY",
  },
  {
    title: "Email & Message Scan",
    description:
      "Analyze suspicious emails, SMS messages and message content.",
    path: "/email-scan",
    icon: "✉",
    number: "03",
    tag: "MESSAGE SECURITY",
  },
  {
    title: "Phone Number Scan",
    description:
      "Check suspicious phone numbers and review available community reports.",
    path: "/phone-scan",
    icon: "📱",
    number: "04",
    tag: "PHONE SECURITY",
  },
  {
    title: "File & Attachment Scanner",
    description:
      "Analyze suspicious files and email attachments for potential security risks.",
    path: "/file-scan",
    icon: "▤",
    number: "05",
    tag: "FILE SECURITY",
  },
];

function HomePage() {
  return (
    <main className="home-page">
      <div className="home-topbar">
        <Link
          to="/"
          className="home-brand"
          aria-label="Phishing Detection home"
        >
          <span className="home-brand-icon">P</span>

          <span>
            <strong>Phishing Detection</strong>
            <small>THREAT DETECTION PLATFORM</small>
          </span>
        </Link>

        <div className="home-status">
          <span className="status-dot" />
          SECURITY WORKSPACE
        </div>
      </div>

      <section className="home-hero">
        <div className="hero-copy">
          <span className="home-eyebrow">
            <span className="eyebrow-line" />
            CYBERSECURITY · THREAT INTELLIGENCE
          </span>

          <h1>
            Stay ahead of
            <br />
            <span>digital threats.</span>
          </h1>

          <p>
            Investigate suspicious links, messages, files and
            phone numbers from one security workspace.
          </p>

          <div className="hero-note">
            <span className="hero-note-icon">⌁</span>
            <span>
              Choose a scanner to begin your analysis.
            </span>
          </div>
        </div>

        <div className="hero-visual" aria-hidden="true">
          <div className="visual-grid" />
          <div className="orbit orbit-outer" />
          <div className="orbit orbit-inner" />

          <div className="visual-core">
            <div className="core-shield">P</div>
            <span className="core-scan-line" />
          </div>

          <span className="visual-node node-one" />
          <span className="visual-node node-two" />
          <span className="visual-node node-three" />

          <span className="visual-label visual-label-top">
            THREAT / SCAN
          </span>

          <span className="visual-label visual-label-bottom">
            SYSTEM READY
          </span>
        </div>
      </section>

      <section className="home-scanners">
        <div className="home-section-heading">
          <div>
            <span className="home-eyebrow">
              YOUR SECURITY TOOLKIT
            </span>

            <h2>
              Choose a scanner<span>.</span>
            </h2>

            <p>
              Select the type of suspicious content you want
              to investigate.
            </p>
          </div>

          <span className="scanner-count">
            <strong>05</strong> SCANNERS
          </span>
        </div>

        <div className="home-category-grid">
          {categories.map((category) => (
            <Link
              to={category.path}
              className="home-category-card"
              key={category.path}
            >
              <div className="card-topline">
                <span className="card-number">
                  {category.number}
                </span>

                <span
                  className="card-arrow"
                  aria-hidden="true"
                >
                  ↗
                </span>
              </div>

              <div
                className="home-category-icon"
                aria-hidden="true"
              >
                {category.icon}
              </div>

              <span className="card-tag">
                {category.tag}
              </span>

              <h3>{category.title}</h3>

              <p>{category.description}</p>

              <span className="home-card-action">
                Open scanner{" "}
                <span aria-hidden="true">→</span>
              </span>
            </Link>
          ))}
        </div>
      </section>

      <div className="home-bottom-note">
        <span className="bottom-note-mark">i</span>

        <p>
          Scan results are indicators, not a guarantee of safety.
          Avoid entering passwords or OTPs into suspicious pages.
        </p>
      </div>
    </main>
  );
}

function NotFound() {
  return (
    <main className="main-content">
      <section className="empty-state">
        <h1>404 — Page Not Found</h1>

        <p>The requested page does not exist.</p>

        <Link to="/" className="primary-button">
          ← Back to Home
        </Link>
      </section>
    </main>
  );
}

function AppLayout() {
  const location = useLocation();

  useEffect(() => {
    window.scrollTo({
      top: 0,
      behavior: "auto",
    });
  }, [location.pathname]);

  return (
    <div className="app-shell">
      <Routes>
        <Route path="/" element={<HomePage />} />

        <Route
          path="/url-scan"
          element={<URLScanner />}
        />

        <Route
          path="/qr-scan"
          element={<QRScanner />}
        />

        <Route
          path="/email-scan"
          element={<EmailScanner />}
        />

        <Route
          path="/phone-scan"
          element={<MobileNumberScanner />}
        />

        <Route
          path="/file-scan"
          element={<FileScanner />}
        />

        <Route path="*" element={<NotFound />} />
      </Routes>

      <footer className="app-footer">
        <p>
          Phishing Detection ·  ·
          Scan results are indicators, not a guarantee of safety.
        </p>
      </footer>
    </div>
  );
}

export default function App() {
  return <AppLayout />;
}
