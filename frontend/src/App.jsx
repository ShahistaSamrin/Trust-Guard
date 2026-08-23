import { useEffect, useState } from "react";
import "./App.css";

function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  // Load saved scan history from browser storage
  const [history, setHistory] = useState(() => {
    try {
      const savedHistory = localStorage.getItem("trustGuardHistory");

      return savedHistory ? JSON.parse(savedHistory) : [];
    } catch (error) {
      console.error("Unable to load scan history:", error);
      return [];
    }
  });

  // Save scan history whenever history changes
  useEffect(() => {
    localStorage.setItem(
      "trustGuardHistory",
      JSON.stringify(history)
    );
  }, [history]);

  // Scan URL
  const scanUrl = async () => {
    const trimmedUrl = url.trim();

    if (!trimmedUrl) {
      setError("Please enter a URL to scan.");
      setResult(null);
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(
        "https://trust-guard-uy4b.onrender.com/api/scan",   
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            url: trimmedUrl,
          }),
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.error || "Unable to scan the URL."
        );
      }

      setResult(data);

      // Add new result to history
      setHistory((previousHistory) => [
        data,
        ...previousHistory,
      ]);

    } catch (error) {
      console.error("Scan error:", error);

      setError(
        "Unable to connect to Trust Guard server. Make sure Flask is running."
      );
    } finally {
      setLoading(false);
    }
  };

  // Status CSS class
  const getStatusClass = (status) => {
    if (status === "SAFE") {
      return "safe";
    }

    if (status === "SUSPICIOUS") {
      return "suspicious";
    }

    if (status === "MALICIOUS") {
      return "malicious";
    }

    return "";
  };

  // Statistics
  const safeCount = history.filter(
    (item) => item.status === "SAFE"
  ).length;

  const suspiciousCount = history.filter(
    (item) => item.status === "SUSPICIOUS"
  ).length;

  const maliciousCount = history.filter(
    (item) => item.status === "MALICIOUS"
  ).length;

  const totalScans = history.length;

  // Low-risk percentage
  const safePercentage =
    totalScans > 0
      ? Math.round((safeCount / totalScans) * 100)
      : 0;

  // Clear history
  const clearHistory = () => {
    setHistory([]);
    setResult(null);
    localStorage.removeItem("trustGuardHistory");
  };

  return (
    <div className="app">

      {/* ================================= */}
      {/* NAVIGATION */}
      {/* ================================= */}

      <nav className="navbar">

        <div className="logo">

          <div className="logo-icon">
            TG
          </div>

          <span>
            Trust Guard
          </span>

        </div>

        <div className="nav-links">

          <a href="#home">
            Home
          </a>

          <a href="#scanner">
            URL Scanner
          </a>

          <a href="#history">
            History
          </a>

          <a href="#about">
            About
          </a>

        </div>

      </nav>


      <main>

        {/* ================================= */}
        {/* HERO SECTION */}
        {/* ================================= */}

        <section
          className="hero"
          id="home"
        >

          <div className="badge">

            <span className="pulse"></span>

            Smart Scam Detection

          </div>


          <h1>

            Stay Safe From

            <span>
              Online Scams
            </span>

          </h1>


          <p className="hero-text">

            Trust Guard analyzes suspicious URLs
            and helps you identify potentially
            malicious websites before you visit them.

          </p>


          {/* ================================= */}
          {/* URL SCANNER */}
          {/* ================================= */}

          <div
            className="scanner-card"
            id="scanner"
          >

            <div className="scanner-title">

              <div>

                <h2>
                  Scan a Website
                </h2>

                <p>
                  Enter a URL to check its security risk.
                </p>

              </div>


              <div className="shield-icon">
                🛡
              </div>

            </div>


            <div className="input-area">

              <input
                type="text"
                placeholder="https://example.com"
                value={url}
                onChange={(event) =>
                  setUrl(event.target.value)
                }
                onKeyDown={(event) => {

                  if (event.key === "Enter") {
                    scanUrl();
                  }

                }}
              />


              <button
                onClick={scanUrl}
                disabled={loading}
              >

                {loading
                  ? "Scanning..."
                  : "Scan URL"}

              </button>

            </div>


            <p className="privacy-text">

              Your URL is analyzed for
              suspicious characteristics.

            </p>


            {/* Error */}

            {error && (

              <div className="error-message">

                {error}

              </div>

            )}


            {/* ================================= */}
            {/* SCAN RESULT */}
            {/* ================================= */}

            {result && (

              <div
                className={`result-card ${getStatusClass(
                  result.status
                )}`}
              >

                <div className="result-header">

                  <div>

                    <p className="result-label">
                      SCAN RESULT
                    </p>

                    <h2>
                      {result.status}
                    </h2>

                  </div>


                  <div className="risk-score">

                    <span>
                      Risk Score
                    </span>

                    <strong>
                      {result.risk_score}/100
                    </strong>

                  </div>

                </div>


                {/* Scanned URL */}

                <div className="scanned-url">

                  <span>
                    Scanned URL
                  </span>

                  <p>
                    {result.url}
                  </p>

                </div>


                {/* Risk bar */}

                <div className="risk-bar">

                  <div
                    className="risk-fill"
                    style={{
                      width: `${result.risk_score}%`,
                    }}
                  ></div>

                </div>


                {/* Detection reasons */}

                <div className="reasons">

                  <h3>
                    Detection Details
                  </h3>


                  <ul>

                    {Array.isArray(result.reasons) &&
                      result.reasons.map(
                        (reason, index) => (

                          <li key={index}>

                            <span>
                              ✓
                            </span>

                            {reason}

                          </li>

                        )
                      )}

                  </ul>

                </div>

              </div>

            )}

          </div>

        </section>


        {/* ================================= */}
        {/* STATISTICS */}
        {/* ================================= */}

        <section className="statistics">

          {/* Total */}

          <div className="stat-card">

            <div className="stat-icon">
              🔎
            </div>

            <span className="stat-number">
              {totalScans}
            </span>

            <span className="stat-label">
              URLs Scanned
            </span>

          </div>


          {/* Safe */}

          <div className="stat-card safe-stat">

            <div className="stat-icon">
              ✓
            </div>

            <span className="stat-number">
              {safeCount}
            </span>

            <span className="stat-label">
              Safe URLs
            </span>

          </div>


          {/* Suspicious */}

          <div className="stat-card suspicious-stat">

            <div className="stat-icon">
              !
            </div>

            <span className="stat-number">
              {suspiciousCount}
            </span>

            <span className="stat-label">
              Suspicious URLs
            </span>

          </div>


          {/* Malicious */}

          <div className="stat-card malicious-stat">

            <div className="stat-icon">
              !
            </div>

            <span className="stat-number">
              {maliciousCount}
            </span>

            <span className="stat-label">
              Malicious URLs
            </span>

          </div>

        </section>


        {/* ================================= */}
        {/* SECURITY OVERVIEW */}
        {/* ================================= */}

        <section className="security-overview">

          <div className="overview-card">

            <div className="overview-content">

              <p className="section-label">
                SECURITY OVERVIEW
              </p>

              <h2>
                URL Security Analysis
              </h2>

              <p>
                Trust Guard evaluates the URLs
                scanned during your current
                session and categorizes them
                according to their risk level.
              </p>

            </div>


            <div className="security-percentage">

              <div className="percentage-circle">

                <span>
                  {safePercentage}%
                </span>

              </div>

              <p>
                Low-risk URLs
              </p>

            </div>

          </div>

        </section>


        {/* ================================= */}
        {/* RECENT SCANS */}
        {/* ================================= */}

        <section
          className="history-section"
          id="history"
        >

          <div className="history-header">

            <div className="section-heading">

              <p className="section-label">
                SCAN ACTIVITY
              </p>

              <h2>
                Recent Scans
              </h2>

              <p>
                Review the URLs you have
                scanned during this session.
              </p>

            </div>


            {/* Clear History */}

            {history.length > 0 && (

              <button
                className="clear-history"
                onClick={clearHistory}
              >
                Clear History
              </button>

            )}

          </div>


          {/* No history */}

          {history.length === 0 ? (

            <div className="empty-history">

              <div className="empty-icon">
                🔍
              </div>

              <h3>
                No scans yet
              </h3>

              <p>
                Scan your first URL to see
                the result here.
              </p>

            </div>

          ) : (

            <div className="history-list">

              {history.map(
                (item, index) => (

                  <div
                    className="history-item"
                    key={`${item.url}-${index}`}
                  >

                    <div className="history-url">

                      <span className="history-icon">
                        🔗
                      </span>


                      <div>

                        <p>
                          {item.url}
                        </p>

                        <small>
                          Scan #
                          {history.length - index}
                        </small>

                      </div>

                    </div>


                    <div className="history-result">

                      <span
                        className={`status-badge ${getStatusClass(
                          item.status
                        )}`}
                      >
                        {item.status}
                      </span>

                      <strong>
                        {item.risk_score}/100
                      </strong>

                    </div>

                  </div>

                )
              )}

            </div>

          )}

        </section>


        {/* ================================= */}
        {/* FEATURES */}
        {/* ================================= */}

        <section className="features">

          <div className="feature-card">

            <div className="feature-icon">
              🔍
            </div>

            <h3>
              URL Analysis
            </h3>

            <p>
              Examines URL characteristics
              to identify potentially
              suspicious patterns.
            </p>

          </div>


          <div className="feature-card">

            <div className="feature-icon">
              ⚠
            </div>

            <h3>
              Risk Detection
            </h3>

            <p>
              Assigns a risk score and
              classifies URLs as safe,
              suspicious, or malicious.
            </p>

          </div>


          <div className="feature-card">

            <div className="feature-icon">
              🛡
            </div>

            <h3>
              Stay Protected
            </h3>

            <p>
              Check unfamiliar links before
              opening them and reduce your
              exposure to online scams.
            </p>

          </div>

        </section>


        {/* ================================= */}
        {/* ABOUT */}
        {/* ================================= */}

        <section
          className="about"
          id="about"
        >

          <div className="about-content">

            <p className="section-label">
              ABOUT TRUST GUARD
            </p>

            <h2>
              Your first line of defense
              against suspicious links.
            </h2>

            <p>
              Trust Guard is a web-based
              malicious URL detection
              application designed to help
              users evaluate potentially
              dangerous links.
            </p>

            <p>
              The application analyzes URL
              features such as suspicious
              keywords, unusual URL length,
              IP-based addresses, insecure
              connections, and excessive
              subdomains.
            </p>

          </div>


          <div className="stats-card">

            <div>

              <strong>
                3
              </strong>

              <span>
                Risk Levels
              </span>

            </div>


            <div>

              <strong>
                24/7
              </strong>

              <span>
                URL Checking
              </span>

            </div>


            <div>

              <strong>
                100%
              </strong>

              <span>
                Web Based
              </span>

            </div>

          </div>

        </section>

      </main>


      {/* ================================= */}
      {/* FOOTER */}
      {/* ================================= */}

      <footer>

        <p>
          © 2026 Trust Guard.
          Scam Detection Web Application.
        </p>

      </footer>

    </div>
  );
}

export default App;