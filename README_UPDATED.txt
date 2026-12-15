PHISHING DETECTION — UPDATED PROJECT NOTES
=========================================

The existing scanner modules and UI have been retained. The following
integration corrections were applied:

1. All frontend API calls now use one shared API base URL.
2. Set VITE_API_BASE_URL in frountend/.env if the backend address changes.
3. Batch URL Scanner is registered as a route and shown on the dashboard.
4. File Scanner now uploads the selected file to POST /api/scan-file
   and displays the backend's analysis response.
5. Mobile Number Scanner now uses the shared API client.
6. URL signal labels distinguish "Present", "Information Retrieved",
   "Clear", "Not Detected", and "Not Checked" rather than grouping them
   all under "No Signal Detected".

RUN ON WINDOWS (PowerShell)
---------------------------

Terminal 1 — Backend:

    cd .\backend
    python -m pip install -r requirements.txt
    python -m uvicorn main:app --reload --host 127.0.0.1 --port 8000

Backend health:
    http://127.0.0.1:8000/api/health

API documentation:
    http://127.0.0.1:8000/docs

Terminal 2 — Frontend:

    cd .\frountend
    npm install
    npm run dev

Open the Vite URL shown in the terminal (normally http://localhost:5173).

OPTIONAL FRONTEND CONFIGURATION
-------------------------------

Copy frountend/.env.example to frountend/.env.
The default API URL is http://127.0.0.1:8000.

IMPORTANT LIMITATIONS
---------------------

- URL and file results are heuristic indicators, not proof of maliciousness
  or safety.
- Batch URL mode intentionally skips live RDAP, TLS, typosquatting and
  reputation enrichment, as specified by the backend.
- Google Safe Browsing requires GOOGLE_SAFE_BROWSING_API_KEY on the backend.
- File scanning is not a full antivirus engine. The backend itself reports
  antivirus and hash threat-intelligence checks as not configured.
- Phone number validation does not identify the actual subscriber or prove
  caller legitimacy.
- Email/message findings depend on the rules implemented in email_scanner.py.

The ZIP intentionally excludes Git internals, Python virtual environments,
and installed dependency folders. Install dependencies using the commands
above on the target Windows machine.
