# Phishing Detection — corrected project

## What was corrected
- Added one shared frontend API client using `VITE_API_BASE_URL` (or the legacy `VITE_SCANNER_API_URL`) with a default of `http://127.0.0.1:8000`.
- Updated URL, message, phone and batch API calls to use the shared client.
- Connected File Scanner to the existing backend `/api/scan-file` endpoint. Its existing report UI and download report are retained.
- Corrected URL signal labels so `present` and `checked` are not incorrectly shown as "No Signal Detected".
- Improved common multi-part domain handling (for example, `example.co.in`) and hostname validation.
- Populated the URL technical summary's server IP field when public DNS resolution succeeds.

## Run on Windows

### Terminal 1 — backend
```powershell
cd "D:\path\to\project\backend"
python -m pip install -r requirements.txt
python -m uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

### Terminal 2 — frontend
```powershell
cd "D:\path\to\project"
npm install
npm run dev
```

Open `http://localhost:5173`. Backend health: `http://127.0.0.1:8000/api/health`; API docs: `http://127.0.0.1:8000/docs`.

## Optional configuration
Copy `.env.example` to `.env` in the project root. The default API address works for local development. If you use a different backend address, set `VITE_API_BASE_URL` in `.env` and restart Vite.

To enable Google Safe Browsing reputation checks, set `GOOGLE_SAFE_BROWSING_API_KEY` in the backend environment before starting Uvicorn. Without it, the reputation check correctly reports `not_checked`.

## Important limitations
This is a heuristic educational/capstone scanner, not a guarantee of safety or a full antivirus product. URL checks do not crawl page content or follow redirects. File analysis does not replace antivirus software. Batch URL mode intentionally skips live enrichment checks.
