# EmailShield — Email & Link Spam Detector

A clean, zero-dependency web application that classifies email messages and links into three visual states:

- **Green** — Not Spam (safe email or trusted link)
- **Yellow** — Suspicious / Not Quite Non-Spam (promotional bulk mail, cold outreach, shortened/unverified links, or ambiguous snippets)
- **Red** — Spam / Phishing (scams, credential phishing, high-risk links, or obfuscated lures)

## How to Run

1. **Direct open:** Double-click `index.html` (or open it in any browser).
2. **Local server (optional):** Run PowerShell in this folder:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\serve.ps1
   ```
   Then visit `http://localhost:8080`.

## Running Tests

Open `tests.html` in a browser (or visit `http://localhost:8080/tests.html` when `serve.ps1` is running) to run the classifier test suite.
