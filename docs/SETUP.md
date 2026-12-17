# Setup, IBM Bob & IBM Cloud Runbook

## 1. Local Setup (Linux / macOS)

```bash
git clone <your-public-repo-url>
cd cyber
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
cp .env.example .env
pytest
python -m supplychainguard serve
```
Open `http://127.0.0.1:8000` in your browser.

## 2. Local Setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
Copy-Item .env.example .env
pytest
python -m supplychainguard serve
```

## 3. Docker Setup (All Platforms)

```bash
docker compose up --build
```
Access `http://127.0.0.1:8000`. Healthcheck endpoint: `http://127.0.0.1:8000/api/health`.

## 4. Running & Debugging in IBM Bob (Handbook Step 3)

1. Open **IBM Bob** (downloaded strictly from `https://ibm.biz/university-bob` and signed in with your **IBMid**).
2. Open the project folder (`/home/tyler/Desktop/cyber`).
3. Select the `.venv` Python interpreter in IBM Bob.
4. Set a breakpoint in `src/supplychainguard/risk_engine.py` (`score_and_evaluate`) or `src/supplychainguard/attestation.py` (`verify_attestation`).
5. Run in IBM Bob's integrated terminal or debugger:
   ```bash
   python scripts/demo_simulator.py
   pytest
   ```
6. Capture screenshots of:
   - Source files open in IBM Bob
   - Active debugging / breakpoint or test output in IBM Bob
   - Live server execution + Web UI output

## 5. Connecting IBM Cloud (Handbook Step 4)

SupplyChainGuard works out-of-the-box using `local-mirror` (`data/cloud_archive/`). Once your ICT project coordinator confirms your **IBM Cloud** student account access:

* **Option A — IBM Cloudant:** Set `IBM_CLOUDANT_URL`, `IBM_CLOUDANT_API_KEY`, and `IBM_CLOUDANT_DB` in `.env`.
* **Option B — IBM Cloud Object Storage (COS):** Set `IBM_CLOUD_COS_ENDPOINT`, `IBM_CLOUD_COS_BUCKET`, `IBM_CLOUD_COS_ACCESS_KEY`, and `IBM_CLOUD_COS_SECRET_KEY` in `.env`.

Verify the connection target under the **Policy & IBM Cloud** tab in the Web UI.

## 6. Troubleshooting

| Issue | Fix |
| :--- | :--- |
| `ModuleNotFoundError: No module named 'supplychainguard'` | Ensure `pip install -e .` was run inside your active `.venv` (or set `PYTHONPATH=src`). |
| Port `8000` already in use | Run `python -m supplychainguard serve --port 8080`. |
| Live OSV lookup timeout on campus Wi-Fi | Keep `SCG_ENABLE_LIVE_OSV=false` (default); offline advisory DB works with zero internet. |
