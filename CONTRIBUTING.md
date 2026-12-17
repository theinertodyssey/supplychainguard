# Contributing to SupplyChainGuard

Thank you for contributing!

## Development Workflow
1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Set up a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   pip install -e .
   ```
3. Make focused changes and add unit/integration tests under `tests/`.
4. Verify everything passes before opening a PR:
   ```bash
   pytest
   python scripts/demo_simulator.py --no-persist
   ```
5. Never commit `.env`, `.keys/`, or local `.db` artifacts.
