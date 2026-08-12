# Q2 — Cryptographic Replay Testing

Local API mock implementing the assessment chain: POST creates a transaction
and challenge; PUT computes dynamic HMAC-SHA512 using body, microsecond
timestamp, nonce and salt; the exact authenticated request is replayed and
must be rejected with HTTP 409.

Run:
python -m uvicorn server.server:app --host 127.0.0.1 --port 8100
pytest -s tests/test_replay.py
