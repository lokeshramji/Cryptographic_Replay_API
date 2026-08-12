import time,requests
from utils.crypto_client import auth_headers
BASE="http://127.0.0.1:8100"

def test_replay():
    print("\n=== Q2 CRYPTOGRAPHIC REPLAY TEST ===")
    r=requests.post(f"{BASE}/transactions"); assert r.ok
    tx=r.headers["X-Transaction-ID"]; nonce=r.json()["challenge"]
    print(f"[CREATE] transaction={tx}")
    body={"amount":2500,"currency":"INR"}; ts=time.time_ns()//1000
    headers=auth_headers(body,nonce,ts)
    r1=requests.put(f"{BASE}/transactions/{tx}",json=body,headers=headers)
    assert r1.status_code==200
    print("[PUT] HMAC-SHA512 authenticated update: PASS")
    t=time.perf_counter()
    r2=requests.put(f"{BASE}/transactions/{tx}",json=body,headers=headers)
    print(f"[REPLAY] duplicate sent after {(time.perf_counter()-t)*1000:.2f}ms")
    assert r2.status_code==409 and r2.json()["security_event"]=="REPLAY_ATTACK"
    print("[ASSERT] replay rejected with HTTP 409: PASS")
    print("Q2 RESULT: PASS")
