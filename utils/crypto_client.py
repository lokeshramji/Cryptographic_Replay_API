import hashlib,hmac,json,time
SALT="q2-local-salt"
def canonical(b): return json.dumps(b,separators=(",",":"),sort_keys=True)
def build_mac(body,ts,nonce):
    raw=f"{canonical(body)}|{ts}|{nonce}|{SALT}".encode()
    return hmac.new(SALT.encode(),raw,hashlib.sha512).hexdigest()
def auth_headers(body,nonce,ts=None):
    ts=ts or time.time_ns()//1000
    return {"Content-Type":"application/json","X-Challenge-Nonce":nonce,
            "X-Timestamp-Us":str(ts),"X-Frugal-Mac":build_mac(body,ts,nonce)}
