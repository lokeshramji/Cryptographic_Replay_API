from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import hashlib,hmac,json,secrets,time

app=FastAPI()
TX={}
SALT="q2-local-salt"
def canonical(b): return json.dumps(b,separators=(",",":"),sort_keys=True)
def mac(b,ts,nonce):
    raw=f"{canonical(b)}|{ts}|{nonce}|{SALT}".encode()
    return hmac.new(SALT.encode(),raw,hashlib.sha512).hexdigest()

@app.post("/transactions")
async def create():
    tx=secrets.token_hex(8); challenge=secrets.token_hex(16)
    TX[tx]={"challenge":challenge,"used":set()}
    return JSONResponse({"transactionId":tx,"challenge":challenge},
                        headers={"X-Transaction-ID":tx})

@app.put("/transactions/{tx}")
async def update(tx:str,request:Request):
    if tx not in TX: return JSONResponse({"error":"unknown transaction"},404)
    body=await request.json()
    ts=request.headers.get("X-Timestamp-Us"); nonce=request.headers.get("X-Challenge-Nonce")
    supplied=request.headers.get("X-Frugal-Mac")
    if not ts or not nonce or not supplied: return JSONResponse({"error":"missing headers"},401)
    try: ts=int(ts)
    except ValueError: return JSONResponse({"error":"bad timestamp"},400)
    if abs(time.time_ns()//1000-ts)>5_000_000: return JSONResponse({"error":"stale timestamp"},408)
    if nonce!=TX[tx]["challenge"]: return JSONResponse({"error":"bad nonce"},401)
    expected=mac(body,ts,nonce)
    if not hmac.compare_digest(expected,supplied): return JSONResponse({"error":"bad mac"},401)
    fp=f"{ts}:{nonce}:{supplied}"
    if fp in TX[tx]["used"]:
        return JSONResponse({"error":"replay detected","security_event":"REPLAY_ATTACK"},409)
    TX[tx]["used"].add(fp)
    return {"status":"updated","transactionId":tx}

@app.get("/health")
async def health(): return {"status":"ok"}
