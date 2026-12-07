"""Exercise the OAuth device session lifecycle against an isolated PHP/SQLite server."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

root = Path(__file__).resolve().parents[1]
secret = secrets.token_hex(32)
subject = "0123456789abcdef"

def grant():
    verifier = secrets.token_hex(32)
    claims = dict(aud="https://sshnesh.xelopat.ru", sub=subject, username="fixture",
                  id=secrets.token_hex(16), exp=int(time.time())+60,
                  challenge=hashlib.sha256(verifier.encode()).hexdigest())
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    signature = hmac.new(bytes.fromhex(secret), payload.encode(), hashlib.sha256).hexdigest()
    return dict(code=payload+"."+signature, verifier=verifier)

def call(method, endpoint, data=None, bearer=None):
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = "Bearer "+bearer
    req = Request(base+endpoint, method=method, headers=headers,
                  data=json.dumps(data).encode() if data is not None else None)
    try:
        with urlopen(req, timeout=5) as res:
            return res.status, json.load(res)
    except HTTPError as exc:
        return exc.code, json.load(exc)

with tempfile.TemporaryDirectory() as tmp:
    db = Path(tmp)/"sessions.sqlite"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}/"
    env = dict(os.environ, SSHNESH_SYNC_DB=str(db), SSHNESH_ACCOUNT_SECRET=secret)
    server = subprocess.Popen([os.environ.get("SSHNESH_PHP","php"),"-S",f"127.0.0.1:{port}","-t",str(root/"server/public")],
                              env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for i in range(50):
            try:
                with socket.create_connection(("127.0.0.1",port),.2): break
            except OSError: time.sleep(.1)
        status,legacy = call("POST","session.php",grant())
        assert status==200 and "refresh_token" not in legacy
        status,session = call("POST","session.php",dict(grant(),remember_device=True))
        assert status==200 and session["refresh_expires"]>session["expires"]
        refresh = session["refresh_token"]
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE sessions SET expires=0")
        conn.close()
        assert call("GET","vault.php",bearer=session["token"])[0]==401
        renew = dict(grant_type="refresh_token",refresh_token=refresh)
        status,fresh = call("POST","session.php",renew)
        assert status==200 and fresh["subject"]==subject and fresh["token"]!=session["token"]
        assert call("GET","vault.php",bearer=fresh["token"])[0]!=401
        assert call("DELETE","session.php",bearer=refresh)[0]==200
        assert call("POST","session.php",renew)[0]==401
        assert call("GET","vault.php",bearer=fresh["token"])[0]==401
        print("PASS legacy login, device login, expired access, renewal and revocation")
    finally:
        server.terminate()
        server.wait(timeout=10)
