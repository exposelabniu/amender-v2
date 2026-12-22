#!/usr/bin/env python3
"""AMENDER SMART backend-services (client_credentials) helper.

Registers a confidential client with a JWKS + system scopes, enables it, and completes the
client_credentials grant with an RS384-signed private_key_jwt client assertion. Returns the
system-scoped bearer. Local lab only. No secrets written to disk; RSA key is ephemeral.

Used to exercise system-scope FHIR behavior (e.g. CVE-2026-25135 bulk $export)."""
from __future__ import annotations
import base64, json, os, sys, time, uuid, subprocess
import requests
requests.packages.urllib3.disable_warnings()
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import jwt as pyjwt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import db_snapshot as snap


def _b64u(n: int) -> str:
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def enable_system_scopes(port):
    c = snap.DB_CONTAINER[port]
    subprocess.run(["docker", "exec", "-i", c, "sh", "-lc",
                    "mysql -uroot -proot openemr -e \"UPDATE globals SET gl_value='1' WHERE gl_name='rest_system_scopes_api'\""],
                   capture_output=True, text=True, timeout=30)


def enable_client(port, cid):
    c = snap.DB_CONTAINER[port]
    subprocess.run(["docker", "exec", "-i", c, "sh", "-lc",
                    f"mysql -uroot -proot openemr -e \"UPDATE oauth_clients SET is_enabled=1 WHERE client_id='{cid}'\""],
                   capture_output=True, text=True, timeout=30)


def get_system_bearer(base, port, scope):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    kid = uuid.uuid4().hex
    jwk = {"kty": "RSA", "n": _b64u(pub.n), "e": _b64u(pub.e),
           "alg": "RS384", "use": "sig", "kid": kid}
    reg = {"application_type": "private",
           "redirect_uris": ["http://localhost/callback"],
           "post_logout_redirect_uris": ["http://localhost/callback"],
           "client_name": "AMNDR-backend",
           "token_endpoint_auth_method": "private_key_jwt",
           "contacts": ["amndr@example.com"],
           "grant_types": ["client_credentials"],
           "jwks": {"keys": [jwk]},
           "scope": scope}
    r = requests.post(base + "/oauth2/default/registration", json=reg, verify=False, timeout=30)
    if r.status_code not in (200, 201):
        return {"ok": False, "stage": "register", "detail": r.text[:400]}
    cid = r.json()["client_id"]
    enable_client(port, cid)

    token_url = base + "/oauth2/default/token"
    now = int(time.time())
    claims = {"iss": cid, "sub": cid, "aud": token_url, "jti": uuid.uuid4().hex,
              "iat": now, "exp": now + 300}
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    assertion = pyjwt.encode(claims, pem, algorithm="RS384", headers={"kid": kid, "alg": "RS384"})
    data = {"grant_type": "client_credentials", "scope": scope,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion}
    t = requests.post(token_url, data=data, verify=False, timeout=30)
    td = {}
    try:
        td = t.json()
    except Exception:
        pass
    if "access_token" not in td:
        return {"ok": False, "stage": "token", "http": t.status_code, "detail": (t.text or json.dumps(td))[:500], "client_id": cid}
    return {"ok": True, "access_token": td["access_token"], "scope": td.get("scope"), "client_id": cid}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="http://localhost:8081")
    ap.add_argument("--port", type=int, default=8081)
    ap.add_argument("--scope", default="system/*.$export system/Location.read system/Patient.read system/Group.read")
    ap.add_argument("--emit-token", action="store_true")
    a = ap.parse_args()
    enable_system_scopes(a.port)
    r = get_system_bearer(a.target, a.port, a.scope)
    if a.emit_token:
        if not r.get("ok"):
            sys.stderr.write(json.dumps({k: v for k, v in r.items() if k != "access_token"}) + "\n")
            sys.exit(2)
        sys.stdout.write(r["access_token"]); sys.exit(0)
    print(json.dumps({k: (v[:40] + "..." if k == "access_token" else v) for k, v in r.items()}, indent=1))
