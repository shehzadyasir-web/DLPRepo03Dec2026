"""Fetch the evidence encryption keys from a key manager at start-up (DLP_EVIDENCE_KEYS_FROM).

STATUS: implemented and tested against local mock servers that follow each vendor's documented REST API; the AWS
request signing is checked against AWS's published Signature Version 4 example. NOT yet tested against a real
Vault, Azure Key Vault or AWS account.

The secret holds the same value as DLP_EVIDENCE_KEYS: comma-separated Fernet keys, the first one encrypts.
Only the server's own identity is used; nothing is written back.

  vault:https://vault.example:8200/v1/secret/data/dlp#evidence_keys
        HashiCorp Vault KV v2. Token from VAULT_TOKEN (or VAULT_TOKEN_FILE, e.g. a Vault Agent sink).
        The part after '#' is the field inside the secret (default evidence_keys).
  azkv:https://my-vault.vault.azure.net/secrets/dlp-evidence-keys
        Azure Key Vault secret. Identity: AZURE_TENANT_ID + AZURE_CLIENT_ID + AZURE_CLIENT_SECRET (app
        registration), otherwise the VM / AKS managed identity (IMDS). Needs the "Key Vault Secrets User" role.
  awssm://eu-west-1/dlp/evidence-keys
        AWS Secrets Manager GetSecretValue, region then secret id. Credentials from AWS_ACCESS_KEY_ID,
        AWS_SECRET_ACCESS_KEY and optional AWS_SESSION_TOKEN (IRSA / ECS credentials: export them first).
        Needs secretsmanager:GetSecretValue (and kms:Decrypt on the secret's key).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import urllib.parse
import urllib.request

TIMEOUT = 15


class KeySourceError(RuntimeError):
    pass


def _http(method: str, url: str, headers: dict | None = None, body: bytes | None = None) -> dict:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise KeySourceError(f"{urllib.parse.urlsplit(url).netloc}: HTTP {e.code}") from None
    except OSError as e:
        raise KeySourceError(f"{urllib.parse.urlsplit(url).netloc}: {e}") from None


def load_keys(spec: str, env: dict | None = None) -> str:
    """Return the comma-separated key string named by spec (never logged)."""
    e = os.environ if env is None else env
    if spec.startswith("vault:"):
        return _vault(spec[6:], e)
    if spec.startswith("azkv:"):
        return _azure(spec[5:], e)
    if spec.startswith("awssm://"):
        region, _, sid = spec[8:].partition("/")
        if not region or not sid:
            raise KeySourceError("awssm://<region>/<secret id>")
        return _aws(region, sid, e)
    raise KeySourceError("DLP_EVIDENCE_KEYS_FROM must start with vault:, azkv: or awssm://")


# ------------------------------------------------------------------ HashiCorp Vault (KV v2)
def _vault(spec: str, e) -> str:
    url, _, fld = spec.partition("#")
    token = e.get("VAULT_TOKEN") or (open(e["VAULT_TOKEN_FILE"]).read().strip() if e.get("VAULT_TOKEN_FILE") else "")
    if not token:
        raise KeySourceError("vault: set VAULT_TOKEN or VAULT_TOKEN_FILE")
    d = _http("GET", url, {"X-Vault-Token": token, **({"X-Vault-Namespace": e["VAULT_NAMESPACE"]}
                                                      if e.get("VAULT_NAMESPACE") else {})})
    data = (d.get("data") or {}).get("data") or {}
    val = data.get(fld or "evidence_keys")
    if not val:
        raise KeySourceError(f"vault: field {fld or 'evidence_keys'!r} not in the secret")
    return str(val)


# ------------------------------------------------------------------ Azure Key Vault
def _azure_token(e) -> str:
    scope = "https://vault.azure.net"
    if e.get("AZURE_CLIENT_SECRET"):
        login = e.get("AZURE_AUTHORITY_HOST", "https://login.microsoftonline.com").rstrip("/")
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": e["AZURE_CLIENT_ID"],
                                       "client_secret": e["AZURE_CLIENT_SECRET"], "scope": scope + "/.default"}).encode()
        d = _http("POST", f"{login}/{e['AZURE_TENANT_ID']}/oauth2/v2.0/token",
                  {"Content-Type": "application/x-www-form-urlencoded"}, body)
    else:
        imds = e.get("DLP_AZURE_IMDS", "http://169.254.169.254")
        q = {"api-version": "2018-02-01", "resource": scope}
        if e.get("AZURE_CLIENT_ID"):
            q["client_id"] = e["AZURE_CLIENT_ID"]        # user-assigned identity
        d = _http("GET", f"{imds}/metadata/identity/oauth2/token?{urllib.parse.urlencode(q)}", {"Metadata": "true"})
    if not d.get("access_token"):
        raise KeySourceError("azkv: no access token")
    return d["access_token"]


def _azure(url: str, e) -> str:
    sep = "&" if "?" in url else "?"
    d = _http("GET", f"{url}{sep}api-version=7.4", {"Authorization": f"Bearer {_azure_token(e)}"})
    if not d.get("value"):
        raise KeySourceError("azkv: secret has no value")
    return d["value"]


# ------------------------------------------------------------------ AWS Secrets Manager (Signature V4)
def sigv4_headers(method: str, url: str, region: str, service: str, body: bytes, headers: dict,
                  access_key: str, secret_key: str, session_token: str | None = None,
                  now: dt.datetime | None = None) -> dict:
    """AWS Signature Version 4 (header form). Returns the headers to send, Authorization included."""
    now = now or dt.datetime.now(dt.timezone.utc)
    amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    u = urllib.parse.urlsplit(url)
    h = {k.lower(): " ".join(str(v).strip().split()) for k, v in headers.items()}
    h["host"] = u.netloc
    h["x-amz-date"] = amz_date
    if session_token:
        h["x-amz-security-token"] = session_token
    signed = ";".join(sorted(h))
    q = sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    canon_q = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in q)
    canon = "\n".join([method, urllib.parse.quote(u.path or "/", safe="/-_.~"), canon_q,
                       "".join(f"{k}:{h[k]}\n" for k in sorted(h)), signed, hashlib.sha256(body).hexdigest()])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + secret_key).encode()
    for part in (day, region, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    out = {k2: v for k2, v in headers.items()}
    out.update({"X-Amz-Date": amz_date, "Authorization":
                f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"})
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    return out


def _aws(region: str, secret_id: str, e) -> str:
    ak, sk = e.get("AWS_ACCESS_KEY_ID"), e.get("AWS_SECRET_ACCESS_KEY")
    if not ak or not sk:
        raise KeySourceError("awssm: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
    url = e.get("DLP_AWS_SM_ENDPOINT") or f"https://secretsmanager.{region}.amazonaws.com/"
    body = json.dumps({"SecretId": secret_id}).encode()
    hdr = sigv4_headers("POST", url, region, "secretsmanager", body,
                        {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "secretsmanager.GetSecretValue"},
                        ak, sk, e.get("AWS_SESSION_TOKEN"))
    d = _http("POST", url, hdr, body)
    if not d.get("SecretString"):
        raise KeySourceError("awssm: secret has no SecretString")
    s = d["SecretString"]
    try:                                   # either the bare key list or {"evidence_keys": "..."}
        j = json.loads(s)
        if isinstance(j, dict) and j.get("evidence_keys"):
            return str(j["evidence_keys"])
    except ValueError:
        pass
    return s
