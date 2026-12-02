"""Minimal pure-Python PostgreSQL client (wire protocol v3).

WHY THIS EXISTS: the build sandbox had a PostgreSQL 16 server but no Python
driver and no package installs. Production deployments use psycopg 3 (see
dlp/db/database.py, which prefers it automatically when installed). This
client implements only what the DLP store needs:

  * SCRAM-SHA-256, MD5 and trust authentication
  * extended query protocol with text-format parameters (server-side typing,
    so no client-side SQL string interpolation => no SQL injection)
  * simple query protocol for schema scripts
  * type decoding for bool, ints, floats, numeric, json/jsonb, bytea, timestamps

It deliberately refuses non-loopback hosts because it does not implement TLS.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import socket
import struct
from decimal import Decimal
from typing import Any
from urllib.parse import unquote, urlparse


class PgError(Exception):
    def __init__(self, fields: dict[str, str]):
        self.fields = fields
        self.sqlstate = fields.get("C")
        super().__init__(f"{fields.get('S', 'ERROR')} {self.sqlstate}: {fields.get('M')}")


class IntegrityError(PgError):
    pass


def _ts(s: str) -> str:
    try:
        return dt.datetime.fromisoformat(s).isoformat()
    except ValueError:
        return s


DECODERS = {
    16: lambda s: s == "t",
    20: int, 21: int, 23: int, 26: int,
    700: float, 701: float, 1700: Decimal,
    114: json.loads, 3802: json.loads,
    17: lambda s: bytes.fromhex(s[2:]) if s.startswith("\\x") else s.encode(),
    1184: _ts, 1114: _ts,
}


def _encode_param(v: Any) -> bytes | None:
    if v is None:
        return None
    if isinstance(v, bool):
        return b"t" if v else b"f"
    if isinstance(v, (bytes, bytearray, memoryview)):
        return b"\\x" + bytes(v).hex().encode()
    if isinstance(v, (dict, list)):
        return json.dumps(v).encode()
    if isinstance(v, dt.datetime):
        return v.isoformat().encode()
    return str(v).encode()


class Connection:
    def __init__(self, url: str, connect_timeout: float = 10.0):
        u = urlparse(url)
        if u.scheme not in ("postgresql", "postgres"):
            raise ValueError("expected postgresql:// URL")
        self.host = u.hostname or "127.0.0.1"
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("built-in pgwire client has no TLS; use psycopg for non-loopback hosts")
        self.port = u.port or 5432
        self.user = unquote(u.username or os.environ.get("PGUSER", "postgres"))
        self.password = unquote(u.password) if u.password else os.environ.get("PGPASSWORD", "")
        self.database = (u.path or "/").lstrip("/") or self.user
        self.sock = socket.create_connection((self.host, self.port), timeout=connect_timeout)
        self.sock.settimeout(60)
        self._buf = b""
        self.in_transaction = False
        self._startup()

    # ---------------------------------------------------------------- framing
    def _send(self, typ: bytes, payload: bytes) -> None:
        self.sock.sendall(typ + struct.pack("!I", len(payload) + 4) + payload)

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("server closed connection")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _recv(self) -> tuple[bytes, bytes]:
        hdr = self._recv_exact(5)
        typ, ln = hdr[:1], struct.unpack("!I", hdr[1:])[0]
        return typ, self._recv_exact(ln - 4)

    @staticmethod
    def _cstr(s: str) -> bytes:
        return s.encode() + b"\0"

    @staticmethod
    def _parse_error(p: bytes) -> dict[str, str]:
        fields, i = {}, 0
        while i < len(p) and p[i] != 0:
            k = chr(p[i])
            j = p.index(b"\0", i + 1)
            fields[k] = p[i + 1:j].decode("utf-8", "replace")
            i = j + 1
        return fields

    def _raise(self, fields: dict[str, str]) -> None:
        if (fields.get("C") or "").startswith("23"):
            raise IntegrityError(fields)
        raise PgError(fields)

    # ---------------------------------------------------------------- auth
    def _startup(self) -> None:
        params = b"".join(self._cstr(x) for x in ("user", self.user, "database", self.database,
                                                  "client_encoding", "UTF8", "application_name", "dlp",
                                                  "TimeZone", "UTC")) + b"\0"
        body = struct.pack("!I", 196608) + params
        self.sock.sendall(struct.pack("!I", len(body) + 4) + body)
        scram: dict[str, Any] = {}
        while True:
            typ, p = self._recv()
            if typ == b"R":
                code = struct.unpack("!I", p[:4])[0]
                if code == 0:
                    continue
                if code == 3:
                    self._send(b"p", self._cstr(self.password))
                elif code == 5:
                    salt = p[4:8]
                    inner = hashlib.md5((self.password + self.user).encode()).hexdigest()
                    self._send(b"p", self._cstr("md5" + hashlib.md5(inner.encode() + salt).hexdigest()))
                elif code == 10:
                    mechs = [m for m in p[4:].split(b"\0") if m]
                    if b"SCRAM-SHA-256" not in mechs:
                        raise PgError({"M": f"unsupported SASL mechanisms {mechs}"})
                    nonce = base64.b64encode(os.urandom(18)).decode()
                    scram["bare"] = f"n=,r={nonce}"
                    scram["nonce"] = nonce
                    first = ("n,," + scram["bare"]).encode()
                    self._send(b"p", self._cstr("SCRAM-SHA-256") + struct.pack("!I", len(first)) + first)
                elif code == 11:
                    server_first = p[4:].decode()
                    attrs = dict(kv.split("=", 1) for kv in server_first.split(","))
                    if not attrs["r"].startswith(scram["nonce"]):
                        raise PgError({"M": "SCRAM nonce mismatch"})
                    salted = hashlib.pbkdf2_hmac("sha256", self.password.encode(), base64.b64decode(attrs["s"]),
                                                 int(attrs["i"]))
                    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
                    stored = hashlib.sha256(client_key).digest()
                    final_wo = f"c=biws,r={attrs['r']}"
                    auth_msg = f"{scram['bare']},{server_first},{final_wo}".encode()
                    sig = hmac.new(stored, auth_msg, "sha256").digest()
                    proof = bytes(a ^ b for a, b in zip(client_key, sig))
                    server_key = hmac.new(salted, b"Server Key", "sha256").digest()
                    scram["expect"] = base64.b64encode(hmac.new(server_key, auth_msg, "sha256").digest()).decode()
                    self._send(b"p", f"{final_wo},p={base64.b64encode(proof).decode()}".encode())
                elif code == 12:
                    if p[4:].decode() != "v=" + scram["expect"]:
                        raise PgError({"M": "SCRAM server signature mismatch"})
                else:
                    raise PgError({"M": f"unsupported auth method {code}"})
            elif typ == b"E":
                self._raise(self._parse_error(p))
            elif typ == b"Z":
                return

    # ---------------------------------------------------------------- queries
    def _collect(self) -> tuple[list[dict], int]:
        cols: list[tuple[str, int]] = []
        rows: list[dict] = []
        err, affected = None, 0
        while True:
            typ, p = self._recv()
            if typ == b"T":
                n = struct.unpack("!H", p[:2])[0]
                i, cols = 2, []
                for _ in range(n):
                    j = p.index(b"\0", i)
                    name = p[i:j].decode()
                    oid = struct.unpack("!I", p[j + 7:j + 11])[0]
                    cols.append((name, oid))
                    i = j + 19
            elif typ == b"D":
                n = struct.unpack("!H", p[:2])[0]
                i, row = 2, {}
                for k in range(n):
                    ln = struct.unpack("!i", p[i:i + 4])[0]
                    i += 4
                    name, oid = cols[k]
                    if ln == -1:
                        row[name] = None
                    else:
                        s = p[i:i + ln].decode()
                        i += ln
                        row[name] = DECODERS.get(oid, str)(s)
                rows.append(row)
            elif typ == b"C":
                tag = p.rstrip(b"\0").decode().split()
                if tag and tag[-1].isdigit():
                    affected = int(tag[-1])
            elif typ == b"E":
                err = self._parse_error(p)
            elif typ == b"Z":
                self.in_transaction = p[:1] in (b"T", b"E")
                if err:
                    self._raise(err)
                return rows, affected
            # ignore '1','2','n','N','S','s','I','A'

    def execute(self, sql: str, params: tuple | list = ()) -> tuple[list[dict], int]:
        enc = [_encode_param(v) for v in params]
        bind = b"\0\0" + struct.pack("!H", 0) + struct.pack("!H", len(enc))
        for e in enc:
            bind += struct.pack("!i", -1) if e is None else struct.pack("!i", len(e)) + e
        bind += struct.pack("!H", 0)
        msg = (b"P" + struct.pack("!I", 4 + 1 + len(sql.encode()) + 1 + 2) + b"\0" + self._cstr(sql)
               + struct.pack("!H", 0))
        msg += b"B" + struct.pack("!I", len(bind) + 4) + bind
        msg += b"D" + struct.pack("!I", 6) + b"P\0"
        msg += b"E" + struct.pack("!I", 9) + b"\0" + struct.pack("!I", 0)
        msg += b"S" + struct.pack("!I", 4)
        self.sock.sendall(msg)
        return self._collect()

    def simple(self, sql: str) -> None:
        self._send(b"Q", self._cstr(sql))
        self._collect()

    def close(self) -> None:
        try:
            self._send(b"X", b"")
        finally:
            self.sock.close()
