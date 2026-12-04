import os

import pytest

from dlp.egress_encrypt import encrypt_bytes, wrap_for_transfer
from dlp.models import Action


def test_encrypt_roundtrip_meta():
    os.environ["DLP_EGRESS_ENCRYPT_KEY"] = "a" * 64
    data = b"sensitive payroll export"
    enc, meta = encrypt_bytes(data, aad="INC-1")
    assert enc.startswith(b"DLPE1")
    assert meta["alg"] == "AES-256-GCM"
    assert meta["bytes_in"] == len(data)


def test_wrap_filename():
    os.environ["DLP_EGRESS_ENCRYPT_KEY"] = "base64:" + __import__("base64").b64encode(b"k" * 32).decode()
    out, name, meta = wrap_for_transfer("report.csv", b"1,2,3", "user@acme.example")
    assert name.endswith(".dlpenc")
    assert meta["bytes_out"] > 0


def test_encrypt_action_rank():
    assert Action.ENCRYPT.rank > Action.JUSTIFY.rank
    assert Action.ENCRYPT.rank < Action.BLOCK.rank