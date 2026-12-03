"""Crypto wallet address detector."""
from __future__ import annotations

from dlp.crypto_wallet import detect_btc_wallet, detect_crypto_wallet, detect_eth_wallet, detect_tron_wallet


def test_btc_mainnet():
    assert "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2" in detect_btc_wallet(
        "Please send BTC to 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
    )


def test_eth_lowercase():
    addr = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"
    assert addr in detect_eth_wallet(f"wallet {addr}")


def test_tron():
    assert "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb" in detect_tron_wallet(
        "TRON T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
    )


def test_combined_no_false_positive_short():
    assert detect_crypto_wallet("order 4111111111111111") == []