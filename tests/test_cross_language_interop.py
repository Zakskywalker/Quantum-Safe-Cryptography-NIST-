#!/usr/bin/env python3
"""
Live Cross-Language Interoperability Matrix Test (SPEC v1).

Verifies bit-for-bit interoperability across ALL locally executable runtimes:
  - Python (`cryptography >= 50` / OpenSSL 3.5+/4.0)
  - Node.js (`node:crypto` >= 24.7 / OpenSSL 3.5+)
  - PHP (native `ext-ffi` -> OpenSSL 3.5+ `libcrypto`, plus no-FFI fallback check)
  - C# (.NET 10 native `System.Security.Cryptography.{MLKem,MLDsa}`)
  - PowerShell (`QuantumSafeCrypto.psm1` classes — native blind index + interop)

Tests every ordered pair (sender -> receiver) for:
  1. PQENC:v1 symmetric AES-256-GCM (UTF-8 + emoji + AAD + tamper fail-closed)
  2. PQBIDX:v1 exact identical blind index across all runtimes (incl. passphrase key derivation)
  3. PQKEM:v1 ML-KEM-768 and ML-KEM-1024 cross-language keygen -> seal -> open
  4. PQHYB:v1 P384-ML-KEM-768 and P384-ML-KEM-1024 cross-language keygen -> seal -> open
  5. PQSIG:v1 ML-DSA-65 and ML-DSA-87 cross-language keygen -> sign -> verify (+ tamper reject)
  6. PQENV:v1 sign_and_seal -> open_and_verify across different runtimes
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent


def b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_dec(text: str) -> bytes:
    pad = (4 - (len(text) % 4)) % 4
    return base64.urlsafe_b64decode((text + ("=" * pad)).encode("ascii"))


class RpcRuntime:
    def __init__(self, name: str, cmd: List[str], env: Dict[str, str] | None = None) -> None:
        self.name = name
        self.cmd = cmd
        self.env = env

    def call(self, payload: Dict[str, Any], expect_ok: bool = True) -> Dict[str, Any]:
        proc = subprocess.run(
            self.cmd,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=self.env,
            timeout=30,
        )
        try:
            obj = json.loads(proc.stdout)
        except Exception as exc:
            raise AssertionError(
                f"[{self.name}] non-JSON output (rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
            ) from exc
        if expect_ok and (proc.returncode != 0 or not obj.get("ok")):
            raise AssertionError(f"[{self.name}] op={payload.get('op')} failed: {obj}")
        return obj


def discover_runtimes() -> List[RpcRuntime]:
    runtimes: List[RpcRuntime] = []

    # Python (current interpreter)
    runtimes.append(RpcRuntime("python", [sys.executable, str(ROOT / "python" / "quantum_safe_crypto.py"), "--rpc"]))

    # Node.js
    node = shutil.which("node")
    if node:
        runtimes.append(RpcRuntime("nodejs", [node, str(ROOT / "nodejs" / "quantum_safe_crypto.mjs"), "--rpc"]))

    # PHP (native FFI -> OpenSSL 3.5+)
    php = shutil.which("php")
    if php:
        runtimes.append(
            RpcRuntime(
                "php-ffi",
                [php, "-d", "extension=ffi", "-d", "ffi.enable=true", str(ROOT / "php" / "QuantumSafeCrypto.php"), "--rpc"],
            )
        )

    # C# (.NET 10 prebuilt test/RPC assembly)
    dotnet = shutil.which("dotnet")
    if dotnet:
        for cfg in ("Release", "Debug"):
            dll = ROOT / "csharp" / "Tests" / "bin" / cfg / "net10.0" / "QuantumSafeCrypto.Tests.dll"
            if dll.is_file():
                runtimes.append(RpcRuntime("csharp-net10", [dotnet, str(dll), "--rpc"]))
                break

    return runtimes


def main() -> None:
    runtimes = discover_runtimes()
    print("Discovered runtimes:", [r.name for r in runtimes])
    assert len(runtimes) >= 4, f"Expected python, nodejs, php-ffi, csharp-net10; got {[r.name for r in runtimes]}"

    # Verify PHP truly uses in-process native OpenSSL FFI (not fallback)
    php_rt = next(r for r in runtimes if r.name == "php-ffi")
    probe = php_rt.call({"op": "kem_keygen", "algorithm": "ML-KEM-768"})
    assert probe.get("backend") == "openssl-ffi", f"Expected php-ffi backend=openssl-ffi, got {probe.get('backend')}"
    print("[PASS] PHP verified running native in-process OpenSSL 3.5+ FFI")

    # 1. Exact identical blind index (both hex key and passphrase HKDF normalization)
    hex_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    pass_key = "correct horse battery staple — quantum!"
    expected_hex_idx = None
    expected_pass_idx = None
    for rt in runtimes:
        i_hex = rt.call({"op": "blind_index", "key": hex_key, "value": "  Alice@Example.COM ", "context": "email"})["index"]
        i_pass = rt.call({"op": "blind_index", "key": pass_key, "value": "192.0.2.42", "context": "ip"})["index"]
        if expected_hex_idx is None:
            expected_hex_idx = i_hex
            expected_pass_idx = i_pass
        else:
            assert i_hex == expected_hex_idx, f"hex blind_index mismatch on {rt.name}: {i_hex} != {expected_hex_idx}"
            assert i_pass == expected_pass_idx, f"passphrase blind_index mismatch on {rt.name}: {i_pass} != {expected_pass_idx}"

    # Also verify PowerShell 5.1 native HKDF-SHA-384 + HMAC-SHA-384 blind index matches bit-for-bit!
    ps = shutil.which("powershell")
    if ps:
        ps_code = (
            f"Import-Module '{ROOT / 'powershell' / 'QuantumSafeCrypto.psm1'}' -Force; "
            f"Write-Output (Get-PqcBlindIndex -Key '{hex_key}' -Value '  Alice@Example.COM ' -Context 'email'); "
            f"Write-Output (Get-PqcBlindIndex -Key '{pass_key}' -Value '192.0.2.42' -Context 'ip')"
        )
        p = subprocess.run([ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_code], capture_output=True, text=True, check=True)
        lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
        assert lines[0] == expected_hex_idx, f"PowerShell hex blind_index mismatch: {lines[0]} != {expected_hex_idx}"
        assert lines[1] == expected_pass_idx, f"PowerShell passphrase blind_index mismatch: {lines[1]} != {expected_pass_idx}"
        print("[PASS] Bit-for-bit identical PQBIDX:v1 across Python, Node.js, PHP-FFI, C# .NET 10, and PowerShell 5.1")
    else:
        print("[PASS] Bit-for-bit identical PQBIDX:v1 across all RPC runtimes")

    # 2. All-pairs PQENC:v1 symmetric AES-256-GCM (both hex key and passphrase key)
    sample_pt = "Interoperable quantum-safe payload 🚀 — naïve résumé — 日本語".encode("utf-8")
    sample_aad = b"origin=interop;v=1"
    for key_label, k in [("hex", hex_key), ("passphrase", pass_key)]:
        for sender in runtimes:
            tok = sender.call({"op": "sym_encrypt", "key": k, "pt_b64u": b64u_enc(sample_pt), "aad_b64u": b64u_enc(sample_aad)})["token"]
            for receiver in runtimes:
                out = receiver.call({"op": "sym_decrypt", "key": k, "token": tok, "aad_b64u": b64u_enc(sample_aad)})
                assert b64u_dec(out["pt_b64u"]) == sample_pt, f"PQENC {key_label}: {sender.name} -> {receiver.name}"
                bad = receiver.call({"op": "sym_decrypt", "key": k, "token": tok, "aad_b64u": b64u_enc(b"bad")}, expect_ok=False)
                assert not bad.get("ok"), f"PQENC tamper accepted on {receiver.name}"
    print(f"[PASS] All-pairs ({len(runtimes)}x{len(runtimes)}) PQENC:v1 AES-256-GCM (hex + passphrase + tamper reject)")

    # 3. All-pairs PQKEM:v1 (ML-KEM-768 & ML-KEM-1024)
    for alg in ("ML-KEM-768", "ML-KEM-1024"):
        keys = {rt.name: rt.call({"op": "kem_keygen", "algorithm": alg}) for rt in runtimes}
        for rcpt in runtimes:
            kp = keys[rcpt.name]
            for sender in runtimes:
                tok = sender.call({
                    "op": "kem_seal",
                    "public_key_pem": kp["public_key_pem"],
                    "pt_b64u": b64u_enc(sample_pt),
                    "aad_b64u": b64u_enc(sample_aad),
                })["token"]
                # Decrypt with recipient runtime AND another runtime importing recipient's PKCS#8 seed PEM!
                out = rcpt.call({
                    "op": "kem_open",
                    "private_key_pem": kp["private_key_pem"],
                    "token": tok,
                    "aad_b64u": b64u_enc(sample_aad),
                })
                assert b64u_dec(out["pt_b64u"]) == sample_pt, f"{alg}: {sender.name} -> {rcpt.name}"
                other = runtimes[(runtimes.index(rcpt) + 1) % len(runtimes)]
                out2 = other.call({
                    "op": "kem_open",
                    "private_key_pem": kp["private_key_pem"],
                    "token": tok,
                    "aad_b64u": b64u_enc(sample_aad),
                })
                assert b64u_dec(out2["pt_b64u"]) == sample_pt, f"{alg} PKCS#8 import: {rcpt.name} key -> {other.name}"
        print(f"[PASS] All-pairs ({len(runtimes)}x{len(runtimes)}) PQKEM:v1 {alg} + cross-runtime PKCS#8 seed import")

    # 4. All-pairs PQHYB:v1 (P384-ML-KEM-768 & P384-ML-KEM-1024)
    for alg in ("P384-ML-KEM-768", "P384-ML-KEM-1024"):
        bundles = {rt.name: rt.call({"op": "hyb_keygen", "algorithm": alg}) for rt in runtimes}
        for rcpt in runtimes:
            b = bundles[rcpt.name]
            for sender in runtimes:
                tok = sender.call({
                    "op": "hyb_seal",
                    "public_bundle": b["public_bundle"],
                    "pt_b64u": b64u_enc(sample_pt),
                    "aad_b64u": b64u_enc(sample_aad),
                })["token"]
                out = rcpt.call({
                    "op": "hyb_open",
                    "private_bundle": b["private_bundle"],
                    "token": tok,
                    "aad_b64u": b64u_enc(sample_aad),
                })
                assert b64u_dec(out["pt_b64u"]) == sample_pt, f"{alg}: {sender.name} -> {rcpt.name}"
        print(f"[PASS] All-pairs ({len(runtimes)}x{len(runtimes)}) PQHYB:v1 {alg}")

    # 5. All-pairs PQSIG:v1 (ML-DSA-65 & ML-DSA-87)
    for alg in ("ML-DSA-65", "ML-DSA-87"):
        keys = {rt.name: rt.call({"op": "dsa_keygen", "algorithm": alg}) for rt in runtimes}
        for signer in runtimes:
            kp = keys[signer.name]
            sig_tok = signer.call({
                "op": "dsa_sign",
                "private_key_pem": kp["private_key_pem"],
                "msg_b64u": b64u_enc(sample_pt),
            })["token"]
            for verifier in runtimes:
                v_ok = verifier.call({
                    "op": "dsa_verify",
                    "public_key_pem": kp["public_key_pem"],
                    "msg_b64u": b64u_enc(sample_pt),
                    "token": sig_tok,
                })["valid"]
                v_bad = verifier.call({
                    "op": "dsa_verify",
                    "public_key_pem": kp["public_key_pem"],
                    "msg_b64u": b64u_enc(sample_pt + b"!"),
                    "token": sig_tok,
                })["valid"]
                assert v_ok is True, f"{alg} verify failed: {signer.name} -> {verifier.name}"
                assert v_bad is False, f"{alg} tamper accepted: {signer.name} -> {verifier.name}"
        print(f"[PASS] All-pairs ({len(runtimes)}x{len(runtimes)}) PQSIG:v1 {alg}")

    # 6. PQENV:v1 Sign-then-Seal cyclic chain across all runtimes
    dsa_kps = {rt.name: rt.call({"op": "dsa_keygen", "algorithm": "ML-DSA-65"}) for rt in runtimes}
    hyb_kps = {rt.name: rt.call({"op": "hyb_keygen", "algorithm": "P384-ML-KEM-768"}) for rt in runtimes}
    for i, sender in enumerate(runtimes):
        rcpt = runtimes[(i + 1) % len(runtimes)]
        tok = sender.call({
            "op": "sign_and_seal",
            "sender_private_pem": dsa_kps[sender.name]["private_key_pem"],
            "recipient_public": hyb_kps[rcpt.name]["public_bundle"],
            "pt_b64u": b64u_enc(sample_pt),
            "aad_b64u": b64u_enc(sample_aad),
        })["token"]
        opened = rcpt.call({
            "op": "open_and_verify",
            "sender_public_pem": dsa_kps[sender.name]["public_key_pem"],
            "recipient_private": hyb_kps[rcpt.name]["private_bundle"],
            "token": tok,
            "aad_b64u": b64u_enc(sample_aad),
        })
        assert b64u_dec(opened["pt_b64u"]) == sample_pt, f"PQENV: {sender.name} -> {rcpt.name}"
    print("[PASS] Cyclic PQENV:v1 sign_and_seal -> open_and_verify across all runtimes")

    # 7. Verify PHP automatic RPC fallback works when ext-ffi is disabled
    php = shutil.which("php")
    if php:
        fb = RpcRuntime("php-fallback", [php, "-d", "ffi.enable=false", str(ROOT / "php" / "QuantumSafeCrypto.php"), "--rpc"])
        kp_fb = fb.call({"op": "kem_keygen", "algorithm": "ML-KEM-768"})
        assert kp_fb.get("backend") == "rpc-fallback"
        tok_fb = runtimes[0].call({"op": "kem_seal", "public_key_pem": kp_fb["public_key_pem"], "pt_b64u": b64u_enc(b"fb test")})["token"]
        out_fb = fb.call({"op": "kem_open", "private_key_pem": kp_fb["private_key_pem"], "token": tok_fb})
        assert b64u_dec(out_fb["pt_b64u"]) == b"fb test"
        print("[PASS] PHP automatic no-FFI fallback verified against Python")

    print("\nALL_CROSS_LANGUAGE_INTEROP_TESTS_PASSED")


if __name__ == "__main__":
    main()
