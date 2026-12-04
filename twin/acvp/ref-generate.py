#!/usr/bin/env python3
# LOCAL TWIN — NOT A NIST ISSUANCE.
# Fresh ACVP-style vector generation for the twin server — Muse, 2026-10-28.
#
# Mirrors the ACVP server's generation posture: brand-new seeds drawn from a
# CSPRNG (here: the OS CSPRNG via `secrets`; NIST's own DRBG draws are
# unrepeatable by anyone, including NIST — reproducibility of a vector set
# comes from the recorded artifacts, exactly as with gen-val), test-group /
# test-case structure copied from the gen-val files at ACVP-Server
# 975de31eb83d87039ec88934fdc47d8c312b892d, and expected results computed by
# INDEPENDENT reference implementations — never by the Node/OpenSSL stack
# under test:
#   ML-KEM: kyber-py 1.2.0 (pure-Python FIPS 203, G. Pope)  _keygen_internal /
#           _encaps_internal / _decaps_internal
#   ML-DSA: dilithium-py 1.5.1 (pure-Python FIPS 204, G. Pope)
#           _keygen_internal / sign (external) / _sign_internal / _verify_internal
# Output: internalProjection-shaped JSON (prompt + expected in one document,
# the same merged form the server publishes in gen-val), one file per
# algorithm/mode, twin vsIds 910001-910005, top-level flag "twinFresh": true.
import json, os, secrets, sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".venv-ref", "lib", "python3.12", "site-packages"))
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

H = lambda b: b.hex().upper()
OUT = os.path.join(os.path.dirname(__file__), "fresh-src")
os.makedirs(OUT, exist_ok=True)
MARKER = "LOCAL TWIN — NOT A NIST ISSUANCE. Fresh vectors generated locally by reference implementations (kyber-py / dilithium-py); not drawn from any NIST server."

KEM = {"ML-KEM-512": ML_KEM_512, "ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}
DSA = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
N_KEYGEN, N_DECAPS, N_ENCAP, N_SIG, N_SIGVER = 25, 25, 10, 10, 20

def doc(vsId, algorithm, mode, groups, extra=None):
    d = {"vsId": vsId, "algorithm": algorithm, "mode": mode,
         "revision": "FIPS203" if algorithm == "ML-KEM" else "FIPS204",
         "isSample": False, "twinFresh": True, "_provenance": MARKER, "testGroups": groups}
    if extra: d.update(extra)
    return d

# ---------------- ML-KEM keyGen -------------------------------------------
groups = []
for tg, (name, K) in enumerate(KEM.items(), 1):
    tests = []
    for tc in range(1, N_KEYGEN + 1):
        d, z = secrets.token_bytes(32), secrets.token_bytes(32)
        ek, dk = K._keygen_internal(d, z)
        assert K._decaps_internal(dk, K._encaps_internal(ek, secrets.token_bytes(32))[1])
        tests.append({"tcId": tc, "d": H(d), "z": H(z), "ek": H(ek), "dk": H(dk)})
    groups.append({"tgId": tg, "testType": "AFT", "parameterSet": name, "tests": tests})
json.dump(doc(910001, "ML-KEM", "keyGen", groups), open(f"{OUT}/ML-KEM-keyGen-FIPS203.twin.json", "w"), indent=1)

# ---------------- ML-KEM encapDecap ---------------------------------------
groups, tg = [], 0
for name, K in KEM.items():
    tg += 1
    tests = []
    for tc in range(1, N_ENCAP + 1):
        ek, dk = K.keygen()
        m = secrets.token_bytes(32)
        k, c = K._encaps_internal(ek, m)
        assert K._decaps_internal(dk, c) == k
        tests.append({"tcId": tc, "ek": H(ek), "dk": H(dk), "m": H(m), "c": H(c), "k": H(k), "deferred": False})
    groups.append({"tgId": tg, "testType": "AFT", "parameterSet": name, "function": "encapsulation", "tests": tests})
    tg += 1
    tests = []
    for tc in range(1, N_DECAPS + 1):
        ek, dk = K.keygen()
        k, c = K._encaps_internal(ek, secrets.token_bytes(32))
        if tc > N_DECAPS - 5:  # last 5 per set: corrupted ciphertext -> implicit rejection value
            cb = bytearray(c); cb[len(cb) // 2] ^= 0x01; c = bytes(cb)
            k = K._decaps_internal(dk, c)
            reason = "modified ciphertext (implicit rejection expected)"
        else:
            reason = "valid ciphertext"
        assert K._decaps_internal(dk, c) == k
        tests.append({"tcId": tc, "ek": H(ek), "dk": H(dk), "c": H(c), "k": H(k), "reason": reason, "deferred": False})
    groups.append({"tgId": tg, "testType": "VAL", "parameterSet": name, "function": "decapsulation", "tests": tests})
json.dump(doc(910002, "ML-KEM", "encapDecap", groups), open(f"{OUT}/ML-KEM-encapDecap-FIPS203.twin.json", "w"), indent=1)

# ---------------- ML-DSA keyGen -------------------------------------------
groups = []
for tg, (name, D) in enumerate(DSA.items(), 1):
    tests = []
    for tc in range(1, N_KEYGEN + 1):
        seed = secrets.token_bytes(32)
        pk, sk = D._keygen_internal(seed)
        tests.append({"tcId": tc, "seed": H(seed), "pk": H(pk), "sk": H(sk)})
    groups.append({"tgId": tg, "testType": "AFT", "parameterSet": name, "tests": tests})
json.dump(doc(910003, "ML-DSA", "keyGen", groups), open(f"{OUT}/ML-DSA-keyGen-FIPS204.twin.json", "w"), indent=1)

# ---------------- ML-DSA sigGen -------------------------------------------
# Group A (per set): external interface, pure, empty context -> gradeable
# through Node on produced-signature validity.
# Group B (per set): internal interface, deterministic, fixed rnd -> NOT
# gradeable through Node (byte-exact only); the generator records a
# reference self-check (_verify_internal) per case so the expected values
# are proven internally consistent on the server side.
groups, tg = [], 0
for name, D in DSA.items():
    tg += 1
    tests = []
    for tc in range(1, N_SIG + 1):
        pk, sk = D._keygen_internal(secrets.token_bytes(32))
        msg = secrets.token_bytes(secrets.randbelow(129))
        sig = D.sign(sk, msg, b"")
        assert D.verify(pk, msg, sig, b"")
        tests.append({"tcId": tc, "message": H(msg), "context": "", "sk": H(sk), "pk": H(pk), "signature": H(sig)})
    groups.append({"tgId": tg, "testType": "AFT", "parameterSet": name, "deterministic": False,
                   "signatureInterface": "external", "preHash": "pure", "externalMu": False, "tests": tests})
    tg += 1
    tests = []
    for tc in range(1, N_SIG + 1):
        pk, sk = D._keygen_internal(secrets.token_bytes(32))
        msg = secrets.token_bytes(secrets.randbelow(129))
        mp = b"\x00\x00" + msg  # M' for external-empty-context, signed via the internal interface
        sig = D._sign_internal(sk, mp, b"\x5a" * 32)
        assert D._verify_internal(pk, mp, sig)
        tests.append({"tcId": tc, "message": H(msg), "context": "", "sk": H(sk), "pk": H(pk),
                      "signature": H(sig), "twinRefCheck": True})
    groups.append({"tgId": tg, "testType": "AFT", "parameterSet": name, "deterministic": True,
                   "signatureInterface": "internal", "preHash": "pure", "externalMu": False, "tests": tests})
json.dump(doc(910004, "ML-DSA", "sigGen", groups), open(f"{OUT}/ML-DSA-sigGen-FIPS204.twin.json", "w"), indent=1)

# ---------------- ML-DSA sigVer -------------------------------------------
groups = []
for tg, (name, D) in enumerate(DSA.items(), 1):
    pk, sk = D._keygen_internal(secrets.token_bytes(32))
    tests = []
    for tc in range(1, N_SIGVER + 1):
        msg = secrets.token_bytes(secrets.randbelow(129))
        sig = D.sign(sk, msg, b"")
        if tc <= N_SIGVER // 2:
            tests.append({"tcId": tc, "pk": H(pk), "message": H(msg), "context": "", "signature": H(sig),
                          "testPassed": True, "reason": "valid signature"})
        elif tc <= N_SIGVER // 2 + N_SIGVER // 4:
            sb = bytearray(sig); sb[10] ^= 0x01
            tests.append({"tcId": tc, "pk": H(pk), "message": H(msg), "context": "", "signature": H(bytes(sb)),
                          "testPassed": False, "reason": "corrupted signature"})
        else:
            tests.append({"tcId": tc, "pk": H(pk), "message": H(secrets.token_bytes(16)), "context": "", "signature": H(sig),
                          "testPassed": False, "reason": "signature over a different message"})
    groups.append({"tgId": tg, "testType": "AFT", "parameterSet": name,
                   "signatureInterface": "external", "preHash": "pure", "externalMu": False, "tests": tests})
json.dump(doc(910005, "ML-DSA", "sigVer", groups), open(f"{OUT}/ML-DSA-sigVer-FIPS204.twin.json", "w"), indent=1)

print("fresh vectors written to", OUT)
for f in sorted(os.listdir(OUT)): print(" ", f, os.path.getsize(os.path.join(OUT, f)), "bytes")
