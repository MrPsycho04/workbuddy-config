---
name: bbhunt-cryptanalysis
description: "Cryptanalysis methodology for real targets and CTF-style challenges: attack selection from known parameters, RSA attacks (small exponent, Wiener, Boneh-Durfee, Coppersmith, common modulus, broadcast, padding oracles), hash length extension and collisions, symmetric mode abuse (ECB, CBC bit-flip, padding oracle), nonce/IV reuse, and JWT/KDF weaknesses. Use when a target's crypto is the barrier, not its web layer. For authorized security testing only."
agent_created: true
---

# Cryptanalysis

The failure mode in this class is **choosing the wrong attack**. Base models suggest RSA factorization when the modulus is 2048-bit but `e=3` and the message is tiny — the answer was a cube root, not factoring. Attack selection is driven entirely by *what you are given*.

**Scope note:** crypto findings are legitimate bounty targets (JWT confusion, padding oracles, weak randomness, hardcoded keys). Pure academic cryptanalysis is usually CTF or lab work. Confirm which you are doing.

## 0. Non-negotiable: select the attack from the parameters

Before touching a tool, answer these five questions. The answers determine the attack uniquely.

| Question | Why it decides the attack |
|---|---|
| What is known? (`n, e, c`, multiple samples, a partial factor, an oracle) | Determines the entire strategy |
| How large is `n`? | < 512 bits → factor. 2048 bits → factor is hopeless, look elsewhere |
| How large is `e`? | `e=3` → small-exponent attacks. Huge `e` → small-`d` (Wiener) |
| Is the plaintext small or structured? | Small message + small `e` → direct root |
| Do you have more than one ciphertext/signature? | Enables broadcast, common modulus, related-message |
| Is there a decryption oracle? | Padding oracle beats all math |

**Do not start with a tool.** Start with the table in §2.

## 1. Reconnaissance on the crypto itself

| Question | How to answer |
|---|---|
| Which algorithm and mode? | Read the code, the JWT header, the TLS cipher, the ciphertext length |
| Is the key derived from a password? | Look for PBKDF2/bcrypt/scrypt/Argon2; if absent → offline dictionary |
| Is randomness used? | Check `random` vs `secrets`/`os.urandom`, `Math.random`, timestamps as nonce |
| Is there an HMAC? | If not → length extension or direct tampering |
| Is padding checked? | If errors differ → padding oracle |
| Same nonce/IV twice? | If yes → keystream reuse, catastrophic |

> **The highest-yield real-world crypto bugs are not math.** They are: hardcoded keys, `Math.random` for tokens, nonce reuse, ECB mode, missing HMAC, and `alg: none`. Check those before any cryptanalysis.

## 2. Attack selection table — start here

| Given / observable | Attack | Tool |
|---|---|---|
| `n` < 512 bits, or in FactorDB | Direct factorization | `factordb`, `yafu`, `msieve`, sympy |
| `e=3`, message shorter than `n^(1/3)` | Cube root, no padding | `gmpy2.iroot` |
| Same small `e`, multiple recipients | Håstad broadcast | CRT + `iroot` |
| Very large `e`, small `d` | Wiener's attack | continued fractions, `RsaCtfTool` |
| `d` slightly small, large `e` | Boneh-Durfee | SageMath (lattice) |
| Partial knowledge of `p` or high bits of `p` | Coppersmith small roots | SageMath |
| Same `n`, two different `e` | Common modulus | extended GCD |
| Many `n` values | Batch GCD (shared prime) | `batch_gcd` |
| Known plaintext + same `n` | Related-message / Franklin-Reiter | SageMath |
| Padding error oracle | Bleichenbacher / Manger | custom script |
| LSB parity oracle | LSB oracle | custom script |
| Faulty CRT signature | RSA-CRT fault attack | single faulty sig |
| Known prefix of plaintext | Coppersmith short-pad | SageMath |
| Small root of a polynomial mod `n` | Coppersmith | SageMath |

## 3. RSA attacks in detail

### 3.1 Direct factorization (small or weak `n`)

```python
from sympy import factorint
factors = factorint(n)          # only sane for n < ~512 bits
p, q = list(factors.keys())[:2]
```

**Fermat** — when `p` and `q` are close:

```python
from gmpy2 import isqrt, is_square
def fermat(n):
    a = isqrt(n) + 1
    while True:
        b2 = a*a - n
        if is_square(b2):
            b = isqrt(b2); return int(a+b), int(a-b)
        a += 1
```

**Pollard p−1** — when `p−1` is B-smooth. **Pollard rho** — general, good for factors up to ~2^60. **ECM** — good for medium factors. **Batch GCD** — when you have many moduli and two share a prime (the classic "two devices generated keys from the same weak RNG" bug).

```python
from math import gcd
from functools import reduce
def batch_gcd(ns):
    P = reduce(lambda a,b: a*b, ns)
    return [gcd(n, P//n) for n in ns]   # any non-1 result is a shared prime
```

### 3.2 Small exponent, no padding

If `m^e < n`, the ciphertext is just an integer `e`-th power — take the root.

```python
from gmpy2 import iroot
m, exact = iroot(c, 3)
if exact: print(m.to_bytes((m.bit_length()+7)//8, 'big'))
```

**Håstad broadcast:** same message, `e=3`, three different moduli. CRT combines them, then cube-root.

```python
# combine with CRT, then iroot(x, 3)
```

**Coppersmith short-pad:** if the message has a known prefix (e.g. a fixed header) and `e=3`, the unknown part is a small root — solve with SageMath `small_roots`.

### 3.3 Small private exponent — Wiener and Boneh-Durfee

**Wiener** applies when `d < n^0.25`. Recover `d` from the continued-fraction expansion of `e/n`.

```python
def wiener(e, n):
    # convergents k/d of e/n; for each, test if (e*d - 1) % k == 0
    from fractions import Fraction
    ...
```

**Boneh-Durfee** extends to `d < n^0.292` using a lattice (LLL). Needs SageMath and is slower, but covers the gap Wiener misses.

**Signal:** `e` is enormous (close to `n`). A 2048-bit `e` is a red flag for a small `d`.

### 3.4 Common modulus

Same `n`, two public exponents `e1`, `e2`, same message. Recover via extended GCD of the exponents.

```python
from math import gcd
g, a, b = egcd(e1, e2)
if g == 1:
    m = pow(c1, a, n) * pow(c2, b, n) % n
```

**If `gcd(e1,e2) != 1`:** you get `m^g`, then take the `g`-th root.

### 3.5 Padding oracles (the real-world one)

Bleichenbacher (PKCS#1 v1.5) and Manger (OAEP) turn a *padding validity signal* into full decryption. This is the classic "TLS RSA" bug class and still appears in custom protocols.

**Requirements:** a decryption oracle that distinguishes "valid padding" from "invalid padding", and the ability to send many chosen ciphertexts.

**Signal:** error messages differ, response times differ, or status codes differ for malformed ciphertext. That differential *is* the vulnerability.

> **Report the oracle, not a full Bleichenbacher run.** Proving the oracle exists (two distinguishable responses) is usually sufficient and far less disruptive than thousands of decryption queries.

### 3.6 Fault attacks

A faulty CRT signature (single bit error in `s`) lets you recover `n`'s factorization: `gcd(s^e - m, n)`.

## 4. Hash attacks

| Attack | Precondition | Impact |
|---|---|---|
| **Length extension** | `H(secret \|\| msg)` used as a MAC, MD5/SHA-1/SHA-256 | Forge a valid MAC without the secret |
| **Collision** | MD5 (trivial), SHA-1 (SHAttered) | Two different files, same hash — breaks signature and integrity checks |
| **Chosen-prefix collision** | MD5 | Two *meaningful* different documents with the same hash |
| **Rainbow / offline crack** | Unsalted fast hash | Password recovery |
| **HMAC timing** | Non-constant-time comparison | Byte-by-byte MAC forgery |
| **Truncated hash** | Short output | Birthday attack at `2^(n/2)` |

**Length extension** is the classic real-world bug — any `hash(secret + message)` scheme is broken.

```python
# hashpumpy: extend the message and recompute a valid hash without the key
import hashpumpy
new_hash, new_msg = hashpumpy.hashpump(known_hash, known_msg, b'&admin=1', len(secret))
```

**HMAC timing** — if comparison is `==` on strings in a non-constant-time language, measure per-byte response time. This is genuinely exploitable over a network with enough samples, but noisy; state the sample count.

## 5. Symmetric cipher abuse

| Mode | Weakness | Attack |
|---|---|---|
| **ECB** | Identical plaintext blocks → identical ciphertext blocks | Block reordering, cut-and-paste, byte-at-a-time decryption |
| **CBC** | Bit-flipping in the previous block | Flip plaintext bytes; IV is attacker-controlled if not authenticated |
| **CBC + padding oracle** | Padding validity leaks | Full decryption via PadBuster-style oracle |
| **CTR / stream** | Nonce reuse → keystream reuse | `C1 XOR C2 = P1 XOR P2` |
| **GCM** | Nonce reuse | **Catastrophic** — recovers the auth key, allows forgery |
| **CFB/OFB** | Similar to stream | Keystream reuse |

**ECB byte-at-a-time decryption** — the canonical exercise, and it appears in real code:

```python
# attacker controls prefix, secret is appended, ECB used
# 1. find block size by growing input until ciphertext length jumps
# 2. align the secret byte at the end of a block
# 3. brute-force one byte at a time by comparing blocks
```

**CBC bit-flip** — to change plaintext byte `i`, XOR the previous ciphertext block at `i` with `P_old XOR P_new`. Works only if there is no MAC (or the MAC covers plaintext, not ciphertext — the "MAC-then-encrypt" trap).

**CBC padding oracle** — 128 or 256 queries per block recovers plaintext. **Signals:** distinct error messages, distinct HTTP status, or measurable timing difference on malformed padding.

**Nonce reuse (GCM/CTR)** — if the same nonce encrypts two messages, `P1 XOR P2 = C1 XOR C2`. With known plaintext on one, you recover the other. For GCM, nonce reuse additionally leaks the authentication subkey, enabling forgery of *any* message.

## 6. Token and KDF weaknesses

| Weakness | Test |
|---|---|
| `alg: none` | Set header `alg` to `none`, strip signature |
| HS256 with the RSA public key as secret | Sign with the public key bytes as HMAC key |
| Weak HMAC secret | `jwt_tool -C -d wordlist.txt`, hashcat `-m 16500` |
| `kid` path traversal / SQLi | `kid: ../../dev/null`, `kid: ' UNION SELECT ...` |
| Missing `exp` validation | Replay an expired token |
| No signature verification at all | Flip a byte, observe acceptance |
| Weak KDF | If PBKDF2 with low iterations or plain SHA-256 → offline crack |
| Predictable token | Timestamp-seeded, `Math.random`, sequential |

> JWT is covered in depth in `bbhunt-jwt-crypto`. Use that skill for the full attack matrix; this section is the cryptanalytic view.

## 7. Lattice basics (when you need them)

LLL/BKZ reduce a lattice basis to find short vectors. That solves: small-root problems (Coppersmith), hidden number problems (ECDSA nonce bias), and approximate-GCD (noisy shared factors).

**Do not implement LLL by hand.** Use SageMath or fpylll.

```python
# SageMath: ECDSA partial nonce leak (HNP)
# given signatures with small nonce bias, build the lattice and call LLL
```

**Signal you need a lattice:** "small unknown" + "modular equation". If the unknown is not small relative to the modulus, lattices will not help.

## 8. Validation bar

| Observation | Verdict |
|---|---|
| Recovered plaintext from RSA without a private key | **Finding** — show the parameters and the recovered message |
| Padding oracle with two distinguishable responses | **Finding** — prove the oracle; a full run is optional |
| `alg: none` accepted | **Finding** — high severity |
| Nonce reuse in GCM/CTR | **Finding** — demonstrate recovery or forgery |
| MD5/SHA-1 used for integrity in a security decision | **Finding** if you can show a collision matters |
| Weak hash (unsalted, fast) for passwords | **Finding** if you crack one and show the impact |
| Hardcoded key in a client bundle | **Finding** — but verify it actually decrypts/signs something |
| Kernel/library CVE version match | **Lead** — not a finding without execution |
| "The crypto looks custom" | **Hardening note**, unless you break it |

**Never** report "weak cryptography" generically. Either you recovered something you should not have, or it is a hardening note.

## 9. Tooling reference

| Tool | Purpose | Notes |
|---|---|---|
| `RsaCtfTool` | Automated RSA attack selection | Good first pass; verify its output manually |
| SageMath | Lattices, Coppersmith, Boneh-Durfee | Essential for anything beyond basic RSA |
| `gmpy2` | Fast integer roots and arithmetic | `iroot` is the workhorse |
| `factordb` | Known factorizations | Check before any factoring attempt |
| `hashpumpy` | Length extension | MD5/SHA-1/SHA-256 |
| `hashcat` / `john` | Offline cracking | Mode matters: `-m 16500` JWT, `-m 13100` Kerberoast, `-m 18200` AS-REP |
| `padbuster` / custom | Padding oracles | Custom is often faster to write |
| `CyberChef` | Quick transforms | Not for anything at scale |
| `z3` | Constraint solving | When the check is expressible as constraints |

## 10. Worked reasoning example

**Given:** `n` (2048-bit), `e=3`, `c` (256 bytes), no other information.

Wrong answer: factor `n`. It is 2048-bit; that is not happening.

Right reasoning: `e=3` and `c` is a full 256 bytes, so `m^3 > n` — a direct cube root will not work. Either the message is padded (then look for a padding oracle or a known-prefix Coppersmith), or the implementation is broken in a way that leaks. Check: is there a decryption oracle? A known plaintext? A second ciphertext with the same `n`?

**The parameters eliminated most of the table in two steps.** That is the skill.

## Related skills

- `bbhunt-jwt-crypto` — full JWT and token attack matrix
- `bbhunt-crypto-and-secrets` — secret discovery and validation
- `bbhunt-memory-corruption` — when crypto bugs are memory bugs
- `bbhunt-methodology` — orchestrator and ledger
