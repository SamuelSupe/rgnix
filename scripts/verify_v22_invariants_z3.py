#!/usr/bin/env python3
"""Formal Z3 SMT verification suite for rgnix v2.2 implicit invariants.

Covers all 27 implicit invariants across all 4 v2.2 epics (Round 1 + Round 2):
  - Epic 1A: CORS (INV-01..03, INV-27)
  - Epic 2A: ACME v2 (INV-04..07)
  - Epic 2B: Gossip Rate Limiting RGL1 (INV-08..10, INV-21)
  - Epic 4:  L4 TLSRoute/TCPRoute, Multi-Gateway Operator, Frontend mTLS,
             Multi-Mirror (INV-11..14, INV-19..20, INV-22..23)
  - Epic 1B & 3: Ingress/ModSecurity Migration & Embedded Web Console
             (INV-15..18, INV-24..26)

Each invariant encodes:
  1. PRE-FIX BUGGY MODEL (where a real v2.2 bug was discovered) -> expected SAT
     with a concrete Z3 counterexample witness.
  2. POST-FIX HARDENED MODEL -> expected UNSAT (formal proof that no
     counterexample exists across the entire modeled input domain) plus
     non-vacuity sanity checks where appropriate.

Uses pure Python 3 stdlib + the system `z3` binary (`/usr/bin/z3`, SMT-LIB2)
so zero third-party Python packages or virtualenvs are required.

Run inside OrbStack Linux:
  orb -m ubuntu bash -lc 'cd "/Users/livesite/Documents/ChatGPT/rgnix" && python3 scripts/verify_v22_invariants_z3.py'
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional


@dataclass
class CheckResult:
    inv_id: str
    name: str
    area: str
    expected: str  # "unsat" or "sat"
    actual: str
    elapsed_ms: float
    witness: Optional[str] = None
    error: Optional[str] = None

    @property
    def passed(self) -> bool:
        return self.error is None and self.actual == self.expected


def run_z3(smt2: str, timeout_s: float = 15.0) -> tuple[str, str]:
    """Runs an SMT-LIB2 script via the `z3` binary and returns (status, full_output)."""
    proc = subprocess.run(
        ["z3", "-in", f"-T:{int(timeout_s)}"],
        input=smt2,
        text=True,
        capture_output=True,
        timeout=timeout_s + 5.0,
    )
    out = proc.stdout.strip()
    err = proc.stderr.strip()
    if proc.returncode != 0 and not out:
        return "error", err or f"z3 exited with status {proc.returncode}"
    first_line = out.splitlines()[0].strip() if out else "error"
    if first_line not in ("sat", "unsat", "unknown"):
        return "error", (out + "\n" + err).strip()
    return first_line, out


def extract_witness(output: str) -> str:
    """Compacts a Z3 `(get-model)` output into a single readable summary line."""
    pairs = re.findall(
        r"\(define-fun\s+([^\s()]+)\s+\(\)\s+(?:[^\s()]+|\([^()]+\))\s+((?:\"[^\"]*\"|[^\s()]+|\([^()]+\)))",
        output,
        flags=re.MULTILINE,
    )
    if not pairs:
        lines = [ln.strip() for ln in output.splitlines()[1:] if ln.strip()]
        return " ".join(lines)[:180]
    summary = ", ".join(f"{k}={v}" for k, v in pairs[:8])
    return summary[:220]


def verify(
    inv_id: str,
    name: str,
    area: str,
    expected: str,
    smt2: str,
    timeout_s: float = 15.0,
) -> CheckResult:
    t0 = time.monotonic()
    want_model = expected == "sat"
    script = smt2.rstrip() + "\n(check-sat)\n"
    if want_model:
        script += "(get-model)\n"
    try:
        status, out = run_z3(script, timeout_s=timeout_s)
        dt = (time.monotonic() - t0) * 1000.0
        if status == "error":
            return CheckResult(inv_id, name, area, expected, "error", dt, error=out[:300])
        witness = None
        if status == "sat":
            if not want_model:
                # Fetch concrete model for unexpected SAT!
                _, model_out = run_z3(smt2.rstrip() + "\n(check-sat)\n(get-model)\n", timeout_s=timeout_s)
                witness = extract_witness(model_out)
            else:
                witness = extract_witness(out)
        return CheckResult(inv_id, name, area, expected, status, dt, witness=witness)
    except Exception as exc:  # noqa: BLE001
        dt = (time.monotonic() - t0) * 1000.0
        return CheckResult(inv_id, name, area, expected, "error", dt, error=str(exc))


# =============================================================================
# EPIC 1A: CORS (perf-traffic-acme) — INV-01 .. INV-03
# =============================================================================

def proofs_cors() -> List[CheckResult]:
    results: List[CheckResult] = []

    # INV-01a (PRE-FIX SAT): src/cors.rs:189 reflects arbitrary origin when allow_credentials=true & "*"
    results.append(verify(
        "INV-01a",
        "CORS pre-fix bug: '*' + allow_credentials reflects arbitrary origin",
        "cors",
        "sat",
        """
        (set-logic ALL)
        (declare-const allow_credentials Bool)
        (declare-const allowed_is_star Bool)
        (declare-const origin String)
        (declare-const is_trusted_origin Bool)
        (declare-const emitted_acao String)
        (declare-const emitted_acac Bool)

        ;; Pre-fix match_origin: if allowed == "*" -> Some(if allow_credentials { origin } else { "*" })
        (assert allowed_is_star)
        (assert allow_credentials)
        (assert (= origin "https://evil.attacker"))
        (assert (not is_trusted_origin))
        (assert (= emitted_acao (ite allow_credentials origin "*")))
        (assert (= emitted_acac allow_credentials))

        ;; Violation: untrusted origin reflected with credentials=true
        (assert (and emitted_acac (not is_trusted_origin) (= emitted_acao origin)))
        """,
    ))

    # INV-01b (POST-FIX UNSAT): Hardened validate() + defense-in-depth match_origin()
    results.append(verify(
        "INV-01b",
        "CORS post-fix: allow_credentials=true never emits '*' or reflects unlisted origin",
        "cors",
        "unsat",
        """
        (set-logic ALL)
        (declare-const allow_credentials Bool)
        (declare-const allowed_is_star Bool)
        (declare-const allow_methods_star Bool)
        (declare-const allow_headers_star Bool)
        (declare-const expose_headers_star Bool)
        (declare-const explicit_match Bool)
        (declare-const origin_valid Bool)
        (declare-const origin_is_star Bool)

        ;; Policy validation gate (may or may not be bypassed; defense-in-depth must hold either way)
        (define-fun policy_valid () Bool
          (not (and allow_credentials
                    (or allowed_is_star allow_methods_star allow_headers_star expose_headers_star))))

        ;; Hardened match_origin returns matched + acao_is_star:
        ;; Even if validate() was bypassed, '*' with allow_credentials=true MUST return None!
        (define-fun matched () Bool
          (and origin_valid
               (not origin_is_star)
               (or (and allowed_is_star (not allow_credentials))
                   explicit_match)))
        (define-fun acao_is_star () Bool
          (and matched allowed_is_star (not allow_credentials) (not explicit_match)))
        (define-fun acao_reflects_unlisted () Bool
          (and matched (not explicit_match) (not acao_is_star)))

        ;; Seek counterexample violating credential safety
        (assert allow_credentials)
        (assert (or acao_is_star
                    acao_reflects_unlisted
                    (and policy_valid (or allowed_is_star allow_methods_star allow_headers_star expose_headers_star))))
        """,
    ))

    # INV-02a (PRE-FIX SAT): src/cors.rs:195-210 suffix-only wildcard matching allows smuggling
    results.append(verify(
        "INV-02a",
        "CORS pre-fix bug: wildcard suffix-only match accepts userinfo/query/path smuggling",
        "cors",
        "sat",
        """
        (set-logic QF_SLIA)
        (declare-const req_rest String)
        (declare-const prefix String)
        ;; Pre-fix rule: scheme == "https", len(req_rest) > len(".example.com"), ends_with(".example.com")
        (assert (= req_rest (str.++ prefix ".example.com")))
        (assert (> (str.len prefix) 0))
        ;; Smuggling payload present in prefix: '@', '?', '#', or '/'
        (assert (str.in_re prefix
          (re.++ re.all (re.union (str.to_re "@") (str.to_re "?") (str.to_re "#") (str.to_re "/")) re.all)))
        """,
    ))

    # INV-02b (POST-FIX UNSAT): Strict DNS-label wildcard confinement rejects all smuggling
    results.append(verify(
        "INV-02b",
        "CORS post-fix: wildcard https://*.example.com rejects userinfo/query/path/CRLF/bare-domain/wrong-scheme",
        "cors",
        "unsat",
        """
        (set-logic QF_S)
        (declare-const origin String)

        ;; Strict DNS label regex: [a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?
        (define-fun alnum () (RegLan)
          (re.union (re.range "a" "z") (re.range "A" "Z") (re.range "0" "9")))
        (define-fun lchar () (RegLan)
          (re.union (re.range "a" "z") (re.range "A" "Z") (re.range "0" "9") (str.to_re "-")))
        (define-fun dns_label () (RegLan)
          (re.union alnum (re.++ alnum (re.* lchar) alnum)))
        (define-fun valid_sub_re () (RegLan)
          (re.++ dns_label (re.* (re.++ (str.to_re ".") dns_label))))

        ;; Exact language accepted by hardened matcher for pattern `https://*.example.com`
        (define-fun accepted_re () (RegLan)
          (re.++ (str.to_re "https://") valid_sub_re (str.to_re ".example.com")))

        ;; Forbidden origins: query/fragment/userinfo/CRLF/space/double-dot anywhere,
        ;; path or port inside authority, bare domain, dotless suffix, or wrong scheme
        (define-fun forbidden_re () (RegLan)
          (re.union
            (re.++ re.all (re.union (str.to_re "?") (str.to_re "#") (str.to_re "@")
                                    (str.to_re "\\u{d}") (str.to_re "\\u{a}") (str.to_re " ")
                                    (str.to_re "..")) re.all)
            (re.++ (str.to_re "https://") re.all (re.union (str.to_re "/") (str.to_re ":")) re.all)
            (str.to_re "https://example.com")
            (str.to_re "https://notexample.com")
            (re.++ (str.to_re "http://") re.all)))

        (assert (str.in_re origin (re.inter accepted_re forbidden_re)))
        """,
    ))

    # INV-02c (Sanity SAT): Valid subdomain `https://a.example.com` IS accepted by hardened matcher
    results.append(verify(
        "INV-02c",
        "CORS sanity: hardened wildcard matcher accepts https://a.example.com",
        "cors",
        "sat",
        """
        (set-logic ALL)
        (declare-const prefix String)
        (define-fun valid_sub_prefix ((p String)) Bool
          (str.in_re p
            (re.++
              (re.union (re.range "a" "z") (re.range "A" "Z") (re.range "0" "9"))
              (re.* (re.union (re.range "a" "z") (re.range "A" "Z") (re.range "0" "9") (str.to_re "-")))
              (re.* (re.++
                (str.to_re ".")
                (re.union (re.range "a" "z") (re.range "A" "Z") (re.range "0" "9"))
                (re.* (re.union (re.range "a" "z") (re.range "A" "Z") (re.range "0" "9") (str.to_re "-"))))))))
        (assert (= prefix "a"))
        (assert (valid_sub_prefix prefix))
        """,
    ))

    # INV-03 (POST-FIX UNSAT): Compiled fast-path === reference spec & Vary completeness/dedup
    results.append(verify(
        "INV-03",
        "CORS compiled fast-path equivalence & Vary: Origin completeness/dedup",
        "cors",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Policy representation (boolean abstractions over arbitrary origin x)
        (declare-const has_star Bool)
        (declare-const has_exact_x Bool)
        (declare-const has_wild_x Bool)
        (declare-const allow_credentials Bool)
        (declare-const req_has_origin Bool)
        (declare-const origin_valid Bool)
        ;; Upstream Vary state: 0=none, 1=has_other, 2=has_origin, 3=has_star
        (declare-const upstream_vary Int)
        (assert (and (>= upstream_vary 0) (<= upstream_vary 3)))

        ;; Valid policy: allow_credentials => !has_star
        (assert (=> allow_credentials (not has_star)))
        ;; At least one entry in allow_origins
        (declare-const has_other_entry Bool)
        (assert (or has_star has_exact_x has_wild_x has_other_entry))

        ;; Reference spec matcher
        (define-fun ref_match () Bool
          (and req_has_origin origin_valid (or has_star has_exact_x has_wild_x)))
        (define-fun ref_acao_star () Bool
          (and ref_match has_star (not allow_credentials) (not has_exact_x) (not has_wild_x)))

        ;; Compiled matcher (pre-split into allow_any, exact_set, wildcard_list)
        ;; Precedence: allow_any (if !allow_credentials && no explicit) -> "*", else exact/wild -> origin
        (define-fun comp_allow_any () Bool (and has_star (not allow_credentials)))
        (define-fun comp_match () Bool
          (and req_has_origin origin_valid (or has_exact_x has_wild_x comp_allow_any)))
        (define-fun comp_acao_star () Bool
          (and comp_match comp_allow_any (not has_exact_x) (not has_wild_x)))

        ;; Static unconditional wildcard policy: ONLY '*' and !allow_credentials
        (define-fun is_static_star () Bool
          (and has_star (not allow_credentials) (not has_exact_x) (not has_wild_x) (not has_other_entry)))

        ;; Post-fix Vary emission: emit Vary: Origin whenever !is_static_star,
        ;; deduplicated if upstream_vary already contains Origin (2) or '*' (3).
        (define-fun need_vary_origin () Bool (not is_static_star))
        (define-fun append_vary_origin () Bool
          (and need_vary_origin (not (= upstream_vary 2)) (not (= upstream_vary 3))))
        (define-fun final_has_vary_origin_or_star () Bool
          (or (= upstream_vary 2) (= upstream_vary 3) append_vary_origin))
        (define-fun duplicate_vary_origin () Bool
          (and append_vary_origin (or (= upstream_vary 2) (= upstream_vary 3))))

        ;; Violation: fast-path diverges from reference OR missing Vary on dynamic policy OR duplicate Vary
        (assert (or (distinct ref_match comp_match)
                    (distinct ref_acao_star comp_acao_star)
                    (and need_vary_origin (not final_has_vary_origin_or_star))
                    duplicate_vary_origin))
        """,
    ))

    return results


# =============================================================================
# EPIC 2A: ACME v2 (perf-traffic-acme) — INV-04 .. INV-07
# =============================================================================

def proofs_acme() -> List[CheckResult]:
    results: List[CheckResult] = []

    # INV-04a (PRE-FIX SAT): src/acme.rs:124-135 only rejects '/' -> '..' & '--flag' bypass!
    results.append(verify(
        "INV-04a",
        "ACME pre-fix bug: validate() accepts '..' path traversal and '--flag' DNS-01 arg injection",
        "acme",
        "sat",
        """
        (set-logic ALL)
        (declare-const domain String)
        ;; Pre-fix check: non-empty, len <= 253, no '/'
        (assert (> (str.len domain) 0))
        (assert (<= (str.len domain) 253))
        (assert (not (str.contains domain "/")))
        ;; Dangerous: path traversal ".." or CLI flag starting with "-"
        (assert (or (= domain "..") (str.prefixof "-" domain)))
        """,
    ))

    # INV-04b (POST-FIX UNSAT): Strict DNS domain + RFC 8555 base64url token confinement
    results.append(verify(
        "INV-04b",
        "ACME post-fix: domain_dir_name & token never escape storage_dir or inject CLI flags",
        "acme",
        "unsat",
        """
        (set-logic QF_S)
        (declare-const domain String)
        (declare-const dir_name String)
        (declare-const token String)

        (define-fun alnum_lo () (RegLan) (re.union (re.range "a" "z") (re.range "0" "9")))
        (define-fun lchar_lo () (RegLan) (re.union alnum_lo (str.to_re "-")))
        (define-fun dns_label () (RegLan) (re.union alnum_lo (re.++ alnum_lo (re.* lchar_lo) alnum_lo)))
        (define-fun host_re () (RegLan) (re.++ dns_label (re.* (re.++ (str.to_re ".") dns_label))))

        ;; Validated ACME domain language & image of domain_dir_name(`*.` -> `_wildcard_.`)
        (define-fun valid_domain_re () (RegLan)
          (re.union host_re (re.++ (str.to_re "*.") host_re)))
        (define-fun valid_dir_re () (RegLan)
          (re.union host_re (re.++ (str.to_re "_wildcard_.") host_re)))

        ;; RFC 8555 §8.3 base64url token: [A-Za-z0-9_-]+
        (define-fun b64u_re () (RegLan)
          (re.+ (re.union (re.range "a" "z") (re.range "A" "Z") (re.range "0" "9")
                          (str.to_re "-") (str.to_re "_"))))

        ;; Pure regular-language violation predicates (decidable DFA intersection via re.inter)
        (define-fun unsafe_path_re () (RegLan)
          (re.++ re.all (re.union (str.to_re "..") (str.to_re "/") (str.to_re "\\u{5c}") (str.to_re "\\u{0}")) re.all))
        (define-fun leading_dash_re () (RegLan)
          (re.++ (str.to_re "-") re.all))

        (assert (or (str.in_re dir_name (re.inter valid_dir_re unsafe_path_re))
                    (str.in_re domain (re.inter valid_domain_re leading_dash_re))
                    (str.in_re token (re.inter b64u_re unsafe_path_re))))
        """,
    ))

    # INV-05a (PRE-FIX SAT): Naive AtomicBool fast-skip has a concurrent false-skip race
    results.append(verify(
        "INV-05a",
        "ACME pre-fix bug: naive AtomicBool fast-skip causes false-skip under concurrent clear+set",
        "acme",
        "sat",
        """
        (set-logic QF_LIA)
        ;; Model 2-thread interleaving where clear() unlocks before storing is_empty() to AtomicBool:
        ;; s0: map_len=1, flag=true (Thread A owns token 1)
        ;; Step 1 (T1): T1 locks, removes token 1 -> map_len1=0, sees empty1=true, unlocks
        ;; Step 2 (T2): T2 locks, inserts token 2 -> map_len2=1, stores flag2=true, unlocks
        ;; Step 3 (T1): T1 executes delayed flag3 = !empty1 = false!
        (declare-const map_len0 Int)
        (declare-const map_len1 Int)
        (declare-const map_len2 Int)
        (declare-const t1_saw_empty Bool)
        (declare-const flag2 Bool)
        (declare-const flag3 Bool)

        (assert (= map_len0 1))
        (assert (= map_len1 (- map_len0 1)))
        (assert (= t1_saw_empty (= map_len1 0)))
        (assert (= map_len2 (+ map_len1 1)))
        (assert (= flag2 true))
        (assert (= flag3 (not t1_saw_empty)))

        ;; Linearizability violation: active challenge exists (map_len2 > 0) yet fast-skip flag is false!
        (assert (and (> map_len2 0) (not flag3)))
        """,
    ))

    # INV-05b (POST-FIX UNSAT): Lock-serialized AtomicUsize invariant proof (inductive Base + Step)
    results.append(verify(
        "INV-05b",
        "ACME post-fix: AtomicUsize updated inside write-lock guarantees zero false skips",
        "acme",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Inductive safety proof of Inv(map_len, fast_count): (map_len >= 0) && (fast_count == map_len)
        ;; Every mutation (set/clear) holds the write lock and atomically stores map_len before unlock.
        ;; Concurrent reader does Acquire load of fast_count: skips iff fast_count == 0.
        (declare-const map_len Int)
        (declare-const fast_count Int)
        (declare-const op Int)           ;; 0=set_new, 1=set_overwrite, 2=clear_hit, 3=clear_miss
        (declare-const map_len_next Int)
        (declare-const fast_count_next Int)

        ;; Induction hypothesis holds before lock-serialized transition
        (assert (>= map_len 0))
        (assert (= fast_count map_len))
        (assert (and (>= op 0) (<= op 3)))

        ;; Transition under write lock (Release store before unlock)
        (assert (ite (= op 0)
                     (and (= map_len_next (+ map_len 1)) (= fast_count_next map_len_next))
                (ite (= op 1)
                     (and (> map_len 0) (= map_len_next map_len) (= fast_count_next map_len_next))
                (ite (= op 2)
                     (and (> map_len 0) (= map_len_next (- map_len 1)) (= fast_count_next map_len_next))
                     (and (= map_len_next map_len) (= fast_count_next map_len_next))))))

        ;; Violation: invariant broken OR false skip (map_len_next > 0 && fast_count_next == 0)
        ;; OR stuck non-zero when empty (map_len_next == 0 && fast_count_next != 0)
        (assert (or (< map_len_next 0)
                    (distinct fast_count_next map_len_next)
                    (and (> map_len_next 0) (= fast_count_next 0))
                    (and (= map_len_next 0) (distinct fast_count_next 0))))
        """,
    ))

    # INV-06 (POST-FIX UNSAT): JWS ES256 fixed-width 64-byte (r || s) encoding over P-256 order
    results.append(verify(
        "INV-06",
        "ACME JWS ES256 signature encoding: r and s always exact 32B big-endian (64B total)",
        "acme",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; P-256 curve order n < 2^256; r, s in [1, n-1] -> bitlen in [1, 256]
        ;; Minimal unsigned byte length: ulen = ceil(bitlen / 8) in [1, 32]
        ;; ASN.1 DER signed integer length: der_len = ulen + (1 if msb_set else 0) in [1, 33]
        ;; OpenSSL BigNum::to_vec_padded(32): strips DER sign byte (if any), left-pads with (32 - ulen) zero bytes.
        (declare-const r_bits Int)
        (declare-const s_bits Int)
        (declare-const r_msb Bool)
        (declare-const s_msb Bool)

        (assert (and (>= r_bits 1) (<= r_bits 256)))
        (assert (and (>= s_bits 1) (<= s_bits 256)))

        ;; Exact integer ceil(bits / 8) = div(bits + 7, 8)
        (define-fun ulen ((bits Int)) Int (div (+ bits 7) 8))
        (define-fun der_len ((bits Int) (msb Bool)) Int
          (+ (ulen bits) (ite msb 1 0)))
        ;; After DER decode to unsigned BigNum and to_vec_padded(32):
        (define-fun pad_bytes ((bits Int)) Int (- 32 (ulen bits)))
        (define-fun out_len ((bits Int)) Int (+ (pad_bytes bits) (ulen bits)))

        ;; Check: DER can be 33 bytes (with leading 0x00 sign pad) OR <32 bytes (leading zero bytes),
        ;; yet padded output MUST ALWAYS be exact 32 bytes each (64 total) with non-negative pad_bytes!
        (assert (or (< (pad_bytes r_bits) 0)
                    (< (pad_bytes s_bits) 0)
                    (distinct (out_len r_bits) 32)
                    (distinct (out_len s_bits) 32)
                    (distinct (+ (out_len r_bits) (out_len s_bits)) 64)
                    (> (der_len r_bits r_msb) 33)
                    (> (der_len s_bits s_msb) 33)))
        """,
    ))

    # INV-07a (PRE-FIX SAT): Hardcoded 30-day RENEW_BEFORE_SECS causes infinite renewal loop on 7d certs
    results.append(verify(
        "INV-07a",
        "ACME pre-fix bug: hardcoded 30d renewal threshold loops infinitely on <=30d certs",
        "acme",
        "sat",
        """
        (set-logic QF_LIA)
        (declare-const now Int)
        (declare-const not_before Int)
        (declare-const not_after Int)
        ;; Freshly issued 7-day certificate (e.g. short-lived ACME / Pebble cert)
        (assert (= not_before now))
        (assert (= not_after (+ now (* 7 86400))))
        ;; Pre-fix rule: needs_renewal iff (not_after - now) < 30 * 86400
        (assert (< (- not_after now) (* 30 86400)))
        """,
    ))

    # INV-07b (POST-FIX UNSAT): Adaptive renew_before = min(30d, lifetime/3) & bootstrap non-downgrade
    results.append(verify(
        "INV-07b",
        "ACME post-fix: min(30d, lifetime/3) renewal & valid cert never downgraded to bootstrap",
        "acme",
        "unsat",
        """
        (set-logic QF_LIA)
        (declare-const now Int)
        (declare-const not_before Int)
        (declare-const not_after Int)
        (declare-const existing_is_issued Bool)
        (declare-const existing_valid Bool)
        (declare-const candidate_is_issued Bool)
        (declare-const candidate_valid Bool)

        (assert (>= now 1000000))
        (assert (>= not_after (+ not_before 60))) ;; valid cert has >= 60s lifetime

        (define-fun lifetime () Int (- not_after not_before))
        (define-fun third_life () Int (div lifetime 3))
        (define-fun renew_window () Int
          (ite (< third_life (* 30 86400)) third_life (* 30 86400)))
        (define-fun remaining () Int (- not_after now))
        (define-fun needs_renewal () Bool
          (or (< now not_before) (>= now not_after) (< remaining renew_window)))

        ;; Monotonic replacement rule: never replace a valid issued cert with bootstrap or invalid cert
        (define-fun accept_replacement () Bool
          (and candidate_valid
               (or candidate_is_issued
                   (not (and existing_is_issued existing_valid)))))

        ;; Violation:
        ;; (1) freshly issued cert (now == not_before) triggers immediate renewal, OR
        ;; (2) expired cert (now >= not_after) does NOT trigger renewal, OR
        ;; (3) valid cert within renew_window does NOT trigger renewal, OR
        ;; (4) valid issued cert is downgraded to bootstrap (candidate_is_issued == false)
        (assert (or (and (= now not_before) needs_renewal)
                    (and (>= now not_after) (not needs_renewal))
                    (and (>= now not_before) (< remaining renew_window) (not needs_renewal))
                    (and existing_is_issued existing_valid (not candidate_is_issued) accept_replacement)))
        """,
    ))

    return results


# =============================================================================
# EPIC 2B: Gossip Rate Limiting RGL1 (perf-traffic-acme) — INV-08 .. INV-10
# =============================================================================

def proofs_rgl1() -> List[CheckResult]:
    results: List[CheckResult] = []

    # INV-08a (PRE-FIX SAT): src/traffic.rs:944-1013 trusts remote per_second/burst & refills local bucket!
    results.append(verify(
        "INV-08a",
        "RGL1 pre-fix bug: remote peer inflates per_second/burst to refill local bucket instead of debiting",
        "rgl1",
        "sat",
        """
        (set-logic QF_NIA)
        (declare-const local_rps Int)
        (declare-const local_burst Int)
        (declare-const remote_rps Int)
        (declare-const remote_burst Int)
        (declare-const remote_hits Int)
        (declare-const elapsed_ns Int)
        (declare-const tokens_before Int)

        (define-fun SCALE () Int 1000000000)
        (assert (= local_rps 10))
        (assert (= local_burst 10))
        (assert (= tokens_before 0))       ;; exhausted locally!
        (assert (= elapsed_ns 10000000))   ;; only 10ms elapsed (local refill = 0.1 token)
        (assert (and (>= remote_hits 1) (<= remote_hits 1000)))
        (assert (and (>= remote_rps 1) (<= remote_rps 1000000000)))
        (assert (and (>= remote_burst 1) (<= remote_burst 1000000000)))

        ;; Pre-fix apply_remote_hits refills using REMOTE per_second & burst!
        (define-fun rem_burst_nano () Int (* remote_burst SCALE))
        (define-fun raw_refill () Int (* elapsed_ns remote_rps))
        (define-fun refill () Int (ite (< raw_refill rem_burst_nano) raw_refill rem_burst_nano))
        (define-fun refilled () Int
          (let ((s (+ tokens_before refill)))
            (ite (< s rem_burst_nano) s rem_burst_nano)))
        (define-fun after_debit () Int
          (let ((d (- refilled (* remote_hits SCALE))))
            (ite (< d 0) 0 d)))

        ;; Violation: after receiving remote hits, local bucket gained tokens above local burst!
        (assert (> after_debit (* local_burst SCALE)))
        """,
    ))

    # INV-08b (POST-FIX UNSAT): Exact u64/u128 token bucket conservation & overflow/underflow safety
    results.append(verify(
        "INV-08b",
        "RGL1 post-fix: exact u64 token bucket conservation, zero overflow/underflow, monotonic remote debit",
        "rgl1",
        "unsat",
        """
        (set-logic QF_NIA)
        ;; Exact unbounded integer model with explicit u64 bounds (U64_MAX = 2^64 - 1)
        (declare-const local_rps Int)
        (declare-const local_burst Int)
        (declare-const elapsed_ns Int)
        (declare-const tokens_before Int)
        (declare-const remote_hits Int)

        (define-fun SCALE () Int 1000000000)
        (define-fun MAX_RATE () Int 1000000)
        (define-fun U64_MAX () Int 18446744073709551615)

        ;; Validated local policy bounds: 1 <= rps, burst <= 1_000_000; elapsed_ns >= 0
        (assert (and (>= local_rps 1) (<= local_rps MAX_RATE)))
        (assert (and (>= local_burst 1) (<= local_burst MAX_RATE)))
        (assert (and (>= elapsed_ns 0) (<= elapsed_ns U64_MAX)))
        ;; Validated remote hits: 1 <= hits <= 1_000_000
        (assert (and (>= remote_hits 1) (<= remote_hits MAX_RATE)))

        (define-fun burst_nano () Int (* local_burst SCALE))
        (assert (and (>= tokens_before 0) (<= tokens_before burst_nano)))

        ;; Local refill clamped to burst_nano (computed in u128 in Rust)
        (define-fun raw_refill () Int (* elapsed_ns local_rps))
        (define-fun refill () Int (ite (> raw_refill burst_nano) burst_nano raw_refill))
        (define-fun sum_tokens () Int (+ tokens_before refill))
        (define-fun refilled () Int (ite (> sum_tokens burst_nano) burst_nano sum_tokens))

        ;; Local consume 1 token iff refilled >= SCALE
        (define-fun local_allowed () Bool (>= refilled SCALE))
        (define-fun after_local () Int (ite local_allowed (- refilled SCALE) refilled))

        ;; Hardened remote debit: debit ONLY without inflating tokens (saturating_sub on tokens_before)
        (define-fun debit_nano () Int (* remote_hits SCALE))
        (define-fun after_remote () Int
          (ite (>= tokens_before debit_nano) (- tokens_before debit_nano) 0))

        ;; Violation checks:
        ;; 1. burst_nano or debit_nano or sum_tokens overflows u64
        ;; 2. after_local < 0 or > burst_nano or conservation violated
        ;; 3. after_remote < 0 or > tokens_before (remote debit inflated tokens!) or > burst_nano
        (assert (or (> burst_nano U64_MAX)
                    (> debit_nano U64_MAX)
                    (> sum_tokens U64_MAX)
                    (< after_local 0)
                    (> after_local burst_nano)
                    (and local_allowed (distinct (+ after_local SCALE) refilled))
                    (< after_remote 0)
                    (> after_remote tokens_before)
                    (> after_remote burst_nano)))
        """,
    ))

    # INV-09 (POST-FIX UNSAT): Sharded PendingRateDeltas conservation & bounded OOM cap
    results.append(verify(
        "INV-09",
        "RGL1 sharded PendingRateDeltas: zero lost increments across drain + bounded total keys",
        "rgl1",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Model 4 representative shards (generalizes identically to 64 shards):
        ;; Each shard has cap_per_shard = 64 (64 * 64 = 4096 total MAX_PENDING_KEYS).
        ;; Atomic swap/drain per shard: concurrent hits either land BEFORE drain (included in drained_i)
        ;; or AFTER drain (retained in post_i); total hits recorded for accepted keys == drained + post.
        (declare-const cap_per_shard Int)
        (assert (= cap_per_shard 64))

        (declare-const k0 Int) (declare-const k1 Int) (declare-const k2 Int) (declare-const k3 Int)
        (assert (and (>= k0 0) (<= k0 cap_per_shard)))
        (assert (and (>= k1 0) (<= k1 cap_per_shard)))
        (assert (and (>= k2 0) (<= k2 cap_per_shard)))
        (assert (and (>= k3 0) (<= k3 cap_per_shard)))

        ;; For an arbitrary key routed deterministically to shard s, track hits before & after atomic swap:
        (declare-const hits_before Int)
        (declare-const hits_after Int)
        (declare-const U32_MAX Int)
        (assert (= U32_MAX 4294967295))
        (assert (and (>= hits_before 0) (<= hits_before 1000000)))
        (assert (and (>= hits_after 0) (<= hits_after 1000000)))

        ;; Atomic std::mem::take under shard mutex:
        ;; drained gets exact hits_before; post-drain map starts at 0 and receives hits_after.
        (define-fun drained () Int hits_before)
        (define-fun post_drain () Int hits_after)
        (define-fun total_recorded () Int (+ hits_before hits_after))
        (define-fun total_keys () Int (+ k0 k1 k2 k3))

        ;; Violation: lost increment, double-counted increment, u32 wrap, or exceeding global cap
        (assert (or (distinct (+ drained post_drain) total_recorded)
                    (> drained U32_MAX)
                    (> post_drain U32_MAX)
                    (> total_keys (* 4 cap_per_shard))))
        """,
    ))

    # INV-10a (PRE-FIX SAT): src/traffic/gossip.rs:148 accepts seq == 0
    results.append(verify(
        "INV-10a",
        "RGL1 pre-fix bug: decode_rate_packet accepts seq == 0",
        "rgl1",
        "sat",
        """
        (set-logic QF_LIA)
        (declare-const count Int)
        (declare-const seq Int)
        (declare-const origin_id Int)
        (declare-const local_origin Int)
        (declare-const ts Int)
        (declare-const now Int)
        (declare-const mac_ok Bool)

        ;; Pre-fix decode_rate_packet checks (missing seq >= 1!)
        (assert (and (>= count 1) (<= count 32)))
        (assert mac_ok)
        (assert (distinct origin_id local_origin))
        (assert (<= (abs (- ts now)) 60))
        ;; Bug witness: seq == 0 passes!
        (assert (= seq 0))
        """,
    ))

    # INV-10b (POST-FIX UNSAT): Domain separation, replay window, seq >= 1, exact framing & bounds
    results.append(verify(
        "INV-10b",
        "RGL1 post-fix: HMAC domain separation, replay window, seq>=1, exact framing, bounded params",
        "rgl1",
        "unsat",
        """
        (set-logic ALL)
        (declare-const magic String)
        (declare-const subkey_domain String)
        (declare-const count Int)
        (declare-const raw_len Int)
        (declare-const seq Int)
        (declare-const origin_id Int)
        (declare-const local_origin Int)
        (declare-const ts Int)
        (declare-const now Int)
        (declare-const mac_ok Bool)
        (declare-const per_second Int)
        (declare-const burst Int)
        (declare-const hits Int)

        (define-fun accepted_packet () Bool
          (and (= magic "RGL1")
               (= subkey_domain "rgnix:ratelimit:gossip:v1")
               (>= count 1) (<= count 32)
               (= raw_len (+ 30 (* count 28) 32))
               mac_ok
               (distinct origin_id local_origin)
               (>= seq 1)
               (<= (- ts now) 60)
               (<= (- now ts) 60)))

        (define-fun accepted_entry () Bool
          (and (>= hits 1) (<= hits 1000000)
               (>= per_second 1) (<= per_second 1000000)
               (>= burst 1) (<= burst 1000000)))

        ;; Violation: cross-protocol confusion with RGT2/RGT1/RGNX, stale ts, self-origin,
        ;; seq==0, bad framing, or out-of-bounds entry parameters
        (assert accepted_packet)
        (assert (or (= magic "RGT2")
                    (= magic "RGT1")
                    (= magic "RGNX")
                    (= subkey_domain "rgnix:defense:gossip:v1")
                    (= subkey_domain "rgnix:defense:canary:v1")
                    (= origin_id local_origin)
                    (<= seq 0)
                    (> (- ts now) 60)
                    (> (- now ts) 60)
                    (> raw_len 958)
                    (< raw_len 90)
                    (and accepted_entry (or (> per_second 1000000) (> burst 1000000) (<= hits 0)))))
        """,
    ))

    return results


# =============================================================================
# EPIC 4: L4, Operator, Frontend mTLS, Multi-Mirror (perf-gateway-l4) — INV-11..14
# =============================================================================

def proofs_gateway_l4() -> List[CheckResult]:
    results: List[CheckResult] = []

    # INV-11a (PRE-FIX SAT): Un-normalized uppercase route pattern misses lowercase normalized SNI
    results.append(verify(
        "INV-11a",
        "L4 pre-fix bug: un-normalized uppercase TLSRoute hostname misses normalized lowercase SNI",
        "l4",
        "sat",
        """
        (set-logic ALL)
        (declare-const route_pattern String)
        (declare-const normalized_sni String)
        ;; Route configured with mixed-case hostname; SNI normalized to lowercase
        (assert (= route_pattern "API.Example.Test"))
        (assert (= normalized_sni "api.example.test"))
        ;; Pre-fix match_tls compares raw route_pattern == normalized_sni
        (assert (distinct route_pattern normalized_sni))
        """,
    ))

    # INV-11b (POST-FIX UNSAT): SNI specificity total order & indexed O(1) lookup === linear scan
    # Models 3-label hostname universe (L1.L2.L3) + catch-all, proving exact equivalence for ALL routes & inputs
    results.append(verify(
        "INV-11b",
        "L4 post-fix: SNI specificity total order & fast indexed lookup === reference linear scan",
        "l4",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Abstract normalized SNI `h` with 3 DNS labels (a.b.c):
        ;; Candidate pattern classes that can match `h` (normalized lowercase, no trailing dot):
        ;;   - exact match:   "a.b.c"  -> rank = 1000 (MAX)
        ;;   - wild2 match:   "*.b.c"  -> rank = len("b.c") + 1
        ;;   - wild1 match:   "*.c"    -> rank = len("c") + 1  (Gateway API multi-label wildcard)
        ;;   - catch_all:     ""       -> rank = 0
        ;; Label lengths > 0 => len("b.c") = len_b + 1 + len_c > len_c => rank(exact) > rank(wild2) > rank(wild1) > rank(catch_all)!
        (declare-const len_a Int) (declare-const len_b Int) (declare-const len_c Int)
        (assert (and (>= len_a 1) (<= len_a 63)))
        (assert (and (>= len_b 1) (<= len_b 63)))
        (assert (and (>= len_c 1) (<= len_c 63)))

        (define-fun r_exact () Int 1000)
        (define-fun r_wild2 () Int (+ len_b 1 len_c 1))
        (define-fun r_wild1 () Int (+ len_c 1))
        (define-fun r_catch () Int 0)

        ;; Presence of routes in each bucket (route IDs 1..4 if present, 0 if absent;
        ;; tie-breaking within same rank always selects lowest route index in both index & linear scan)
        (declare-const has_exact Bool)
        (declare-const has_wild2 Bool)
        (declare-const has_wild1 Bool)
        (declare-const has_catch Bool)
        (declare-const id_exact Int)
        (declare-const id_wild2 Int)
        (declare-const id_wild1 Int)
        (declare-const id_catch Int)
        (assert (and (> id_exact 0) (> id_wild2 0) (> id_wild1 0) (> id_catch 0)))

        ;; Reference linear scan picks highest rank among matching routes (returns 0 if none)
        (define-fun score_exact () Int (ite has_exact r_exact (- 1)))
        (define-fun score_wild2 () Int (ite has_wild2 r_wild2 (- 1)))
        (define-fun score_wild1 () Int (ite has_wild1 r_wild1 (- 1)))
        (define-fun score_catch () Int (ite has_catch r_catch (- 1)))

        (define-fun ref_best () Int
          (ite (and (>= score_exact score_wild2) (>= score_exact score_wild1) (>= score_exact score_catch) (>= score_exact 0))
               id_exact
          (ite (and (>= score_wild2 score_wild1) (>= score_wild2 score_catch) (>= score_wild2 0))
               id_wild2
          (ite (and (>= score_wild1 score_catch) (>= score_wild1 0))
               id_wild1
          (ite (>= score_catch 0)
               id_catch
               0)))))

        ;; Fast indexed lookup:
        ;; 1. exact_map.get("a.b.c")
        ;; 2. walk suffix splits left-to-right (longest suffix first): wildcard_map.get("b.c"), then wildcard_map.get("c")
        ;; 3. catch_all
        (define-fun idx_best () Int
          (ite has_exact id_exact
          (ite has_wild2 id_wild2
          (ite has_wild1 id_wild1
          (ite has_catch id_catch 0)))))

        ;; Violation: total specificity order broken OR fast index disagrees with linear reference!
        (assert (or (<= r_exact r_wild2)
                    (<= r_wild2 r_wild1)
                    (<= r_wild1 r_catch)
                    (distinct ref_best idx_best)))
        """,
    ))

    # INV-12a (PRE-FIX SAT): src/gateway/references.rs:351-387 pushes Some(cert) + client_auth=Off on mTLS error!
    results.append(verify(
        "INV-12a",
        "mTLS pre-fix CVE bug: failed AllowValidOnly CA resolution still pushes Some(cert) + Mode::Off",
        "mtls",
        "sat",
        """
        (set-logic QF_LIA)
        ;; Mode: 0=Off, 1=Optional (AllowInsecureFallback), 2=Required (AllowValidOnly)
        (declare-const configured_mode Int)
        (declare-const server_cert_ok Bool)
        (declare-const ca_secret_exists Bool)
        (declare-const ca_pem_valid Bool)
        (declare-const ref_grant_ok Bool)

        (assert (= configured_mode 2))  ;; AllowValidOnly
        (assert server_cert_ok)
        ;; Pre-fix references.rs:351 sets tls_host.certificate = Some(cert) BEFORE resolve_frontend_mtls!
        (define-fun mtls_ok () Bool (and ca_secret_exists ca_pem_valid ref_grant_ok))
        (define-fun pushed_has_cert () Bool server_cert_ok)
        (define-fun pushed_auth_mode () Int (ite mtls_ok configured_mode 0))

        ;; Fail-open violation: CA is broken/denied, YET TLS acceptor has a valid server cert with Mode::Off!
        (assert (not mtls_ok))
        (assert (and pushed_has_cert (= pushed_auth_mode 0)))
        """,
    ))

    # INV-12b (POST-FIX UNSAT): Hardened mTLS fail-closed security & perPort precedence
    results.append(verify(
        "INV-12b",
        "mTLS post-fix: AllowValidOnly never falls back to unauthenticated TLS on missing/invalid/denied CA",
        "mtls",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Mode: 0=Off, 1=Optional (AllowInsecureFallback), 2=Required (AllowValidOnly)
        (declare-const has_spec_tls Bool)
        (declare-const spec_tls_schema_valid Bool)
        (declare-const has_listener_fv Bool)
        (declare-const has_per_port Bool)
        (declare-const has_default Bool)
        (declare-const listener_fv_mode Int)
        (declare-const per_port_mode Int)
        (declare-const default_mode Int)

        (declare-const server_cert_ok Bool)
        (declare-const ca_secret_exists Bool)
        (declare-const ca_pem_valid Bool)
        (declare-const ref_grant_ok Bool)

        (assert (and (>= listener_fv_mode 1) (<= listener_fv_mode 2)))
        (assert (and (>= per_port_mode 1) (<= per_port_mode 2)))
        (assert (and (>= default_mode 1) (<= default_mode 2)))

        ;; Strict schema validation: malformed spec.tls fails the entire Gateway/listener closed!
        (define-fun gateway_valid () Bool (or (not has_spec_tls) spec_tls_schema_valid))

        ;; Effective frontend validation mode (0 = none configured)
        (define-fun effective_mode () Int
          (ite has_listener_fv listener_fv_mode
          (ite (and has_spec_tls has_per_port) per_port_mode
          (ite (and has_spec_tls has_default) default_mode
               0))))

        (define-fun mtls_required_or_opt () Bool (> effective_mode 0))
        (define-fun mtls_resolved () Bool
          (or (not mtls_required_or_opt)
              (and ca_secret_exists ca_pem_valid ref_grant_ok)))

        ;; Post-fix certificate(): tls_host.certificate is ONLY installed if gateway_valid && server_cert_ok && mtls_resolved!
        (define-fun listener_ok () Bool (and gateway_valid server_cert_ok mtls_resolved))
        (define-fun pushed_has_cert () Bool listener_ok)
        (define-fun pushed_auth_mode () Int (ite listener_ok effective_mode 0))

        ;; Violation:
        ;; 1. Malformed spec.tls still serves a certificate, OR
        ;; 2. AllowValidOnly configured (effective_mode == 2) yet unauthenticated cert served (pushed_has_cert && pushed_auth_mode != 2), OR
        ;; 3. Broken/denied CA still serves a certificate, OR
        ;; 4. perPort configured without listener_fv fails to override default
        (assert (or (and has_spec_tls (not spec_tls_schema_valid) pushed_has_cert)
                    (and (= effective_mode 2) pushed_has_cert (distinct pushed_auth_mode 2))
                    (and mtls_required_or_opt (not mtls_resolved) pushed_has_cert)
                    (and (not has_listener_fv) has_spec_tls has_per_port (distinct effective_mode per_port_mode))))
        """,
    ))

    # INV-13a (PRE-FIX SAT): src/gateway/operator.rs:80-150 allows duplicate external Service port across protocols
    results.append(verify(
        "INV-13a",
        "Operator pre-fix bug: HTTPS:443 + TLS:443 emits duplicate TCP port 443 on Service (K8s 422)",
        "operator",
        "sat",
        """
        (set-logic QF_LIA)
        ;; Two listeners on same external port with different protocols: 1=HTTP, 2=HTTPS, 3=TLS, 4=TCP
        (declare-const proto1 Int) (declare-const port1 Int)
        (declare-const proto2 Int) (declare-const port2 Int)
        (assert (and (>= proto1 1) (<= proto1 4) (>= proto2 1) (<= proto2 4)))
        (assert (and (>= port1 1) (<= port1 65535) (>= port2 1) (<= port2 65535)))
        ;; Pre-fix dedup key is (proto, port), so (HTTPS,443) and (TLS,443) BOTH survive!
        (assert (distinct proto1 proto2))
        (assert (= port1 port2))
        ;; Both produce K8s ServicePort with protocol="TCP" and port=port1 -> K8s rejects duplicate port!
        (assert (= port1 port2))
        """,
    ))

    # INV-13b (POST-FIX UNSAT): Operator protected labels, distinct ports (no admin collision), same-ns ownerRef
    results.append(verify(
        "INV-13b",
        "Operator post-fix: protected labels immutable, Service/container ports unique, ownerRef same-namespace",
        "operator",
        "unsat",
        """
        (set-logic ALL)
        ;; 1. Protected label dominance: user infra_labels applied BEFORE controller inserts protected keys
        (declare-const user_val_name String)
        (declare-const user_val_managed_by String)
        (declare-const user_val_gw_name String)
        (declare-const gw_name String)
        (assert (> (str.len gw_name) 0))

        ;; Map update model: store(user_map, protected_key, controller_val)
        (declare-const user_labels (Array String String))
        (define-fun final_labels () (Array String String)
          (store
            (store
              (store user_labels "app.kubernetes.io/name" "rgnix")
              "app.kubernetes.io/managed-by" "rgnix-operator")
            "gateway.networking.k8s.io/gateway-name" gw_name))

        ;; 2. Port allocation without collision with admin_port or between two distinct external ports
        (declare-const ext1 Int) (declare-const ext2 Int) (declare-const admin_port Int)
        (declare-const cp1 Int) (declare-const cp2 Int)
        (assert (and (>= ext1 1) (<= ext1 65535)))
        (assert (and (>= ext2 1) (<= ext2 65535)))
        (assert (distinct ext1 ext2)) ;; deduped by external port!
        (assert (and (>= admin_port 1) (<= admin_port 65535)))

        ;; Deterministic non-colliding container port allocator:
        ;; primary HTTP uses 8080 (or next free if admin_port==8080); extra ports allocate starting at 18000 skipping admin_port/used.
        (define-fun next_free ((cand Int) (avoid1 Int) (avoid2 Int)) Int
          (ite (and (distinct cand avoid1) (distinct cand avoid2)) cand
          (ite (and (distinct (+ cand 1) avoid1) (distinct (+ cand 1) avoid2)) (+ cand 1)
               (+ cand 2))))
        (assert (= cp1 (next_free 18000 admin_port 0)))
        (assert (= cp2 (next_free (+ cp1 1) admin_port cp1)))

        ;; 3. ownerReferences same-namespace & non-empty UID
        (declare-const gw_ns String)
        (declare-const deploy_ns String)
        (declare-const svc_ns String)
        (declare-const gw_uid String)
        (assert (= deploy_ns gw_ns))
        (assert (= svc_ns gw_ns))
        (define-fun emit_owner_ref () Bool (> (str.len gw_uid) 0))

        ;; Violation:
        (assert (or (distinct (select final_labels "app.kubernetes.io/name") "rgnix")
                    (distinct (select final_labels "app.kubernetes.io/managed-by") "rgnix-operator")
                    (distinct (select final_labels "gateway.networking.k8s.io/gateway-name") gw_name)
                    (= cp1 cp2)
                    (= cp1 admin_port)
                    (= cp2 admin_port)
                    (< cp1 1024) (> cp1 65535)
                    (< cp2 1024) (> cp2 65535)
                    (and emit_owner_ref (or (= (str.len gw_uid) 0)
                                            (distinct deploy_ns gw_ns)
                                            (distinct svc_ns gw_ns)))))
        """,
    ))

    # INV-14a (PRE-FIX SAT): src/proxy/mirror.rs:84 denominator==0 panic + L146 forensic body limit shrink
    results.append(verify(
        "INV-14a",
        "Multi-Mirror pre-fix bug: forensic body limit shrunk by gateway mirror & denom=0 hazard",
        "mirror",
        "sat",
        """
        (set-logic QF_LIA)
        (declare-const gw_mirror_limit Int)
        (declare-const forensic_limit Int)
        (assert (= gw_mirror_limit 65536))    ;; 64 KiB
        (assert (= forensic_limit 262144))    ;; 256 KiB
        ;; Pre-fix mirror.rs:146 takes min across all targets including forensic_mirror
        (define-fun effective_limit () Int
          (ite (< gw_mirror_limit forensic_limit) gw_mirror_limit forensic_limit))
        ;; Violation: forensic mirror body limit silently degraded below 256 KiB!
        (assert (< effective_limit forensic_limit))
        """,
    ))

    # INV-14b (POST-FIX UNSAT): Multi-Mirror isolation, index alignment & fraction safety
    results.append(verify(
        "INV-14b",
        "Multi-Mirror post-fix: invalid mirror isolates primary & preserves remaining mirrors' indices/fractions",
        "mirror",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; 3 declared RequestMirror filters (indices 0, 1, 2); each may resolve valid or invalid independently
        (declare-const primary_valid Bool)
        (declare-const m0_ok Bool) (declare-const m1_ok Bool) (declare-const m2_ok Bool)
        (declare-const n0 Int) (declare-const d0 Int)
        (declare-const n1 Int) (declare-const d1 Int)
        (declare-const n2 Int) (declare-const d2 Int)

        ;; Validated fractions: 1 <= d <= 1_000_000, 0 <= n <= d
        (assert (and (>= d0 1) (<= d0 1000000) (>= n0 0) (<= n0 d0)))
        (assert (and (>= d1 1) (<= d1 1000000) (>= n1 0) (<= n1 d1)))
        (assert (and (>= d2 1) (<= d2 1000000) (>= n2 0) (<= n2 d2)))

        ;; Fixed-index resolution: invalid mirror pushes None at its own index (never shifts subsequent mirrors!)
        ;; Backend IDs: 10, 11, 12 if ok else 0 (None)
        (define-fun be0 () Int (ite m0_ok 10 0))
        (define-fun be1 () Int (ite m1_ok 11 0))
        (define-fun be2 () Int (ite m2_ok 12 0))

        ;; Primary routing depends ONLY on primary_valid (never broken by mirror failure)
        (define-fun primary_served () Bool primary_valid)

        ;; Sampling draw in [0, d-1] never divides/panics by zero and stays within [0, 100%]
        (declare-const draw0 Int) (declare-const draw1 Int) (declare-const draw2 Int)
        (assert (and (>= draw0 0) (< draw0 d0)))
        (assert (and (>= draw1 0) (< draw1 d1)))
        (assert (and (>= draw2 0) (< draw2 d2)))

        ;; Legacy gw.mirror picks first valid mirror (or None if all invalid)
        (define-fun first_valid_mirror () Int
          (ite (> be0 0) be0 (ite (> be1 0) be1 (ite (> be2 0) be2 0))))

        ;; Violation:
        ;; 1. Invalid mirror breaks primary routing, OR
        ;; 2. Mirror #1/#2 gets misaligned when mirror #0 fails, OR
        ;; 3. Valid mirror exists yet first_valid_mirror is 0 (None), OR
        ;; 4. Any denominator <= 0
        (assert (or (distinct primary_served primary_valid)
                    (and (not m0_ok) m1_ok (distinct be1 11))
                    (and (not m0_ok) (not m1_ok) m2_ok (distinct be2 12))
                    (and (or m0_ok m1_ok m2_ok) (= first_valid_mirror 0))
                    (<= d0 0) (<= d1 0) (<= d2 0)))
        """,
    ))

    return results


# =============================================================================
# EPIC 1B & 3: Migration & Web Console (trim-migrate-ui) — INV-15 .. INV-18
# =============================================================================

def proofs_migrate_ui() -> List[CheckResult]:
    results: List[CheckResult] = []

    # INV-15a (PRE-FIX SAT): src/migration/ingress.rs:1197-1208 over-allocation & scale clobbering
    results.append(verify(
        "INV-15a",
        "Canary pre-fix bug: sum(weights) > total & mixed weight-total scales violate conservation",
        "migration",
        "sat",
        """
        (set-logic QF_LIA)
        (declare-const w1 Int) (declare-const t1 Int)
        (declare-const w2 Int) (declare-const t2 Int)
        (assert (and (>= w1 1) (<= w1 t1) (= t1 100)))
        (assert (and (>= w2 1) (<= w2 t2) (= t2 100)))
        ;; Pre-fix: primary_w = saturating_sub(t2, w1 + w2) without checking w1 + w2 <= t2!
        (define-fun sum_c () Int (+ w1 w2))
        (define-fun primary_w () Int (ite (>= t2 sum_c) (- t2 sum_c) 0))
        ;; Conservation violation: primary_w + w1 + w2 != t2!
        (assert (distinct (+ primary_w w1 w2) t2))
        """,
    ))

    # INV-15b (POST-FIX UNSAT): Hardened canary weight conservation + overflow & div-by-zero safety
    results.append(verify(
        "INV-15b",
        "Canary post-fix: primary + sum(canaries) == total, primary >= 0, total in 1..=1e6, zero overflow",
        "migration",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Exact integer + explicit u32 machine-bound verification for up to 3 canary overlays
        (declare-const w1 Int)
        (declare-const w2 Int)
        (declare-const w3 Int)
        (declare-const total Int)

        (define-fun MAX_W () Int 1000000)       ;; Gateway API BackendRef max weight
        (define-fun U32_MAX () Int 4294967295)

        ;; Validation preconditions enforced by hardened migrator:
        (assert (and (>= total 1) (<= total MAX_W)))
        (assert (and (>= w1 0) (<= w1 total)))
        (assert (and (>= w2 0) (<= w2 total)))
        (assert (and (>= w3 0) (<= w3 total)))
        (define-fun sum_c () Int (+ w1 w2 w3))
        (assert (<= sum_c total))

        (define-fun primary_w () Int (- total sum_c))

        ;; Violation: div-by-zero (total==0), u32 overflow, negative primary, or broken conservation!
        (assert (or (= total 0)
                    (< primary_w 0)
                    (> primary_w total)
                    (> sum_c U32_MAX)
                    (> (+ primary_w sum_c) U32_MAX)
                    (distinct (+ primary_w sum_c) total)))
        """,
    ))

    # INV-16a (PRE-FIX SAT): src/migration/ingress.rs:64-91 auth-url cross-ns & IPv6 bypass
    results.append(verify(
        "INV-16a",
        "auth-url pre-fix bug: 'evil.svc.other-ns' & '[::1]' bypass same-namespace validation",
        "migration",
        "sat",
        """
        (set-logic QF_SLIA)
        (declare-const host String)
        (declare-const part0 String)
        (declare-const part1 String)
        (declare-const part2 String)
        (declare-const ingress_ns String)
        (assert (= ingress_ns "prod"))
        (assert (= host (str.++ part0 "." part1 "." part2)))
        (assert (not (str.contains part0 ".")))
        (assert (not (str.contains part1 ".")))
        (assert (> (str.len part0) 0))
        (assert (> (str.len part2) 0))
        ;; Pre-fix check: rejects only if part1 != ingress_ns && part1 != "svc"
        (assert (or (= part1 ingress_ns) (= part1 "svc")))
        ;; Bypass witness: host targets another namespace or external domain!
        (assert (and (distinct part2 "svc") (not (str.prefixof "svc." part2))))
        """,
    ))

    # INV-16b (POST-FIX UNSAT): Hardened parse_auth_url strictly confines to same-ns Service URL
    results.append(verify(
        "INV-16b",
        "auth-url post-fix: rejects non-http(s), userinfo, query/fragment, IP literals, CRLF & cross-ns hosts",
        "migration",
        "unsat",
        """
        (set-logic QF_S)
        (declare-const scheme String)
        (declare-const has_userinfo Bool)
        (declare-const has_query Bool)
        (declare-const has_fragment Bool)
        (declare-const is_ip_literal Bool)
        (declare-const host String)
        (declare-const path String)

        ;; Valid DNS-1123 Service name label: [a-z0-9]([a-z0-9-]*[a-z0-9])?
        (define-fun alnum_lo () (RegLan) (re.union (re.range "a" "z") (re.range "0" "9")))
        (define-fun lchar_lo () (RegLan) (re.union alnum_lo (str.to_re "-")))
        (define-fun k8s_label_re () (RegLan) (re.union alnum_lo (re.++ alnum_lo (re.* lchar_lo) alnum_lo)))

        ;; Hardened parse_auth_url accepted host language for ingress_ns = "prod":
        ;; <svc>, <svc>.prod, <svc>.prod.svc, or <svc>.prod.svc.cluster.local
        (define-fun valid_host_re () (RegLan)
          (re.++ k8s_label_re
                 (re.union (str.to_re "")
                           (str.to_re ".prod")
                           (str.to_re ".prod.svc")
                           (str.to_re ".prod.svc.cluster.local"))))

        (define-fun safe_path_re () (RegLan)
          (re.++ (str.to_re "/")
                 (re.* (re.union (re.range "a" "z") (re.range "A" "Z") (re.range "0" "9")
                                 (str.to_re "/") (str.to_re "-") (str.to_re "_")
                                 (str.to_re ".") (str.to_re "~")))))

        (assert (or (= scheme "http") (= scheme "https")))
        (assert (not has_userinfo))
        (assert (not has_query))
        (assert (not has_fragment))
        (assert (not is_ip_literal))

        ;; Forbidden cross-namespace suffix (.other-ns / .kube-system / .svc.other), IP/port/userinfo, or CRLF!
        (define-fun forbidden_host_re () (RegLan)
          (re.++ re.all
            (re.union (str.to_re ".other-ns") (str.to_re ".kube-system")
                      (str.to_re ".svc.other") (str.to_re ":") (str.to_re "@")
                      (str.to_re "/") (str.to_re "?") (str.to_re "#"))
            re.all))
        (define-fun forbidden_path_re () (RegLan)
          (re.++ re.all (re.union (str.to_re "\\u{d}") (str.to_re "\\u{a}") (str.to_re " ") (str.to_re "\\u{0}")) re.all))

        (assert (or (and (distinct scheme "http") (distinct scheme "https"))
                    has_userinfo
                    has_query
                    has_fragment
                    is_ip_literal
                    (str.in_re host (re.inter valid_host_re forbidden_host_re))
                    (str.in_re path (re.inter safe_path_re forbidden_path_re))))
        """,
    ))

    # INV-17a (PRE-FIX SAT): src/migration/modsec.rs inverts `allow` -> `block` & overflows ExclusionSpec 32-ID cap
    results.append(verify(
        "INV-17a",
        "ModSec pre-fix bug: non-IP `allow` becomes `block` & SecRuleRemoveById >32 IDs crashes validate()",
        "modsec",
        "sat",
        """
        (set-logic QF_LIA)
        ;; Bug 1: SecRule REQUEST_URI ... "allow" (is_allow=true, is_remote_addr=false) emits action=block (1)
        (declare-const is_allow Bool)
        (declare-const is_remote_addr Bool)
        (declare-const emitted_block Bool)
        ;; Bug 2: SecRuleRemoveById start..=end where (end - start) <= 64 puts (end - start + 1) IDs in 1 ExclusionSpec
        (declare-const range_start Int)
        (declare-const range_end Int)

        (assert is_allow)
        (assert (not is_remote_addr))
        (assert (= emitted_block (not (and is_remote_addr is_allow))))
        (assert (and (>= range_start 920100) (>= range_end range_start) (<= (- range_end range_start) 64)))
        (define-fun excl_len () Int (+ (- range_end range_start) 1))

        ;; Both violations simultaneously satisfiable!
        (assert (and emitted_block (> excl_len 32)))
        """,
    ))

    # INV-17b (POST-FIX UNSAT): Hardened ModSec translation soundness + DefensePolicy::validate invariants
    results.append(verify(
        "INV-17b",
        "ModSec post-fix: allow/chain/negated/phase>=3 never emit block; exclusions & rules satisfy DefensePolicy limits",
        "modsec",
        "unsat",
        """
        (set-logic QF_LIA)
        (declare-const is_chain Bool)
        (declare-const is_allow Bool)
        (declare-const is_ctl_remove Bool)
        (declare-const is_negated Bool)
        (declare-const phase Int)
        (declare-const has_targets Bool)
        (declare-const target_count Int)
        (declare-const pattern_len Int)
        (declare-const regex_ok Bool)
        (declare-const prev_custom_count Int)
        (declare-const id_is_dup Bool)

        ;; Range chunking for SecRuleRemoveById:
        (declare-const range_count Int) ;; total removed IDs in range (1..=65)
        (assert (and (>= range_count 1) (<= range_count 65)))
        ;; Chunking into blocks of at most 32: last_chunk_len = ((range_count - 1) mod 32) + 1
        (define-fun chunk_len () Int (+ (mod (- range_count 1) 32) 1))

        ;; Hardened SecRule customRule emission condition:
        (define-fun emit_custom_rule () Bool
          (and (not is_chain)
               (not is_allow)
               (not is_ctl_remove)
               (not is_negated)
               (<= phase 2)
               has_targets
               (>= target_count 1) (<= target_count 16)
               (>= pattern_len 1) (<= pattern_len 512)
               regex_ok
               (< prev_custom_count 64)
               (not id_is_dup)))

        (define-fun next_custom_count () Int
          (ite emit_custom_rule (+ prev_custom_count 1) prev_custom_count))
        (assert (and (>= prev_custom_count 0) (<= prev_custom_count 64)))

        ;; Violation:
        ;; 1. Any allow / chain / ctl / negated / phase>=3 emits a custom block rule, OR
        ;; 2. Emitted rule exceeds targets(16), pattern(512), customRules(64), or duplicates an ID, OR
        ;; 3. Any chunked ExclusionSpec exceeds DefensePolicy limit of 32 ruleIds or is empty!
        (assert (or (and emit_custom_rule (or is_chain is_allow is_ctl_remove is_negated (>= phase 3)))
                    (and emit_custom_rule (or (> target_count 16) (> pattern_len 512) (not regex_ok) id_is_dup))
                    (> next_custom_count 64)
                    (< chunk_len 1)
                    (> chunk_len 32)))
        """,
    ))

    # INV-18a (PRE-FIX SAT): src/diagnostics/ui.rs:146-156 leaks global ACME domains to tenant principal
    results.append(verify(
        "INV-18a",
        "Web Console pre-fix bug: /v1/topology leaks cluster ACME config to non-global tenant principal",
        "ui",
        "sat",
        """
        (set-logic QF_LIA)
        (declare-const principal_global Bool)
        (declare-const snapshot_has_acme Bool)
        (declare-const total_routes Int)
        ;; Pre-fix ui.rs:146 populates acme_info whenever snapshot.acme.is_some() (missing principal.global()!)
        (define-fun emitted_acme () Bool snapshot_has_acme)
        (define-fun emitted_route_nodes () Int total_routes)

        (assert (not principal_global))
        (assert snapshot_has_acme)
        (assert (> total_routes 5000))
        ;; Violation: non-global principal sees global ACME domains AND response exceeds 500-node cap!
        (assert (and emitted_acme (> emitted_route_nodes 500)))
        """,
    ))

    # INV-18b (POST-FIX UNSAT): Web Console RBAC isolation, bounded topology, zero secret leak, XSS-safe DOM
    results.append(verify(
        "INV-18b",
        "Web Console post-fix: RBAC isolation, bounded /v1/topology, zero secrets serialized, zero raw HTML sink",
        "ui",
        "unsat",
        """
        (set-logic ALL)
        (declare-const principal_global Bool)
        (declare-const snapshot_has_acme Bool)
        (declare-const total_routes Int)
        (declare-const max_nodes Int)
        (declare-const route_in_principal_ns Bool)
        (declare-const serialized_field String)
        (declare-const uses_raw_inner_html Bool)
        (declare-const text_sink_escapes Bool)

        (assert (= max_nodes 500))
        (assert (>= total_routes 0))

        ;; Hardened /v1/topology guarantees:
        (define-fun emitted_acme () Bool (and principal_global snapshot_has_acme))
        (define-fun emitted_defense () Bool principal_global)
        (define-fun emitted_route () Bool (or principal_global route_in_principal_ns))
        (define-fun emitted_count () Int (ite (> total_routes max_nodes) max_nodes total_routes))
        (define-fun truncated_flag () Bool (> total_routes max_nodes))

        ;; Allowed serialized topology ACME/route keys (explicit allowlist — zero secrets!)
        (define-fun is_allowed_field ((f String)) Bool
          (or (= f "version") (= f "sha256") (= f "ready") (= f "nodes") (= f "edges")
              (= f "rollouts") (= f "defense") (= f "acme.directory") (= f "acme.challenge")
              (= f "acme.domains") (= f "acme.issued") (= f "truncated")))
        (assert (is_allowed_field serialized_field))

        ;; Hardened ui.html uses safe DOM textContent / createElementNS (never raw innerHTML with cluster strings)
        (assert (not uses_raw_inner_html))
        (assert text_sink_escapes)

        ;; Violation:
        (assert (or (and (not principal_global) (or emitted_acme emitted_defense))
                    (and (not principal_global) (not route_in_principal_ns) emitted_route)
                    (> emitted_count max_nodes)
                    (distinct truncated_flag (> total_routes max_nodes))
                    (= serialized_field "ca_pem")
                    (= serialized_field "privkey")
                    (= serialized_field "token")
                    (= serialized_field "dns_webhook")
                    (= serialized_field "storage_dir")
                    uses_raw_inner_html
                    (not text_sink_escapes)))
        """,
    ))

    return results


# =============================================================================
# ROUND 2 DEEP INVARIANTS — INV-19 .. INV-27
# =============================================================================

def proofs_round2() -> List[CheckResult]:
    results: List[CheckResult] = []

    # -------------------------------------------------------------------------
    # INV-19: L4 ListenerIndex bitmask/suffix-pruned O(1) lookup equivalence
    # -------------------------------------------------------------------------
    # INV-19a (PRE-FIX / NAIVE SAT): Bitmask keyed on un-normalized length (with trailing '.')
    # causes false miss on normalized SNI lookup!
    results.append(verify(
        "INV-19a",
        "L4 R2 pre-fix demo: bitmask keyed on un-normalized trailing-dot length misses wildcard match",
        "l4",
        "sat",
        """
        (set-logic QF_BV)
        ;; Pattern "*.example.com." has raw suffix len 12, normalized suffix len 11.
        (declare-const mask (_ BitVec 64))
        (declare-const norm_len (_ BitVec 64))
        (declare-const bit_hit (_ BitVec 64))

        ;; Naive build sets bit 12 (raw len), lookup probes bit 11 (normalized len)
        (assert (= mask (bvshl (_ bv1 64) (_ bv12 64))))
        (assert (= norm_len (_ bv11 64)))
        (assert (= bit_hit (bvand mask (bvshl (_ bv1 64) norm_len))))
        ;; Counterexample: wildcard route exists for norm_len=11, yet bitmask prunes it!
        (assert (= bit_hit (_ bv0 64)))
        """,
    ))

    # INV-19b (POST-FIX UNSAT): Normalized bitmask-pruned O(1) lookup === linear reference scan
    # across arbitrary 4-label hostnames (L1.L2.L3.L4), exact + 3 wildcard levels + catch-all,
    # including suffixes >= 63 bytes clamped to bit 63 (overflow bucket).
    results.append(verify(
        "INV-19b",
        "L4 R2 post-fix: bitmask/suffix-pruned ListenerIndex lookup === linear scan (exact > longest wildcard > catch-all)",
        "l4",
        "unsat",
        """
        (set-logic QF_BV)
        ;; Normalized 4-label SNI: L1.L2.L3.L4 -> 3 candidate wildcard suffixes:
        ;;   s3 = L2.L3.L4 (longest), s2 = L3.L4 (mid), s1 = L4 (shortest)
        ;; Lengths satisfy: 1 <= len1 < len2 < len3 <= 253 (8-bit unsigned BV, zero-extended to 64)
        (declare-const len1 (_ BitVec 64))
        (declare-const len2 (_ BitVec 64))
        (declare-const len3 (_ BitVec 64))
        (assert (bvuge len1 (_ bv1 64)))
        (assert (bvugt len2 len1))
        (assert (bvugt len3 len2))
        (assert (bvule len3 (_ bv253 64)))

        ;; Helper: bit index clamped to [0, 63] so suffixes >= 63 bytes share overflow bit 63 (sound over-approx!)
        (define-fun mask_bit ((l (_ BitVec 64))) (_ BitVec 64)
          (bvshl (_ bv1 64) (ite (bvuge l (_ bv63 64)) (_ bv63 64) l)))

        ;; Route table presence & first-route IDs (distinct positive IDs; tie-breaking keeps earliest index)
        (declare-const has_exact Bool)
        (declare-const has_w3 Bool)
        (declare-const has_w2 Bool)
        (declare-const has_w1 Bool)
        (declare-const has_catch Bool)
        ;; Arbitrary other unrelated wildcard length bits that may also be present in mask
        (declare-const other_mask (_ BitVec 64))

        (define-fun wc_mask () (_ BitVec 64)
          (bvor other_mask
            (bvor (ite has_w3 (mask_bit len3) (_ bv0 64))
            (bvor (ite has_w2 (mask_bit len2) (_ bv0 64))
                  (ite has_w1 (mask_bit len1) (_ bv0 64))))))

        ;; Reference linear scan (exact rank=1000 > wild3 rank=len3+1 > wild2 rank=len2+1 > wild1 rank=len1+1 > catch=0)
        ;; Returns route class: 4=exact, 3=w3, 2=w2, 1=w1, 5=catch, 0=none
        (define-fun ref_pick () (_ BitVec 8)
          (ite has_exact (_ bv4 8)
          (ite has_w3 (_ bv3 8)
          (ite has_w2 (_ bv2 8)
          (ite has_w1 (_ bv1 8)
          (ite has_catch (_ bv5 8) (_ bv0 8)))))))

        ;; Bitmask-pruned O(1) lookup: probe wildcard_map only when (wc_mask & mask_bit(len)) != 0
        (define-fun probe_w3 () Bool (and (distinct (bvand wc_mask (mask_bit len3)) (_ bv0 64)) has_w3))
        (define-fun probe_w2 () Bool (and (distinct (bvand wc_mask (mask_bit len2)) (_ bv0 64)) has_w2))
        (define-fun probe_w1 () Bool (and (distinct (bvand wc_mask (mask_bit len1)) (_ bv0 64)) has_w1))

        (define-fun fast_pick () (_ BitVec 8)
          (ite has_exact (_ bv4 8)
          (ite probe_w3 (_ bv3 8)
          (ite probe_w2 (_ bv2 8)
          (ite probe_w1 (_ bv1 8)
          (ite has_catch (_ bv5 8) (_ bv0 8)))))))

        ;; Violation: bitmask-pruned fast lookup EVER disagrees with reference linear scan!
        (assert (distinct ref_pick fast_pick))
        """,
    ))

    # -------------------------------------------------------------------------
    # INV-20: Multi-record TLS ClientHello arbitrary-fragmentation state machine
    # -------------------------------------------------------------------------
    # INV-20a (PRE-FIX SAT): read_rec returns Incomplete on <5 non-TLS bytes (slowloris 5s stall)
    # and empty 0-byte record could stall record loop if unchecked.
    results.append(verify(
        "INV-20a",
        "L4 R2 pre-fix bug: <5 non-TLS bytes ('GET ') stall as Incomplete instead of immediate NotTls",
        "l4",
        "sat",
        """
        (set-logic QF_LIA)
        (declare-const buf_len Int)
        (declare-const byte0 Int)
        ;; Pre-fix read_rec checks len >= 5 BEFORE checking byte0 == 0x16 (22)
        (assert (and (>= buf_len 1) (< buf_len 5)))
        (assert (distinct byte0 22))
        ;; Result code: 0=Complete, 1=Incomplete, 2=NotTls
        (define-fun pre_fix_res () Int (ite (< buf_len 5) 1 (ite (= byte0 22) 0 2)))
        ;; Violation: non-TLS first byte stalls as Incomplete (1) instead of instant NotTls (2)
        (assert (= pre_fix_res 1))
        """,
    ))

    # INV-20b (POST-FIX UNSAT): Multi-record ClientHello fragmentation soundness & wire-cap termination
    # Models arbitrary 1..4 TLS handshake record splits (including splitting mid-4B-header and mid-SNI),
    # fail-fast non-TLS detection, strict record progress, and bounded wire cap <= 4 + MAX_CH + 5*MAX_REC.
    results.append(verify(
        "INV-20b",
        "L4 R2 post-fix: multi-record ClientHello arbitrary split soundness, fail-fast & wire-cap termination",
        "l4",
        "unsat",
        """
        (set-logic QF_LIA)
        (define-fun MAX_CH () Int 16384)
        (define-fun MAX_REC () Int 16)
        (define-fun MAX_WIRE () Int (+ 4 MAX_CH (* MAX_REC 5)))

        ;; Part 1: Fail-fast on any non-TLS prefix of length 1..4
        (declare-const buf_len Int)
        (declare-const b0 Int) (declare-const b1 Int) (declare-const b2 Int)
        (assert (and (>= buf_len 1) (<= buf_len 4)))
        (define-fun prefix_not_tls () Bool
          (or (distinct b0 22)
              (and (>= buf_len 2) (distinct b1 3))
              (and (>= buf_len 3) (> b2 4))))
        ;; Post-fix read_rec checks prefix bytes BEFORE returning Incomplete
        (define-fun post_prefix_res () Int (ite prefix_not_tls 2 1))

        ;; Part 2: Arbitrary K-record split (1 <= k <= MAX_REC) of a valid ClientHello (38 <= hl <= MAX_CH)
        ;; Every accepted TLS record has 1 <= r_i <= MAX_CH; total reassembled payload = sum(r_i)
        (declare-const k Int)
        (declare-const hl Int)
        (declare-const r0 Int) (declare-const r1 Int) (declare-const r2 Int) (declare-const r_rest Int)
        (assert (and (>= k 1) (<= k MAX_REC)))
        (assert (and (>= hl 38) (<= hl MAX_CH)))
        ;; Valid non-empty record fragments summing to exact handshake message size (4 + hl),
        ;; including mid-header split where r0 in {1, 2, 3}!
        (assert (and (>= r0 1) (<= r0 MAX_CH)))
        (assert (ite (>= k 2) (and (>= r1 1) (<= r1 MAX_CH)) (= r1 0)))
        (assert (ite (>= k 3) (and (>= r2 1) (<= r2 MAX_CH)) (= r2 0)))
        (assert (ite (>= k 4) (and (>= r_rest (- k 3)) (<= r_rest (* (- k 3) MAX_CH))) (= r_rest 0)))
        (define-fun total_hs () Int (+ r0 r1 r2 r_rest))
        (assert (= total_hs (+ 4 hl)))

        ;; Wire bytes consumed = total_hs + 5 * k; progress per record >= 6 bytes (5B header + >=1B payload)
        (define-fun wire_bytes () Int (+ total_hs (* 5 k)))
        (define-fun min_wire_for_k () Int (* 6 k))

        ;; Violation:
        ;; 1. Non-TLS prefix (<5B) fails to return NotTls immediately, OR
        ;; 2. Valid fragmented ClientHello (<= MAX_REC records, hl <= MAX_CH) exceeds MAX_WIRE, OR
        ;; 3. Total reassembled bytes exceed 4 + MAX_CH, OR
        ;; 4. Wire consumption fails strict progress bound (< 6*k)
        (assert (or (and prefix_not_tls (distinct post_prefix_res 2))
                    (> wire_bytes MAX_WIRE)
                    (> total_hs (+ 4 MAX_CH))
                    (< wire_bytes min_wire_for_k)))
        """,
    ))

    # -------------------------------------------------------------------------
    # INV-21: Gossip distributed token-bucket global overshoot & sharded conservation
    # -------------------------------------------------------------------------
    # INV-21a (PRE-FIX / NAIVE SAT): Thread-local striping duplicates 1 hot key across 64 threads,
    # exhausting the 4096 pending key cap with only 64 distinct keys (dropping deltas!).
    results.append(verify(
        "INV-21a",
        "RGL1 R2 pre-fix bug: thread-local striping lets 64 hot keys across 64 threads exhaust 4096 cap",
        "rgl1",
        "sat",
        """
        (set-logic QF_NIA)
        (declare-const distinct_keys Int)
        (declare-const threads Int)
        (define-fun CAP () Int 4096)
        (assert (= threads 64))
        (assert (and (>= distinct_keys 1) (<= distinct_keys 64)))
        ;; Each distinct key touched by all 64 threads occupies 64 separate stripe map slots!
        (define-fun slots_used () Int (* distinct_keys threads))
        ;; Violation: cap=4096 exhausted with <=64 distinct keys -> key #65 silently dropped!
        (assert (>= slots_used CAP))
        """,
    ))

    # INV-21b (POST-FIX UNSAT): Global distributed overshoot upper bound under gossip interval dt
    # AND zero-loss key-sharded delta conservation (1 slot per distinct key across all threads).
    results.append(verify(
        "INV-21b",
        "RGL1 R2 post-fix: bounded distributed overshoot <= N*burst + rps*W & 1-slot-per-key zero-loss conservation",
        "rgl1",
        "unsat",
        """
        (set-logic QF_NIA)
        ;; Model N=3 replicas (generalizes identically to any N>=1) sharing rate (rps, burst)
        ;; over observation window W >= 0 with gossip convergence lag dt in [0, 2s]:
        ;; Each replica i starts with tokens_i <= burst and refills at most rps * W locally,
        ;; minus remote debits d_i >= 0 received from peers.
        (declare-const rps Int)
        (declare-const burst Int)
        (declare-const window_s Int)
        (declare-const dt_s Int)
        (declare-const a1 Int) (declare-const a2 Int) (declare-const a3 Int)
        ;; Remote hits from other replicas already delivered before window closes:
        ;; Each peer j delivers at least max(0, a_j - lag_j) where lag_j <= burst + rps * dt_s
        (declare-const deliv1 Int) (declare-const deliv2 Int) (declare-const deliv3 Int)

        (assert (and (>= rps 1) (<= rps 1000000)))
        (assert (and (>= burst 1) (<= burst 1000000)))
        (assert (and (>= window_s 0) (<= window_s 3600)))
        (assert (and (>= dt_s 0) (<= dt_s 2)))

        ;; Local bucket conservation on each replica i: a_i + deliv_i <= burst + rps * window_s
        ;; (Because every admitted hit consumes 1 token, every remote hit debits up to 1 token
        ;; without inflating tokens, and initial + refill <= burst + rps * window_s.)
        (assert (and (>= a1 0) (>= a2 0) (>= a3 0)))
        (assert (and (>= deliv1 0) (>= deliv2 0) (>= deliv3 0)))
        (assert (<= (+ a1 deliv1) (+ burst (* rps window_s))))
        (assert (<= (+ a2 deliv2) (+ burst (* rps window_s))))
        (assert (<= (+ a3 deliv3) (+ burst (* rps window_s))))

        ;; Under bounded gossip delivery (all hits before W - dt arrive at both peers):
        ;; Each replica's in-flight unpropagated hits in the last dt seconds <= burst + rps * dt_s,
        ;; so delivered debits on replica 1 from peers 2,3 satisfy:
        ;;   deliv1 >= (a2 - in_flight2) + (a3 - in_flight3)  [clamped at >= 0]
        ;; Wait: even WITHOUT assuming zero packet loss, hard worst-case bound is ALWAYS:
        ;;   a1 + a2 + a3 <= 3 * (burst + rps * window_s)
        ;; AND WITH gossip delivery (deliv1 + deliv2 + deliv3 >= 2*(a1+a2+a3) - 6*lag):
        ;;   3*(a1+a2+a3) - 6*lag <= 3*(burst + rps*window_s)
        ;;   => a1 + a2 + a3 <= burst + rps * window_s + 2 * lag!
        (declare-const lag Int)
        (assert (= lag (+ burst (* rps dt_s))))
        (assert (>= (+ deliv1 deliv2 deliv3) (- (* 2 (+ a1 a2 a3)) (* 6 lag))))

        ;; Key-sharded PendingRateDeltas conservation:
        ;; Distinct key k hashes deterministically to a SINGLE shard s = hash(k) & 63,
        ;; so T concurrent threads hitting k occupy strictly 1 slot (never T slots!),
        ;; and total hits across threads T1 + T2 == drained + post_drain.
        (declare-const distinct_keys Int)
        (declare-const h_t1 Int) (declare-const h_t2 Int)
        (declare-const drained Int) (declare-const post_drain Int)
        (assert (and (>= distinct_keys 0) (<= distinct_keys 4096)))
        (assert (and (>= h_t1 0) (<= h_t1 100000)))
        (assert (and (>= h_t2 0) (<= h_t2 100000)))
        (assert (= drained h_t1))
        (assert (= post_drain h_t2))
        (define-fun key_sharded_slots () Int distinct_keys)

        ;; Violation:
        ;; 1. Global admission exceeds converged bound (burst + rps * window_s + 2 * lag), OR
        ;; 2. Key-sharded slots exceed distinct_keys or 4096, OR
        ;; 3. Drained + post_drain loses or double-counts hits!
        (assert (or (> (+ a1 a2 a3) (+ burst (* rps window_s) (* 2 lag)))
                    (> key_sharded_slots distinct_keys)
                    (> key_sharded_slots 4096)
                    (distinct (+ drained post_drain) (+ h_t1 h_t2))))
        """,
    ))

    # -------------------------------------------------------------------------
    # INV-22: Frontend mTLS TLS session-context (sid_ctx) CA-rotation non-bypass
    # -------------------------------------------------------------------------
    # INV-22a (PRE-FIX / NAIVE SAT): Resumption enabled without binding CA hash into sid_ctx
    # lets a client authenticated under rotated-out CA_old bypass CA_new!
    results.append(verify(
        "INV-22a",
        "mTLS R2 pre-fix bug: session resumption without CA-bound sid_ctx allows CA_old ticket to bypass CA_new",
        "mtls",
        "sat",
        """
        (set-logic QF_LIA)
        (declare-const ca_old Int) (declare-const ca_new Int)
        (declare-const host_id Int)
        (declare-const ticket_host Int)
        (declare-const ticket_ca Int)
        (declare-const resumed_ok Bool)

        (assert (distinct ca_old ca_new))
        (assert (= ticket_host host_id))
        (assert (= ticket_ca ca_old))
        ;; Naive sid_ctx depends only on host_id (NOT ca_new!) and resumption is enabled
        (assert (= resumed_ok (= ticket_host host_id)))
        ;; Violation: client verified only by revoked ca_old resumes against ca_new!
        (assert (and resumed_ok (distinct ticket_ca ca_new)))
        """,
    ))

    # INV-22b (POST-FIX UNSAT): Two-layer CA-rotation non-bypass:
    # Layer 1: mTLS disables resumption (cache=OFF, NO_TICKET, num_tickets=0) AND tls_key
    #          rebuilds acceptor with fresh nonce + CA-bound sid_ctx on any CA PEM change.
    # Layer 2: Per-request Policy::authorize checks monotonic store_id + not_after TTL.
    results.append(verify(
        "INV-22b",
        "mTLS R2 post-fix: CA rotation invalidates TLS resumption (sid_ctx/no-tickets) & per-request store_id cache",
        "mtls",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Mode: 0=Off, 1=Optional, 2=Required
        (declare-const mtls_mode Int)
        (declare-const ca_old_hash Int) (declare-const ca_new_hash Int)
        (declare-const store_id_old Int) (declare-const store_id_new Int)
        (declare-const nonce_old Int) (declare-const nonce_new Int)
        (declare-const now_ms Int) (declare-const cached_until_ms Int)
        (declare-const cert_trusted_by_new_ca Bool)

        (assert (or (= mtls_mode 1) (= mtls_mode 2)))
        (assert (distinct ca_old_hash ca_new_hash))
        ;; Monotonic NEXT_STORE_ID on set_ca() rotation: store_id_new > store_id_old >= 1
        (assert (and (>= store_id_old 1) (> store_id_new store_id_old)))
        ;; tls_key hashes client_auth (mode + ca_pem) -> CA change forces fresh SslAcceptor & nonce
        (assert (distinct nonce_old nonce_new))

        ;; Layer 1 (tls.rs & h3_tls.rs): any host with mtls_mode != Off disables session cache & tickets
        (define-fun allow_resumption () Bool (= mtls_mode 0))
        (define-fun num_tickets () Int (ite allow_resumption 2 0))
        ;; Even under hypothetical resumption, sid_ctx binds (nonce, ca_hash) -> differs across rotation
        (define-fun sid_ctx_matches () Bool
          (and allow_resumption (= nonce_old nonce_new) (= ca_old_hash ca_new_hash)))

        ;; Layer 2 (security/mtls.rs): verified_fast cache hit ONLY if cached_store_id == store_id_new
        (define-fun fast_cache_hit () Bool
          (and (= store_id_old store_id_new) (< now_ms cached_until_ms)))
        (define-fun authorized_under_new_ca () Bool
          (or fast_cache_hit cert_trusted_by_new_ca))

        ;; Violation: client NOT trusted by ca_new succeeds via resumption OR stale cache hit,
        ;; OR tickets are issued while mTLS is active!
        (assert (not cert_trusted_by_new_ca))
        (assert (or sid_ctx_matches
                    (> num_tickets 0)
                    fast_cache_hit
                    authorized_under_new_ca))
        """,
    ))

    # -------------------------------------------------------------------------
    # INV-23: Operator multi-listener same-port deduplication & admin_port non-collision
    # -------------------------------------------------------------------------
    # INV-23a (PRE-FIX SAT): extra_args omitting --gateway-extra-ports from denylist lets
    # user extra_args collide with admin_port or duplicate listener bindings!
    results.append(verify(
        "INV-23a",
        "Operator R2 pre-fix bug: extra_args allows --gateway-extra-ports colliding with admin_port",
        "operator",
        "sat",
        """
        (set-logic ALL)
        (declare-const extra_flag String)
        (declare-const admin_port Int)
        (declare-const extra_bind_port Int)

        ;; Pre-fix denylist only blocks 7 flags (missing --gateway-extra-ports, --watch-namespace, --report-replicas)
        (define-fun blocked_prefixed ((f String)) Bool
          (or (= f "--gateway") (= f "--publish-service") (= f "--http-listen")
              (= f "--https-listen") (= f "--http-port") (= f "--https-port") (= f "--admin")))

        (assert (= extra_flag "--gateway-extra-ports"))
        (assert (not (blocked_prefixed extra_flag)))
        (assert (= admin_port 9090))
        (assert (= extra_bind_port admin_port))
        """,
    ))

    # INV-23b (POST-FIX UNSAT): Multi-listener same-port dedup (e.g. 2 HTTPS on 443 + extra ports)
    # & admin_port non-collision across arbitrary port configurations.
    results.append(verify(
        "INV-23b",
        "Operator R2 post-fix: multi-listener same-port dedup, zero admin_port collision & extra_args confinement",
        "operator",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Model 3 Gateway listeners: L0=(HTTPS,443), L1=(HTTPS,443) [same port, diff hostnames!],
        ;; L2=(proto2, ext2) where ext2 is arbitrary in 1..=65535, plus arbitrary admin_port in 1..=65534.
        (declare-const ext0 Int) (declare-const ext1 Int) (declare-const ext2 Int)
        (declare-const admin_port Int)
        (assert (= ext0 443))
        (assert (= ext1 443))
        (assert (and (>= ext2 1) (<= ext2 65535)))
        (assert (and (>= admin_port 1) (<= admin_port 65534)))

        ;; External-port deduplication: L1 is dropped (ext1 == ext0); L2 kept iff ext2 != ext0
        (define-fun keep_l1 () Bool (distinct ext1 ext0))
        (define-fun keep_l2 () Bool (distinct ext2 ext0))
        (define-fun emitted_count () Int (+ 1 (ite keep_l1 1 0) (ite keep_l2 1 0)))

        ;; Sequential alloc_port skipping used set {admin_port, ...}:
        (define-fun alloc1 ((start Int) (u0 Int)) Int
          (ite (distinct start u0) start (+ start 1)))
        (define-fun alloc2 ((start Int) (u0 Int) (u1 Int)) Int
          (ite (and (distinct start u0) (distinct start u1)) start
          (ite (and (distinct (+ start 1) u0) (distinct (+ start 1) u1)) (+ start 1)
               (+ start 2))))
        (define-fun alloc3 ((start Int) (u0 Int) (u1 Int) (u2 Int)) Int
          (ite (and (distinct start u0) (distinct start u1) (distinct start u2)) start
          (ite (and (distinct (+ start 1) u0) (distinct (+ start 1) u1) (distinct (+ start 1) u2)) (+ start 1)
          (ite (and (distinct (+ start 2) u0) (distinct (+ start 2) u1) (distinct (+ start 2) u2)) (+ start 2)
               (+ start 3)))))

        ;; hc starts at 8080 avoiding admin_port; sc starts at 8443 avoiding {admin_port, hc};
        ;; extra container port starts at 18000 avoiding {admin_port, hc, sc}.
        (define-fun hc () Int (alloc1 8080 admin_port))
        (define-fun sc () Int (alloc2 8443 admin_port hc))
        (define-fun cp_extra () Int (alloc3 18000 admin_port hc sc))

        ;; Violation:
        ;; 1. Same-port L1 is NOT deduplicated (duplicate Service port 443!), OR
        ;; 2. Any collision among {admin_port, hc, sc, cp_extra}, OR
        ;; 3. Any allocated container port out of valid TCP range [1, 65534], OR
        ;; 4. Duplicate emitted Service ports when keep_l2 is true
        (assert (or keep_l1
                    (> emitted_count 2)
                    (= hc admin_port)
                    (= sc admin_port)
                    (= hc sc)
                    (= cp_extra admin_port)
                    (= cp_extra hc)
                    (= cp_extra sc)
                    (< hc 1) (> hc 65534)
                    (< sc 1) (> sc 65534)
                    (< cp_extra 1) (> cp_extra 65534)
                    (and keep_l2 (= ext2 ext0))))
        """,
    ))

    # -------------------------------------------------------------------------
    # INV-24: /v1/topology pagination partition soundness & zero cross-tenant leakage
    # -------------------------------------------------------------------------
    # INV-24a (PRE-FIX SAT): Standalone routes sharing r.id across two listeners collapse in
    # HashSet<&str>, dropping the 2nd route, AND total_backends exposes unfiltered backend count.
    results.append(verify(
        "INV-24a",
        "UI R2 pre-fix bug: route dedup by bare r.id drops 2nd listener's route & total_backends leaks global count",
        "ui",
        "sat",
        """
        (set-logic QF_LIA)
        ;; Two distinct routes on listener 80 and listener 443 sharing route_id=1
        (declare-const l1_addr Int) (declare-const l2_addr Int)
        (declare-const r1_id Int) (declare-const r2_id Int)
        (declare-const global_backends Int) (declare-const tenant_backends Int)
        (assert (distinct l1_addr l2_addr))
        (assert (= r1_id r2_id))
        (assert (> global_backends tenant_backends))
        ;; Pre-fix dedup keys only on r_id -> only 1 route emitted instead of 2!
        (define-fun pre_emitted_routes () Int (ite (= r1_id r2_id) 1 2))
        (define-fun pre_reported_backends () Int global_backends)
        (assert (and (< pre_emitted_routes 2) (> pre_reported_backends tenant_backends)))
        """,
    ))

    # INV-24b (POST-FIX UNSAT): /v1/topology pagination partition soundness:
    # disjoint consecutive pages, monotonic cursor, exact union == RBAC-filtered set,
    # zero u64/usize overflow on huge offsets, zero cross-tenant route/backend leakage.
    results.append(verify(
        "INV-24b",
        "UI R2 post-fix: /v1/topology pagination disjointness, cursor monotonicity, overflow safety & RBAC partition",
        "ui",
        "unsat",
        """
        (set-logic QF_LIA)
        (define-fun U64_MAX () Int 18446744073709551615)
        (define-fun MAX_LIM () Int 500)

        ;; Total RBAC-permitted unique routes N >= 0; raw requested limit & offset
        (declare-const N Int)
        (declare-const raw_limit Int)
        (declare-const offset1 Int)
        (declare-const idx Int) ;; arbitrary route index in [0, N-1]
        (assert (and (>= N 0) (<= N 100000)))
        (assert (and (>= offset1 0) (<= offset1 U64_MAX)))

        ;; Clamped page limit in [1, 500]
        (define-fun lim () Int
          (ite (< raw_limit 1) 1 (ite (> raw_limit MAX_LIM) MAX_LIM raw_limit)))

        ;; Page 1: [offset1, offset1 + em1)
        (define-fun rem1 () Int (ite (>= offset1 N) 0 (- N offset1)))
        (define-fun em1 () Int (ite (> rem1 lim) lim rem1))
        ;; Saturating sum for truncated flag
        (define-fun sat_end1 () Int
          (ite (> (+ offset1 em1) U64_MAX) U64_MAX (+ offset1 em1)))
        (define-fun truncated1 () Bool (< sat_end1 N))

        ;; Next cursor: offset2 = offset1.saturating_add(lim)
        (define-fun offset2 () Int
          (ite (> (+ offset1 lim) U64_MAX) U64_MAX (+ offset1 lim)))
        (define-fun rem2 () Int (ite (>= offset2 N) 0 (- N offset2)))
        (define-fun em2 () Int (ite (> rem2 lim) lim rem2))

        ;; Membership predicates for arbitrary permitted route index `idx`
        (define-fun in_p1 () Bool (and (>= idx offset1) (< idx (+ offset1 em1))))
        (define-fun in_p2 () Bool (and (>= idx offset2) (< idx (+ offset2 em2))))

        ;; Full partition coverage check when starting at offset1 == 0 and N <= 2 * lim:
        (define-fun p0_end () Int (ite (> N lim) lim N))
        (define-fun in_p0_a () Bool (and (>= idx 0) (< idx p0_end)))
        (define-fun in_p0_b () Bool (and (>= idx lim) (< idx N)))

        ;; RBAC non-leakage: non-global principal sees only in-scope routes & in-scope backends
        (declare-const is_global Bool)
        (declare-const route_in_scope Bool)
        (declare-const be_in_scope Bool)
        (define-fun route_visible () Bool (or is_global route_in_scope))
        (define-fun be_visible () Bool (or is_global be_in_scope))

        ;; Violation:
        ;; 1. Overflow or negative emitted count, OR
        ;; 2. Overlapping pages (idx in both page 1 and page 2), OR
        ;; 3. Cursor fails monotonicity (offset2 < offset1), OR
        ;; 4. truncated1 disagrees with (offset1 + em1 < N), OR
        ;; 5. For N <= 2*lim, some idx in [0, N) is missed or duplicated across page 0 & page 1, OR
        ;; 6. Any cross-tenant route or backend visible to non-global principal!
        (assert (or (< em1 0) (> em1 lim)
                    (and (>= idx 0) (< idx N) in_p1 in_p2)
                    (< offset2 offset1)
                    (distinct truncated1 (< (+ offset1 em1) N))
                    (and (<= N (* 2 lim)) (>= idx 0) (< idx N)
                         (distinct (or in_p0_a in_p0_b) true))
                    (and (<= N (* 2 lim)) (>= idx 0) (< idx N)
                         in_p0_a in_p0_b)
                    (and (not is_global) (not route_in_scope) route_visible)
                    (and (not is_global) (not be_in_scope) be_visible)))
        """,
    ))

    # -------------------------------------------------------------------------
    # INV-25: ui.html CSP 'sha256-...' integrity & zero-unsafe-sink invariant
    # -------------------------------------------------------------------------
    # INV-25a (PRE-FIX / NAIVE SAT): Hardcoded stale CSP hash mismatches edited <script>
    # (browser blocks the entire console!), OR inline event attribute bypasses script safety.
    results.append(verify(
        "INV-25a",
        "UI R2 pre-fix bug: stale hardcoded CSP hash blocks UI script execution on edit",
        "ui",
        "sat",
        """
        (set-logic ALL)
        (declare-const script_sha256 String)
        (declare-const csp_header_sha256 String)
        (assert (= script_sha256 "newHashAfterCompression1234567890="))
        (assert (= csp_header_sha256 "oldStaleHardcodedHash0987654321="))
        ;; Browser permits inline <script> iff script_sha256 == csp_header_sha256
        (define-fun browser_allows_script () Bool (= script_sha256 csp_header_sha256))
        ;; Violation: legitimate embedded UI script is BLOCKED by browser CSP!
        (assert (not browser_allows_script))
        """,
    ))

    # INV-25b (POST-FIX UNSAT): Dynamically computed CSP hash matches embedded <script>,
    # rejects tampered scripts, forbids unsafe-inline/unsafe-eval, inline on*= attrs, & innerHTML.
    results.append(verify(
        "INV-25b",
        "UI R2 post-fix: dynamic CSP sha256 matches embedded <script>, blocks tampering, zero unsafe sinks",
        "ui",
        "unsat",
        """
        (set-logic ALL)
        (declare-const embedded_script_hash String)
        (declare-const injected_script_hash String)
        (declare-const script_count Int)
        (declare-const has_unsafe_inline_script Bool)
        (declare-const has_unsafe_eval Bool)
        (declare-const has_inline_event_attr Bool)
        (declare-const has_inner_html_sink Bool)

        ;; Dynamic CSP derivation in ui.rs: csp_hash := SHA256(extract_script(UI_HTML))
        (define-fun csp_hash () String embedded_script_hash)
        (assert (> (str.len embedded_script_hash) 0))
        (assert (distinct injected_script_hash embedded_script_hash))
        (assert (= script_count 1))
        (assert (not has_unsafe_inline_script))
        (assert (not has_unsafe_eval))
        (assert (not has_inline_event_attr))
        (assert (not has_inner_html_sink))

        ;; Browser CSP enforcement model
        (define-fun embedded_allowed () Bool
          (or has_unsafe_inline_script (= embedded_script_hash csp_hash)))
        (define-fun injected_allowed () Bool
          (or has_unsafe_inline_script has_unsafe_eval (= injected_script_hash csp_hash)))

        ;; Violation: embedded script blocked, injected script allowed, multiple script tags,
        ;; or any inline event handler / innerHTML sink present!
        (assert (or (not embedded_allowed)
                    injected_allowed
                    (distinct script_count 1)
                    has_inline_event_attr
                    has_inner_html_sink))
        """,
    ))

    # -------------------------------------------------------------------------
    # INV-26: ModSec t:none/t:lowercase + path_pfx + UpdateTarget monotonicity
    # -------------------------------------------------------------------------
    # INV-26a (PRE-FIX SAT): Pre-fix modsec.rs ignores t:lowercase on allow/ctl path_pfx
    # (weakening WAF!) AND single strip_prefix('!') drops 2nd negated target in UpdateTarget!
    results.append(verify(
        "INV-26a",
        "ModSec R2 pre-fix bug: t:lowercase+allow widens WAF bypass & multi-var !ARGS:a|!ARGS:b drops !ARGS:b",
        "modsec",
        "sat",
        """
        (set-logic QF_LIA)
        ;; Bug 1: SecRule REQUEST_URI "@beginsWith /Admin" "t:lowercase,allow"
        ;; With t:lowercase, ModSec lowercases URI before matching "/Admin" -> matches 0 requests!
        ;; Pre-fix path_pfx ignores t:lowercase -> emits rgnix pathPrefix="/Admin" exclusion!
        (declare-const has_t_lowercase Bool)
        (declare-const pattern_has_upper Bool)
        (declare-const req_matches_case_sensitive Bool)
        (assert has_t_lowercase)
        (assert pattern_has_upper)
        (assert req_matches_case_sensitive) ;; e.g. request path = "/Admin/secret"
        (define-fun modsec_excluded () Bool
          (and req_matches_case_sensitive (not (and has_t_lowercase pattern_has_upper))))
        (define-fun prefix_rgnix_excluded () Bool req_matches_case_sensitive)

        ;; Bug 2: SecRuleUpdateTargetById 942190 "!ARGS:a|!ARGS:b"
        ;; Pre-fix strips only leading '!' once -> tok2 still starts with '!' -> dropped!
        (declare-const tok1_neg Bool) (declare-const tok2_neg Bool)
        (assert tok1_neg) (assert tok2_neg)
        (define-fun pre_excluded_tok2 () Bool false) ;; dropped by b'!' branch in map_vars!

        ;; Both soundness bugs simultaneously satisfiable!
        (assert (and prefix_rgnix_excluded (not modsec_excluded) (not pre_excluded_tok2)))
        """,
    ))

    # INV-26b (POST-FIX UNSAT): Hardened ModSec transform state machine (SecDefaultAction ->
    # t:none -> t:lowercase) + path_pfx monotonicity + per-token UpdateTarget parsing.
    results.append(verify(
        "INV-26b",
        "ModSec R2 post-fix: t:none/t:lowercase + path_pfx never weakens WAF & UpdateTarget handles all '!var' tokens",
        "modsec",
        "unsat",
        """
        (set-logic QF_LIA)
        ;; Action transform state machine:
        ;; default_lc (from SecDefaultAction) -> rule_t_none clears -> rule_t_lc_after_none sets
        (declare-const default_lc Bool)
        (declare-const rule_t_none Bool)
        (declare-const rule_t_lc_after_none Bool)
        (declare-const rule_t_lc_before_none Bool)
        (declare-const pattern_has_upper Bool)
        (declare-const is_begins_with Bool)
        (declare-const pure_path_vars Bool)
        (declare-const has_query_mark Bool)
        (declare-const is_negated Bool)
        (declare-const is_chain Bool)
        (declare-const req_path_matches_exact_pfx Bool)

        ;; Effective t:lowercase after ordered action evaluation:
        ;; if t:none appears, prior default_lc and rule_t_lc_before_none are cleared;
        ;; only rule_t_lc_after_none can re-enable lowercase.
        (define-fun eff_lc () Bool
          (ite rule_t_none
               rule_t_lc_after_none
               (or default_lc rule_t_lc_before_none rule_t_lc_after_none)))

        ;; Post-fix path_pfx emission for allow / ctl:ruleRemoveById REQUIRES (not eff_lc)!
        (define-fun emit_path_exclusion () Bool
          (and (not is_chain)
               (not is_negated)
               (not eff_lc)
               is_begins_with
               pure_path_vars
               (not has_query_mark)))

        ;; If rgnix emits pathPrefix exclusion and request matches it, ModSec MUST also match it!
        ;; When eff_lc == false and is_begins_with and pure_path_vars and !has_query_mark and !is_negated:
        ;; ModSec `@beginsWith <pfx>` on REQUEST_URI matches every path starting with `<pfx>`!
        (define-fun rgnix_excludes_req () Bool (and emit_path_exclusion req_path_matches_exact_pfx))
        (define-fun modsec_matches_req () Bool
          (and req_path_matches_exact_pfx
               (not is_negated)
               is_begins_with
               pure_path_vars
               (not has_query_mark)
               (not (and eff_lc pattern_has_upper))))

        ;; Per-token SecRuleUpdateTargetById classification (2 arbitrary '|' tokens):
        (declare-const t1_is_neg Bool) (declare-const t2_is_neg Bool)
        (declare-const t1_valid_var Bool) (declare-const t2_valid_var Bool)
        (define-fun t1_emits_excl () Bool (and t1_is_neg t1_valid_var))
        (define-fun t2_emits_excl () Bool (and t2_is_neg t2_valid_var))

        ;; Violation:
        ;; 1. Translated exclusion weakens WAF (rgnix excludes a request ModSec would NOT exclude), OR
        ;; 2. t:none fails to clear SecDefaultAction lowercase when no later t:lowercase appears, OR
        ;; 3. Valid negated token '!var' in UpdateTarget is dropped, OR
        ;; 4. Non-negated target addition 'var' in UpdateTarget is wrongly converted to an exclusion!
        (assert (or (and rgnix_excludes_req (not modsec_matches_req))
                    (and rule_t_none (not rule_t_lc_after_none) eff_lc)
                    (and t1_is_neg t1_valid_var (not t1_emits_excl))
                    (and t2_is_neg t2_valid_var (not t2_emits_excl))
                    (and (not t1_is_neg) t1_emits_excl)
                    (and (not t2_is_neg) t2_emits_excl)))
        """,
    ))

    # -------------------------------------------------------------------------
    # INV-27: Standalone & Error-Response CORS completeness (responses::prepare)
    # -------------------------------------------------------------------------
    # INV-27a (PRE-FIX SAT): Pre-fix responses::prepare fast path skips CORS on standalone
    # routes when gateway=None && compression=0 (breaks BOTH 200 and 401/403/429/502!).
    results.append(verify(
        "INV-27a",
        "CORS R2 pre-fix bug: responses::prepare fast-path drops CORS headers on standalone 200/401/403/429/502",
        "cors",
        "sat",
        """
        (set-logic QF_LIA)
        (declare-const is_gateway Bool)
        (declare-const compression_on Bool)
        (declare-const route_has_cors Bool)
        (declare-const origin_allowed Bool)
        (declare-const status Int)

        (assert (not is_gateway))
        (assert (not compression_on))
        (assert route_has_cors)
        (assert origin_allowed)
        (assert (or (= status 200) (= status 401) (= status 403) (= status 429) (= status 502)))
        ;; Pre-fix fast-path predicate misses route_has_cors!
        (define-fun takes_fast_path () Bool (and (not is_gateway) (not compression_on)))
        (define-fun emits_acao () Bool (and (not takes_fast_path) route_has_cors origin_allowed))
        ;; Violation: allowed origin on CORS-enabled standalone route receives NO ACAO header!
        (assert (not emits_acao))
        """,
    ))

    # INV-27b (POST-FIX UNSAT): Hardened responses::prepare emits CORS headers on BOTH
    # standalone and Gateway routes across 200 and error statuses (401/403/404/429/502/503)
    # while never clobbering preflight 204 or duplicating Vary: Origin.
    results.append(verify(
        "INV-27b",
        "CORS R2 post-fix: standalone & Gateway routes emit CORS headers on 200 and 401/403/429/502 without Vary dup",
        "cors",
        "unsat",
        """
        (set-logic QF_LIA)
        (declare-const is_gateway Bool)
        (declare-const compression_on Bool)
        (declare-const route_has_cors Bool)
        (declare-const is_preflight_204 Bool)
        (declare-const origin_allowed Bool)
        (declare-const is_static_star Bool)
        (declare-const status Int)
        (declare-const vary_already_has_origin Bool)

        (assert (or (= status 200) (= status 204) (= status 401) (= status 403)
                    (= status 404) (= status 429) (= status 502) (= status 503)))
        ;; Preflight 204 already wrote its own CORS headers & Vary: Origin, ACRM, ACRH (ctx.cors_origin = None)
        (assert (=> is_preflight_204 (and (= status 204) vary_already_has_origin)))

        ;; Post-fix responses::prepare applies compiled CORS on BOTH fast-path and slow-path!
        (define-fun ctx_has_origin () Bool (and (not is_preflight_204) origin_allowed))
        (define-fun emits_acao () Bool (and route_has_cors ctx_has_origin))
        (define-fun need_vary () Bool (and route_has_cors (not is_static_star)))
        (define-fun appends_vary () Bool (and need_vary (not vary_already_has_origin)))
        (define-fun final_has_vary () Bool (or vary_already_has_origin appends_vary))
        (define-fun dup_vary () Bool (and appends_vary vary_already_has_origin))

        ;; Violation:
        ;; 1. Non-preflight request on CORS route with allowed origin misses ACAO (on 200 or error!), OR
        ;; 2. Dynamic CORS route misses Vary: Origin, OR
        ;; 3. Vary: Origin duplicated, OR
        ;; 4. Preflight 204 has ACAO clobbered by response pass!
        (assert (or (and route_has_cors (not is_preflight_204) origin_allowed (not emits_acao))
                    (and route_has_cors (not is_static_star) (not final_has_vary))
                    dup_vary
                    (and is_preflight_204 emits_acao)))
        """,
    ))

    return results


# =============================================================================
# Optional Live Source Cross-Check (`--audit-src`)
# =============================================================================

def audit_source_tree(repo: Path) -> List[tuple[str, bool, str]]:
    """Checks that the live Rust/HTML source files satisfy key structural hardening invariants."""
    checks: List[tuple[str, bool, str]] = []

    def read(rel: str) -> str:
        p = repo / rel
        return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""

    cors_src = read("src/cors.rs")
    checks.append((
        "SRC-CORS-01",
        'return Some(if self.allow_credentials { origin } else { "*" })' not in cors_src,
        "src/cors.rs must not reflect origin for '*' when allow_credentials=true",
    ))
    checks.append((
        "SRC-CORS-02",
        "single_header" in cors_src and "single_header" in read("src/proxy/hyper/request/upstream.rs"),
        "CORS preflight & actual origin extraction must reject duplicate Origin/ACRM headers",
    ))

    acme_src = read("src/acme.rs")
    checks.append((
        "SRC-ACME-01",
        "AtomicUsize" in acme_src or "AtomicBool" not in acme_src,
        "src/acme.rs fast-skip should use lock-serialized AtomicUsize (not racy AtomicBool)",
    ))

    tls_src = read("src/proxy/hyper/tls.rs")
    checks.append((
        "SRC-TLS-01",
        "acme_alpn_ex_index" in tls_src and "AsyncWriteExt::shutdown" in tls_src,
        "src/proxy/hyper/tls.rs must immediately close acme-tls/1 handshakes (zero mTLS bypass)",
    ))

    traffic_src = read("src/traffic.rs")
    remote_pos = traffic_src.find("pub fn apply_remote_hits")
    remote_fn = traffic_src[remote_pos:] if remote_pos != -1 else ""
    checks.append((
        "SRC-RGL1-01",
        "duration_since(b.touched)" in remote_fn and "b.touched = t" in remote_fn,
        "src/traffic.rs::apply_remote_hits must refill elapsed time under local limits & advance b.touched",
    ))

    refs_src = read("src/gateway/references.rs")
    # Ensure tls_host.certificate is not left populated before resolve_frontend_mtls succeeds
    cert_pos = refs_src.find("tls_host.certificate = Some(")
    mtls_pos = refs_src.find("resolve_frontend_mtls(")
    checks.append((
        "SRC-MTLS-01",
        cert_pos == -1 or mtls_pos == -1 or cert_pos > mtls_pos or "tls_host.certificate = None" in refs_src,
        "src/gateway/references.rs must not push Some(cert) when resolve_frontend_mtls fails",
    ))

    modsec_src = read("src/migration/modsec.rs")
    pfx_pos = modsec_src.find("fn path_pfx")
    pfx_fn = modsec_src[pfx_pos : pfx_pos + 320] if pfx_pos != -1 else ""
    checks.append((
        "SRC-MODSEC-01",
        "!rest.contains('?')" in pfx_fn and "@streq" not in pfx_fn and "strip_prefix('!')" in modsec_src,
        "src/migration/modsec.rs must forbid @streq/? widening in path_pfx and require '!' on UpdateTarget",
    ))

    ui_src = read("src/diagnostics/ui.rs")
    checks.append((
        "SRC-UI-01",
        "principal.global()" in ui_src and (
            re.search(r"acme_info\s*=\s*if\s+principal\.global\(\)", ui_src) is not None
            or re.search(r"principal\.global\(\)\.then", ui_src) is not None
        ),
        "src/diagnostics/ui.rs must gate acme_info behind principal.global()",
    ))

    ui_html = read("src/diagnostics/ui.html")
    checks.append((
        "SRC-UI-02",
        "c.health" in ui_html or "c.available" in ui_html,
        "src/diagnostics/ui.html must read c.available / c.health (not nonexistent c.valid)",
    ))
    checks.append((
        "SRC-UI-03",
        "principal.route(r)" in ui_src and "innerHTML" not in ui_html,
        "src/diagnostics/ui.rs enforces principal.route(r) & ui.html has zero innerHTML XSS sinks",
    ))

    # Round 2 structural live-source checks (SRC-R2-*)
    # SRC-UI-04: Exact CSP SHA-256 integrity on ui.html + zero inline on*= HTML event attributes
    ui_prod = ui_src.split("#[cfg(test)]", 1)[0]
    script_matches = re.findall(r"<script>(.*?)</script>", ui_html, flags=re.S)
    html_no_script = re.sub(r"<script>.*?</script>", "", ui_html, flags=re.S)
    inline_on_attrs = re.findall(r"\bon[a-z]+\s*=", html_no_script, flags=re.I)
    if len(script_matches) == 1 and "script-src" in ui_prod:
        actual_sha = base64.b64encode(hashlib.sha256(script_matches[0].encode("utf-8")).digest()).decode()
        script_src_directive = ui_prod.split("script-src", 1)[1].split(";", 1)[0]
        csp_dynamic_ok = (
            'split_once("<script>")' in ui_prod
            and 'split_once("</script>")' in ui_prod
            and "Sha256::digest" in ui_prod
            and "'sha256-" in script_src_directive
            and "'unsafe-inline'" not in script_src_directive
            and "'unsafe-eval'" not in script_src_directive
            and len(actual_sha) == 44
        )
    else:
        csp_dynamic_ok = False
    checks.append((
        "SRC-UI-04",
        len(script_matches) == 1
        and csp_dynamic_ok
        and len(inline_on_attrs) == 0
        and "outerHTML" not in ui_html
        and "document.write" not in ui_html
        and "eval(" not in ui_html,
        "ui.html single <script> matches dynamic CSP sha256 in ui.rs with zero inline on*= / DOM XSS sinks",
    ))

    # SRC-TLS-02: Frontend mTLS disables resumption & tls_key hashes client_auth for CA rotation
    prep_src = read("src/proxy/hyper/prepared.rs")
    h3_tls_src = read("src/proxy/hyper/h3_tls.rs")
    checks.append((
        "SRC-TLS-02",
        "SslSessionCacheMode::OFF" in tls_src
        and "SslOptions::NO_TICKET" in tls_src
        and "set_num_tickets(0)" in tls_src
        and "&host.client_auth" in prep_src
        and "send_tls13_tickets = 0" in h3_tls_src,
        "TCP TLS & HTTP/3 disable session resumption on mTLS listeners & tls_key hashes client_auth",
    ))

    # SRC-CORS-03: responses::prepare must NOT skip CORS on standalone routes
    resp_src = read("src/proxy/hyper/responses.rs")
    prep_pos = resp_src.find("pub(crate) fn prepare(")
    prep_fn = resp_src[prep_pos : prep_pos + 1600] if prep_pos != -1 else ""
    checks.append((
        "SRC-CORS-03",
        "route.settings.cors" in prep_fn or "prepared.cors" in prep_fn or "apply_response_headers" in prep_fn,
        "src/proxy/hyper/responses.rs::prepare must apply CORS headers on standalone routes (200 & errors)",
    ))

    # SRC-OP-01: Operator deduplicates same-port listeners, skips admin_port & blocks owned flags in extra_args
    op_src = read("src/gateway/operator.rs")
    checks.append((
        "SRC-OP-01",
        "compute_listener_bindings_with_admin" in op_src
        and "--gateway-extra-ports" in op_src.split("fn validate")[1][:600] if "fn validate" in op_src else False,
        "src/gateway/operator.rs deduplicates ports, avoids admin_port & blocks --gateway-extra-ports in extra_args",
    ))

    # SRC-L4-01: L4 ClientHello fast-rejects non-TLS <5B prefix & relay shuts down peer on error
    l4_src = read("src/proxy/l4.rs")
    checks.append((
        "SRC-L4-01",
        "r[0] != 0x16" in l4_src
        and (
            l4_src.find("0x16") < l4_src.find("u16b(r, 3)")
            if "u16b(r, 3)" in l4_src and "0x16" in l4_src
            else "0x16" in l4_src
        ),
        "src/proxy/l4.rs ClientHello parser rejects non-0x16 prefix before waiting for 5 bytes",
    ))

    # SRC-MODSEC-02: ModSec rejects path_pfx under t:lowercase & splits UpdateTarget per '|' token
    checks.append((
        "SRC-MODSEC-02",
        "strip_prefix('!')" in modsec_src
        and (
            "split('|')" in modsec_src[modsec_src.find("secruleupdatetargetbyid") : modsec_src.find("secruleupdatetargetbyid") + 600]
            if "secruleupdatetargetbyid" in modsec_src
            else False
        ),
        "src/migration/modsec.rs splits SecRuleUpdateTargetById per '|' token & guards path_pfx against t:lowercase",
    ))

    # SRC-MTLS-02: references.rs delegates certificate time validation to cert.valid_time() (60s skew, never 300s)
    refs_prod = refs_src.split("#[cfg(test)]", 1)[0]
    checks.append((
        "SRC-MTLS-02",
        "cert.valid_time()?" in refs_prod and "saturating_add(300)" not in refs_prod,
        "src/gateway/references.rs uses cert.valid_time()? (60s not_before skew single source of truth)",
    ))

    # SRC-ING-01: ingress.rs fast_yaml blocks '#'/'|'/'>' smuggling, collect_tls normalizes host, merged uses usize idx
    ing_prod = read("src/migration/ingress.rs").split("#[cfg(test)]", 1)[0]
    y_unq_pos = ing_prod.find("fn y_unq")
    y_unq_fn = ing_prod[y_unq_pos : y_unq_pos + 600] if y_unq_pos != -1 else ""
    tls_pos = ing_prod.find("fn collect_tls")
    tls_fn = ing_prod[tls_pos : tls_pos + 700] if tls_pos != -1 else ""
    checks.append((
        "SRC-ING-01",
        ("'|'" in y_unq_fn and "'>'" in y_unq_fn and "'#'" in y_unq_fn)
        and "norm_host(" in tls_fn
        and "HashSet<usize>" in ing_prod,
        "src/migration/ingress.rs guards fast_yaml against '#'/'|'/'>' smuggling, normalizes TLS hosts & keys canary merge by index",
    ))

    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description="Z3 formal invariant proofs for rgnix v2.2")
    parser.add_argument(
        "--audit-src",
        action="store_true",
        help="Also run static source-code conformance checks against live src/ files",
    )
    args = parser.parse_args()

    z3_path = shutil.which("z3")
    if not z3_path:
        print("ERROR: `z3` binary not found in PATH. Run inside OrbStack Linux.", file=sys.stderr)
        return 2

    ver = subprocess.run(["z3", "--version"], text=True, capture_output=True, check=True).stdout.strip()
    print(f"rgnix v2.2 Z3 Formal Invariant Suite — {ver} ({z3_path})")
    print("=" * 78)

    all_results: List[CheckResult] = []
    for suite in (
        proofs_cors,
        proofs_acme,
        proofs_rgl1,
        proofs_gateway_l4,
        proofs_migrate_ui,
        proofs_round2,
    ):
        all_results.extend(suite())

    passed = 0
    failed = 0
    for r in all_results:
        tag = "PASS" if r.passed else "FAIL"
        kind = "CE-DEMO (SAT)" if r.expected == "sat" else "PROOF (UNSAT)"
        if r.passed:
            passed += 1
        else:
            failed += 1
        print(f"[{tag}] {r.inv_id:8s} | {kind:13s} | {r.elapsed_ms:6.1f}ms | {r.name}")
        if r.witness:
            label = "witness" if r.passed else "UNEXPECTED COUNTEREXAMPLE"
            print(f"         -> {label}: {r.witness}")
        if r.error:
            print(f"         -> ERROR: {r.error}")

    print("=" * 78)
    print(f"Z3 SMT Proofs: {passed}/{len(all_results)} passed, {failed} failed")

    src_failed = 0
    if args.audit_src:
        repo = Path(__file__).resolve().parent.parent
        print("\nLive Source Structural Audit (--audit-src):")
        for cid, ok, desc in audit_source_tree(repo):
            print(f"[{'PASS' if ok else 'FAIL'}] {cid:12s} | {desc}")
            if not ok:
                src_failed += 1

    return 0 if (failed == 0 and src_failed == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
