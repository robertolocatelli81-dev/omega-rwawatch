#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OMEGA-RWAWatch · orchestrator — one cycle with hash-chained long-term memory, a multi-agent council, continuous
improvement of a detection threshold (rollback-guaranteed), and an optional signed evidence pack.

Each run: take a fresh on-chain snapshot, let the council compare it with the previous one, self-tune the supply-move
threshold from the history of run-to-run moves (a new threshold is committed ONLY if it strictly improves
separation; otherwise the incumbent is held), append the cycle to the hash-chained memory, and — if the optional
`omega-evidence` package is installed — write an Ed25519-signed, ledger-anchored evidence pack of the cycle.

Scope: the threshold is a DETECTION threshold on observed moves; nothing here forecasts supply or values the fund.

Run:  python3 rwawatch_orchestrator.py
"""
import errno
import json
import os
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rwawatch as core           # noqa: E402
import rwawatch_agents as agents  # noqa: E402

MEMORY = os.path.join(HERE, "rwawatch_memory.jsonl")
LATEST = os.path.join(HERE, "rwawatch_latest.json")
EVIDENCE_DIR = os.path.join(HERE, "evidence")
KEY_PATH = os.path.expanduser(os.environ.get("RWAWATCH_SIGNING_SEED", "~/.config/omega-rwawatch/signing.seed"))
PQ_KEY_PATH = os.path.expanduser(os.environ.get("RWAWATCH_PQ_KEY", "~/.config/omega-rwawatch/mldsa65.key"))
THR_MIN, THR_MAX, THR_STEP, THR_INIT = 0.25, 20.0, 0.25, 2.0      # % move of total supply between runs


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError(f"duplicate key in a memory record: {sorted({k for k in keys if keys.count(k) > 1})}")
    return dict(pairs)


def load_memory(path):
    """A record with a repeated key is refused: json.loads keeps the last value, so the chain would verify one value
    while the bytes also carry another that a different reader may take (ValueError, the cycle stops)."""
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return [json.loads(line, object_pairs_hook=_no_duplicate_keys) for line in f if line.strip()]
    return []


def save_memory(records, path):
    """Write the hash-chained memory to a temporary file, fsync, then replace atomically: an interruption mid-write
    (timer stopped, disk full, a record that does not serialise) leaves the previous memory intact, never truncated.
    Two cycles running at once each replace the whole file: the later one wins, one cycle may be lost, none is mixed."""
    tmp = f"{path}.{os.getpid()}.tmp"                # one per process: two cycles at once never share a temporary
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:   # LF on every system: the same bytes on Windows
            for r in records:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _series(memory):
    """Run-to-run % moves of the total supply, over the chains assessed in both runs."""
    snaps = [r.get("snapshot") for r in memory if r.get("snapshot")]
    out = []
    for prev, cur in zip(snaps, snaps[1:]):
        common = set(prev["signal"].get("chains_assessed", [])) & set(cur["signal"].get("chains_assessed", []))

        def total(s):
            return sum(t["total_supply"] for c in s["signal"].get("chains", []) if c["chain"] in common
                       for t in c.get("tokens", []) if t["token"] == "BUIDL" and t.get("total_supply") is not None)
        a = total(prev)
        if a > 0:
            out.append(abs(total(cur) - a) / a * 100)
    return out


def _quality(values, thr):
    A = [v for v in values if v >= thr]
    B = [v for v in values if v < thr]
    if len(values) < 4 or len(A) < 2 or len(B) < 2:
        return None
    frac = len(A) / len(values)
    if not (0.05 <= frac <= 0.45):
        return None
    return (statistics.mean(A) - statistics.mean(B)) / (statistics.pstdev(A) + statistics.pstdev(B) + 1e-9)


def _last_threshold(memory):
    for r in reversed(memory):
        if r.get("threshold") is not None:
            return r["threshold"]
    return None


def improve_threshold(memory):
    """Self-tune with a non-regression guarantee: the new threshold only if it strictly beats the incumbent."""
    values = _series(memory)
    if len(values) < 4:
        return THR_INIT, "warmup: not enough history"
    incumbent = _last_threshold(memory) or THR_INIT
    base_q = _quality(values, incumbent)
    best_thr, best_q = incumbent, (base_q if base_q is not None else -1e9)
    t = THR_MIN
    while t <= THR_MAX + 1e-9:
        q = _quality(values, t)
        if q is not None and q > best_q:
            best_thr, best_q = t, q
        t += THR_STEP
    if best_q > -1e9 and (base_q is None or best_q > base_q):
        return round(best_thr, 4), f"tuned -> {round(best_thr, 4)} (q={best_q:.3f})"
    return incumbent, f"hold {incumbent} (no strict improvement)"


def new_key_file(path, make):
    """Create a key file readable by its owner only; `make(p)` writes it at `p` with O_EXCL. POSIX: mode 0o600.
    Windows, where a mode is not an access rule, the equivalent: the file is made inside a folder that is owner-only
    from its creation (so it inherits that ACL as it is created), moved to its name (one volume: the ACL moves with it;
    os.rename refuses an existing target, as O_EXCL does) and given the ACL explicitly. Before, on Windows the seed and
    the ML-DSA key kept the ACL inherited from their folder (os.chmod only sets the read-only flag there). The pattern
    and its two helpers are those of omega-evidence 0.14.1 (omega_evidence/pqbackends/mldsa.py, same author)."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    if os.name != "nt":
        make(path)
        os.chmod(path, 0o600)
        return
    target = os.path.abspath(path)
    if os.path.lexists(target):
        raise FileExistsError(errno.EEXIST, "the key file already exists")
    folder = _private_folder_windows(os.path.dirname(target))
    tmp = os.path.join(folder, "key")
    try:
        make(tmp)
        os.rename(tmp, target)
        try:
            _owner_only_acl(target)
        except Exception:
            os.remove(target)
            raise
    finally:
        try:
            if os.path.lexists(tmp):
                os.remove(tmp)
        finally:
            os.rmdir(folder)


# the security descriptor CPython 3.13 gives os.mkdir(path, 0o700) on Windows (Modules/posixmodule.c): protected DACL,
# full control to SYSTEM, Administrators and OWNER RIGHTS, inherited by files and folders made inside
_SDDL_0700 = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"


def _private_folder_windows(parent):
    """A new folder in `parent`, owner-only from its creation. Python 3.13+: mkdtemp (its 0o700 is that ACL). Before
    3.13 mkdtemp's folder takes the inherited ACL until changed, so it is made by CreateDirectoryW with the descriptor
    above: there is no moment in which another account has rights on it."""
    if sys.version_info >= (3, 13):
        return tempfile.mkdtemp(prefix=".rwawatch-key-", dir=parent)
    import ctypes
    import secrets
    from ctypes import wintypes

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    k32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SecurityAttributes)]
    k32.CreateDirectoryW.restype = wintypes.BOOL
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(_SDDL_0700, 1, ctypes.byref(sd), None):   # SDDL_REVISION_1
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        sa = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), sd, False)
        for _ in range(100):
            folder = os.path.join(parent, ".rwawatch-key-" + secrets.token_hex(8))
            if k32.CreateDirectoryW(folder, ctypes.byref(sa)):
                return folder
            err = ctypes.get_last_error()
            if err != 183:   # ERROR_ALREADY_EXISTS: another name
                raise ctypes.WinError(err)
        raise FileExistsError(errno.EEXIST, "no free name for the private folder of the key")
    finally:
        k32.LocalFree(sd)


def _owner_only_acl(path):
    """Windows equivalent of mode 0o600: inheritance removed, full control to the file's owner (OWNER RIGHTS, S-1-3-4),
    SYSTEM and Administrators only (CPython 3.13's set for 0o700). The owner comes from the creating process's token,
    never from USERNAME, which the environment can change. icacls ships with every Windows since Vista. A failure raises."""
    r = subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", "*S-1-3-4:F", "*S-1-5-18:F", "*S-1-5-32-544:F"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise OSError(errno.EACCES, "icacls could not make the key file owner-only")


def write_evidence(record):
    """Optional: a signed, anchored omega-evidence pack of this cycle. Absent package or key → said, never faked."""
    try:
        from omega_evidence import pack as P, signing, trust
    except ImportError:
        return {"written": False, "why": "omega-evidence not installed (pip install '.[evidence]', from its GitHub tag): no signed pack"}
    if not os.path.exists(KEY_PATH):
        def _seed(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(os.urandom(32).hex())
        new_key_file(KEY_PATH, _seed)
    with open(KEY_PATH) as fk:
        seed = bytes.fromhex(fk.read().strip())
    identity = signing.Identity("omega-rwawatch", seed)
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    stamp = record["timestamp_utc"].replace(":", "").replace("-", "")[:15]
    path = os.path.join(EVIDENCE_DIR, f"rwawatch_{stamp}.json")
    sig = record["snapshot"]["signal"]
    # omega-evidence refuses floats in canonical JSON (not portable): supplies go in as exact strings — the raw
    # integer per token, and the decimal total written with a fixed number of places
    supplies = {f"{c['chain']}/{t['token']}": {"address": t.get("address"), "chain_id": (c.get("node") or {}).get("chain_id"),
                                               "raw": t.get("total_supply_raw"), "decimals": t.get("decimals"),
                                               "owner": t.get("owner"), "implementation": t.get("implementation"),
                                               "implementation_code_sha256": t.get("implementation_code_sha256")}
                for c in sig["chains"] for t in c.get("tokens", [])}
    body = {"claim": "on-chain readings of the watched tokenized funds (BUIDL, JLTXX, BENJI, USYC) at the recorded blocks", "memory_self_hash": record["self_hash"],
            "total_buidl_supply_assessed_chains": f"{sig['metric']:.6f}",
            "totals_assessed_chains": {k: f"{v:.6f}" for k, v in (sig.get("totals") or {}).items()}, "supplies": supplies,
            "chains_assessed": sig["chains_assessed"],
            "chains_not_assessed": sig["chains_not_assessed"],
            "blocks": {c["chain"]: c.get("block") for c in sig["chains"]}, "posture": record["verdict"]["posture"]}
    scope = ("Proves which on-chain values this watcher read, at which blocks, and that the record is signed and "
             "anchored; does NOT prove that the addresses are the issuer's, nor anything about the fund's assets.")
    P.write_pack(path, P.build_pack("rwawatch-cycle", body, scope))
    P.anchor_pack(path, os.path.join(EVIDENCE_DIR, "rwawatch_evidence.ledger.jsonl"))
    P.sign_pack(path, identity)
    # Post-quantum co-signature (ML-DSA-65, FIPS 204) over the same bytes, when the backend is available: the pack then
    # stays verifiable if Ed25519 alone stops being enough. Absent backend → said, the pack stays Ed25519-only.
    pq_pub, pq_note = None, "ML-DSA-65 backend not available: Ed25519 only"
    try:
        from omega_evidence.pqbackends import mldsa
        if mldsa.available():
            if not os.path.exists(PQ_KEY_PATH):
                new_key_file(PQ_KEY_PATH, mldsa.MlDsaFileSigner.keygen)
            signer = mldsa.MlDsaFileSigner(PQ_KEY_PATH)
            P.pq_cosign(path, signer)
            pq_pub, pq_note = signer.public_key_b64, "Ed25519 + ML-DSA-65 co-signature"
    except ImportError:
        pass
    store = os.path.join(EVIDENCE_DIR, "trust.jsonl")
    reg = trust.TrustRegistry(store)
    if not reg.status("omega-rwawatch").get("known"):
        reg.trust("omega-rwawatch", identity.public_key_b64, pq_pubkey=pq_pub)
    elif pq_pub and reg.pq_pubkey("omega-rwawatch") != pq_pub:
        reg.rotate("omega-rwawatch", identity.public_key_b64, pq_pubkey=pq_pub)   # pin the PQ key, as a recorded event
    try:
        shown = os.path.relpath(path, HERE)
    except ValueError:   # Windows: the evidence folder on another drive than the code has no relative path
        shown = path
    return {"written": True, "pack": shown, "public_key_b64": identity.public_key_b64,
            "pq_public_key_b64": pq_pub, "signatures": pq_note}


def _layer_baseline(snaps, layer):
    """Per chain of one layer, the last reading in which that chain was assessed (else its latest unassessed one)."""
    last_assessed, last_seen = {}, {}
    for s in snaps:                                   # oldest → newest: later readings overwrite earlier ones
        for c in (s.get(layer) or {}).get("chains", []):
            last_seen[c["chain"]] = c
            if c.get("assessed"):
                last_assessed[c["chain"]] = c
    order = [c["chain"] for c in (snaps[-1].get(layer) or {}).get("chains", [])]
    order += [n for n in last_seen if n not in order]
    chains = [last_assessed.get(n, last_seen[n]) for n in order]
    return {"chains": chains,
            "chains_assessed": [c["chain"] for c in chains if c.get("assessed")],
            "chains_not_assessed": [c["chain"] for c in chains if not c.get("assessed")]}


def baseline(memory):
    """What each chain looked like the LAST time it was assessed, merged into one snapshot for the council — for the fund
    layer and, since rwawatch-control/1, for the ETF layer too (before, the ETF layer never reached the council).

    Comparing with the previous cycle alone let a chain that was not assessed for one cycle drop out of every
    comparison: an upgrade and a 667x mint during a one-cycle outage came back QUIET (independent review, 26/09/2026,
    reproduced). A chain never assessed keeps its latest unassessed record, so it is still reported as such."""
    snaps = [r["snapshot"] for r in memory if r.get("snapshot")]
    if not snaps:
        return None
    out = {"timestamp_utc": snaps[-1].get("timestamp_utc"), "domain": snaps[-1].get("domain"),
           "baseline": "per chain, the last cycle in which that chain was assessed",
           "signal": _layer_baseline(snaps, "signal")}
    if any("etf_signal" in s for s in snaps):
        out["etf_signal"] = _layer_baseline([s for s in snaps if "etf_signal" in s], "etf_signal")
    return out


def run_cycle(snapshot_fn=None, evidence=True):
    memory = load_memory(MEMORY)
    snap = (snapshot_fn or core.snapshot)()
    previous = baseline(memory)
    threshold, thr_note = improve_threshold(memory + [{"snapshot": snap}])
    verdict = agents.judge(snap, previous, threshold)
    record = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "snapshot": snap, "verdict": verdict,
              "threshold": threshold, "threshold_note": thr_note}
    rec = core.append(memory, record)                         # hash-chain the cycle
    save_memory(memory, MEMORY)
    ok, msg = core.verify_chain(memory)
    out = dict(rec, chain_ok=ok)
    if evidence:
        try:
            out["evidence"] = write_evidence(rec)
        except Exception as ex:                   # the cycle is already chained: a pack failure is reported, not fatal
            out["evidence"] = {"written": False, "why": core._why(ex)}
    with open(LATEST, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"[{rec['timestamp_utc']}] posture={verdict['posture']} total={snap['signal']['metric']} "
          f"assessed={snap['signal']['chains_assessed']} threshold={threshold} chain={msg} ({len(memory)} records) "
          f"evidence={'yes' if out.get('evidence', {}).get('written') else 'no'}")
    return out


if __name__ == "__main__":
    run_cycle()
