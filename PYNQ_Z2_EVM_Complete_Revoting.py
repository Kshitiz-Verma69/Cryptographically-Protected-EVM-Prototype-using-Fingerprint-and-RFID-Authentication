# -*- coding: utf-8 -*-
"""PYNQ-Z2 EVM | Corrected Integrated Dashboard

Python export of EVM_PYNQ_Z2_Final_Integrated.ipynb.
Run in the PYNQ-Z2 environment. Execute cells in order.
"""


# ============================================================================
# # PYNQ-Z2 EVM | Stage 1 Dashboard Enhancement
# 
# This continuation preserves the existing PYNQ-Z2 hardware drivers, HTTP API, registration/voting workflows, and persistent database. Stage 1 updates the shared dashboard layout and the Live Overview page to use the reference purple-blue design, responsive navigation, live workflow steps, hardware health, background jobs, voter records, fingerprint mappings, and recent activity.
# 
# ## Safe run sequence
# 1. Keep the existing `/root/evm_state.json` and backup files. Do not delete or reset them.
# 2. Stop the older dashboard kernel/server before launching this notebook to avoid opening a stale port.
# 3. Run notebook code cells from top to bottom. The final cell prints the actual URL and selected port. Open that exact URL, not a remembered port.
# 4. Verify Overview first. The physical fingerprint inventory is deliberately manual, not automatically queried on every refresh.
# 
# Other dashboard pages and all backend routes are retained unchanged for the next implementation stages.

# ============================================================================
# ## Cell 1 | Imports, configuration, locks, UI state and persistent database

# --- Notebook code cell 3 ---
# ================================================================
# PYNQ-Z2 EVM LAB PROTOTYPE - COMPLETE REBUILD
# PYNQ 3.1.x | RC522 SPI | R307S UART | PmodKYPD PMODA
# ================================================================
# Run from the PYNQ-Z2 Jupyter notebook:
#     %run /home/xilinx/jupyter_notebooks/evm_pynq_z2_complete.py
# Dashboard: http://<PYNQ-Z2-IP>:8080
# Admin password: EVM@2026
#
# IMPORTANT: this is a classroom/lab prototype, not a certified election
# system. It uses local HTTP and a simple shared admin password.
# SHA-256/Ed25519 additions provide tamper evidence, not ballot secrecy or E2E-V.
# The state file is deliberately preserved across restarts.
# ================================================================

import os, sys, json, time, math, copy, socket, secrets, threading, traceback, hashlib, fcntl, types
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

# ----------------------------- CONFIG -----------------------------
ADMIN_PASSWORD = "EVM@2026"
STATE_FILE = "/root/evm_state.json"
BACKUP_FILE = "/root/evm_state_backup.json"
HOST = "0.0.0.0"
PORT = 8080
FINGERPRINT_BAUD_NOTE = "PYNQ-Z2 Arduino MicroBlaze UART is hardware-configured at 9600 baud"

# Cryptographic integrity files. Keep this directory persistent across restarts.
CRYPTO_DIR = "/root/evm_crypto"
CRYPTO_PRIVATE_KEY_FILE = os.path.join(CRYPTO_DIR, "ed25519_private.pem")
CRYPTO_PUBLIC_KEY_FILE = os.path.join(CRYPTO_DIR, "ed25519_public.pem")
CRYPTO_AUDIT_FILE = os.path.join(CRYPTO_DIR, "audit_chain.jsonl")
CRYPTO_CHECKPOINT_FILE = os.path.join(CRYPTO_DIR, "audit_checkpoint.json")
CRYPTO_CONFIG_SIGNATURE_FILE = os.path.join(CRYPTO_DIR, "election_config_signature.json")
CRYPTO_TALLY_SIGNATURE_FILE = os.path.join(CRYPTO_DIR, "tally_signature.json")
CRYPTO_REGISTRY_SIGNATURE_FILE = os.path.join(CRYPTO_DIR, "voter_registry_signature.json")

# A process-wide singleton lock prevents two updated EVM kernels from serving or
# modifying the same local election database at the same time. The descriptor is
# retained in sys.modules so re-running this script in the SAME kernel reuses it.
EVM_INSTANCE_LOCK_FILE = os.path.join(CRYPTO_DIR, "evm_instance.lock")
_EVM_LOCK_MODULE_NAME = "_pynq_z2_evm_instance_lock"
_EVM_LOCK_MODULE = sys.modules.get(_EVM_LOCK_MODULE_NAME)
if _EVM_LOCK_MODULE is None or getattr(getattr(_EVM_LOCK_MODULE, "handle", None), "closed", True):
    os.makedirs(CRYPTO_DIR, mode=0o700, exist_ok=True)
    _EVM_LOCK_MODULE = types.ModuleType(_EVM_LOCK_MODULE_NAME)
    _EVM_LOCK_HANDLE = open(EVM_INSTANCE_LOCK_FILE, "a+")
    try:
        fcntl.flock(_EVM_LOCK_HANDLE.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        _EVM_LOCK_HANDLE.close()
        raise RuntimeError(
            "Another PYNQ-Z2 EVM process already holds the instance lock. "
            "Stop the other EVM kernel before starting this one."
        )
    _EVM_LOCK_MODULE.handle = _EVM_LOCK_HANDLE
    sys.modules[_EVM_LOCK_MODULE_NAME] = _EVM_LOCK_MODULE
EVM_INSTANCE_LOCK_HANDLE = _EVM_LOCK_MODULE.handle

# Separate inter-process lock used for every audit append/checkpoint transaction.
CRYPTO_AUDIT_LOCK_FILE = os.path.join(CRYPTO_DIR, "audit_chain.lock")

# Existing known wiring:
# RC522 dedicated 2x3 SPI header: MISO=1, 3V3=2, SCK=3, MOSI=4, SS=5, GND=6.
# RC522 RST is held at 3.3V. IRQ is unconnected. VCC must be 3.3V.
# R307S: TX -> Arduino D0, RX <- Arduino D1, external regulated 5V, common GND.
# PmodKYPD on PMODA, previously tested mapping and scan configuration retained.

# -------------------------- THREAD LOCKS --------------------------
DB_LOCK = threading.RLock()
IO_LOCK = threading.RLock()
RFID_LOCK = threading.Lock()
FINGER_LOCK = threading.Lock()
KEYPAD_LOCK = threading.Lock()
VOTE_LOCK = threading.RLock()
UI_LOCK = threading.RLock()
JOB_LOCK = threading.RLock()
CRYPTO_LOCK = threading.RLock()

# cryptography is a Python dependency. The dashboard can still start when it is
# absent, but vote casting remains locked until signatures can be verified.
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization
    CRYPTO_LIBRARY_AVAILABLE = True
    CRYPTO_IMPORT_ERROR = None
except Exception as _crypto_import_exc:
    CRYPTO_LIBRARY_AVAILABLE = False
    CRYPTO_IMPORT_ERROR = str(_crypto_import_exc)
    Ed25519PrivateKey = Ed25519PublicKey = serialization = None

CRYPTO_PRIVATE_KEY = None
CRYPTO_PUBLIC_KEY = None
CRYPTO_FRESH_INSTALL = False
CRYPTO_SEQUENCE = 0
CRYPTO_HEAD_HASH = "GENESIS"
CRYPTO_STATUS = {
    "initialized": False,
    "ready": False,
    "library_available": CRYPTO_LIBRARY_AVAILABLE,
    "signing_enabled": False,
    "audit_chain": False,
    "config_signature": False,
    "tally_signature": False,
    "registry_signature": False,
    "last_verified": None,
    "sequence": 0,
    "head_hash": "GENESIS",
    "key_fingerprint": None,
    "message": "Cryptographic subsystem has not initialized yet.",
    "public_key_file": CRYPTO_PUBLIC_KEY_FILE,
}

# ---------------------------- UI STATE ----------------------------
UI = {
    "registration_status": {"level":"info", "message":"Ready. Scan an RFID card to begin registration.", "time":None},
    "voting_status": {"level":"info", "message":"Ready. Start voter authentication when the voter is present.", "time":None},
    "fingerprint_status": {"level":"info", "message":"Fingerprint sensor has not been queried yet.", "operation":"IDLE", "time":None},
    "rfid_status": {"level":"info", "message":"RC522 is initializing.", "time":None},
    "keypad_status": {"level":"info", "message":"Waiting for a physical PmodKYPD key.", "time":None},
    "current_uid": None,
    "current_voter_id": None,
    "pending_manual": None,
    "vote_session": None,
    "last_key": None,
    "last_key_time": None,
    "last_rfid_uid": None,
    "navigation_request": None,
    "hardware": {"overlay":"NOT_INITIALIZED", "rc522":"NOT_INITIALIZED", "fingerprint":"NOT_INITIALIZED", "keypad":"NOT_INITIALIZED", "details":{}},
}
EVENTS = []
JOBS = {}
RESTORED_FROM_BACKUP = False


def now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _crypto_canonical_bytes(value):
    """Stable UTF-8 JSON representation used for hashes and signatures."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _crypto_atomic_json(path, payload, mode=0o600):
    os.makedirs(CRYPTO_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(CRYPTO_DIR, 0o700)
    except Exception:
        pass
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(tmp, mode)
    except Exception:
        pass
    os.replace(tmp, path)


def _crypto_public_pem(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _crypto_public_fingerprint(public_key):
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def load_crypto_keypair(create_if_fresh=False):
    """Load the persistent Ed25519 keypair, creating it only on first install.

    Existing or partially missing key material is never silently regenerated.
    """
    global CRYPTO_PRIVATE_KEY, CRYPTO_PUBLIC_KEY, CRYPTO_FRESH_INSTALL
    if not CRYPTO_LIBRARY_AVAILABLE:
        CRYPTO_STATUS.update({
            "library_available": False,
            "message": "Python package 'cryptography' is unavailable: " + str(CRYPTO_IMPORT_ERROR),
        })
        return False

    os.makedirs(CRYPTO_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(CRYPTO_DIR, 0o700)
    except Exception:
        pass

    artifact_paths = [
        CRYPTO_PRIVATE_KEY_FILE, CRYPTO_PUBLIC_KEY_FILE, CRYPTO_AUDIT_FILE,
        CRYPTO_CHECKPOINT_FILE, CRYPTO_CONFIG_SIGNATURE_FILE,
        CRYPTO_TALLY_SIGNATURE_FILE, CRYPTO_REGISTRY_SIGNATURE_FILE,
    ]
    any_artifact = any(os.path.exists(p) for p in artifact_paths)
    has_private = os.path.isfile(CRYPTO_PRIVATE_KEY_FILE)
    has_public = os.path.isfile(CRYPTO_PUBLIC_KEY_FILE)

    if not any_artifact:
        CRYPTO_FRESH_INSTALL = True
        if not create_if_fresh:
            # Defer key creation until after the existing state has been loaded.
            # This avoids leaving half-initialized key material if DB preflight fails.
            return True
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_bytes = _crypto_public_pem(public_key)
        with open(CRYPTO_PRIVATE_KEY_FILE, "xb") as f:
            f.write(private_bytes)
            f.flush()
            os.fsync(f.fileno())
        with open(CRYPTO_PUBLIC_KEY_FILE, "xb") as f:
            f.write(public_bytes)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(CRYPTO_PRIVATE_KEY_FILE, 0o600)
            os.chmod(CRYPTO_PUBLIC_KEY_FILE, 0o644)
        except Exception:
            pass
        CRYPTO_PRIVATE_KEY = private_key
        CRYPTO_PUBLIC_KEY = public_key
        CRYPTO_FRESH_INSTALL = True
    else:
        if not has_private or not has_public:
            CRYPTO_STATUS["message"] = (
                "Cryptographic key material is incomplete. Keys were not regenerated. "
                "Restore the original key files before enabling voting."
            )
            return False
        with open(CRYPTO_PRIVATE_KEY_FILE, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(CRYPTO_PUBLIC_KEY_FILE, "rb") as f:
            public_bytes = f.read()
        if not isinstance(private_key, Ed25519PrivateKey):
            raise RuntimeError("Stored private key is not Ed25519")
        public_key = private_key.public_key()
        if _crypto_public_pem(public_key) != public_bytes:
            raise RuntimeError("Ed25519 public and private keys do not match")
        CRYPTO_PRIVATE_KEY = private_key
        CRYPTO_PUBLIC_KEY = public_key
        CRYPTO_FRESH_INSTALL = False

    CRYPTO_STATUS.update({
        "library_available": True,
        "signing_enabled": True,
        "key_fingerprint": _crypto_public_fingerprint(CRYPTO_PUBLIC_KEY),
        "public_key_file": CRYPTO_PUBLIC_KEY_FILE,
    })
    return True


def _crypto_config_payload(state_obj):
    candidates = state_obj.get("candidates", {}) if isinstance(state_obj, dict) else {}
    normalized_candidates = {}
    for cid in sorted((candidates or {}).keys(), key=lambda x: str(x)):
        cv = candidates[cid]
        if isinstance(cv, dict):
            normalized_candidates[str(cid)] = {
                "name": str(cv.get("name", "")),
                "active": bool(cv.get("active", True)),
            }
        else:
            normalized_candidates[str(cid)] = {"name": str(cv), "active": True}
    return {
        "schema_version": state_obj.get("schema_version"),
        "election_id": str(state_obj.get("created_at", "LEGACY_ELECTION")),
        "election_name": str(state_obj.get("election_name", "")),
        "phase": str(state_obj.get("phase", "")),
        "candidates": normalized_candidates,
    }


def _crypto_tally_payload(state_obj):
    counts = state_obj.get("vote_counts", {}) if isinstance(state_obj, dict) else {}
    normalized = {}
    for cid in sorted((counts or {}).keys(), key=lambda x: str(x)):
        try:
            normalized[str(cid)] = int(counts[cid])
        except Exception:
            normalized[str(cid)] = -1
    return {
        "election_id": str(state_obj.get("created_at", "LEGACY_ELECTION")),
        "vote_counts": normalized,
        "total_votes": sum(max(0, n) for n in normalized.values()),
    }


def _crypto_registry_payload(state_obj):
    """Digest voter eligibility/participation fields, excluding candidate choice."""
    rows = state_obj.get("voter_records", []) if isinstance(state_obj, dict) else []
    safe_rows = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        safe_rows.append({
            "voter_id": str(row.get("voter_id", "")),
            "rfid_uid": str(row.get("rfid_uid", "")),
            "fingerprint_id": row.get("fingerprint_id"),
            "verification_method": str(row.get("verification_method", "")),
            "has_voted": bool(row.get("has_voted", False)),
            "created_at": str(row.get("created_at", "")),
        })
    safe_rows.sort(key=lambda r: r["voter_id"])
    digest = hashlib.sha256(_crypto_canonical_bytes(safe_rows)).hexdigest()
    return {
        "election_id": str(state_obj.get("created_at", "LEGACY_ELECTION")),
        "record_count": len(safe_rows),
        "registry_sha256": digest,
    }


def _crypto_write_signed_document_locked(path, document_type, payload):
    if CRYPTO_PRIVATE_KEY is None:
        raise RuntimeError("Ed25519 private key is unavailable")
    signature = CRYPTO_PRIVATE_KEY.sign(_crypto_canonical_bytes(payload))
    document = {
        "document_type": document_type,
        "payload": payload,
        "signature_hex": signature.hex(),
        "signed_at": now_text(),
        "public_key_fingerprint": _crypto_public_fingerprint(CRYPTO_PUBLIC_KEY),
    }
    _crypto_atomic_json(path, document, 0o600)


def _crypto_write_signed_document(path, document_type, payload):
    with CRYPTO_LOCK:
        _crypto_write_signed_document_locked(path, document_type, payload)


def _crypto_verify_signed_document(path, document_type, expected_payload):
    if CRYPTO_PUBLIC_KEY is None or not os.path.isfile(path):
        return False
    try:
        with open(path, "r", encoding="utf-8") as f:
            document = json.load(f)
        if document.get("document_type") != document_type:
            return False
        if document.get("payload") != expected_payload:
            return False
        if document.get("public_key_fingerprint") != _crypto_public_fingerprint(CRYPTO_PUBLIC_KEY):
            return False
        signature = bytes.fromhex(document.get("signature_hex", ""))
        CRYPTO_PUBLIC_KEY.verify(signature, _crypto_canonical_bytes(expected_payload))
        return True
    except Exception:
        return False


def _crypto_verify_raw_state_bundle(raw_state):
    """Verify sidecar signatures before load_state() rewrites/migrates the JSON."""
    paths = [
        CRYPTO_CONFIG_SIGNATURE_FILE,
        CRYPTO_TALLY_SIGNATURE_FILE,
        CRYPTO_REGISTRY_SIGNATURE_FILE,
    ]
    exists = [os.path.isfile(p) for p in paths]
    if not any(exists):
        return True  # First cryptographic installation; baseline is signed below.
    if not all(exists):
        raise RuntimeError("One or more cryptographic state signatures are missing. Startup stopped; no state was overwritten.")
    if CRYPTO_PUBLIC_KEY is None:
        raise RuntimeError("Signed EVM state exists but its public key cannot be loaded. Startup stopped.")
    checks = [
        _crypto_verify_signed_document(paths[0], "election_config", _crypto_config_payload(raw_state)),
        _crypto_verify_signed_document(paths[1], "election_tally", _crypto_tally_payload(raw_state)),
        _crypto_verify_signed_document(paths[2], "voter_registry", _crypto_registry_payload(raw_state)),
    ]
    if not all(checks):
        raise RuntimeError("Cryptographic state verification failed (configuration, tally or voter registry changed). Startup stopped before rewriting the database.")
    return True


def _crypto_checkpoint_body(sequence, head_hash):
    return {"sequence": int(sequence), "head_hash": str(head_hash), "checkpoint_time": now_text()}


def _crypto_write_checkpoint_locked(sequence, head_hash):
    if CRYPTO_PRIVATE_KEY is None:
        raise RuntimeError("Cannot sign audit checkpoint: Ed25519 private key is unavailable")
    body = _crypto_checkpoint_body(sequence, head_hash)
    signature = CRYPTO_PRIVATE_KEY.sign(_crypto_canonical_bytes(body))
    payload = {
        "checkpoint": body,
        "signature_hex": signature.hex(),
        "public_key_fingerprint": _crypto_public_fingerprint(CRYPTO_PUBLIC_KEY),
    }
    _crypto_atomic_json(CRYPTO_CHECKPOINT_FILE, payload, 0o600)


def _crypto_verify_audit_chain_locked():
    global CRYPTO_SEQUENCE, CRYPTO_HEAD_HASH
    if not os.path.isfile(CRYPTO_AUDIT_FILE) or not os.path.isfile(CRYPTO_CHECKPOINT_FILE):
        return False, "Hash-chain file or signed checkpoint is missing", 0, "GENESIS"
    previous_hash = "GENESIS"
    expected_sequence = 1
    try:
        with open(CRYPTO_AUDIT_FILE, "r", encoding="utf-8") as f:
            for line_number, line in enumerate(f, start=1):
                if not line.strip():
                    continue
                record = json.loads(line)
                stored_hash = str(record.pop("event_hash"))
                if int(record.get("sequence", -1)) != expected_sequence:
                    return False, f"Audit sequence mismatch at line {line_number}", expected_sequence - 1, previous_hash
                if record.get("previous_hash") != previous_hash:
                    return False, f"Previous-hash mismatch at line {line_number}", expected_sequence - 1, previous_hash
                calculated = hashlib.sha256(_crypto_canonical_bytes(record)).hexdigest()
                if calculated != stored_hash:
                    return False, f"Hash mismatch at line {line_number}", expected_sequence - 1, previous_hash
                previous_hash = stored_hash
                expected_sequence += 1
        sequence = expected_sequence - 1
        with open(CRYPTO_CHECKPOINT_FILE, "r", encoding="utf-8") as f:
            checkpoint_doc = json.load(f)
        body = checkpoint_doc["checkpoint"]
        if checkpoint_doc.get("public_key_fingerprint") != _crypto_public_fingerprint(CRYPTO_PUBLIC_KEY):
            return False, "Audit checkpoint was signed by a different public key", sequence, previous_hash
        CRYPTO_PUBLIC_KEY.verify(
            bytes.fromhex(checkpoint_doc["signature_hex"]),
            _crypto_canonical_bytes(body),
        )
        if int(body.get("sequence", -1)) != sequence or body.get("head_hash") != previous_hash:
            return False, "Signed audit checkpoint does not match the current hash-chain head", sequence, previous_hash
        CRYPTO_SEQUENCE = sequence
        CRYPTO_HEAD_HASH = previous_hash
        return True, "Hash chain and signed checkpoint verified", sequence, previous_hash
    except Exception as exc:
        return False, "Audit verification error: " + str(exc), 0, "GENESIS"


def _crypto_append_audit_event(item):
    """Append one event as a locked audit/checkpoint transaction.

    A process-wide flock prevents independent Python processes from using stale
    sequence counters. If the checkpoint update fails after the audit append,
    truncate the append back to its exact original file size before releasing
    the lock. The signed checkpoint remains the commit point.
    """
    global CRYPTO_SEQUENCE, CRYPTO_HEAD_HASH
    if not CRYPTO_STATUS.get("ready"):
        return False

    original_audit_size = None
    audit_append_started = False
    try:
        with CRYPTO_LOCK:
            os.makedirs(CRYPTO_DIR, mode=0o700, exist_ok=True)
            with open(CRYPTO_AUDIT_LOCK_FILE, "a+") as lock_file:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                try:
                    chain_ok, chain_message, current_sequence, current_head = (
                        _crypto_verify_audit_chain_locked()
                    )
                    if not chain_ok:
                        CRYPTO_STATUS.update({
                            "ready": False,
                            "audit_chain": False,
                            "message": "Audit append blocked: " + str(chain_message),
                        })
                        raise RuntimeError(
                            "Audit append blocked because the existing chain failed verification: "
                            + str(chain_message)
                        )

                    CRYPTO_SEQUENCE = int(current_sequence)
                    CRYPTO_HEAD_HASH = str(current_head)
                    record = {
                        "sequence": CRYPTO_SEQUENCE + 1,
                        "time": str(item.get("time", now_text())),
                        "category": str(item.get("category", "SYSTEM")),
                        "level": str(item.get("level", "info")),
                        "message_sha256": hashlib.sha256(
                            str(item.get("message", "")).encode("utf-8")
                        ).hexdigest(),
                        "previous_hash": CRYPTO_HEAD_HASH,
                    }
                    event_hash = hashlib.sha256(
                        _crypto_canonical_bytes(record)
                    ).hexdigest()
                    stored = dict(record)
                    stored["event_hash"] = event_hash
                    line = json.dumps(stored, ensure_ascii=False) + "\n"

                    # Keep the pre-append size so a failed checkpoint commit can
                    # remove only this process's just-written, uncommitted line.
                    with open(CRYPTO_AUDIT_FILE, "a+b") as audit_file:
                        audit_file.seek(0, os.SEEK_END)
                        original_audit_size = audit_file.tell()
                        audit_file.write(line.encode("utf-8"))
                        audit_file.flush()
                        os.fsync(audit_file.fileno())
                        audit_append_started = True

                    next_sequence = CRYPTO_SEQUENCE + 1
                    _crypto_write_checkpoint_locked(next_sequence, event_hash)

                    # Only publish the new in-memory head after the signed
                    # checkpoint has been atomically committed.
                    CRYPTO_SEQUENCE = next_sequence
                    CRYPTO_HEAD_HASH = event_hash
                    CRYPTO_STATUS.update({
                        "audit_chain": True,
                        "sequence": CRYPTO_SEQUENCE,
                        "head_hash": CRYPTO_HEAD_HASH,
                        "last_verified": now_text(),
                        "message": "Audit event appended and signed checkpoint updated.",
                    })
                    return True
                except Exception:
                    if audit_append_started and original_audit_size is not None:
                        try:
                            with open(CRYPTO_AUDIT_FILE, "r+b") as audit_file:
                                audit_file.truncate(original_audit_size)
                                audit_file.flush()
                                os.fsync(audit_file.fileno())
                        except Exception as rollback_exc:
                            CRYPTO_STATUS.update({
                                "ready": False,
                                "audit_chain": False,
                                "message": (
                                    "Audit append failed and rollback also failed: "
                                    + str(rollback_exc)
                                ),
                            })
                    raise
                finally:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    except Exception as exc:
        CRYPTO_STATUS.update({
            "ready": False,
            "audit_chain": False,
            "message": "Audit append/checkpoint failed: " + str(exc),
        })
        print("[CRYPTOGRAPHY] Audit append/checkpoint failed:", exc)
        return False


def sign_current_election_config():
    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Cannot sign election configuration while cryptographic verification is not ready")
    with DB_LOCK:
        payload = _crypto_config_payload(STATE)
    _crypto_write_signed_document(CRYPTO_CONFIG_SIGNATURE_FILE, "election_config", payload)
    CRYPTO_STATUS["config_signature"] = True
    return True


def sign_current_tally():
    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Cannot sign tally while cryptographic verification is not ready")
    with DB_LOCK:
        payload = _crypto_tally_payload(STATE)
    _crypto_write_signed_document(CRYPTO_TALLY_SIGNATURE_FILE, "election_tally", payload)
    CRYPTO_STATUS["tally_signature"] = True
    return True


def sign_current_registry():
    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Cannot sign voter registry while cryptographic verification is not ready")
    with DB_LOCK:
        payload = _crypto_registry_payload(STATE)
    _crypto_write_signed_document(CRYPTO_REGISTRY_SIGNATURE_FILE, "voter_registry", payload)
    CRYPTO_STATUS["registry_signature"] = True
    return True


def verify_security_integrity():
    with DB_LOCK:
        state_copy = copy.deepcopy(STATE)
    with CRYPTO_LOCK:
        config_ok = _crypto_verify_signed_document(
            CRYPTO_CONFIG_SIGNATURE_FILE, "election_config", _crypto_config_payload(state_copy)
        )
        tally_ok = _crypto_verify_signed_document(
            CRYPTO_TALLY_SIGNATURE_FILE, "election_tally", _crypto_tally_payload(state_copy)
        )
        registry_ok = _crypto_verify_signed_document(
            CRYPTO_REGISTRY_SIGNATURE_FILE, "voter_registry", _crypto_registry_payload(state_copy)
        )
        audit_ok, audit_message, sequence, head_hash = _crypto_verify_audit_chain_locked()
    ready = bool(CRYPTO_LIBRARY_AVAILABLE and CRYPTO_PRIVATE_KEY is not None and config_ok and tally_ok and registry_ok and audit_ok)
    CRYPTO_STATUS.update({
        "initialized": True,
        "ready": ready,
        "library_available": CRYPTO_LIBRARY_AVAILABLE,
        "signing_enabled": CRYPTO_PRIVATE_KEY is not None,
        "config_signature": config_ok,
        "tally_signature": tally_ok,
        "registry_signature": registry_ok,
        "audit_chain": audit_ok,
        "sequence": sequence,
        "head_hash": head_hash,
        "last_verified": now_text(),
        "message": "All cryptographic checks passed." if ready else (
            "Verification failed: " + "; ".join(
                name for name, ok in (
                    ("configuration signature", config_ok),
                    ("tally signature", tally_ok),
                    ("voter-registry signature", registry_ok),
                    ("audit chain/checkpoint", audit_ok),
                ) if not ok
            ) + (". " + audit_message if not audit_ok else ".")
        ),
    })
    return copy.deepcopy(CRYPTO_STATUS)


def initialize_crypto_security():
    """Create a trust-on-first-use baseline or verify all existing signatures."""
    global CRYPTO_SEQUENCE, CRYPTO_HEAD_HASH
    if (CRYPTO_PRIVATE_KEY is None or CRYPTO_PUBLIC_KEY is None) and not load_crypto_keypair(create_if_fresh=True):
        CRYPTO_STATUS.update({"initialized": True, "ready": False})
        print("[CRYPTOGRAPHY] NOT READY:", CRYPTO_STATUS.get("message"))
        return False

    try:
        with CRYPTO_LOCK:
            if CRYPTO_FRESH_INSTALL:
                # The first run establishes a baseline for the currently loaded
                # lab state. It cannot prove the correctness of older history.
                with open(CRYPTO_AUDIT_FILE, "x", encoding="utf-8"):
                    pass
                CRYPTO_SEQUENCE = 0
                CRYPTO_HEAD_HASH = "GENESIS"
                _crypto_write_checkpoint_locked(0, "GENESIS")
                _crypto_write_signed_document_locked(
                    CRYPTO_CONFIG_SIGNATURE_FILE, "election_config", _crypto_config_payload(STATE)
                )
                _crypto_write_signed_document_locked(
                    CRYPTO_TALLY_SIGNATURE_FILE, "election_tally", _crypto_tally_payload(STATE)
                )
                _crypto_write_signed_document_locked(
                    CRYPTO_REGISTRY_SIGNATURE_FILE, "voter_registry", _crypto_registry_payload(STATE)
                )
                CRYPTO_STATUS.update({
                    "initialized": True, "ready": True, "library_available": True,
                    "signing_enabled": True, "audit_chain": True,
                    "config_signature": True, "tally_signature": True,
                    "registry_signature": True, "sequence": 0,
                    "head_hash": "GENESIS", "last_verified": now_text(),
                    "message": "Cryptographic baseline created. Earlier records predate this protection.",
                })
            else:
                config_ok = _crypto_verify_signed_document(
                    CRYPTO_CONFIG_SIGNATURE_FILE, "election_config", _crypto_config_payload(STATE)
                )
                tally_ok = _crypto_verify_signed_document(
                    CRYPTO_TALLY_SIGNATURE_FILE, "election_tally", _crypto_tally_payload(STATE)
                )
                registry_ok = _crypto_verify_signed_document(
                    CRYPTO_REGISTRY_SIGNATURE_FILE, "voter_registry", _crypto_registry_payload(STATE)
                )
                audit_ok, audit_message, sequence, head_hash = _crypto_verify_audit_chain_locked()
                CRYPTO_SEQUENCE, CRYPTO_HEAD_HASH = sequence, head_hash
                ready = bool(config_ok and tally_ok and registry_ok and audit_ok)
                failed = [name for name, ok in (
                    ("configuration signature", config_ok),
                    ("tally signature", tally_ok),
                    ("voter-registry signature", registry_ok),
                    ("audit chain/checkpoint", audit_ok),
                ) if not ok]
                CRYPTO_STATUS.update({
                    "initialized": True, "ready": ready,
                    "library_available": True, "signing_enabled": True,
                    "audit_chain": audit_ok, "config_signature": config_ok,
                    "tally_signature": tally_ok, "registry_signature": registry_ok,
                    "sequence": sequence, "head_hash": head_hash,
                    "last_verified": now_text(),
                    "message": "All cryptographic checks passed." if ready else (
                        "Verification failed: " + ", ".join(failed) + ". " + audit_message
                    ),
                })
        if CRYPTO_STATUS.get("ready"):
            # Start the protected chain with a non-sensitive baseline event.
            _crypto_append_audit_event({
                "time": now_text(), "category": "CRYPTO", "level": "success",
                "message": "Cryptographic integrity layer initialized and prior signatures verified.",
            })
            print("[CRYPTOGRAPHY] Ed25519, SHA-256 hash chain, config/tally/registry signatures: READY")
        else:
            print("[CRYPTOGRAPHY] INTEGRITY WARNING:", CRYPTO_STATUS.get("message"))
        return bool(CRYPTO_STATUS.get("ready"))
    except Exception as exc:
        CRYPTO_STATUS.update({
            "initialized": True, "ready": False,
            "message": "Cryptographic initialization failed: " + str(exc),
        })
        print("[CRYPTOGRAPHY] INITIALIZATION FAILED:", exc)
        return False


def crypto_status_snapshot():
    with CRYPTO_LOCK:
        return copy.deepcopy(CRYPTO_STATUS)


def event(message, category="SYSTEM", level="info"):
    item = {"time": now_text(), "category": category, "level": level, "message": str(message)}
    with UI_LOCK:
        EVENTS.append(item)
        del EVENTS[:-250]
    try:
        with DB_LOCK:
            st = STATE
            st.setdefault("audit_log", []).append(item)
            del st["audit_log"][:-500]
            _save_state_locked()
    except Exception:
        pass
    # Append a SHA-256 chained record and sign its head with Ed25519.
    # This does not expose the original event text in the separate chain file.
    if CRYPTO_STATUS.get("ready"):
        _crypto_append_audit_event(item)
    print(f"[{item['time']}] [{category}] {message}")


def set_status(status_name, message, level="info", **extra):
    """Publish a named UI status and retain optional event metadata.

    The parameter is deliberately called status_name, not key: keypad
    handlers attach key=<pressed key> as metadata.
    """
    value = {"level":level, "message":str(message), "time":now_text()}
    value.update(extra)
    with UI_LOCK:
        UI[status_name] = value
    event(message, category=status_name.replace("_status", "").upper(), level=level)

# ----------------------- PERSISTENT DATABASE ----------------------
def _default_state():
    return {
        "schema_version": 3,
        "election_name": "PYNQ-Z2 EVM LAB ELECTION",
        "phase": "VOTING_OPEN",
        "candidates": {
            "1": {"name":"Candidate A", "active":True},
            "2": {"name":"Candidate B", "active":True},
            "3": {"name":"Candidate C", "active":True},
            "4": {"name":"Candidate D", "active":True},
        },
        "voter_records": [],
        "vote_counts": {"1":0, "2":0, "3":0, "4":0},
        "audit_log": [],
        "created_at": now_text(),
    }


def _normalize_uid(uid):
    s = str(uid or "").replace(":", " ").replace("-", " ").upper()
    parts = [p for p in s.split() if p]
    if not parts:
        return ""
    try:
        return " ".join(f"{int(p,16):02X}" for p in parts)
    except Exception:
        return ""


def _migrate_state(raw):
    """Migrate legacy UID-keyed voter dictionaries without clearing any votes."""
    st = _default_state()
    if not isinstance(raw, dict):
        return st
    st.update({k:v for k,v in raw.items() if k in st or k in ("voters", "vote_counts", "phase", "candidates", "audit_log", "election_name")})
    if not isinstance(st.get("vote_counts"), dict): st["vote_counts"] = {"1":0,"2":0,"3":0,"4":0}
    if not isinstance(st.get("candidates"), dict): st["candidates"] = _default_state()["candidates"]
    st["schema_version"] = 3
    old_counts = raw.get("vote_counts", {})
    if isinstance(old_counts, dict):
        for cid in ("1","2","3","4"):
            try: st["vote_counts"][cid] = int(old_counts.get(cid, st["vote_counts"].get(cid, 0)))
            except Exception: pass
    if isinstance(raw.get("candidates"), dict):
        for cid, cv in raw["candidates"].items():
            if str(cid) in ("1","2","3","4"):
                if isinstance(cv, str): st["candidates"][str(cid)] = {"name":cv, "active":True}
                elif isinstance(cv, dict): st["candidates"][str(cid)] = {"name":str(cv.get("name", f"Candidate {cid}")), "active":bool(cv.get("active", True))}
    records = raw.get("voter_records")
    if isinstance(records, dict): records = list(records.values())
    if not isinstance(records, list): records = []
    # Merge the new list with the legacy UID-keyed dictionary. This matters if
    # an earlier migration created an empty voter_records list but left voters.
    combined = list(records)
    legacy = raw.get("voters", {})
    if isinstance(legacy, dict):
        for uid0, oldrec in legacy.items():
            rec = dict(oldrec) if isinstance(oldrec,dict) else {}
            rec.setdefault("rfid_uid", rec.get("uid") or uid0)
            candidate_id = str(rec.get("voter_id") or rec.get("id") or "").upper()
            legacy_uid = _normalize_uid(rec.get("rfid_uid") or uid0)
            # Reconcile old and new representations of the same voter instead
            # of duplicating it. Legacy UID-keyed data could only represent one
            # profile per UID, so an existing row for that UID is its migrated
            # counterpart when the old record has no explicit voter ID.
            existing = None
            if candidate_id:
                existing = next((x for x in combined if isinstance(x,dict) and str(x.get("voter_id") or x.get("id") or "").upper()==candidate_id), None)
            if existing is None and legacy_uid:
                old_fid = rec.get("fingerprint_id")
                uid_rows = [x for x in combined if isinstance(x,dict) and _normalize_uid(x.get("rfid_uid") or x.get("uid"))==legacy_uid]
                if old_fid not in (None, "", 0, "0"):
                    existing = next((x for x in uid_rows if str(x.get("fingerprint_id"))==str(old_fid)), None)
                elif uid_rows:
                    existing = uid_rows[0]
            if existing is not None:
                # Preserve the strongest evidence from either stored copy.
                existing["has_voted"] = bool(existing.get("has_voted") or rec.get("has_voted") or rec.get("voted"))
                if not existing.get("voted_candidate"):
                    existing["voted_candidate"] = rec.get("voted_candidate")
                if existing.get("fingerprint_id") in (None, "", 0, "0") and rec.get("fingerprint_id") not in (None, "", 0, "0"):
                    existing["fingerprint_id"] = rec.get("fingerprint_id")
                continue
            combined.append(rec)
    for i, rec in enumerate(combined, 1):
        if not isinstance(rec, dict): continue
        uid = _normalize_uid(rec.get("rfid_uid") or rec.get("uid"))
        vid = str(rec.get("voter_id") or rec.get("id") or f"VOTER{i:03d}").strip()
        if not uid or not vid: continue
        if any(x["voter_id"].upper()==vid.upper() for x in st["voter_records"]): continue
        fid = rec.get("fingerprint_id")
        try: fid = int(fid) if fid not in (None, "", 0, "0") else None
        except Exception: fid = None
        st["voter_records"].append({
            "voter_id":vid, "rfid_uid":uid, "fingerprint_id":fid,
            "verification_method":str(rec.get("verification_method") or ("FINGERPRINT" if fid else "MANUAL")).upper(),
            "has_voted":bool(rec.get("has_voted", rec.get("voted", False))),
            "voted_candidate":str(rec.get("voted_candidate")) if rec.get("voted_candidate") not in (None, "") else None,
            "created_at":rec.get("created_at", now_text()),
        })
    # If old database stored voter votes but had no count totals, derive at least
    # the missing totals. Existing non-zero totals are never reduced.
    derived = {"1":0,"2":0,"3":0,"4":0}
    for r in st["voter_records"]:
        if r.get("has_voted") and r.get("voted_candidate") in derived:
            derived[r["voted_candidate"]] += 1
    for cid in derived:
        st["vote_counts"][cid] = max(int(st["vote_counts"].get(cid,0)), derived[cid])
    if not isinstance(st.get("audit_log"), list): st["audit_log"] = []
    if st.get("phase") not in ("REGISTRATION_OPEN","VOTING_OPEN","VOTING_CLOSED","RESULTS_PUBLISHED"):
        st["phase"] = "VOTING_OPEN"
    return st


def _save_state_locked():
    if CRYPTO_STATUS.get("initialized") and not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Database changes are blocked because cryptographic integrity verification is not ready.")
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(STATE, f, indent=2)
        f.flush(); os.fsync(f.fileno())
    global RESTORED_FROM_BACKUP
    if os.path.exists(STATE_FILE) and not RESTORED_FROM_BACKUP:
        try:
            with open(STATE_FILE, "rb") as src, open(BACKUP_FILE, "wb") as dst:
                dst.write(src.read()); dst.flush(); os.fsync(dst.fileno())
        except Exception:
            pass
    os.replace(tmp, STATE_FILE)
    RESTORED_FROM_BACKUP = False
    if CRYPTO_STATUS.get("initialized") and CRYPTO_STATUS.get("ready") and CRYPTO_PRIVATE_KEY is not None:
        try:
            _crypto_write_signed_document(
                CRYPTO_REGISTRY_SIGNATURE_FILE, "voter_registry", _crypto_registry_payload(STATE)
            )
            CRYPTO_STATUS["registry_signature"] = True
        except Exception as crypto_exc:
            CRYPTO_STATUS.update({"ready": False, "registry_signature": False,
                                  "message": "Voter-registry signature update failed: " + str(crypto_exc)})
            raise


def save_state():
    with DB_LOCK: _save_state_locked()


def load_state():
    global STATE
    raw = None
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f: raw = json.load(f)
        except Exception as exc:
            # Never replace an unreadable database with an empty one.
            if not os.path.exists(BACKUP_FILE):
                raise RuntimeError(f"State file is corrupt and no backup exists. Original file was left untouched: {exc}")
            try:
                with open(BACKUP_FILE, "r", encoding="utf-8") as f: raw = json.load(f)
                globals()["RESTORED_FROM_BACKUP"] = True
            except Exception as backup_exc:
                raise RuntimeError(f"Both state and backup files are unreadable. No file was overwritten. Primary: {exc}; backup: {backup_exc}")
    raw_crypto_valid = True
    if raw is not None:
        try:
            _crypto_verify_raw_state_bundle(raw)
        except Exception as crypto_exc:
            # Keep the dashboard available for inspection, but do not rewrite
            # an unsigned/altered database. Crypto lockdown blocks mutations.
            raw_crypto_valid = False
            CRYPTO_STATUS.update({
                "initialized": True,
                "ready": False,
                "message": "Persisted state signature check failed: " + str(crypto_exc),
            })
            print("[CRYPTOGRAPHY] STATE SIGNATURE WARNING:", crypto_exc)
    STATE = _migrate_state(raw) if raw is not None else _default_state()
    if raw_crypto_valid:
        save_state()
    else:
        print("[CRYPTOGRAPHY] Database was loaded for read-only inspection; it was not rewritten.")
    return STATE


# ---------------------- DATABASE SAFETY PREFLIGHT ----------------------
# Never initialize a new empty election database over missing/unknown data.
def _validate_existing_evm_database(_obj, _label):
    if not isinstance(_obj, dict):
        raise RuntimeError(f"{_label} is not a JSON object.")
    if not any(k in _obj for k in ("voter_records", "voters", "vote_counts", "candidates", "phase")):
        raise RuntimeError(f"{_label} does not look like an EVM database. Startup stopped.")
    _rows = _obj.get("voter_records", _obj.get("voters", []))
    if not isinstance(_rows, (list, dict)):
        raise RuntimeError(f"{_label} has an invalid voter-record structure.")
    if "vote_counts" in _obj and not isinstance(_obj["vote_counts"], dict):
        raise RuntimeError(f"{_label} has an invalid vote_counts structure.")
    if "candidates" in _obj and not isinstance(_obj["candidates"], dict):
        raise RuntimeError(f"{_label} has an invalid candidates structure.")
    if "audit_log" in _obj and not isinstance(_obj["audit_log"], list):
        raise RuntimeError(f"{_label} has an invalid audit_log structure.")
    return len(_rows)

if not os.path.isfile(STATE_FILE):
    if os.path.isfile(BACKUP_FILE):
        raise RuntimeError(
            f"Primary database is missing but its backup exists at {BACKUP_FILE}. "
            "Startup stopped to avoid creating a blank election database. "
            "Send this output before proceeding."
        )
    raise FileNotFoundError(
        f"Existing EVM database was not found at {STATE_FILE}. "
        "No empty database was created. Check the board's database location first."
    )

try:
    with open(STATE_FILE, "r", encoding="utf-8") as _f:
        _primary_check = json.load(_f)
    _primary_voter_count = _validate_existing_evm_database(_primary_check, "Primary database")
    _database_source = "PRIMARY"
except Exception as _primary_error:
    if not os.path.isfile(BACKUP_FILE):
        raise RuntimeError(
            f"Primary database could not be validated and no backup exists. "
            f"No data was overwritten. Details: {_primary_error}"
        )
    try:
        with open(BACKUP_FILE, "r", encoding="utf-8") as _f:
            _backup_check = json.load(_f)
        _backup_voter_count = _validate_existing_evm_database(_backup_check, "Backup database")
        _database_source = "BACKUP_RECOVERY_AVAILABLE"
        print("WARNING: primary database is unreadable; a valid backup is available.")
        print("The existing load_state() recovery routine will attempt backup recovery.")
    except Exception as _backup_error:
        raise RuntimeError(
            "Both primary and backup databases failed validation. "
            f"Primary: {_primary_error}; Backup: {_backup_error}. "
            "No database was overwritten."
        )

if _database_source == "PRIMARY":
    print("Database preflight: PASSED")
    print("Source:", STATE_FILE)
    print("Existing voter records:", _primary_voter_count)
    print("Existing phase:", _primary_check.get("phase", "legacy / not specified"))
    print("Backup:", "present" if os.path.isfile(BACKUP_FILE) else "will be created from the validated primary")


load_crypto_keypair()
STATE = load_state()
print("Loaded voter records:", len(STATE.get("voter_records", [])))
print("Election phase:", STATE.get("phase"))
# Restore the persisted audit trail so the dashboard does not look empty after restart.
try:
    EVENTS = copy.deepcopy(STATE.get("audit_log", []))[-250:]
except Exception:
    EVENTS = []
with UI_LOCK:
    EVENTS[:] = STATE.get("audit_log", [])[-250:]

# Cryptographic baseline/verification. A failed check keeps the dashboard
# inspectable but blocks new vote commits until integrity is restored.
initialize_crypto_security()


# ============================================================================
# ## Cell 2 | PYNQ hardware initialization and RC522 RFID driver

# --- Notebook code cell 5 ---
# -------------------------- HARDWARE SETUP -------------------------
OVERLAY = None
IO_LIB = None
SPI_DEV = None
FINGER_UART = None
KEYPAD_GPIO = None
PMOD_DIO_BASE = None
PMOD_DIO_TRI = None
PMOD_DIO_DATA = None
RC522_VERSION = None
HARDWARE = {"overlay":"OFFLINE", "rc522":"OFFLINE", "fingerprint":"OFFLINE", "keypad":"OFFLINE", "details":{}}


def _find_rpc_adapter(fn):
    """Find the generated MicroBlaze RPC adapter across PYNQ wrapper versions."""
    candidates = [fn, getattr(fn, "__self__", None)]
    for obj in list(candidates):
        if obj is None: continue
        for attr in ("function", "_adapter", "adapter", "_rpc", "rpc"):
            try:
                candidates.append(getattr(obj, attr))
            except Exception: pass
    seen = set()
    for obj in candidates:
        if obj is None or id(obj) in seen: continue
        seen.add(id(obj))
        if hasattr(obj, "arg_interfaces"): return obj
    return None


def initialize_hardware():
    global OVERLAY, IO_LIB, SPI_DEV, FINGER_UART, KEYPAD_GPIO, PMOD_DIO_BASE, PMOD_DIO_TRI, PMOD_DIO_DATA, RC522_VERSION, HARDWARE
    try:
        from pynq import Overlay
        from pynq.lib import MicroblazeLibrary
        from pynq.lib.pmod import (Pmod_DevMode, PMOD_SWCFG_DIOALL,
                                   PMOD_DIO_BASEADDR, PMOD_DIO_TRI_OFFSET,
                                   PMOD_DIO_DATA_OFFSET)
        PMOD_DIO_BASE = PMOD_DIO_BASEADDR
        PMOD_DIO_TRI = PMOD_DIO_BASEADDR + PMOD_DIO_TRI_OFFSET
        PMOD_DIO_DATA = PMOD_DIO_BASEADDR + PMOD_DIO_DATA_OFFSET
        OVERLAY = Overlay("base.bit", download=False)
        OVERLAY.iop_arduino.mbtype = "Arduino"
        OVERLAY.iop_pmoda.mbtype = "Pmod"
        IO_LIB = MicroblazeLibrary(OVERLAY.iop_arduino, ["uart", "spi", "gpio"])
        HARDWARE["overlay"] = "READY"
        HARDWARE["details"]["overlay"] = "base.bit loaded without re-downloading"
        # Dedicated SPI controller for the PYNQ-Z2 2x3 SPI header.
        SPI_DEV = IO_LIB.spi_open_device(0)
        if SPI_DEV is None or int(SPI_DEV) < 0:
            raise RuntimeError("Dedicated SPI controller could not be opened")
        adapter = _find_rpc_adapter(IO_LIB.spi_transfer)
        if adapter is not None:
            for idx in (1, 2):
                try: adapter.arg_interfaces[idx]._struct_string = "B"
                except Exception: pass
        # Fingerprint packets begin with 0xEF and contain 0xFF address bytes.
        # PYNQ's RPC defaults plain char* to signed bytes, so use unsigned byte
        # packing for the UART read/write buffers too.
        for fname in ("uart_write", "uart_read"):
            try:
                uart_adapter = _find_rpc_adapter(getattr(IO_LIB, fname))
                if uart_adapter is not None:
                    uart_adapter.arg_interfaces[1]._struct_string = "B"
            except Exception:
                pass
        try: IO_LIB.spi_configure(SPI_DEV, 0, 0)
        except Exception: pass
        FINGER_UART = IO_LIB.uart_open(1, 0)  # TX=D1, RX=D0; base Arduino UART is 9600 baud
        HARDWARE["fingerprint"] = "UART_OPEN"
        HARDWARE["details"]["fingerprint_uart"] = FINGERPRINT_BAUD_NOTE
        KEYPAD_GPIO = Pmod_DevMode(OVERLAY.iop_pmoda.mb_info, PMOD_SWCFG_DIOALL)
        KEYPAD_GPIO.start()
        # This is the configuration used by the already-working keypad wiring:
        # upper nibble inputs, lower nibble outputs.
        KEYPAD_GPIO.write_cmd(PMOD_DIO_TRI, 0xF0)
        KEYPAD_GPIO.write_cmd(PMOD_DIO_DATA, 0x0F)
        HARDWARE["keypad"] = "READY"
        HARDWARE["details"]["keypad"] = "PMODA; DIO scan configuration 0xF0/0x0F"
        with UI_LOCK: UI["hardware"] = copy.deepcopy(HARDWARE)
        event("PYNQ overlay and MicroBlaze peripherals initialized.", "HARDWARE", "success")
    except Exception as exc:
        HARDWARE["overlay"] = "ERROR" if OVERLAY is None else HARDWARE.get("overlay", "ERROR")
        HARDWARE["details"]["initialization_error"] = repr(exc)
        with UI_LOCK: UI["hardware"] = copy.deepcopy(HARDWARE)
        event(f"Hardware initialization problem: {exc}", "HARDWARE", "error")
        return
    # Initialize each peripheral separately so one failure does not hide the dashboard.
    try:
        RC522_VERSION = rc522_initialize()
        HARDWARE["rc522"] = f"READY (0x{RC522_VERSION:02X})"
        set_status("rfid_status", f"RC522 initialized. Version 0x{RC522_VERSION:02X}.", "success")
    except Exception as exc:
        HARDWARE["rc522"] = "ERROR"
        HARDWARE["details"]["rc522_error"] = repr(exc)
        set_status("rfid_status", f"RC522 initialization failed: {exc}", "error")
    try:
        finger_verify_password()
        HARDWARE["fingerprint"] = "READY (9600 baud; password verified)"
        set_status("fingerprint_status", "R307S UART communication and sensor password verified.", "success", operation="READY")
    except Exception as exc:
        HARDWARE["fingerprint"] = "ERROR"
        HARDWARE["details"]["fingerprint_error"] = repr(exc)
        set_status("fingerprint_status", f"R307S communication failed: {exc}", "error", operation="INITIALIZATION")
    with UI_LOCK: UI["hardware"] = copy.deepcopy(HARDWARE)

# ------------------------------ RFID -------------------------------
# MFRC522 register addresses
RC_COMMAND=0x01; RC_COM_I_EN=0x02; RC_DIV_I_EN=0x03; RC_COM_IRQ=0x04; RC_DIV_IRQ=0x05
RC_ERROR=0x06; RC_STATUS2=0x08; RC_FIFO_DATA=0x09; RC_FIFO_LEVEL=0x0A; RC_CONTROL=0x0C
RC_BIT_FRAMING=0x0D; RC_MODE=0x11; RC_TX_CONTROL=0x14; RC_TX_ASK=0x15; RC_VERSION=0x37
RC_IDLE=0x00; RC_TRANSCEIVE=0x0C


def _spi_transfer(data):
    if IO_LIB is None or SPI_DEV is None: raise RuntimeError("SPI controller is not initialized")
    tx = [int(x) & 0xFF for x in data]
    rx = [0] * len(tx)
    with IO_LOCK:
        IO_LIB.spi_transfer(SPI_DEV, tx, rx, len(tx))
    return [int(x) & 0xFF for x in rx]


def rc_write(reg, value):
    _spi_transfer([((reg << 1) & 0x7E), value & 0xFF])


def rc_read(reg):
    r = _spi_transfer([((reg << 1) & 0x7E) | 0x80, 0x00])
    return r[1]


def rc_set(reg, mask): rc_write(reg, rc_read(reg) | mask)
def rc_clear(reg, mask): rc_write(reg, rc_read(reg) & (~mask & 0xFF))


def rc522_initialize():
    if SPI_DEV is None: raise RuntimeError("SPI is not open")
    with RFID_LOCK:
        rc_write(RC_COMMAND, 0x0F)
        time.sleep(0.05)
        rc_write(0x2A, 0x8D)  # TModeReg
        rc_write(0x2B, 0x3E)  # TPrescalerReg
        rc_write(0x2D, 30)    # TReloadReg low
        rc_write(0x2C, 0)     # TReloadReg high
        rc_write(RC_TX_ASK, 0x40)
        rc_write(RC_MODE, 0x3D)
        rc_set(RC_TX_CONTROL, 0x03)
        time.sleep(0.02)
        version = rc_read(RC_VERSION)
        if version in (0x00, 0xFF):
            raise RuntimeError(f"Invalid RC522 VersionReg 0x{version:02X}; check SPI wiring and 3.3V supply")
        return version


def rc_transceive(send_data, tx_last_bits=0):
    rc_write(RC_COMMAND, RC_IDLE)
    rc_write(RC_COM_IRQ, 0x7F)
    rc_write(RC_FIFO_LEVEL, 0x80)
    for b in send_data: rc_write(RC_FIFO_DATA, b)
    rc_write(RC_BIT_FRAMING, tx_last_bits & 0x07)
    rc_write(RC_COMMAND, RC_TRANSCEIVE)
    rc_set(RC_BIT_FRAMING, 0x80)
    irq = 0
    for _ in range(2500):
        irq = rc_read(RC_COM_IRQ)
        if irq & 0x30 or irq & 0x01: break
    rc_clear(RC_BIT_FRAMING, 0x80)
    if irq & 0x01: raise TimeoutError("No RFID card response")
    err = rc_read(RC_ERROR)
    if err & 0x1B: raise RuntimeError(f"RC522 communication error register 0x{err:02X}")
    n = rc_read(RC_FIFO_LEVEL)
    if n > 18: raise RuntimeError(f"Unexpected RC522 FIFO length {n}")
    data = [rc_read(RC_FIFO_DATA) for _ in range(n)]
    return data


def rfid_try_read_uid():
    with RFID_LOCK:
        try:
            rc_transceive([0x26], 7)  # REQA, 7-bit frame
            anticoll = rc_transceive([0x93, 0x20])
            if len(anticoll) < 5: return None
            uid = anticoll[:4]
            if (uid[0] ^ uid[1] ^ uid[2] ^ uid[3]) != anticoll[4]: return None
            return " ".join(f"{b:02X}" for b in uid)
        except TimeoutError:
            return None


def rfid_read_uid(timeout=12):
    if HARDWARE.get("rc522", "OFFLINE").startswith("OFFLINE") or SPI_DEV is None:
        raise RuntimeError("RC522 is not ready")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        uid = rfid_try_read_uid()
        if uid:
            with UI_LOCK:
                UI["last_rfid_uid"] = uid
                UI["current_uid"] = uid
            set_status("rfid_status", f"RFID card detected: {uid}", "success")
            return uid
        time.sleep(0.08)
    raise TimeoutError("No RFID card detected. Hold one card flat on the RC522 reader and retry.")


# ============================================================================
# ## Cell 3 | R307S fingerprint driver and PmodKYPD keypad driver

# --- Notebook code cell 7 ---
# --------------------------- FINGERPRINT ---------------------------
# R307S protocol constants. ACK packet is EF 01 FF FF FF FF 07 LEN_H LEN_L ...
FP_HEADER = [0xEF,0x01,0xFF,0xFF,0xFF,0xFF]


def _uart_write_bytes(data):
    if FINGER_UART is None: raise RuntimeError("R307S UART is not initialized")
    arr = [int(x) & 0xFF for x in data]
    with IO_LOCK:
        FINGER_UART.write(arr, len(arr))


def _uart_read_exact(n):
    if FINGER_UART is None: raise RuntimeError("R307S UART is not initialized")
    out=[]
    for _ in range(n):
        b=[0]
        with IO_LOCK:
            FINGER_UART.read(b,1)
        out.append(int(b[0]) & 0xFF)
    return out


def finger_read_ack():
    # Synchronize on the complete ACK prefix, then read the declared packet body.
    prefix = FP_HEADER + [0x07]
    window=[]
    deadline=time.monotonic()+4.0
    while time.monotonic() < deadline:
        window.extend(_uart_read_exact(1))
        if len(window)>len(prefix): window=window[-len(prefix):]
        if window == prefix: break
    else:
        raise TimeoutError("R307S ACK header not received")
    length_bytes=_uart_read_exact(2)
    length=(length_bytes[0]<<8)|length_bytes[1]
    if length < 3 or length > 64: raise RuntimeError(f"Invalid R307S ACK length {length}")
    body=_uart_read_exact(length)
    packet=prefix+length_bytes+body
    confirm=body[0]
    params=body[1:-2]
    expected=(0x07+length_bytes[0]+length_bytes[1]+sum(body[:-2])) & 0xFFFF
    received=(body[-2]<<8)|body[-1]
    if expected != received:
        raise RuntimeError(f"R307S ACK checksum mismatch (expected {expected:04X}, got {received:04X})")
    return confirm, params, packet


def finger_command(instruction, *params):
    content=[instruction & 0xFF]+[int(p)&0xFF for p in params]
    length=len(content)+2
    lh=(length>>8)&0xFF; ll=length&0xFF
    checksum=(0x01+lh+ll+sum(content))&0xFFFF
    packet=FP_HEADER+[0x01,lh,ll]+content+[(checksum>>8)&0xFF,checksum&0xFF]
    # Keep TX packets within the MicroBlaze UART driver's 16-byte transaction size.
    with IO_LOCK:
        if len(packet) > 16:
            _uart_write_bytes(packet[:16]); time.sleep(0.002); _uart_write_bytes(packet[16:])
        else:
            _uart_write_bytes(packet)
        return finger_read_ack()


def finger_verify_password():
    code, params, _ = finger_command(0x13,0,0,0,0)
    if code != 0x00: raise RuntimeError(f"R307S password verification failed, confirmation 0x{code:02X}")
    return True


def finger_get_image(): return finger_command(0x01)
def finger_image_to_template(buffer_id=1): return finger_command(0x02, buffer_id)
def finger_create_model(): return finger_command(0x05)
def finger_store_model(template_id, buffer_id=1): return finger_command(0x06, buffer_id, (template_id>>8)&0xFF, template_id&0xFF)
def finger_load_template(template_id, buffer_id=2): return finger_command(0x07, buffer_id, (template_id>>8)&0xFF, template_id&0xFF)
def finger_match(): return finger_command(0x03)
def finger_delete_model(template_id): return finger_command(0x0C, (template_id>>8)&0xFF, template_id&0xFF, 0x00, 0x01)

# Cached physical R307S index-table result. It is queried only on admin request,
# never on every dashboard refresh, to avoid interfering with enrollment/voting.
FINGER_SENSOR_INVENTORY = {"status":"NOT_QUERIED", "message":"Use Refresh Sensor Inventory to read the R307S template index.", "templates":[], "checked_at":None}

def finger_read_index_page(page_id):
    """Read one 256-slot page from R307S/AS608 compatible ReadIndexTable."""
    if not 0 <= int(page_id) <= 3:
        raise ValueError("Fingerprint index page must be 0, 1, 2 or 3")
    code, params, _ = finger_command(0x1F, int(page_id))
    if code != 0x00:
        raise RuntimeError(f"R307S ReadIndexTable page {page_id} failed (sensor code 0x{code:02X})")
    if len(params) < 32:
        raise RuntimeError(f"R307S index page {page_id} returned {len(params)} bytes; expected 32")
    found=[]
    for byte_index, value in enumerate(params[:32]):
        for bit in range(8):
            if value & (1 << bit):
                found.append(int(page_id)*256 + byte_index*8 + bit)
    return found

def finger_read_sensor_inventory():
    """Read all four index pages; this does not modify or delete templates."""
    found=[]
    with FINGER_LOCK:
        for page_id in range(4):
            finger_publish(f"Reading fingerprint sensor index page {page_id+1}/4.", "info", "INVENTORY")
            found.extend(finger_read_index_page(page_id))
    return sorted(set(found))


def finger_publish(message, level="info", operation="FINGERPRINT"):
    set_status("fingerprint_status", message, level, operation=operation)


def finger_wait_for_touch(timeout=30, label="Place finger on the sensor"):
    finger_publish(label, "info", "CAPTURE_WAIT")
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        code,_,_=finger_get_image()
        if code == 0x00:
            finger_publish("Fingerprint image captured.", "success", "CAPTURED")
            return True
        if code not in (0x02, 0x03):
            finger_publish(f"Sensor capture response 0x{code:02X}; trying again.", "warning", "CAPTURE_WAIT")
        time.sleep(0.18)
    raise TimeoutError("Fingerprint capture timed out. Keep the finger flat and retry.")


def finger_wait_for_removal(timeout=20):
    finger_publish("Remove your finger from the sensor.", "info", "REMOVE_FINGER")
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        code,_,_=finger_get_image()
        if code == 0x02:
            finger_publish("Finger removal detected. Ready for the second capture.", "success", "REMOVE_CONFIRMED")
            return True
        time.sleep(0.18)
    raise TimeoutError("Finger was not removed before timeout.")


def finger_enroll(template_id):
    with FINGER_LOCK:
        finger_publish(f"Checking whether template slot {template_id} is free.", "info", "ENROLLMENT")
        load_code,_,_=finger_load_template(template_id,2)
        if load_code == 0x00:
            raise ValueError(f"Fingerprint template ID {template_id} already contains a stored template. Choose another ID or use Link Existing Template.")
        if load_code not in (0x0C,0x09):
            raise RuntimeError(f"Could not check template slot {template_id}: sensor code 0x{load_code:02X}")
        finger_wait_for_touch(35, "Enrollment: place the same finger for first capture.")
        code,_,_=finger_image_to_template(1)
        if code != 0x00: raise RuntimeError(f"First Image2Tz failed: sensor code 0x{code:02X}")
        finger_wait_for_removal(25)
        finger_wait_for_touch(35, "Enrollment: place the SAME finger for second capture.")
        code,_,_=finger_image_to_template(2)
        if code != 0x00: raise RuntimeError(f"Second Image2Tz failed: sensor code 0x{code:02X}")
        finger_publish("Both fingerprint captures accepted. Creating the fingerprint model.", "info", "ENROLLMENT")
        code,_,_=finger_create_model()
        if code != 0x00: raise RuntimeError(f"Fingerprint model creation failed: sensor code 0x{code:02X}")
        finger_publish(f"Storing fingerprint template ID {template_id}.", "info", "ENROLLMENT")
        code,_,_=finger_store_model(template_id,1)
        if code != 0x00: raise RuntimeError(f"Storing fingerprint template failed: sensor code 0x{code:02X}")
        # Verify that the newly stored slot can be loaded back.
        code,_,_=finger_load_template(template_id,2)
        if code != 0x00: raise RuntimeError(f"Stored template {template_id} could not be loaded for verification")
        finger_publish(f"Fingerprint enrollment successful. Template ID {template_id} is stored and verified.", "success", "ENROLLMENT_SUCCESS")
        return True


def finger_capture_live_buffer1(timeout=30):
    finger_wait_for_touch(timeout, "Place the voter's finger for verification.")
    code,_,_=finger_image_to_template(1)
    if code != 0x00: raise RuntimeError(f"Fingerprint image conversion failed: sensor code 0x{code:02X}")
    return True


def finger_compare_live_to_template(template_id):
    code,_,_=finger_load_template(template_id,2)
    if code != 0x00: return False, None, f"Template {template_id} could not be loaded (0x{code:02X})"
    code,params,_=finger_match()
    if code == 0x00:
        score=(params[0]<<8)|params[1] if len(params)>=2 else None
        return True, score, "Fingerprint matched"
    if code == 0x08: return False, None, "Fingerprint did not match"
    return False, None, f"Match command returned sensor code 0x{code:02X}"


def finger_verify_one(template_id):
    with FINGER_LOCK:
        finger_publish(f"Starting one-to-one fingerprint verification against template {template_id}.", "info", "VERIFICATION")
        finger_capture_live_buffer1(30)
        matched, score, message=finger_compare_live_to_template(template_id)
        if matched: finger_publish(f"Fingerprint VERIFIED against template {template_id}. Match score: {score}.", "success", "VERIFIED")
        else: finger_publish(f"Fingerprint NOT VERIFIED against template {template_id}. {message}", "warning", "NOT_VERIFIED")
        return matched, score, message

# ------------------------ KEYPAD SCANNER --------------------------
KEY_MAP = [
    ["1","2","3","A"],
    ["4","5","6","B"],
    ["7","8","9","C"],
    ["0","F","E","D"],
]


def keypad_scan_raw():
    if KEYPAD_GPIO is None: return None
    # Existing wiring: COL1..COL4 = D3,D2,D1,D0 (outputs in the
    # lower nibble); ROW1..ROW4 = D7,D6,D5,D4 (inputs in upper nibble).
    # Drive one physical column low and read which physical row went low.
    for col in range(4):
        column_bit = 3 - col
        out = 0x0F ^ (1 << column_bit)
        KEYPAD_GPIO.write_cmd(PMOD_DIO_DATA, out)
        time.sleep(0.001)
        value = KEYPAD_GPIO.read_cmd(PMOD_DIO_DATA)
        row_bits = (value >> 4) & 0x0F
        for row in range(4):
            row_bit = 3 - row
            if not (row_bits & (1 << row_bit)):
                KEYPAD_GPIO.write_cmd(PMOD_DIO_DATA, 0x0F)
                return KEY_MAP[row][col]
    KEYPAD_GPIO.write_cmd(PMOD_DIO_DATA, 0x0F)
    return None


def keypad_read_key():
    with KEYPAD_LOCK:
        first=keypad_scan_raw()
        if not first: return None
        time.sleep(0.035)
        second=keypad_scan_raw()
        if first != second: return None
        # Wait for release to avoid duplicate registration of a long press.
        deadline=time.monotonic()+1.2
        while time.monotonic()<deadline and keypad_scan_raw()==first:
            time.sleep(0.025)
        return first


# ============================================================================
# ## Cell 4 | Registration, fingerprint matching, voting workflow and state API

# --- Notebook code cell 9 ---
# -------------------------- EVM WORKFLOWS -------------------------
def normalize_voter_id(voter_id):
    return str(voter_id or "").strip().upper().replace(" ", "")


def voter_by_id(voter_id):
    vid=normalize_voter_id(voter_id)
    with DB_LOCK:
        return next((r for r in STATE["voter_records"] if r["voter_id"].upper()==vid), None)


def voters_for_uid(uid, eligible_only=False):
    uid=_normalize_uid(uid)
    with DB_LOCK:
        rows=[r for r in STATE["voter_records"] if _normalize_uid(r.get("rfid_uid"))==uid]
        if eligible_only: rows=[r for r in rows if not r.get("has_voted")]
        return copy.deepcopy(rows)


def next_voter_id():
    with DB_LOCK:
        used={r["voter_id"].upper() for r in STATE["voter_records"]}
    i=1
    while f"VOTER{i:03d}" in used: i+=1
    return f"VOTER{i:03d}"


def validate_new_voter(voter_id, uid):
    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Registration is locked because cryptographic integrity verification is not ready.")
    vid=normalize_voter_id(voter_id) or next_voter_id()
    uid=_normalize_uid(uid)
    if not vid: raise ValueError("Voter ID is required")
    if not uid: raise ValueError("A valid RFID UID is required")
    if _normalize_uid(UI.get("last_rfid_uid")) != uid:
        raise ValueError("Scan this RFID card with the RC522 first. Registration cannot be completed using a manually typed UID.")
    with DB_LOCK:
        if any(r["voter_id"].upper()==vid for r in STATE["voter_records"]):
            raise ValueError(f"Voter ID {vid} is already registered")
    return vid,uid


def save_voter_record(voter_id, uid, fingerprint_id=None, method="FINGERPRINT", manual_reason=None):
    row={
        "voter_id":voter_id, "rfid_uid":uid,
        "fingerprint_id":int(fingerprint_id) if fingerprint_id is not None else None,
        "verification_method":method, "has_voted":False, "voted_candidate":None,
        "created_at":now_text(),
    }
    if manual_reason: row["registration_reason"]=manual_reason
    with DB_LOCK:
        if any(r["voter_id"].upper()==voter_id.upper() for r in STATE["voter_records"]):
            raise ValueError("Duplicate voter ID detected. Record was not saved.")
        if fingerprint_id is not None and any(r.get("fingerprint_id")==int(fingerprint_id) for r in STATE["voter_records"]):
            raise ValueError(f"Fingerprint template {fingerprint_id} is already assigned to another voter.")
        STATE["voter_records"].append(row)
        _save_state_locked()
    return row


def register_with_fingerprint(voter_id, uid, template_id):
    if STATE.get("phase") not in ("REGISTRATION_OPEN", "VOTING_OPEN"):
        raise RuntimeError(f"Registration is unavailable during phase {STATE.get('phase')}.")
    vid,uid=validate_new_voter(voter_id,uid)
    tid=int(template_id)
    if not 1 <= tid <= 255: raise ValueError("Fingerprint template ID must be between 1 and 255")
    with DB_LOCK:
        if any(r.get("fingerprint_id")==tid for r in STATE["voter_records"]):
            raise ValueError(f"Fingerprint template {tid} is already assigned to a voter")
    set_status("registration_status", f"RFID {uid} recognized. Fingerprint enrollment is starting for {vid}.", "info")
    try:
        finger_enroll(tid)
    except Exception as exc:
        finger_publish(f"Fingerprint enrollment FAILED for {vid}: {exc}", "error", "ENROLLMENT_FAILED")
        raise
    save_voter_record(vid,uid,tid,"FINGERPRINT")
    set_status("registration_status", f"SUCCESS: {vid} registered with RFID {uid} and fingerprint template {tid}.", "success")
    event(f"Voter {vid} registered using fingerprint template {tid}; RFID UID {uid}.", "REGISTRATION", "success")
    return {"voter_id":vid,"rfid_uid":uid,"fingerprint_id":tid}


def register_manual(voter_id, uid, password, reason):
    if password != ADMIN_PASSWORD: raise PermissionError("Admin password is incorrect")
    reason=str(reason or "").strip()
    if len(reason)<8: raise ValueError("Enter a reason of at least 8 characters for manual registration")
    if STATE.get("phase") not in ("REGISTRATION_OPEN", "VOTING_OPEN"):
        raise RuntimeError(f"Registration is unavailable during phase {STATE.get('phase')}.")
    vid,uid=validate_new_voter(voter_id,uid)
    save_voter_record(vid,uid,None,"MANUAL",reason)
    set_status("registration_status", f"SUCCESS: {vid} registered using ADMIN MANUAL VERIFICATION. No fingerprint template was assigned.", "success")
    event(f"Manual registration override for {vid}; RFID {uid}; reason: {reason}", "ADMIN", "warning")
    return {"voter_id":vid,"rfid_uid":uid,"verification_method":"MANUAL"}


def link_existing_template(voter_id, uid, template_id):
    vid,uid=validate_new_voter(voter_id,uid)
    tid=int(template_id)
    if not 1 <= tid <= 255: raise ValueError("Template ID must be between 1 and 255")
    with FINGER_LOCK:
        code,_,_=finger_load_template(tid,2)
    if code != 0x00: raise ValueError(f"Template ID {tid} is not loadable in the R307S (sensor code 0x{code:02X})")
    save_voter_record(vid,uid,tid,"FINGERPRINT")
    set_status("registration_status", f"SUCCESS: existing fingerprint template {tid} linked to {vid}.", "success")
    event(f"Existing fingerprint template {tid} linked to {vid} ({uid}).", "REGISTRATION", "success")
    return {"voter_id":vid,"rfid_uid":uid,"fingerprint_id":tid}


def start_voting_workflow():
    if STATE.get("phase") != "VOTING_OPEN":
        raise RuntimeError(f"Voting is not open. Current phase: {STATE.get('phase')}")
    set_status("voting_status", "Waiting for the voter's RFID card.", "info")
    UI["pending_manual"] = None
    UI["vote_session"] = None
    uid=rfid_read_uid(15)
    eligible=voters_for_uid(uid, eligible_only=True)
    if not eligible:
        set_status("voting_status", f"RFID {uid} is recognized, but no eligible registered voter is associated with this card. Either it is unregistered or all linked voters have voted.", "error")
        raise RuntimeError("No eligible voter is registered for this RFID card")
    UI["current_uid"]=uid
    fp_rows=[r for r in eligible if r.get("fingerprint_id") is not None]
    manual_rows=[r for r in eligible if r.get("fingerprint_id") is None]
    if not fp_rows:
        UI["pending_manual"]={"uid":uid,"eligible_voters":[r["voter_id"] for r in eligible]}
        set_status("voting_status", f"RFID verified. This card has {len(manual_rows)} eligible manual-verification profile(s). Admin identity verification is required before voting.", "warning")
        return {"manual_required":True,"uid":uid,"eligible_voters":[r["voter_id"] for r in eligible]}
    set_status("voting_status", f"RFID verified ({uid}). Place the finger on R307S. Checking {len(fp_rows)} assigned fingerprint template(s).", "info")
    matches=[]
    fingerprint_problem=None
    try:
        with FINGER_LOCK:
            finger_publish("Voting authentication: place the finger on the R307S sensor.", "info", "VOTER_VERIFICATION")
            finger_capture_live_buffer1(35)
            for row in fp_rows:
                tid=int(row["fingerprint_id"])
                finger_publish(f"Comparing live capture with voter {row['voter_id']} (template {tid}).", "info", "VOTER_MATCH")
                ok,score,msg=finger_compare_live_to_template(tid)
                if ok: matches.append((row,score))
    except Exception as exc:
        fingerprint_problem=str(exc)
    if len(matches)==1:
        row,score=matches[0]
        activate_voting_session(row,uid,"FINGERPRINT",score)
        finger_publish(f"Fingerprint VERIFIED. Voter identified: {row['voter_id']}.", "success", "VERIFIED")
        set_status("voting_status", f"VOTER VERIFIED: {row['voter_id']}. Use the physical Pmod keypad to select candidate 1-4, E to confirm, F to clear, A to cancel.", "success")
        return {"verified":True,"voter_id":row["voter_id"],"method":"FINGERPRINT"}
    if len(matches)>1:
        msg="More than one voter template matched the capture. Voting is blocked until an administrator resolves this biometric ambiguity."
        set_status("voting_status", msg, "error")
        raise RuntimeError(msg)
    UI["pending_manual"]={"uid":uid,"eligible_voters":[r["voter_id"] for r in eligible]}
    if fingerprint_problem:
        finger_publish(f"Fingerprint verification could not complete: {fingerprint_problem}. RFID is verified; administrator manual identity verification may be used as an exception.", "warning", "MANUAL_EXCEPTION_AVAILABLE")
        set_status("voting_status", f"RFID recognized. Fingerprint step could not complete ({fingerprint_problem}). Admin may visually verify identity and enter password plus reason to continue.", "warning")
    else:
        finger_publish("Fingerprint did not match any eligible profile for this RFID card. Admin manual identity verification is available as an exception.", "warning", "NOT_VERIFIED")
        set_status("voting_status", "RFID recognized, but fingerprint was not matched. Admin must visually verify identity, select the correct eligible voter, enter password and reason. No vote is enabled yet.", "warning")
    return {"manual_required":True,"uid":uid,"eligible_voters":[r["voter_id"] for r in eligible],"fingerprint_issue":fingerprint_problem}


def activate_voting_session(row, uid, method, score=None, admin_reason=None):
    session={
        "voter_id":row["voter_id"], "rfid_uid":uid,
        "fingerprint_id":row.get("fingerprint_id"),
        "verification_method":method, "match_score":score,
        "admin_reason":admin_reason, "stage":"CANDIDATE_SELECTION",
        "selected_candidate":None, "started_at":now_text(),
    }
    with VOTE_LOCK, UI_LOCK:
        UI["vote_session"]=session
        UI["pending_manual"]=None
        UI["current_voter_id"]=row["voter_id"]
    event(f"Voter {row['voter_id']} authenticated by {method}. Candidate selection is now active.", "VOTING", "success")


def manual_voting_override(password, voter_id, reason):
    if password != ADMIN_PASSWORD: raise PermissionError("Admin password is incorrect")
    reason=str(reason or "").strip()
    if len(reason)<8: raise ValueError("Manual voting override requires a reason of at least 8 characters")
    pending=UI.get("pending_manual")
    if not pending: raise RuntimeError("There is no pending RFID-authenticated voter requiring manual verification")
    uid=pending["uid"]
    eligible=voters_for_uid(uid, eligible_only=True)
    row=next((r for r in eligible if r["voter_id"]==voter_id),None)
    if row is None: raise ValueError("Selected voter is not eligible for the scanned RFID card")
    activate_voting_session(row,uid,"ADMIN_MANUAL_OVERRIDE",None,reason)
    set_status("voting_status", f"ADMIN MANUAL OVERRIDE accepted for {voter_id}. Fingerprint was bypassed by an authenticated admin. Use the physical keypad for candidate selection.", "warning")
    event(f"Manual voting override for {voter_id}; RFID {uid}; admin reason: {reason}", "ADMIN", "warning")
    return {"voter_id":voter_id,"method":"ADMIN_MANUAL_OVERRIDE"}


def cancel_voting(reason="Voting session cancelled"):
    with VOTE_LOCK, UI_LOCK:
        old=UI.get("vote_session")
        UI["vote_session"]=None
        UI["pending_manual"]=None
        UI["current_voter_id"]=None
    set_status("voting_status", reason, "warning")
    if old: event(f"Voting cancelled for {old.get('voter_id')}: {reason}", "VOTING", "warning")


def commit_vote():
    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Voting is locked because cryptographic integrity checks are not ready. Verify the security status and restore the original keys/data first.")
    with VOTE_LOCK, DB_LOCK:
        session=copy.deepcopy(UI.get("vote_session"))
        if not session: raise RuntimeError("No authenticated voter session is active")
        cid=session.get("selected_candidate")
        if cid not in ("1","2","3","4"): raise ValueError("Select a candidate using physical keypad key 1, 2, 3 or 4 before pressing E")
        candidate=STATE["candidates"].get(cid,{})
        if not candidate.get("active",True): raise RuntimeError("This candidate is inactive")
        row=next((r for r in STATE["voter_records"] if r["voter_id"]==session["voter_id"]),None)
        if row is None: raise RuntimeError("Voter record no longer exists")
        if row.get("has_voted"): raise RuntimeError(f"{row['voter_id']} has already voted. Duplicate vote blocked.")
        old_has_voted = bool(row.get("has_voted"))
        old_voted_candidate = row.get("voted_candidate")
        old_count = int(STATE["vote_counts"].get(cid, 0))
        row["has_voted"]=True
        row["voted_candidate"]=cid
        STATE["vote_counts"][cid]=old_count+1
        try:
            # Sign the prospective tally before persisting the updated state.
            _crypto_write_signed_document(
                CRYPTO_TALLY_SIGNATURE_FILE, "election_tally", _crypto_tally_payload(STATE)
            )
            CRYPTO_STATUS["tally_signature"] = True
            _save_state_locked()  # also signs the voter eligibility registry
        except Exception:
            row["has_voted"] = old_has_voted
            row["voted_candidate"] = old_voted_candidate
            STATE["vote_counts"][cid] = old_count
            try:
                _crypto_write_signed_document(
                    CRYPTO_TALLY_SIGNATURE_FILE, "election_tally", _crypto_tally_payload(STATE)
                )
                _save_state_locked()
            except Exception as rollback_exc:
                CRYPTO_STATUS.update({"ready": False, "message": "Vote commit rollback requires recovery: " + str(rollback_exc)})
            raise
        with UI_LOCK:
            UI["vote_session"]=None
            UI["pending_manual"]=None
            UI["current_voter_id"]=None
    set_status("voting_status", f"VOTE CAST SUCCESSFULLY: {session['voter_id']} voted for {candidate.get('name','Candidate '+cid)}.", "success")
    event(f"Vote recorded: {session['voter_id']} -> Candidate {cid} ({candidate.get('name')}).", "VOTING", "success")
    return {"voter_id":session["voter_id"],"candidate_id":cid,"candidate_name":candidate.get("name")}


def process_physical_key(key):
    if not key: return
    key=str(key).upper()
    with UI_LOCK: session=copy.deepcopy(UI.get("vote_session"))
    UI["last_key"]=key; UI["last_key_time"]=now_text()
    set_status("keypad_status", f"Physical PmodKYPD key detected: {key}", "success", key=key)
    if session:
        if key in ("1","2","3","4"):
            cid=key
            with DB_LOCK: active=STATE["candidates"].get(cid,{}).get("active",True); cname=STATE["candidates"].get(cid,{}).get("name",f"Candidate {cid}")
            if not active:
                set_status("voting_status", f"{cname} is inactive. Choose another candidate.", "warning")
                return
            with UI_LOCK:
                if UI.get("vote_session"):
                    UI["vote_session"]["selected_candidate"]=cid
                    UI["vote_session"]["stage"]="CANDIDATE_SELECTED"
            set_status("voting_status", f"Candidate selected: {cid} - {cname}. Press E to confirm or F to clear.", "success")
            event(f"Physical keypad selected candidate {cid} ({cname}) for {session['voter_id']}.", "KEYPAD", "success")
        elif key=="E":
            try: commit_vote()
            except Exception as exc: set_status("voting_status", str(exc), "warning")
        elif key=="F":
            with UI_LOCK:
                if UI.get("vote_session"):
                    UI["vote_session"]["selected_candidate"]=None
                    UI["vote_session"]["stage"]="CANDIDATE_SELECTION"
            set_status("voting_status", "Candidate selection cleared. Choose 1, 2, 3 or 4 on the physical keypad.", "info")
        elif key=="A":
            cancel_voting("Voting session cancelled using physical keypad key A.")
        else:
            set_status("voting_status", f"Key {key} is not used for candidate selection. Use 1-4, E, F or A.", "warning")
    else:
        page_map={"A":"registration", "B":"voting", "C":"fingerprint", "D":"fingerprint"}
        if key in page_map:
            with UI_LOCK: UI["navigation_request"]={"page":page_map[key],"time":now_text()}
        messages={
            "A":"A: Registration shortcut. Dashboard switched to Registration; scan RFID and choose the registration method.",
            "B":"B: Voting shortcut. Dashboard switched to Voting; start RFID + fingerprint authentication.",
            "C":"C: Fingerprint inventory shortcut. Dashboard switched to Fingerprint Tools.",
            "D":"D: Fingerprint administration shortcut. Dashboard switched to Fingerprint Tools; assigned templates are protected from deletion.",
            "E":"Confirm key received, but there is no candidate selection to confirm.",
            "F":"Back/cancel key received. No active voting session exists.",
        }
        set_status("keypad_status", messages.get(key, f"Key {key} received. Outside voting, use the dashboard for authenticated admin actions."), "info", key=key)
        if key=="C": event("Physical keypad C requested fingerprint inventory; see Fingerprint Tools.", "KEYPAD")

# ---------------------------- JOB QUEUE ----------------------------
def start_job(name, fn):
    with JOB_LOCK:
        if any(j.get("status")=="RUNNING" and j.get("name")==name for j in JOBS.values()):
            raise RuntimeError(f"{name} is already running")
        jid=secrets.token_hex(6)
        JOBS[jid]={"id":jid,"name":name,"status":"RUNNING","started_at":now_text(),"message":"Started"}
    event(f"{name} started (job {jid}).", "JOB", "info")
    def run():
        try:
            result=fn()
            with JOB_LOCK: JOBS[jid].update({"status":"SUCCESS","message":"Completed","result":result,"finished_at":now_text()})
            event(f"{name} completed successfully (job {jid}).", "JOB", "success")
        except Exception as exc:
            with JOB_LOCK: JOBS[jid].update({"status":"ERROR","message":str(exc),"traceback":traceback.format_exc(limit=5),"finished_at":now_text()})
            event(f"{name} failed: {exc}", "JOB", "error")
            # Preserve a visible failure in its corresponding workflow panel.
            if "REGISTRATION" in name: set_status("registration_status", str(exc), "error")
            elif "VOTING" in name: set_status("voting_status", str(exc), "error")
            elif "RFID" in name: set_status("rfid_status", str(exc), "error")
            elif "FINGERPRINT" in name: finger_publish(str(exc), "error", "ERROR")
    threading.Thread(target=run,daemon=True,name=f"EVM-{name}").start()
    return jid

# ------------------------- BACKGROUND KEYPAD -----------------------
KEYPAD_STOP=threading.Event()
KEYPAD_THREAD=None

def keypad_loop():
    while not KEYPAD_STOP.is_set():
        try:
            key=keypad_read_key()
            if key: process_physical_key(key)
        except Exception as exc:
            set_status("keypad_status", f"Keypad scan error: {exc}", "error")
            time.sleep(0.6)
        time.sleep(0.035)

# -------------------------- STATE SNAPSHOT -------------------------
def api_state():
    with DB_LOCK: st=copy.deepcopy(STATE)
    with UI_LOCK:
        ui=copy.deepcopy(UI)
        runtime_events=copy.deepcopy(EVENTS)
        sensor_inventory=copy.deepcopy(FINGER_SENSOR_INVENTORY)
    with JOB_LOCK: jobs=copy.deepcopy(JOBS)
    # Merge persisted and live events by timestamp/category/message, preserving order.
    merged=[]; seen=set()
    for item in list(st.get("audit_log", [])) + runtime_events:
        sig=(item.get("time"),item.get("category"),item.get("message"))
        if sig not in seen:
            seen.add(sig); merged.append(item)
    merged=merged[-250:]
    assigned=sorted({int(r.get("fingerprint_id")) for r in st["voter_records"] if r.get("fingerprint_id") is not None})
    fp_rows=[]
    for tid in assigned:
        row=next((r for r in st["voter_records"] if r.get("fingerprint_id") is not None and int(r.get("fingerprint_id"))==tid),None)
        fp_rows.append({"template_id":tid,"voter_id":row.get("voter_id") if row else None,"rfid_uid":row.get("rfid_uid") if row else None,"status":"ASSIGNED"})
    return {
        "election":st,
        "ui":ui,
        "events":merged[-120:][::-1],
        "jobs":list(jobs.values())[-30:][::-1],
        "fingerprint_inventory":fp_rows,
        "fingerprint_sensor_inventory":sensor_inventory,
        "security":crypto_status_snapshot(),
        "stats":{"registered":len(st["voter_records"]),"voted":sum(1 for r in st["voter_records"] if r.get("has_voted")),"eligible":sum(1 for r in st["voter_records"] if not r.get("has_voted")),"total_votes":sum(int(v) for v in st["vote_counts"].values())},
    }


# ============================================================================
# ## Cell 5 | Responsive dashboard HTML, CSS and JavaScript

# --- Notebook code cell 11 ---
# ----------------------------- DASHBOARD ---------------------------
HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PYNQ-Z2 EVM Control</title>
<style>
:root{--bg:#0b1220;--panel:#121d30;--panel2:#17243a;--line:#2a3a55;--txt:#e8eef8;--muted:#9aabc3;--blue:#5aa9ff;--green:#35c88a;--red:#ff6b75;--amber:#ffc15a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.45 system-ui,Segoe UI,Arial}button,input,select,textarea{font:inherit}button{border:0;border-radius:9px;padding:10px 14px;background:#2869ae;color:#fff;cursor:pointer;font-weight:650}button:hover{filter:brightness(1.12)}button:disabled{opacity:.45;cursor:not-allowed}.secondary{background:#34445f}.danger{background:#a93343}.success{background:#14764f}.warning{background:#946019}.layout{display:grid;grid-template-columns:245px 1fr;min-height:100vh}.side{background:#0f1a2b;border-right:1px solid var(--line);padding:22px 14px;position:sticky;top:0;height:100vh;overflow:auto}.brand{font-size:17px;font-weight:800;margin:3px 10px 5px}.subbrand{color:var(--muted);font-size:11px;margin:0 10px 22px}.navtitle{font-size:10px;text-transform:uppercase;color:#6f829e;letter-spacing:1.3px;margin:20px 10px 7px}.nav button{display:block;width:100%;text-align:left;margin:4px 0;background:transparent;color:#b9c8dc;font-weight:600}.nav button.active,.nav button:hover{background:#1c3453;color:#fff}.main{padding:25px;max-width:1600px;width:100%;margin:auto}.top{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:20px}.top h1{font-size:24px;margin:0}.muted{color:var(--muted)}.page{display:none}.page.active{display:block}.grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px}.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:17px;min-width:0}.card h2,.card h3{margin:0 0 12px}.card h2{font-size:17px}.card h3{font-size:14px}.span3{grid-column:span 3}.span4{grid-column:span 4}.span5{grid-column:span 5}.span6{grid-column:span 6}.span7{grid-column:span 7}.span8{grid-column:span 8}.span12{grid-column:span 12}.metric{font-size:28px;font-weight:800;margin-top:3px}.metriclabel{color:var(--muted);font-size:12px}.row{display:flex;gap:9px;flex-wrap:wrap;align-items:center}.formgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:11px}.field{display:flex;flex-direction:column;gap:5px;margin:8px 0}.field label{font-size:12px;color:#b8c8dd}.field input,.field select,.field textarea{width:100%;background:#0d1727;border:1px solid #344661;border-radius:8px;color:var(--txt);padding:10px}.field textarea{min-height:70px;resize:vertical}.status{border:1px solid var(--line);border-left:4px solid var(--blue);background:#0d1829;border-radius:9px;padding:11px 12px;margin:9px 0;min-height:42px;white-space:pre-wrap}.status.success{border-left-color:var(--green)}.status.error{border-left-color:var(--red)}.status.warning{border-left-color:var(--amber)}.status.info{border-left-color:var(--blue)}.status small{display:block;color:var(--muted);margin-top:4px}.pill{display:inline-block;border:1px solid var(--line);border-radius:20px;padding:4px 8px;color:#c4d4e9;font-size:11px}.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;min-width:580px}th,td{text-align:left;padding:10px;border-bottom:1px solid var(--line);font-size:12px}th{color:#9eb0c9;font-weight:700}td{color:#e2eaf5}.keypad{display:grid;grid-template-columns:repeat(4,48px);gap:7px;margin:12px 0}.key{height:42px;border:1px solid #465d7c;border-radius:8px;background:#1c2d47;display:grid;place-items:center;font-weight:800;font-size:16px}.step{padding:12px;border:1px solid var(--line);border-radius:9px;background:#0f1a2b;margin:8px 0}.step strong{display:block}.step span{font-size:12px;color:var(--muted)}.candidate{border:1px solid var(--line);padding:12px;border-radius:10px;background:#0e1a2c}.candidate.sel{border-color:var(--green);box-shadow:0 0 0 1px var(--green)}.log{padding:9px 0;border-bottom:1px solid #26364e}.log:last-child{border-bottom:0}.logtime{color:#7185a2;font-size:10px}.logmsg{margin-top:2px}.hide{display:none!important}.login{max-width:420px;margin:12vh auto;padding:25px}.tag{font-size:10px;color:#9db4d1;border:1px solid #344967;border-radius:5px;padding:2px 5px}.footer{color:#72849c;font-size:11px;margin-top:18px}.status{transition:background .15s,border-color .15s}.live-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green);margin-right:6px}.log{overflow-wrap:anywhere}button:focus,input:focus,select:focus,textarea:focus{outline:2px solid #5aa9ff;outline-offset:1px}@media(max-width:620px){.nav{grid-template-columns:1fr 1fr}.top{align-items:flex-start;flex-direction:column}.top h1{font-size:20px}.formgrid{grid-template-columns:1fr}.card{padding:13px}table{min-width:680px}}
@media(max-width:980px){.layout{grid-template-columns:1fr}.side{position:relative;height:auto}.nav{display:grid;grid-template-columns:repeat(2,1fr)}.main{padding:14px}.span3,.span4,.span5,.span6,.span7,.span8{grid-column:span 12}}

/* Stage 1 visual system: screenshot-inspired, responsive, and consistent across every page. */
:root{--bg:#11132f;--panel:#272e70;--panel2:#343c88;--line:#5965ae;--txt:#f3f4ff;--muted:#c0c7ed;--blue:#58a9ff;--green:#42d7a0;--red:#ff718f;--amber:#ffd071}
body{background:radial-gradient(ellipse at 12% 0%,#333c91 0%,#1b2052 38%,#10132e 100%);min-height:100vh}
.layout{display:block;min-height:100vh;background:transparent}
.side{position:relative;top:auto;height:auto;overflow:visible;padding:20px 24px 10px;background:transparent;border:0}
.brand{font-size:21px;font-weight:850;letter-spacing:.2px;margin:0 0 3px;color:#f5f6ff}
.subbrand{font-size:10px;letter-spacing:1.1px;margin:0;color:#c4caef}
.nav{display:flex;align-items:center;flex-wrap:wrap;gap:6px;margin:15px 0 0;padding:9px;background:rgba(47,55,126,.78);border:1px solid #6873bd;border-radius:14px;box-shadow:0 8px 22px rgba(0,0,0,.12)}
.navtitle{display:none}
.nav button{display:inline-flex;align-items:center;justify-content:center;width:auto;flex:0 0 auto;margin:0;padding:10px 13px;border:1px solid transparent;border-radius:9px;background:transparent;color:#eef0ff;text-align:center;white-space:nowrap;font-size:12px}
.nav button.active,.nav button:hover{background:linear-gradient(135deg,#2878e8,#5264dc);border-color:#8db9ff;color:#fff;box-shadow:0 3px 12px rgba(40,120,232,.22)}
.main{padding:0 24px 30px;max-width:1600px;width:100%;margin:auto}
.top{display:flex;align-items:center;justify-content:space-between;gap:16px;margin:0 0 15px;padding:18px 20px;background:linear-gradient(125deg,#343f9b,#5554b8);border:1px solid #747bd1;border-radius:16px;box-shadow:0 10px 26px rgba(0,0,0,.16)}
.top h1{font-size:23px;margin:0;color:#fff}
.card{background:linear-gradient(145deg,rgba(43,51,121,.98),rgba(40,48,105,.98));border:1px solid #6570b5;border-radius:15px;box-shadow:0 7px 20px rgba(0,0,0,.11)}
.card h2{color:#fff}
.metric{font-size:29px;color:#fff}
.metriclabel{color:#d1d5f5}
.status{background:rgba(17,24,64,.58);border-color:#5663aa;color:#f5f5ff}
.step{background:rgba(17,24,64,.45);border-color:#5663aa}
.pill{border-color:#7380c6;color:#f1f2ff;background:rgba(25,31,82,.35)}
.field input,.field select,.field textarea{background:#171d50;border-color:#6672b8;color:#fff}
.field input::placeholder,.field textarea::placeholder{color:#b5bce3}
th{color:#d2d8ff}td{color:#f1f2ff}th,td{border-bottom-color:rgba(178,188,255,.2)}
.log{border-bottom-color:rgba(178,188,255,.18)}.logtime{color:#bbc4f2}
.footer{display:none}
.connection-error{border-color:#ff718f!important;color:#ffdce3!important;background:rgba(120,25,55,.28)!important}
.workflow-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:9px}
.flow-step{display:flex;align-items:center;gap:9px;min-width:0;padding:12px 10px;border:1px solid #5965ae;border-radius:12px;background:rgba(17,24,64,.5);transition:border-color .18s,background .18s,transform .18s}
.flow-step.active{border-color:#68b5ff;background:rgba(44,112,215,.2)}
.flow-step.done{border-color:#42d7a0;background:rgba(23,130,96,.16)}
.flow-step.error{border-color:#ff718f;background:rgba(150,38,70,.18)}
.flow-step.warning{border-color:#ffd071;background:rgba(145,103,24,.16)}
.flow-number{display:grid;place-items:center;flex:0 0 30px;width:30px;height:30px;border-radius:9px;background:rgba(135,155,255,.18);font-weight:850;color:#fff}
.flow-copy{min-width:0;flex:1}.flow-copy strong{display:block;font-size:12px;color:#fff}.flow-copy small{display:block;margin-top:3px;color:#c3caf0;font-size:10px;line-height:1.35;overflow-wrap:anywhere}
.flow-state{font-size:9px;font-weight:850;letter-spacing:.6px;color:#c6cef8;white-space:nowrap}
.flow-step.done .flow-state{color:#77f0c1}.flow-step.error .flow-state{color:#ff9db0}.flow-step.active .flow-state{color:#8dc8ff}.flow-step.warning .flow-state{color:#ffdc91}
.health-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.health-item{padding:10px 11px;border:1px solid rgba(178,188,255,.23);border-radius:10px;background:rgba(17,24,64,.45);min-width:0}
.health-item strong{display:block;font-size:11px;color:#dfe3ff}.health-item span{display:block;margin-top:5px;font-size:12px;font-weight:750;overflow-wrap:anywhere;color:#fff}
@media(max-width:1100px){.workflow-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.span3,.span4{grid-column:span 6}}
@media(max-width:980px){.layout{display:block}.side{position:relative;height:auto;padding:16px 14px 8px}.nav{display:flex;flex-wrap:wrap}.main{padding:0 14px 22px}.span3,.span4,.span5,.span6,.span7,.span8{grid-column:span 12}}
@media(max-width:620px){.side{padding:13px 10px 7px}.nav{flex-wrap:nowrap;overflow-x:auto;overscroll-behavior-x:contain;scrollbar-width:thin}.nav button{flex:0 0 auto}.main{padding:0 10px 18px}.top{align-items:flex-start;flex-direction:column;padding:15px}.top h1{font-size:20px}.workflow-grid{grid-template-columns:1fr}.health-grid{grid-template-columns:1fr}.formgrid{grid-template-columns:1fr}.card{padding:13px}table{min-width:680px}}


/* Live Results and re-voting controls */
.result-heading-row{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.result-heading-row h2{margin-bottom:5px}
.result-stat{min-height:118px}
.result-stat-sub{font-size:12px;color:#b8c5e5;margin-top:7px}
.result-chart-layout{display:grid;grid-template-columns:minmax(170px,220px) minmax(0,1fr);gap:18px;align-items:center;margin-top:12px}
.result-pie{width:min(210px,100%);aspect-ratio:1;border-radius:50%;display:grid;place-items:center;margin:8px auto;background:conic-gradient(#40506d 0deg 360deg);box-shadow:0 8px 24px rgba(0,0,0,.2)}
.result-pie-hole{width:59%;aspect-ratio:1;border-radius:50%;background:#141e3a;border:1px solid rgba(190,205,255,.16);display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.result-pie-hole strong{font-size:27px;line-height:1.1;color:#fff}
.result-pie-hole small{font-size:11px;color:#b8c5e5;margin-top:5px}
.result-legend{display:flex;flex-direction:column;gap:10px;min-width:0}
.result-legend-row{display:grid;grid-template-columns:12px minmax(0,1fr) auto;align-items:center;gap:8px;font-size:12px}
.result-legend-swatch{width:10px;height:10px;border-radius:3px}
.result-legend-name{overflow-wrap:anywhere;color:#e6ebff}
.result-legend-value{font-weight:800;color:#fff;text-align:right;white-space:nowrap}
.result-footnote{font-size:11px;color:#9eafd2;margin-top:12px;line-height:1.5}
.result-group-summary{font-size:12px;color:#aebee2;margin:-4px 0 10px}
#openRevoteButton{max-width:100%}
#revoteModal .modal-card{max-width:560px}
@media(max-width:720px){.result-chart-layout{grid-template-columns:1fr}.result-pie{width:190px}.result-heading-row{align-items:flex-start}.result-heading-row button{width:100%}}

</style></head><body>
<div id="loginView" class="login card"><div class="brand">PYNQ-Z2 EVM</div><p class="muted">Administrator sign-in</p><div class="field"><label>Admin password</label><input id="loginPassword" type="password" autocomplete="current-password" placeholder="Enter admin password"></div><button onclick="login()">Sign in</button><div id="loginStatus" class="status info">Sign in to open the EVM control dashboard.</div></div>
<div id="app" class="layout hide"><aside class="side"><div class="brand">PYNQ-Z2 EVM</div><div class="subbrand">LIVE ELECTION LAB CONSOLE</div><div class="nav"><div class="navtitle">Main workflow</div><button class="active" data-page="overview" onclick="showPage('overview',this)">00 · Live Overview</button><button data-page="registration" onclick="showPage('registration',this)">01 · Registration</button><button data-page="voting" onclick="showPage('voting',this)">02 · Voting</button><button data-page="results" onclick="showPage('results',this)">03 · Results</button><div class="navtitle">Hardware & tools</div><button data-page="rfid" onclick="showPage('rfid',this)">RFID Reader</button><button data-page="fingerprint" onclick="showPage('fingerprint',this)">Fingerprint Sensor</button><button data-page="keypad" onclick="showPage('keypad',this)">Physical Keypad</button><div class="navtitle">Administration</div><button data-page="candidates" onclick="showPage('candidates',this)">Candidate Management</button><button data-page="election" onclick="showPage('election',this)">Election Controls</button><button data-page="logs" onclick="showPage('logs',this)">Activity & Audit Log</button></div><div class="footer">Local lab prototype. Keep the board and browser on the same network.</div></aside>
<main class="main"><div class="top"><div><h1 id="pageTitle">Live Overview</h1><div class="muted" id="phaseText">Loading election state…</div></div><div class="row"><span class="pill" id="connectionPill">Connecting…</span><button class="secondary" onclick="refreshState()">Refresh</button><button class="danger" onclick="logout()">Sign out</button></div></div>
<div class="grid" style="margin-bottom:15px"><div class="card span3"><div class="metric" id="mRegistered">0</div><div class="metriclabel">Registered voters</div></div><div class="card span3"><div class="metric" id="mEligible">0</div><div class="metriclabel">Eligible to vote</div></div><div class="card span3"><div class="metric" id="mVoted">0</div><div class="metriclabel">Voters who voted</div></div><div class="card span3"><div class="metric" id="mTotalVotes">0</div><div class="metriclabel">Total votes recorded</div></div></div>
<section id="page-overview" class="page active"><div class="grid">
<div class="card span12"><div class="row" style="justify-content:space-between;margin-bottom:10px"><h2>Live Election Workflow</h2><span class="pill" id="workflowMode">SYSTEM IDLE</span></div><div class="workflow-grid">
<div class="flow-step waiting" id="workflowRFID"><span class="flow-number">01</span><div class="flow-copy"><strong>RFID identification</strong><small id="flowRFIDText">Waiting for an RFID card.</small></div><span class="flow-state" id="flowRFIDState">WAITING</span></div>
<div class="flow-step waiting" id="workflowFingerprint"><span class="flow-number">02</span><div class="flow-copy"><strong>Fingerprint check</strong><small id="flowFingerprintText">Waiting for fingerprint verification.</small></div><span class="flow-state" id="flowFingerprintState">WAITING</span></div>
<div class="flow-step waiting" id="workflowAuth"><span class="flow-number">03</span><div class="flow-copy"><strong>Voter authentication</strong><small id="flowAuthText">Locked until both checks are complete.</small></div><span class="flow-state" id="flowAuthState">LOCKED</span></div>
<div class="flow-step waiting" id="workflowCandidate"><span class="flow-number">04</span><div class="flow-copy"><strong>Candidate selection</strong><small id="flowCandidateText">Waiting for authenticated voter.</small></div><span class="flow-state" id="flowCandidateState">LOCKED</span></div>
<div class="flow-step waiting" id="workflowVote"><span class="flow-number">05</span><div class="flow-copy"><strong>Vote operation</strong><small id="flowVoteText">No active voting operation.</small></div><span class="flow-state" id="flowVoteState">IDLE</span></div>
</div><div class="muted" style="font-size:11px;margin-top:9px">Live monitor only. Candidate selection and vote confirmation are performed using the physical PmodKYPD keypad.</div></div>
<div class="card span6"><h2>Live Operation Status</h2><div id="overviewRegStatus" class="status info">Waiting for registration activity.</div><div id="overviewFingerStatus" class="status info">Waiting for fingerprint activity.</div><div id="overviewVoteStatus" class="status info">Waiting for voting activity.</div><div id="overviewKeyStatus" class="status info">Waiting for keypad activity.</div></div>
<div class="card span6"><h2>Hardware Health</h2><div id="overviewHealthRows" class="health-grid"><div class="health-item"><strong>PYNQ-Z2 Overlay</strong><span>Checking…</span></div><div class="health-item"><strong>RC522 RFID Reader</strong><span>Checking…</span></div><div class="health-item"><strong>R307S Fingerprint Sensor</strong><span>Checking…</span></div><div class="health-item"><strong>PmodKYPD Keypad</strong><span>Checking…</span></div></div></div>
<div class="card span12"><h2>Latest Background Operations</h2><div class="tablewrap"><table><thead><tr><th>Operation</th><th>Status</th><th>Message</th><th>Updated</th></tr></thead><tbody id="jobRows"></tbody></table></div></div>
<div class="card span12"><div class="row" style="justify-content:space-between"><h2>All Registered Voters</h2><input id="voterSearch" placeholder="Search voter ID or RFID UID" oninput="filterVoters()" style="max-width:300px;background:#171d50;border:1px solid #6672b8;border-radius:8px;color:var(--txt);padding:9px"></div><div class="tablewrap"><table><thead><tr><th>Voter ID</th><th>RFID UID</th><th>Fingerprint</th><th>Method</th><th>Vote status</th><th>Candidate</th><th>Registered</th></tr></thead><tbody id="voterRowsOverview"></tbody></table></div></div>
<div class="card span12"><div class="row" style="justify-content:space-between"><h2>Fingerprint Templates Linked to Voters</h2><button class="secondary" onclick="refreshSensorInventory()">Read Physical Sensor Inventory</button></div><div class="tablewrap"><table><thead><tr><th>Template ID</th><th>Assigned voter</th><th>RFID UID</th><th>Status</th></tr></thead><tbody id="fingerRowsOverview"></tbody></table></div><div id="sensorInventoryStatus" class="status info">Physical sensor slots have not been queried. The inventory command reads the R307S sensor and is separate from the database list above.</div><div class="tablewrap"><table><thead><tr><th>Physical template ID</th><th>Assigned voter</th><th>Sensor status</th></tr></thead><tbody id="sensorFingerRows"></tbody></table></div></div>
<div class="card span12"><h2>Recent Activity & Events</h2><div id="overviewEvents"></div></div>
</div></section>
<section id="page-registration" class="page"><div class="grid"><div class="card span7"><h2>Register a new voter</h2><div class="step"><strong>Step 1 · Read RFID card</strong><span>Tap the card once. The same physical card may be associated with more than one voter record.</span><div class="row" style="margin-top:9px"><button onclick="scanRegistrationRFID()">Scan RFID Card</button><span class="pill" id="registrationUID">No card scanned</span></div><div id="regRFIDStatus" class="status info">Waiting for RFID scan.</div></div><div class="formgrid"><div class="field"><label>Voter ID (auto-suggested if blank)</label><input id="voterId" placeholder="e.g. VOTER003"></div><div class="field"><label>RFID UID</label><input id="regUID" placeholder="Scanned UID appears here"></div></div><h3>Step 2 · Choose registration method</h3><div class="row"><button id="methodFingerprint" class="success" onclick="chooseMethod('FINGERPRINT')">Fingerprint Registration</button><button id="methodManual" class="secondary" onclick="chooseMethod('MANUAL')">Manual Verification</button></div><div id="fingerRegForm"><div class="field"><label>R307S template ID</label><input id="templateId" type="number" min="1" max="255" value="4"><small class="muted">Template 3 may already be stored from the earlier enrollment test. Enter 3 and click Link Existing Enrolled Template to assign it; use 4 for a new enrollment.</small></div><div id="registrationStatus" class="status info">Choose fingerprint registration, then start the two-capture enrollment process.</div><button onclick="registerFingerprint()">Enroll Fingerprint & Register Voter</button><button class="secondary" onclick="linkExistingTemplate()">Link Existing Enrolled Template</button></div><div id="manualRegForm" class="hide"><div class="field"><label>Admin password</label><input id="regAdminPassword" type="password" placeholder="Admin password"></div><div class="field"><label>Reason for manual registration</label><textarea id="regReason" placeholder="Explain why fingerprint enrollment is not being used (minimum 8 characters)"></textarea></div><div id="manualRegStatus" class="status warning">Manual registration requires authenticated administrator approval and a reason.</div><button class="warning" onclick="registerManual()">Approve Manual Registration</button></div></div>
<div class="card span5"><h2>Registration progress</h2><div id="regProgress" class="status info">No registration operation is running.</div><h3>Fingerprint sensor progress</h3><div id="regFingerprintProgress" class="status info">No fingerprint operation yet.</div><h3>Registered voter records</h3><div class="tablewrap"><table><thead><tr><th>Voter</th><th>RFID</th><th>Fingerprint</th><th>Method</th><th>Status</th><th>Candidate</th><th>Registered</th></tr></thead><tbody id="voterRowsReg"></tbody></table></div></div></div></section>
<section id="page-voting" class="page"><div class="grid"><div class="card span7"><h2>Voter authentication & voting</h2><div class="step"><strong>Step 1 · RFID + fingerprint authentication</strong><span>RFID is mandatory. If fingerprint is not available or does not match, the admin-only manual exception is shown.</span><button style="margin-top:10px" onclick="startVoting()">Start RFID & Fingerprint Authentication</button></div><div id="votingStatus" class="status info">Waiting for voter authentication.</div><div id="voteIdentity" class="step"><strong>Authenticated voter</strong><span id="voteIdentityText">No voter has been authenticated.</span></div><div id="manualVotePanel" class="step hide"><strong>Admin manual identity verification exception</strong><span>Use only after physically checking the voter's identity. This bypasses fingerprint only, not RFID.</span><div class="field"><label>Eligible voter for scanned RFID</label><select id="manualVoterSelect"></select></div><div class="field"><label>Admin password</label><input id="voteAdminPassword" type="password"></div><div class="field"><label>Reason for fingerprint bypass</label><textarea id="voteManualReason" placeholder="Minimum 8 characters"></textarea></div><button class="warning" onclick="manualVotingOverride()">Verify Identity & Enable Voting</button></div></div>
<div class="card span5"><h2>Candidate selection</h2><div class="status info" id="candidateSelectionStatus">Candidate selection is locked until voter authentication succeeds.</div><div class="grid" id="voteCandidates"></div><h3>Physical Pmod keypad</h3><div class="keypad"><div class="key">1</div><div class="key">2</div><div class="key">3</div><div class="key">A</div><div class="key">4</div><div class="key">5</div><div class="key">6</div><div class="key">B</div><div class="key">7</div><div class="key">8</div><div class="key">9</div><div class="key">C</div><div class="key">0</div><div class="key">F</div><div class="key">E</div><div class="key">D</div></div><div class="muted">During voting: 1-4 select candidate · E confirms · F clears · A cancels. Candidate selection is accepted from the physical keypad only.</div><div class="row" style="margin-top:10px"><span class="pill" id="lastKeyPill">Last key: none</span><button class="danger" onclick="cancelVote()">Cancel session</button></div></div></div></section>
<section id="page-results" class="page">
 <div class="grid">
  <div class="card span12">
   <div class="result-heading-row">
    <div><h2>Election results & live participation</h2><div class="muted" id="resultsElectionName"></div></div>
    <button id="openRevoteButton" class="warning" type="button" onclick="openRevoteModal()">Enable re-voting & clear current results</button>
   </div>
   <div id="resultsStatus" class="status info">Live results refresh automatically while the dashboard is connected.</div>
  </div>
  <div class="card span4 result-stat"><div class="metric" id="resultRegistered">0</div><div class="metriclabel">Registered voters</div><div class="result-stat-sub">100% of the voter registry</div></div>
  <div class="card span4 result-stat"><div class="metric" id="resultVoted">0</div><div class="metriclabel">Voters who voted</div><div class="result-stat-sub" id="resultVotedPct">0.0% of registered voters</div></div>
  <div class="card span4 result-stat"><div class="metric" id="resultNotVoted">0</div><div class="metriclabel">Voters not yet voted</div><div class="result-stat-sub" id="resultNotVotedPct">0.0% of registered voters</div></div>
  <div class="card span6">
   <h2>Candidate vote distribution</h2>
   <p class="muted">Each slice shows that candidate's share of all votes recorded in the current round.</p>
   <div class="result-chart-layout">
    <div class="result-pie" id="candidateVotePie" role="img" aria-label="Candidate vote distribution"><div class="result-pie-hole"><strong id="candidatePieTotal">0</strong><small>total votes</small></div></div>
    <div class="result-legend" id="candidateVoteLegend"></div>
   </div>
   <div class="result-footnote">Candidate percentages are calculated from the current total votes. They update after each confirmed vote.</div>
  </div>
  <div class="card span6">
   <h2>Voter participation</h2>
   <p class="muted">Voted and not-yet-voted percentages are measured against all registered voters.</p>
   <div class="result-chart-layout">
    <div class="result-pie" id="participationPie" role="img" aria-label="Voter participation"><div class="result-pie-hole"><strong id="participationPiePct">0%</strong><small>participated</small></div></div>
    <div class="result-legend" id="participationLegend"></div>
   </div>
   <div class="result-footnote" id="participationSummary">No voter participation has been recorded yet.</div>
  </div>
  <div class="card span6">
   <h2>Voters who have voted</h2>
   <div class="result-group-summary" id="votedGroupSummary">0 voters · 0.0%</div>
   <div class="tablewrap"><table><thead><tr><th>Voter ID</th><th>Verification</th><th>Registered</th></tr></thead><tbody id="votedVoterRowsResults"></tbody></table></div>
  </div>
  <div class="card span6">
   <h2>Voters not yet voted</h2>
   <div class="result-group-summary" id="pendingGroupSummary">0 voters · 0.0%</div>
   <div class="tablewrap"><table><thead><tr><th>Voter ID</th><th>Verification</th><th>Registered</th></tr></thead><tbody id="pendingVoterRowsResults"></tbody></table></div>
  </div>
  <div class="card span12">
   <h2>Candidate totals</h2>
   <div class="grid" id="resultBars" style="margin-top:12px"></div>
  </div>
 </div>
</section>
<section id="page-rfid" class="page"><div class="grid"><div class="card span6"><h2>RC522 RFID reader</h2><div id="rfidDeviceStatus" class="status info">Checking RC522…</div><button onclick="scanRFIDTool()">Read RFID Card</button><div id="rfidToolStatus" class="status info">Place card on the reader.</div><div class="field"><label>Last UID detected</label><input id="rfidToolUID" readonly></div></div><div class="card span6"><h2>RFID registration mapping</h2><div class="muted">One UID may appear on several voter records. During voting, fingerprint templates distinguish which eligible voter is using the shared card.</div><div class="tablewrap"><table><thead><tr><th>UID</th><th>Linked voters</th><th>Eligible</th></tr></thead><tbody id="rfidMappingRows"></tbody></table></div></div></div></section>
<section id="page-fingerprint" class="page"><div class="grid"><div class="card span6"><h2>R307S fingerprint sensor</h2><div id="fingerDeviceStatus" class="status info">Checking sensor…</div><div id="fingerprintToolStatus" class="status info">Sensor status messages appear here.</div><div class="field"><label>Template ID to test (one-to-one)</label><input id="testTemplateId" type="number" min="1" max="255" value="1"></div><button onclick="testFingerprint()">Test Fingerprint Match</button><h3>Delete an unassigned template</h3><div class="field"><label>Template ID</label><input id="deleteTemplateId" type="number" min="1" max="255"></div><button class="danger" onclick="deleteFingerprint()">Delete Unassigned Template</button></div><div class="card span6"><h2>Fingerprint inventory</h2><p class="muted">Saved voter assignments are always shown. The physical sensor index can be queried on demand.</p><div class="tablewrap"><table><thead><tr><th>Template ID</th><th>Assigned voter</th><th>RFID UID</th><th>Status</th></tr></thead><tbody id="fingerInventoryRows"></tbody></table></div><button class="secondary" onclick="refreshSensorInventory()">Read physical R307S inventory</button><div id="fingerSensorStatus" class="status info">Physical inventory not queried.</div><div class="tablewrap"><table><thead><tr><th>Sensor template ID</th><th>Assigned voter</th><th>Status</th></tr></thead><tbody id="sensorFingerRowsTools"></tbody></table></div></div></div></section>
<section id="page-keypad" class="page"><div class="grid"><div class="card span6"><h2>Physical PmodKYPD monitor</h2><div id="keypadDeviceStatus" class="status info">Checking keypad…</div><div id="keypadToolStatus" class="status info">Waiting for a key press.</div><div class="keypad" id="keypadLive"><div class="key">1</div><div class="key">2</div><div class="key">3</div><div class="key">A</div><div class="key">4</div><div class="key">5</div><div class="key">6</div><div class="key">B</div><div class="key">7</div><div class="key">8</div><div class="key">9</div><div class="key">C</div><div class="key">0</div><div class="key">F</div><div class="key">E</div><div class="key">D</div></div><div class="muted">This is a monitor only. Browser keys cannot cast a vote.</div></div><div class="card span6"><h2>Key function reference</h2><div class="step"><strong>A · Cancel / registration shortcut</strong><span>During voting cancels the current session. When idle, points to the Registration workflow.</span></div><div class="step"><strong>B · Voting shortcut</strong><span>When idle, points to the Voting workflow. Authentication still begins from the dashboard.</span></div><div class="step"><strong>C · Fingerprint inventory</strong><span>Requests the saved fingerprint mapping list.</span></div><div class="step"><strong>D · Fingerprint admin</strong><span>Open Fingerprint Sensor tools. Assigned templates are protected from deletion.</span></div><div class="step"><strong>1-4 / E / F</strong><span>During an active vote: select candidate / confirm / clear selection.</span></div></div></div></section>
<section id="page-candidates" class="page"><div class="grid"><div class="card span7"><h2>Candidate management</h2><p class="muted">Four candidate key positions are available: 1, 2, 3 and 4. Candidate names are saved persistently.</p><div id="candidateEditRows"></div></div><div class="card span5"><h2>Candidate control notes</h2><div class="status info">Candidate names and active/inactive states affect the live voting screen and results. Inactive candidates cannot be selected.</div></div></div></section>
<section id="page-election" class="page"><div class="grid"><div class="card span6"><h2>Election controls</h2><div class="field"><label>Election name</label><input id="electionName"></div><button onclick="saveElectionName()">Save election name</button><h3 style="margin-top:20px">Election phase</h3><div class="field"><label>Phase</label><select id="phaseSelect"><option value="REGISTRATION_OPEN">Registration Open</option><option value="VOTING_OPEN">Voting Open</option><option value="VOTING_CLOSED">Voting Closed</option><option value="RESULTS_PUBLISHED">Results Published</option></select></div><div class="field"><label>Admin password</label><input id="phasePassword" type="password"></div><button class="warning" onclick="setElectionPhase()">Update election phase</button><div id="electionControlStatus" class="status info">Phase changes are recorded in the audit log.</div></div><div class="card span6"><h2>System health</h2><div id="healthRows"></div><div class="status warning">This is a lab demonstration platform. Do not use it for a public or legally binding election.</div></div><div class="card span12"><h2>Cryptographic integrity</h2><div id="cryptoStatus" class="status warning">Cryptographic verification status is loading.</div><div class="row"><button class="secondary" onclick="verifyCryptoIntegrity()">Verify signatures and audit chain</button><button class="secondary" onclick="exportCryptoPublicKey()">Show public key</button></div><div id="cryptoKeyStatus" class="status info">Public key is used for signature verification. Keep the private key confidential.</div><p class="muted">Protects election configuration, vote totals, voter eligibility/participation metadata and the event chain. Candidate choice is not included in the registry signature. This does not provide ballot secrecy or end-to-end verifiable voting.</p></div></div></section>
<section id="page-logs" class="page"><div class="grid"><div class="card span12"><h2>Activity & audit log</h2><div class="row"><button class="secondary" onclick="refreshState()">Refresh log</button><span class="muted">Most recent entries appear first. Events are also saved to the state file.</span></div><div id="eventRows" style="margin-top:12px"></div></div></div></section>
</main></div>

<div id="revoteModal" class="modal-overlay hide" role="dialog" aria-modal="true" aria-labelledby="revoteTitle">
 <div class="modal-card">
  <div class="reg-kicker">Administrator action · New voting round</div>
  <h2 id="revoteTitle">Enable re-voting for all registered voters?</h2>
  <p>This clears the current round's candidate totals and each voter's voted/not-voted flag. All registered voter records, RFID associations and R307S fingerprint assignments are retained. Voting will reopen for every registered voter. The activity/audit history is retained.</p>
  <div class="field"><label for="revotePassword">Administrator password</label><input id="revotePassword" type="password" autocomplete="off" placeholder="Enter administrator password"></div>
  <div class="field"><label for="revoteConfirmPhrase">Type exactly: RESET VOTING ROUND</label><input id="revoteConfirmPhrase" autocomplete="off" placeholder="RESET VOTING ROUND"></div>
  <div id="revoteModalStatus" class="status warning">This operation removes the current round's live results and makes all registered voters eligible again.</div>
  <div class="row" style="justify-content:flex-end;margin-top:14px">
   <button class="secondary" type="button" onclick="closeRevoteModal()">Cancel</button>
   <button id="revoteConfirmButton" class="warning" type="button" onclick="submitRevoteReset()">Clear current results & reopen voting</button>
  </div>
 </div>
</div>

<script>
let token=null, state=null, selectedMethod='FINGERPRINT', lastNavStamp=null, refreshTimer=null, refreshBusy=false, voterFilter='';
const $=id=>document.getElementById(id);
async function api(path,body=null){const opt={method:body?'POST':'GET',headers:{'Content-Type':'application/json'}};if(token)opt.headers.Authorization='Bearer '+token;if(body)opt.body=JSON.stringify(body);const r=await fetch(path,opt);let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.error||('HTTP '+r.status));return d;}
function showPage(name,btn){document.querySelectorAll('.page').forEach(x=>x.classList.remove('active'));$('page-'+name).classList.add('active');document.querySelectorAll('.nav button').forEach(x=>x.classList.remove('active'));if(btn)btn.classList.add('active');else{const b=document.querySelector('[data-page="'+name+'"]');if(b)b.classList.add('active')}const titles={overview:'Live Overview',registration:'Registration',voting:'Voting',results:'Results',rfid:'RFID Reader',fingerprint:'Fingerprint Sensor',keypad:'Physical Keypad',candidates:'Candidate Management',election:'Election Controls',logs:'Activity & Audit Log'};$('pageTitle').textContent=titles[name]||name;}
function setBox(id,obj){if(!$(id)||!obj)return;$(id).className='status '+(obj.level||'info');$(id).textContent=obj.message||'';if(obj.time){const small=document.createElement('small');small.textContent=obj.time;$(id).appendChild(small)}}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function login(){try{const d=await api('/api/login',{password:$('loginPassword').value});token=d.token;$('loginView').classList.add('hide');$('app').classList.remove('hide');$('connectionPill').textContent='Connected';await refreshState();if(refreshTimer)clearInterval(refreshTimer);refreshTimer=setInterval(refreshState,800);}catch(e){$('loginStatus').className='status error';$('loginStatus').textContent=e.message;}}
function logout(){token=null;if(refreshTimer)clearInterval(refreshTimer);refreshTimer=null;$('app').classList.add('hide');$('loginView').classList.remove('hide');}
function chooseMethod(m){selectedMethod=m;$('fingerRegForm').classList.toggle('hide',m!=='FINGERPRINT');$('manualRegForm').classList.toggle('hide',m!=='MANUAL');$('methodFingerprint').className=m==='FINGERPRINT'?'success':'';$('methodManual').className=m==='MANUAL'?'warning':'';}
function regUID(uid){$('regUID').value=uid||'';$('registrationUID').textContent=uid||'No card scanned';if(uid)$('voterId').value=state?.election?.voter_records?.length?nextVID(state.election.voter_records):'VOTER001';}
function nextVID(rows){let used=new Set(rows.map(x=>x.voter_id));for(let i=1;i<10000;i++){let s='VOTER'+String(i).padStart(3,'0');if(!used.has(s))return s;}return '';}
async function scanRegistrationRFID(){try{$('regRFIDStatus').textContent='Reading card. Hold the RFID card on RC522…';const d=await api('/api/rfid/scan');$('regRFIDStatus').textContent='RFID detected: '+d.uid;regUID(d.uid);await refreshState();}catch(e){$('regRFIDStatus').textContent=e.message;}}
async function registerFingerprint(){if(selectedMethod!=='FINGERPRINT'){ $('registrationStatus').textContent='Select Fingerprint Registration first.';return;}try{const b={voter_id:$('voterId').value,uid:$('regUID').value,template_id:$('templateId').value};$('registrationStatus').textContent='Enrollment started. Follow the R307S prompts shown here and in Fingerprint Sensor status.';const d=await api('/api/register/fingerprint',b);$('registrationStatus').textContent='Fingerprint enrollment job started: '+d.job_id;await refreshState();}catch(e){$('registrationStatus').textContent=e.message;}}
async function registerManual(){if(selectedMethod!=='MANUAL'){ $('manualRegStatus').textContent='Select Manual Verification first.';return;}try{const d=await api('/api/register/manual',{voter_id:$('voterId').value,uid:$('regUID').value,password:$('regAdminPassword').value,reason:$('regReason').value});$('manualRegStatus').textContent='Registered '+d.voter_id+' using ADMIN MANUAL VERIFICATION.';$('regReason').value='';$('regAdminPassword').value='';await refreshState();}catch(e){$('manualRegStatus').textContent=e.message;}}
async function linkExistingTemplate(){if(selectedMethod!=='FINGERPRINT'){ $('registrationStatus').textContent='Select Fingerprint Registration first.';return;}try{const d=await api('/api/register/link-template',{voter_id:$('voterId').value,uid:$('regUID').value,template_id:$('templateId').value});$('registrationStatus').textContent='Existing template linked to '+d.voter_id+'.';await refreshState();}catch(e){$('registrationStatus').textContent=e.message;}}
async function startVoting(){try{$('votingStatus').textContent='Starting RFID authentication…';$('manualVotePanel').classList.add('hide');await api('/api/vote/start',{});await refreshState();}catch(e){$('votingStatus').textContent=e.message;await refreshState();}}
async function manualVotingOverride(){try{const d=await api('/api/vote/manual',{voter_id:$('manualVoterSelect').value,password:$('voteAdminPassword').value,reason:$('voteManualReason').value});$('manualVotePanel').classList.add('hide');$('voteAdminPassword').value='';$('voteManualReason').value='';await refreshState();}catch(e){$('votingStatus').textContent=e.message;}}
async function cancelVote(){try{await api('/api/vote/cancel',{});await refreshState();}catch(e){alert(e.message)}}
async function scanRFIDTool(){try{$('rfidToolStatus').textContent='Scanning…';const d=await api('/api/rfid/scan');$('rfidToolUID').value=d.uid;$('rfidToolStatus').textContent='Card detected: '+d.uid;await refreshState();}catch(e){$('rfidToolStatus').textContent=e.message;}}
async function testFingerprint(){try{$('fingerprintToolStatus').textContent='Fingerprint test started. Place finger on R307S.';const d=await api('/api/fingerprint/test',{template_id:$('testTemplateId').value});$('fingerprintToolStatus').textContent='Fingerprint test job started: '+d.job_id;await refreshState();}catch(e){$('fingerprintToolStatus').textContent=e.message;}}
async function deleteFingerprint(){try{const d=await api('/api/fingerprint/delete',{template_id:$('deleteTemplateId').value});$('fingerprintToolStatus').textContent=d.message;await refreshState();}catch(e){$('fingerprintToolStatus').textContent=e.message;}}
async function saveCandidate(id){try{const name=$('candName'+id).value;const active=$('candActive'+id).checked;await api('/api/candidates/save',{candidate_id:String(id),name,active});$('candidateStatus'+id).textContent='Saved.';await refreshState();}catch(e){$('candidateStatus'+id).textContent=e.message;}}
async function saveElectionName(){try{await api('/api/election/name',{name:$('electionName').value,password:$('phasePassword').value});$('electionControlStatus').textContent='Election name saved.';await refreshState();}catch(e){$('electionControlStatus').textContent=e.message;}}
async function setElectionPhase(){try{await api('/api/election/phase',{phase:$('phaseSelect').value,password:$('phasePassword').value});$('electionControlStatus').textContent='Election phase updated.';await refreshState();}catch(e){$('electionControlStatus').textContent=e.message;}}
function renderVoters(rows,target){
  const filtered=(rows||[]).filter(r=>!voterFilter || (String(r.voter_id||'')+' '+String(r.rfid_uid||'')).toLowerCase().includes(voterFilter));
  const html=filtered.map(r=>{
    const fp=r.fingerprint_id==null?'Not assigned':'Template '+r.fingerprint_id;
    const method=r.verification_method|| (r.fingerprint_id==null?'MANUAL':'FINGERPRINT');
    const candidate=r.voted_candidate?esc(state.election.candidates[r.voted_candidate]?.name||r.voted_candidate):'—';
    const created=r.created_at||'—';
    return `<tr><td>${esc(r.voter_id)}</td><td>${esc(r.rfid_uid)}</td><td>${fp}</td><td>${esc(method)}</td><td><span class="pill">${r.has_voted?'VOTED':'ELIGIBLE'}</span></td><td>${candidate}</td><td>${esc(created)}</td></tr>`;
  }).join('');
  $(target).innerHTML=html||'<tr><td colspan="7">'+(rows&&rows.length?'No voters match this search.':'No voter records saved.')+'</td></tr>';
}
function filterVoters(){voterFilter=String($('voterSearch')?.value||'').trim().toLowerCase();if(state)renderVoters(state.election.voter_records,'voterRowsOverview');}
function renderCandidates(){
  const c=state.election.candidates||{};
  if($('voteCandidates'))$('voteCandidates').innerHTML=['1','2','3','4'].map(id=>`<div class="candidate span6 ${state.ui.vote_session?.selected_candidate===id?'sel':''}"><strong>${id}. ${esc(c[id]?.name||'Candidate '+id)}</strong><div class="muted">${c[id]?.active?'Active':'Inactive'}</div></div>`).join('');
  const editing=document.activeElement && /^cand(Name|Active)/.test(document.activeElement.id||'');
  if(!editing && $('candidateEditRows'))$('candidateEditRows').innerHTML=['1','2','3','4'].map(id=>`<div class="step"><div class="formgrid"><div class="field"><label>Candidate ${id} name</label><input id="candName${id}" value="${esc(c[id]?.name||'Candidate '+id)}"></div><div class="field"><label>Active</label><label><input id="candActive${id}" type="checkbox" ${c[id]?.active?'checked':''}> Candidate is active</label></div></div><button onclick="saveCandidate(${id})">Save Candidate ${id}</button> <span class="muted" id="candidateStatus${id}"></span></div>`).join('');
}
function renderResults(){const c=state.election.candidates||{},counts=state.election.vote_counts||{};const max=Math.max(1,...Object.values(counts).map(Number));$('resultsElectionName').textContent=state.election.election_name+' · '+state.election.phase;$('resultBars').innerHTML=['1','2','3','4'].map(id=>{let n=Number(counts[id]||0),pct=Math.round(n/max*100);return `<div class="card span3"><strong>${esc(c[id]?.name||'Candidate '+id)}</strong><div class="metric">${n}</div><div style="height:9px;background:#263a55;border-radius:9px;margin-top:8px"><div style="height:9px;width:${pct}%;background:#35c88a;border-radius:9px"></div></div></div>`}).join('');}
function renderMappings(rows){const groups={};(rows||[]).forEach(r=>{(groups[r.rfid_uid]??=[]).push(r)});$('rfidMappingRows').innerHTML=Object.entries(groups).map(([uid,a])=>`<tr><td>${esc(uid)}</td><td>${a.map(x=>esc(x.voter_id)).join(', ')}</td><td>${a.filter(x=>!x.has_voted).length}</td></tr>`).join('')||'<tr><td colspan="3">No RFID mappings.</td></tr>';}
function renderInventory(items,target='fingerInventoryRows'){const rows=(items||[]).map(x=>`<tr><td>${x.template_id}</td><td>${esc(x.voter_id||'UNASSIGNED')}</td><td>${esc(x.rfid_uid||'—')}</td><td>${esc(x.status||'ASSIGNED')}</td></tr>`).join('')||'<tr><td colspan="4">No fingerprint templates are assigned in the voter database.</td></tr>';$ (target).innerHTML=rows;}
function renderSensorInventory(inv,target){if(!inv)return;const statusEl=target==='sensorFingerRowsTools'?'fingerSensorStatus':'sensorInventoryStatus';if($(statusEl)){$(statusEl).className='status '+(inv.status==='ERROR'?'error':inv.status==='READY'?'success':'info');$(statusEl).textContent=(inv.message||'')+(inv.checked_at?' · '+inv.checked_at:'');}const rows=(inv.templates||[]).map(x=>`<tr><td>${x.template_id}</td><td>${esc(x.voter_id||'UNASSIGNED')}</td><td>${esc(x.status||'UNKNOWN')}</td></tr>`).join('')||'<tr><td colspan="3">No physical template index available. Click Refresh Sensor Inventory.</td></tr>';if($(target))$(target).innerHTML=rows;}
function renderJobs(items){$('jobRows').innerHTML=(items||[]).map(j=>`<tr><td>${esc(j.name)}</td><td><span class="pill">${esc(j.status)}</span></td><td>${esc(j.message||'')}</td><td>${esc(j.finished_at||j.started_at||'')}</td></tr>`).join('')||'<tr><td colspan="4">No background operations have run yet.</td></tr>';}
function renderEvents(items,target='eventRows'){const html=(items||[]).map(x=>`<div class="log"><div class="logtime">${esc(x.time)} · ${esc(x.category)} · ${esc(x.level)}</div><div class="logmsg">${esc(x.message)}</div></div>`).join('')||'<div class="muted">No activity yet.</div>';if($(target))$(target).innerHTML=html;}
function renderHealth(hw){hw=hw||{};const rows=[['PYNQ-Z2 Overlay',hw.overlay],['RC522 RFID Reader',hw.rc522],['R307S Fingerprint Sensor',hw.fingerprint],['PmodKYPD Keypad',hw.keypad]];const healthHtml=rows.map(([a,b])=>`<div class="health-item"><strong>${esc(a)}</strong><span>${esc(b||'UNKNOWN')}</span></div>`).join('');if($('healthRows'))$('healthRows').innerHTML=rows.map(([a,b])=>`<div class="step"><strong>${esc(a)}</strong><span>${esc(b||'Unknown')}</span></div>`).join('');if($('overviewHealthRows'))$('overviewHealthRows').innerHTML=healthHtml;if($('rfidDeviceStatus'))$('rfidDeviceStatus').textContent='RC522: '+(hw.rc522||'UNKNOWN');if($('fingerDeviceStatus'))$('fingerDeviceStatus').textContent='R307S: '+(hw.fingerprint||'UNKNOWN');if($('keypadDeviceStatus'))$('keypadDeviceStatus').textContent='PmodKYPD: '+(hw.keypad||'UNKNOWN');}
function setWorkflowStep(name,stateLabel,message){const card=$('workflow'+name),label=$('flow'+name+'State'),txt=$('flow'+name+'Text');if(!card||!label||!txt)return;card.className='flow-step '+(stateLabel==='DONE'?'done':stateLabel==='ERROR'?'error':stateLabel==='ACTIVE'?'active':stateLabel==='WARNING'?'warning':'waiting');label.textContent=stateLabel;txt.textContent=message||'';}
function renderWorkflow(u,e,allState){u=u||{};e=e||{};const session=u.vote_session;const rfid=u.rfid_status||{};const finger=u.fingerprint_status||{};const voting=u.voting_status||{};const lastUid=u.last_rfid_uid;const selected=session&&session.selected_candidate;const candidateName=selected?(e.candidates?.[selected]?.name||('Candidate '+selected)):'';
const activeJob=(allState?.jobs||[]).find(j=>['RUNNING','PENDING'].includes(String(j.status||'').toUpperCase()));
$('workflowMode').textContent=session?'VOTING SESSION ACTIVE':activeJob?'OPERATION IN PROGRESS':'SYSTEM MONITORING';
setWorkflowStep('RFID',lastUid?'DONE':rfid.level==='error'?'ERROR':rfid.level==='warning'?'WARNING':'WAITING',lastUid?'Last detected card: '+lastUid:(rfid.message||'Waiting for an RFID card.'));
const fpDone=!!(session&&String(session.verification_method||'').toUpperCase().includes('FINGER'));
const fpLabel=fpDone?'DONE':finger.level==='error'?'ERROR':finger.level==='warning'?'WARNING':finger.operation&&finger.operation!=='IDLE'?'ACTIVE':'WAITING';
setWorkflowStep('Fingerprint',fpLabel,fpDone?'Fingerprint verification passed for '+session.voter_id+'.':(finger.message||'Waiting for fingerprint verification.'));
setWorkflowStep('Auth',session?'DONE':voting.level==='error'?'ERROR':activeJob?'ACTIVE':'WAITING',session?'Authenticated voter: '+session.voter_id:(voting.message||'Locked until RFID and fingerprint checks are complete.'));
setWorkflowStep('Candidate',selected?'DONE':session?'ACTIVE':'WAITING',selected?'Selected candidate '+selected+': '+candidateName:session?'Use the physical keypad to select candidate 1-4.':'Waiting for an authenticated voter.');
const voteLevel=String(voting.level||'info').toLowerCase();const voteState=voteLevel==='error'?'ERROR':voteLevel==='warning'?'WARNING':session?'ACTIVE':voteLevel==='success'?'DONE':'WAITING';
setWorkflowStep('Vote',voteState,voting.message||(session?'Awaiting physical keypad confirmation.':'No active voting operation.'));
}
async function refreshSensorInventory(){const el=$('sensorInventoryStatus')||$('fingerSensorStatus');try{if(el)el.textContent='Querying R307S index table. Do not place a finger while this runs.';const d=await api('/api/fingerprint/inventory',{});if(el)el.textContent='Inventory job '+d.job_id+' started. Live result will appear here.';}catch(e){if(el){el.className='status error';el.textContent=e.message;}}}
function renderCryptoStatus(s){
 if(!$('cryptoStatus'))return;
 s=s||{};
 const checks=[['Ed25519 signing',!!s.signing_enabled],['Configuration signature',!!s.config_signature],['Tally signature',!!s.tally_signature],['Voter registry signature',!!s.registry_signature],['SHA-256 audit chain + signed checkpoint',!!s.audit_chain]];
 const all=checks.every(x=>x[1])&&!!s.ready;
 $('cryptoStatus').className='status '+(all?'success':'error');
 $('cryptoStatus').textContent=(all?'READY · ':'NOT READY · ')+(s.message||'No verification result')+' · Events: '+(s.sequence??0)+' · Key fingerprint: '+(s.key_fingerprint||'unavailable');
 if($('cryptoKeyStatus'))$('cryptoKeyStatus').textContent='Public key file: '+(s.public_key_file||'unavailable')+'. The matching private key must remain protected on the board or in approved secure key storage.';
}
async function verifyCryptoIntegrity(){
 const el=$('cryptoStatus');if(el){el.className='status info';el.textContent='Verifying Ed25519 signatures and the SHA-256 audit chain…';}
 try{const result=await api('/api/security/verify',{});renderCryptoStatus(result);await refreshState();}
 catch(e){if(el){el.className='status error';el.textContent='Verification request failed: '+e.message;}}
}
async function exportCryptoPublicKey(){
 try{const result=await api('/api/security/public-key');const key=result.public_key_pem||'';if(navigator.clipboard&&navigator.clipboard.writeText){await navigator.clipboard.writeText(key);$('cryptoKeyStatus').textContent='Public key PEM copied. Fingerprint: '+(result.fingerprint||'');}else{$('cryptoKeyStatus').textContent=key+'\nFingerprint: '+(result.fingerprint||'');}}
 catch(e){$('cryptoKeyStatus').textContent=e.message;}
}

async function refreshState(){
 if(!token||refreshBusy)return;refreshBusy=true;
 try{
  state=await api('/api/state');const e=state.election||{},u=state.ui||{};
  $('connectionPill').className='pill';$('connectionPill').innerHTML='<span class="live-dot"></span>Live · '+new Date().toLocaleTimeString();
  $('phaseText').textContent=(e.election_name||'EVM')+' · Phase: '+(e.phase||'UNKNOWN');
  $('mRegistered').textContent=state.stats?.registered??(e.voter_records||[]).length;$('mEligible').textContent=state.stats?.eligible??0;$('mVoted').textContent=state.stats?.voted??0;$('mTotalVotes').textContent=state.stats?.total_votes??0;
  setBox('regProgress',u.registration_status);setBox('regFingerprintProgress',u.fingerprint_status);setBox('votingStatus',u.voting_status);setBox('fingerprintToolStatus',u.fingerprint_status);setBox('rfidToolStatus',u.rfid_status);setBox('keypadToolStatus',u.keypad_status);
  setBox('overviewRegStatus',u.registration_status);setBox('overviewFingerStatus',u.fingerprint_status);setBox('overviewVoteStatus',u.voting_status);setBox('overviewKeyStatus',u.keypad_status);
  const voters=e.voter_records||[];renderVoters(voters,'voterRowsReg');void 0;renderVoters(voters,'voterRowsOverview');renderMappings(voters);
  renderInventory(state.fingerprint_inventory,'fingerInventoryRows');renderInventory(state.fingerprint_inventory,'fingerRowsOverview');
  renderSensorInventory(state.fingerprint_sensor_inventory,'sensorFingerRows');renderSensorInventory(state.fingerprint_sensor_inventory,'sensorFingerRowsTools');
  renderCandidates();renderResults();renderWorkflow(u,e,state);renderCryptoStatus(state.security);renderEvents(state.events,'eventRows');renderEvents((state.events||[]).slice(0,14),'overviewEvents');renderJobs(state.jobs);renderHealth(u.hardware||{});
  $('lastKeyPill').textContent='Last key: '+(u.last_key||'none');if(u.last_rfid_uid)$('rfidToolUID').value=u.last_rfid_uid;
  if(u.navigation_request&&u.navigation_request.time!==lastNavStamp){lastNavStamp=u.navigation_request.time;showPage(u.navigation_request.page);}
  if(document.activeElement!==$('electionName'))$('electionName').value=e.election_name||'';if(document.activeElement!==$('phaseSelect'))$('phaseSelect').value=e.phase||'VOTING_OPEN';
  const session=u.vote_session;
  if(session){$('voteIdentityText').textContent=session.voter_id+' · '+session.verification_method+' · RFID '+session.rfid_uid;$('candidateSelectionStatus').textContent=session.selected_candidate?'Selected '+session.selected_candidate+' · '+(e.candidates?.[session.selected_candidate]?.name||'')+' · Press E to cast or F to clear.':'Authentication successful. Waiting for physical keypad candidate selection 1-4.';}
  else{$('voteIdentityText').textContent='No voter has been authenticated.';$('candidateSelectionStatus').textContent='Candidate selection is locked until voter authentication succeeds.';}
  const pending=u.pending_manual;$('manualVotePanel').classList.toggle('hide',!pending);if(pending){const select=$('manualVoterSelect');const keep=select.value;select.innerHTML=(pending.eligible_voters||[]).map(v=>`<option value="${esc(v)}">${esc(v)}</option>`).join('');if((pending.eligible_voters||[]).includes(keep))select.value=keep;}
  $('registrationStatus').textContent=u.registration_status?.message||'';$('manualRegStatus').textContent=u.registration_status?.message||'Manual registration requires approval.';
 }catch(err){$('connectionPill').className='pill connection-error';$('connectionPill').textContent='Connection error: '+err.message;$('connectionPill').title=String(err.stack||err);}
 finally{refreshBusy=false;}
}
document.addEventListener('keydown',e=>{if(e.key==='Enter'&&$('loginView')&&!$('loginView').classList.contains('hide'))login();});

const EVM_RESULT_COLORS = {
  '1': '#8b8cff',
  '2': '#35c88a',
  '3': '#f6b955',
  '4': '#ef7292'
};

function resultPercent(part, total) {
  return total > 0 ? (100 * part / total).toFixed(1) : '0.0';
}

function setResultPie(elementId, slices, emptyColor) {
  const element = $(elementId);
  if (!element) return;
  const valid = (slices || []).filter(slice => Number(slice.value) > 0);
  const total = valid.reduce((sum, slice) => sum + Number(slice.value), 0);
  if (!total) {
    element.style.background = 'conic-gradient(' + (emptyColor || '#40506d') + ' 0deg 360deg)';
    return;
  }
  let angle = 0;
  const segments = valid.map(slice => {
    const start = angle;
    angle += Number(slice.value) / total * 360;
    return slice.color + ' ' + start.toFixed(2) + 'deg ' + angle.toFixed(2) + 'deg';
  });
  element.style.background = 'conic-gradient(' + segments.join(',') + ')';
}

function renderResults() {
  if (!state || !state.election) return;
  const election = state.election;
  const candidates = election.candidates || {};
  const counts = election.vote_counts || {};
  const voters = Array.isArray(election.voter_records) ? election.voter_records : [];
  const registered = voters.length;
  const votedRows = voters.filter(row => !!row.has_voted);
  const pendingRows = voters.filter(row => !row.has_voted);
  const voted = votedRows.length;
  const notVoted = pendingRows.length;
  const totalVotes = Object.values(counts).reduce((sum, value) => sum + Math.max(0, Number(value) || 0), 0);
  const votedPct = Number(resultPercent(voted, registered));
  const notVotedPct = Number(resultPercent(notVoted, registered));

  if ($('resultsElectionName')) {
    $('resultsElectionName').textContent = (election.election_name || 'EVM') + ' · Phase: ' + (election.phase || 'UNKNOWN');
  }
  if ($('resultRegistered')) $('resultRegistered').textContent = registered;
  if ($('resultVoted')) $('resultVoted').textContent = voted;
  if ($('resultNotVoted')) $('resultNotVoted').textContent = notVoted;
  if ($('resultVotedPct')) $('resultVotedPct').textContent = resultPercent(voted, registered) + '% of registered voters';
  if ($('resultNotVotedPct')) $('resultNotVotedPct').textContent = resultPercent(notVoted, registered) + '% of registered voters';

  // Candidate distribution pie and matching percentage legend.
  const candidateIds = ['1', '2', '3', '4'];
  const candidateSlices = candidateIds.map(id => ({
    id,
    name: candidates[id]?.name || ('Candidate ' + id),
    value: Math.max(0, Number(counts[id] || 0)),
    color: EVM_RESULT_COLORS[id]
  }));
  setResultPie('candidateVotePie', candidateSlices, '#40506d');
  if ($('candidatePieTotal')) $('candidatePieTotal').textContent = totalVotes;
  if ($('candidateVoteLegend')) {
    $('candidateVoteLegend').innerHTML = candidateSlices.map(slice => {
      const pct = resultPercent(slice.value, totalVotes);
      return '<div class="result-legend-row"><span class="result-legend-swatch" style="background:' + slice.color + '"></span>' +
        '<span class="result-legend-name">' + esc(slice.name) + '</span>' +
        '<span class="result-legend-value">' + slice.value + ' · ' + pct + '%</span></div>';
    }).join('');
  }

  // Participation pie is based on the voter registry, not candidate totals.
  setResultPie('participationPie', [
    {value: voted, color: '#35c88a'},
    {value: notVoted, color: '#f6b955'}
  ], '#40506d');
  if ($('participationPiePct')) $('participationPiePct').textContent = resultPercent(voted, registered) + '%';
  if ($('participationLegend')) {
    $('participationLegend').innerHTML =
      '<div class="result-legend-row"><span class="result-legend-swatch" style="background:#35c88a"></span><span class="result-legend-name">Voted</span><span class="result-legend-value">' + voted + ' · ' + resultPercent(voted, registered) + '%</span></div>' +
      '<div class="result-legend-row"><span class="result-legend-swatch" style="background:#f6b955"></span><span class="result-legend-name">Not yet voted</span><span class="result-legend-value">' + notVoted + ' · ' + resultPercent(notVoted, registered) + '%</span></div>';
  }
  if ($('participationSummary')) {
    $('participationSummary').textContent = registered
      ? voted + ' of ' + registered + ' registered voter(s) have voted; ' + notVoted + ' remain eligible.'
      : 'No registered voters are available in this election.';
  }
  if ($('votedGroupSummary')) $('votedGroupSummary').textContent = voted + ' voter(s) · ' + resultPercent(voted, registered) + '% of registered voters';
  if ($('pendingGroupSummary')) $('pendingGroupSummary').textContent = notVoted + ' voter(s) · ' + resultPercent(notVoted, registered) + '% of registered voters';

  // Voter participation is displayed without linking a named voter to a
  // candidate choice. Candidate totals remain aggregate-only.
  const voterTableRows = rows => rows.map(row => {
    const method = row.verification_method || (row.fingerprint_id == null ? 'MANUAL' : 'FINGERPRINT');
    return '<tr><td>' + esc(row.voter_id || '') + '</td><td>' + esc(method) + '</td><td>' + esc(row.created_at || '—') + '</td></tr>';
  }).join('');
  if ($('votedVoterRowsResults')) {
    $('votedVoterRowsResults').innerHTML = voterTableRows(votedRows) || '<tr><td colspan="3">No voters have voted in this round.</td></tr>';
  }
  if ($('pendingVoterRowsResults')) {
    $('pendingVoterRowsResults').innerHTML = voterTableRows(pendingRows) || '<tr><td colspan="3">All registered voters have voted.</td></tr>';
  }

  // Keep the original candidate result cards, now with proper vote-share %.
  if ($('resultBars')) {
    $('resultBars').innerHTML = candidateSlices.map(slice => {
      const pct = Number(resultPercent(slice.value, totalVotes));
      return '<div class="card span3"><strong>' + esc(slice.name) + '</strong>' +
        '<div class="metric">' + slice.value + '</div>' +
        '<div class="muted">' + pct.toFixed(1) + '% of votes</div>' +
        '<div style="height:9px;background:#263a55;border-radius:9px;margin-top:8px;overflow:hidden">' +
        '<div style="height:9px;width:' + pct + '%;background:' + slice.color + ';border-radius:9px"></div></div></div>';
    }).join('');
  }

  const resetJob = (state.jobs || []).find(job => job.name === 'REVOTE_ROUND_RESET' && job.status === 'RUNNING');
  const resetButton = $('openRevoteButton');
  if (resetButton) {
    resetButton.disabled = registered === 0 || !!resetJob;
    resetButton.textContent = resetJob ? 'Re-voting reset in progress…' : 'Enable re-voting & clear current results';
  }
  if ($('resultsStatus')) {
    $('resultsStatus').textContent = resetJob
      ? 'Re-voting reset is running. The voter registry and fingerprint assignments are being retained.'
      : 'Live results refresh automatically. Candidate choice is shown only as aggregate totals; the voter lists show participation status.';
  }
}

function openRevoteModal() {
  const voters = state?.election?.voter_records || [];
  const voted = voters.filter(row => !!row.has_voted).length;
  const totalVotes = Object.values(state?.election?.vote_counts || {}).reduce((sum, value) => sum + Math.max(0, Number(value) || 0), 0);
  $('revotePassword').value = '';
  $('revoteConfirmPhrase').value = '';
  $('revoteConfirmButton').disabled = false;
  $('revoteModalStatus').textContent = 'Current round: ' + totalVotes + ' vote(s), ' + voted + ' voter(s) marked as voted, and ' + voters.length + ' registered voter(s). All ' + voters.length + ' registration records and fingerprint mappings will remain.';
  $('revoteModal').classList.remove('hide');
  $('revotePassword').focus();
}

function closeRevoteModal() {
  $('revoteModal')?.classList.add('hide');
}

async function submitRevoteReset() {
  const password = $('revotePassword').value;
  const phrase = $('revoteConfirmPhrase').value.trim();
  if (!password) {
    $('revoteModalStatus').textContent = 'Administrator password is required.';
    return;
  }
  if (phrase !== 'RESET VOTING ROUND') {
    $('revoteModalStatus').textContent = 'Confirmation phrase does not match. Type RESET VOTING ROUND exactly.';
    return;
  }
  const button = $('revoteConfirmButton');
  button.disabled = true;
  $('revoteModalStatus').textContent = 'Submitting the reset. The voter registry and fingerprint mappings will be kept.';
  try {
    const result = await api('/api/admin/revote-reset', {password, confirm_phrase: phrase});
    closeRevoteModal();
    if ($('resultsStatus')) $('resultsStatus').textContent = result.message || 'Re-voting reset started.';
    await refreshState();
  } catch (error) {
    $('revoteModalStatus').textContent = error.message;
    button.disabled = false;
  }
}

document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && $('revoteModal') && !$('revoteModal').classList.contains('hide')) closeRevoteModal();
});

</script></body></html>'''


# ============================================================================
# ## Cell 6 | HTTP server and dashboard API routes

# --- Notebook code cell 13 ---
# ------------------------------ HTTP API ---------------------------
ADMIN_SESSIONS=set()
SESSION_LOCK=threading.RLock()

class EVMHandler(BaseHTTPRequestHandler):
    server_version = "PYNQ-EVM/3.0"
    def log_message(self, fmt, *args): return
    def _json(self, code, obj):
        data=json.dumps(obj,default=str).encode("utf-8")
        self.send_response(code); self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Content-Length",str(len(data))); self.send_header("Cache-Control","no-store")
        self.send_header("Access-Control-Allow-Origin","*"); self.end_headers(); self.wfile.write(data)
    def _body(self):
        n=int(self.headers.get("Content-Length",0)); raw=self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")
    def _auth(self):
        token=self.headers.get("Authorization","").replace("Bearer ","").strip()
        with SESSION_LOCK: return bool(token and token in ADMIN_SESSIONS)
    def _require(self):
        if not self._auth(): self._json(401,{"error":"Administrator session expired. Sign in again."}); return False
        return True
    def do_OPTIONS(self):
        self.send_response(204); self.send_header("Access-Control-Allow-Origin","*"); self.send_header("Access-Control-Allow-Headers","Content-Type, Authorization"); self.send_header("Access-Control-Allow-Methods","GET, POST, OPTIONS"); self.end_headers()
    def do_GET(self):
        path=urlparse(self.path).path
        if path in ("/","/index.html"):
            data=HTML.encode(); self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data); return
        if path=="/api/state":
            if not self._require(): return
            self._json(200,api_state()); return
        if path=="/api/rfid/scan":
            if not self._require(): return
            try:
                uid=rfid_read_uid(12)
                event(f"RFID tools read UID {uid}.","RFID","success")
                self._json(200,{"uid":uid})
            except Exception as exc:
                self._json(400,{"error":str(exc)})
            return
        if path=="/api/health": self._json(200,{"hardware":HARDWARE,"time":now_text()}); return
        if path=="/api/security/status":
            if not self._require(): return
            self._json(200,crypto_status_snapshot()); return
        if path=="/api/security/public-key":
            if not self._require(): return
            try:
                with open(CRYPTO_PUBLIC_KEY_FILE, "r", encoding="utf-8") as f:
                    public_pem = f.read()
                self._json(200,{"public_key_pem":public_pem,"fingerprint":CRYPTO_STATUS.get("key_fingerprint")})
            except Exception as exc:
                self._json(503,{"error":"Public key is unavailable: "+str(exc)})
            return
        self._json(404,{"error":"Not found"})
    def do_POST(self):
        path=urlparse(self.path).path
        try: body=self._body()
        except Exception as exc: self._json(400,{"error":f"Invalid JSON: {exc}"}); return
        if path=="/api/login":
            if body.get("password")!=ADMIN_PASSWORD: self._json(403,{"error":"Incorrect administrator password"}); return
            token=secrets.token_urlsafe(28)
            with SESSION_LOCK: ADMIN_SESSIONS.add(token)
            self._json(200,{"token":token}); return
        if not self._require(): return
        try:
            if path=="/api/security/verify":
                result = verify_security_integrity()
                self._json(200,result)
            elif path=="/api/rfid/scan":
                uid=rfid_read_uid(12); event(f"RFID tools read UID {uid}.","RFID","success"); self._json(200,{"uid":uid})
            elif path=="/api/register/fingerprint":
                uid=_normalize_uid(body.get("uid")); vid=normalize_voter_id(body.get("voter_id")) or next_voter_id(); tid=int(body.get("template_id"))
                if not uid: raise ValueError("Scan an RFID card first")
                jid=start_job("REGISTRATION_FINGERPRINT",lambda:register_with_fingerprint(vid,uid,tid)); self._json(202,{"job_id":jid,"voter_id":vid})
            elif path=="/api/register/manual":
                result=register_manual(body.get("voter_id"),body.get("uid"),body.get("password"),body.get("reason")); self._json(200,result)
            elif path=="/api/register/link-template":
                result=link_existing_template(body.get("voter_id"),body.get("uid"),body.get("template_id")); self._json(200,result)
            elif path=="/api/vote/start":
                jid=start_job("VOTING_AUTHENTICATION",start_voting_workflow); self._json(202,{"job_id":jid})
            elif path=="/api/vote/manual":
                result=manual_voting_override(body.get("password"),body.get("voter_id"),body.get("reason")); self._json(200,result)
            elif path=="/api/vote/cancel":
                cancel_voting("Voting session cancelled by administrator from dashboard."); self._json(200,{"ok":True})
            elif path=="/api/fingerprint/test":
                tid=int(body.get("template_id")); jid=start_job("FINGERPRINT_TEST",lambda:finger_verify_one(tid)); self._json(202,{"job_id":jid})
            elif path=="/api/fingerprint/inventory":
                def refresh_fp_inventory():
                    global FINGER_SENSOR_INVENTORY
                    try:
                        ids=finger_read_sensor_inventory()
                        assigned={int(r["fingerprint_id"]):r["voter_id"] for r in STATE["voter_records"] if r.get("fingerprint_id") is not None}
                        rows=[{"template_id":tid,"voter_id":assigned.get(tid),"status":"ASSIGNED" if tid in assigned else "UNASSIGNED"} for tid in ids]
                        with UI_LOCK:
                            FINGER_SENSOR_INVENTORY={"status":"READY","message":f"Read {len(ids)} stored template(s) from the R307S sensor.","templates":rows,"checked_at":now_text()}
                        finger_publish(f"Fingerprint sensor inventory refreshed: {len(ids)} physical template(s) found.","success","INVENTORY_COMPLETE")
                        return rows
                    except Exception as exc:
                        with UI_LOCK:
                            FINGER_SENSOR_INVENTORY={"status":"ERROR","message":str(exc),"templates":[],"checked_at":now_text()}
                        finger_publish(f"Could not read physical template inventory: {exc}","error","INVENTORY_ERROR")
                        raise
                jid=start_job("FINGERPRINT_INVENTORY",refresh_fp_inventory)
                self._json(202,{"job_id":jid})
            elif path=="/api/fingerprint/delete":
                tid=int(body.get("template_id"))
                if any(r.get("fingerprint_id")==tid for r in STATE["voter_records"]): raise ValueError("This template is assigned to a voter. Reassigning/deleting a registered voter biometric is blocked.")
                with FINGER_LOCK: code,_,_=finger_delete_model(tid)
                if code!=0x00: raise RuntimeError(f"Sensor refused delete (0x{code:02X})")
                finger_publish(f"Unassigned fingerprint template {tid} deleted successfully.","success","DELETE")
                event(f"Unassigned fingerprint template {tid} deleted.","ADMIN","warning")
                self._json(200,{"message":f"Template {tid} deleted."})
            elif path=="/api/candidates/save":
                cid=str(body.get("candidate_id")); name=str(body.get("name") or "").strip()
                if cid not in ("1","2","3","4"): raise ValueError("Candidate ID must be 1-4")
                if not name: raise ValueError("Candidate name cannot be empty")
                with DB_LOCK:
                    old_config = copy.deepcopy(STATE)
                    STATE["candidates"][cid]={"name":name,"active":bool(body.get("active",True))}
                    try:
                        sign_current_election_config()
                        _save_state_locked()
                    except Exception:
                        STATE.clear(); STATE.update(old_config)
                        try:
                            sign_current_election_config()
                        except Exception as rollback_exc:
                            CRYPTO_STATUS.update({"ready": False, "message": "Configuration rollback signing failed: " + str(rollback_exc)})
                        raise
                event(f"Candidate {cid} updated: {name}; active={bool(body.get('active',True))}.","ADMIN","success"); self._json(200,{"ok":True})
            elif path=="/api/election/name":
                if body.get("password")!=ADMIN_PASSWORD: raise PermissionError("Admin password is incorrect")
                name=str(body.get("name") or "").strip()
                if not name: raise ValueError("Election name cannot be empty")
                with DB_LOCK:
                    old_config = copy.deepcopy(STATE)
                    STATE["election_name"]=name
                    try:
                        sign_current_election_config()
                        _save_state_locked()
                    except Exception:
                        STATE.clear(); STATE.update(old_config)
                        try:
                            sign_current_election_config()
                        except Exception as rollback_exc:
                            CRYPTO_STATUS.update({"ready": False, "message": "Configuration rollback signing failed: " + str(rollback_exc)})
                        raise
                event(f"Election name changed to {name}.","ADMIN","success"); self._json(200,{"ok":True})
            elif path=="/api/election/phase":
                if body.get("password")!=ADMIN_PASSWORD: raise PermissionError("Admin password is incorrect")
                phase=str(body.get("phase"))
                if phase not in ("REGISTRATION_OPEN","VOTING_OPEN","VOTING_CLOSED","RESULTS_PUBLISHED"): raise ValueError("Invalid election phase")
                if UI.get("vote_session"): raise RuntimeError("Cannot change election phase while a voter session is active")
                with DB_LOCK:
                    if STATE.get("phase")=="RESULTS_PUBLISHED" and phase!="RESULTS_PUBLISHED":
                        raise RuntimeError("Results have been published; this election cannot be reopened by the dashboard.")
                    old_config = copy.deepcopy(STATE)
                    STATE["phase"]=phase
                    try:
                        sign_current_election_config()
                        _save_state_locked()
                    except Exception:
                        STATE.clear(); STATE.update(old_config)
                        try:
                            sign_current_election_config()
                        except Exception as rollback_exc:
                            CRYPTO_STATUS.update({"ready": False, "message": "Configuration rollback signing failed: " + str(rollback_exc)})
                        raise
                event(f"Election phase changed to {phase} by administrator.","ADMIN","warning"); self._json(200,{"ok":True})
            else: self._json(404,{"error":"Unknown API endpoint"})
        except PermissionError as exc: self._json(403,{"error":str(exc)})
        except Exception as exc: self._json(400,{"error":str(exc)})


# ============================================================================
# ## Cell 7 | Hardware startup, keypad background loop and dashboard launch

# --- Notebook code cell 15 ---
# ------------------------------ START ------------------------------
def local_ip():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1",80)); return s.getsockname()[0]
    except Exception: return "<PYNQ-Z2-IP>"
    finally: s.close()

# Initialize hardware only once per kernel run.
initialize_hardware()

# Start the keypad poller if keypad hardware is initialized.
if KEYPAD_GPIO is not None:
    KEYPAD_STOP.clear()
    KEYPAD_THREAD=threading.Thread(target=keypad_loop,daemon=True,name="EVM-KEYPAD-POLL")
    KEYPAD_THREAD.start()

# Reuse an existing server variable if this script is executed twice in one kernel.
try:
    if "dashboard_server" in globals() and dashboard_server:
        dashboard_server.shutdown(); dashboard_server.server_close()
except Exception: pass

# Use one fixed dashboard port. Do not silently start a second EVM on 8081
# while an older process may still be serving the same database on 8080.
dashboard_server = None
try:
    dashboard_server = ThreadingHTTPServer((HOST, PORT), EVMHandler)
except OSError as _exc:
    if getattr(_exc, "errno", None) == 98:
        raise RuntimeError(
            f"Port {PORT} is already in use. Stop the older EVM/Jupyter kernel "
            "before starting this version. A second EVM instance will not be started."
        ) from _exc
    raise
dashboard_server.daemon_threads=True
dashboard_thread=threading.Thread(target=dashboard_server.serve_forever,daemon=True,name="EVM-HTTP-SERVER")
dashboard_thread.start()

print("\n" + "="*66)
print("PYNQ-Z2 EVM CONTROL DASHBOARD IS RUNNING")
print(f"URL: http://{local_ip()}:{PORT}")
print("Admin password: configured in Cell 1 (not displayed).")
print(f"Persistent database: {STATE_FILE}")
print(f"Registered voter records: {len(STATE['voter_records'])}")
print(f"Election phase: {STATE['phase']}")
print("Hardware:", json.dumps(HARDWARE, indent=2))
print("Do not reset the state file to restart the application.")
print("="*66)

# ============================================================================
# ## Cell 8 | Registration management, audited deletion and protected voter records
# 
# Adds the enhanced registration workspace and an administrator-only deletion route. Run after the base dashboard has started.

# --- Notebook code cell 17 ---

# ================================================================
# EVM REGISTRATION PAGE PATCH
# Paste as ONE new code cell after Cell 7.
# Does NOT reset voter records or election state.
# ================================================================

# ---------- 1. Safe voter deletion backend ----------

def delete_voter_record(voter_id, password, reason):
    if password != ADMIN_PASSWORD:
        raise PermissionError("Administrator password is incorrect")

    vid = str(voter_id or "").strip()
    reason = str(reason or "").strip()

    if not vid:
        raise ValueError("Voter ID is required")
    if len(reason) < 8:
        raise ValueError("Enter a deletion reason of at least 8 characters")

    with DB_LOCK:
        row = next((copy.deepcopy(r) for r in STATE["voter_records"]
                    if str(r.get("voter_id", "")).upper() == vid.upper()), None)

    if row is None:
        raise ValueError("Voter record was not found. Refresh the list.")

    if row.get("has_voted"):
        raise PermissionError("Deletion blocked: this voter has already voted.")

    with UI_LOCK:
        if UI.get("vote_session"):
            raise RuntimeError("A voting session is active. Finish or cancel it first.")

    with JOB_LOCK:
        active = [j.get("name", "") for j in JOBS.values()
                  if j.get("status") == "RUNNING"
                  and j.get("name") != "REGISTRATION_DELETE"]

    blocked = [n for n in active if any(k in n for k in
               ("VOTING", "FINGERPRINT", "REGISTRATION"))]

    if blocked:
        raise RuntimeError(
            "Another voting, registration, or fingerprint operation is running: "
            + ", ".join(blocked)
        )

    tid = row.get("fingerprint_id")
    uid = row.get("rfid_uid", "")

    set_status(
        "registration_status",
        f"Removal 1/3: validated {vid}. Checking safeguards.",
        "info"
    )

    # Delete physical fingerprint template first.
    if tid is not None:
        tid = int(tid)

        set_status(
            "registration_status",
            f"Removal 2/3: asking R307S to delete template {tid}. "
            "Voter record is retained until acknowledgement.",
            "warning"
        )

        with FINGER_LOCK:
            code, _, _ = finger_delete_model(tid)

        if code != 0x00:
            raise RuntimeError(
                f"R307S refused template deletion (0x{code:02X}). "
                "Voter record was retained."
            )
    else:
        tid = None
        set_status(
            "registration_status",
            f"Removal 2/3: {vid} has no linked fingerprint template.",
            "info"
        )

    # Remove database entry only after sensor acknowledgement.
    set_status(
        "registration_status",
        f"Removal 3/3: removing unvoted voter {vid} from database.",
        "info"
    )

    with DB_LOCK:
        current = next(
            (r for r in STATE["voter_records"]
             if str(r.get("voter_id", "")).upper() == vid.upper()),
            None
        )

        if current is None:
            raise RuntimeError("Voter record changed during removal.")

        if current.get("has_voted"):
            raise PermissionError(
                "Deletion blocked because a vote was recorded."
            )

        if tid is not None:
            current_tid = current.get("fingerprint_id")
            if current_tid is not None and int(current_tid) != tid:
                raise RuntimeError("Fingerprint assignment changed during removal.")

        STATE["voter_records"].remove(current)
        _save_state_locked()

    event(
        f"Administrator removed unvoted voter {vid}; RFID {uid}; "
        f"fingerprint template {tid}; reason: {reason}",
        "VOTER_REMOVAL",
        "warning"
    )

    msg = f"SUCCESS: {vid} removed."
    if tid is not None:
        msg += f" R307S template {tid} deleted."
    else:
        msg += " No fingerprint template was assigned."

    set_status("registration_status", msg, "success")

    return {
        "voter_id": vid,
        "fingerprint_id": tid,
        "message": msg
    }


# ---------- 2. Add deletion API to the running server ----------

if not globals().get("_EVM_DELETE_ROUTE_PATCHED", False):

    _EVM_ORIGINAL_DO_POST = EVMHandler.do_POST

    def _evm_do_post_with_delete(self):

        if urlparse(self.path).path != "/api/register/delete":
            return _EVM_ORIGINAL_DO_POST(self)

        try:
            body = self._body()
        except Exception as exc:
            self._json(400, {"error": f"Invalid JSON: {exc}"})
            return

        if not self._require():
            return

        try:
            if body.get("password") != ADMIN_PASSWORD:
                raise PermissionError("Administrator password is incorrect")

            voter_id = str(body.get("voter_id") or "").strip()
            reason = str(body.get("reason") or "").strip()

            if len(reason) < 8:
                raise ValueError("Enter a deletion reason of at least 8 characters")

            jid = start_job(
                "REGISTRATION_DELETE",
                lambda: delete_voter_record(
                    voter_id,
                    body.get("password"),
                    reason
                )
            )

            self._json(202, {
                "job_id": jid,
                "voter_id": voter_id
            })

        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
        except Exception as exc:
            self._json(400, {"error": str(exc)})

    EVMHandler.do_POST = _evm_do_post_with_delete
    _EVM_DELETE_ROUTE_PATCHED = True


# ---------- 3. Registration page styling ----------

REG_CSS = r"""
/* Registration workspace */

.reg-head {
 display:flex; align-items:center; justify-content:space-between;
 gap:18px; padding:20px 22px; margin:0 0 15px;
 border:1px solid #7882d0; border-radius:16px;
 background:linear-gradient(115deg,#303b91,#252d70 65%,#35316f);
}

.reg-kicker {
 font-size:11px; letter-spacing:1.5px; text-transform:uppercase;
 font-weight:850; color:#a8d2ff; margin-bottom:5px;
}

.reg-head h2 {font-size:26px;line-height:1.2;margin:0 0 7px;color:#fff}
.reg-head p {margin:0;color:#d0d6f5;font-size:14px;max-width:760px}
.reg-head-meta {display:flex;gap:9px;flex-wrap:wrap;justify-content:flex-end}

.reg-chip {
 padding:9px 13px;border-radius:11px;background:#20285f;
 border:1px solid #727dcc;color:#fff;font-size:13px;font-weight:800;
}

.reg-card-title {font-size:20px!important;margin-bottom:7px!important}
.reg-card-sub {font-size:13px;color:var(--muted);margin:0 0 14px}

.reg-step {
 position:relative;padding:15px 15px 15px 58px;
 border:1px solid #6572bd;border-radius:13px;
 background:rgba(17,24,64,.48);margin:12px 0;
}

.reg-step-num {
 position:absolute;left:14px;top:14px;width:31px;height:31px;
 border-radius:10px;display:grid;place-items:center;
 background:#3559a4;color:#fff;font-weight:900;font-size:14px;
}

.reg-step strong {display:block;font-size:16px;margin-bottom:4px;color:#fff}
.reg-step p {font-size:13px;color:#c3c9ed;margin:0 0 10px}

.reg-field label {
 font-size:14px!important;font-weight:750;color:#e2e5ff!important;
}

.reg-field input,.reg-field textarea,.reg-field select {
 font-size:15px!important;padding:12px!important;min-height:44px;
}

.reg-action {font-size:14px;padding:12px 17px;border-radius:10px}
.reg-method {font-size:14px;padding:12px 16px;min-width:190px}

.reg-status {font-size:14px;line-height:1.55;padding:13px 14px;min-height:48px}

.reg-progress-list {display:grid;gap:9px;margin:12px 0}

.reg-progress-row {
 display:flex;gap:10px;align-items:flex-start;padding:11px;
 border:1px solid rgba(178,188,255,.23);border-radius:10px;
 background:rgba(17,24,64,.45);
}

.reg-progress-dot {
 width:10px;height:10px;margin-top:5px;flex:0 0 auto;
 border-radius:50%;background:#8c98c5;
 box-shadow:0 0 0 4px #303b78;
}

.reg-progress-row strong {font-size:14px;display:block}
.reg-progress-row small {font-size:12px;color:#c4cbed}

.reg-toolbar {
 display:flex;justify-content:space-between;align-items:center;
 gap:12px;flex-wrap:wrap;margin:12px 0;
}

.reg-search {
 min-width:240px;max-width:440px;flex:1;
 background:#171d50;border:1px solid #727dcc;border-radius:10px;
 color:#fff;padding:12px 14px;font-size:14px;
}

.reg-table th {font-size:13px;padding:13px 11px;white-space:nowrap}
.reg-table td {font-size:13px;padding:12px 11px;vertical-align:middle}

.reg-delete-btn {
 font-size:12px;padding:8px 11px;background:#a52c4a;
 border:1px solid #e77d96;white-space:nowrap;
}

.reg-note {
 border:1px solid #737fc5;background:rgba(17,24,64,.5);
 border-radius:10px;color:#e0e4ff;padding:12px 14px;
 font-size:13px;line-height:1.5;
}

.modal-overlay {
 position:fixed;inset:0;z-index:1000;
 background:rgba(2,7,16,.78);display:flex;
 align-items:center;justify-content:center;padding:18px;
}

.modal-card {
 width:min(540px,100%);background:#20295f;
 border:1px solid #7783d0;border-radius:17px;
 padding:22px;box-shadow:0 24px 80px rgba(0,0,0,.55);
}

.modal-card h2 {font-size:21px;margin:0 0 7px}
.modal-card p {font-size:14px;color:#d0d6f5;margin:0 0 14px;line-height:1.5}
.modal-card label {font-size:14px;font-weight:750;color:#e2e5ff}

.modal-card input,.modal-card textarea {
 width:100%;background:#171d50;border:1px solid #727dcc;
 border-radius:9px;color:#fff;padding:12px;font:inherit;margin-top:6px;
}

.modal-card textarea {min-height:82px;resize:vertical}

@media(max-width:900px) {
 .reg-head {align-items:flex-start;flex-direction:column}
 .reg-head-meta {justify-content:flex-start}
 .reg-head h2 {font-size:23px}
}

@media(max-width:620px) {
 .reg-head {padding:16px}
 .reg-head h2 {font-size:21px}
 .reg-chip {font-size:12px;padding:8px 10px}
 .reg-step {padding:13px 12px 13px 51px}
 .reg-method {width:100%}
 .reg-toolbar {align-items:stretch}
 .reg-search {min-width:100%;max-width:none}
 .modal-card {padding:17px}
}
"""

if "/* Registration workspace */" not in HTML:
    HTML = HTML.replace("</style>", REG_CSS + "\n</style>", 1)


# ---------- 4. Replace Registration page layout ----------

REG_PAGE = r'''<section id="page-registration" class="page">

<div class="reg-head" id="regEnhancedPatchPage">
 <div>
  <div class="reg-kicker">Voter management · Secure enrollment</div>
  <h2>Voter Registration</h2>
  <p>Register a voter through the physical RC522 RFID reader and R307S fingerprint sensor, or use the audited administrator exception. Follow each step and review the live status.</p>
 </div>
 <div class="reg-head-meta">
  <span class="reg-chip" id="regPhaseChip">Phase: Loading…</span>
  <span class="reg-chip" id="regCountChip">0 registered</span>
  <span class="reg-chip" id="regEligibleChip">0 eligible</span>
 </div>
</div>

<div class="grid">

 <div class="card span7">
  <h2 class="reg-card-title">Register a new voter</h2>
  <p class="reg-card-sub">Complete the steps in order. Scan a physical RFID card before continuing.</p>

  <div class="reg-step">
   <span class="reg-step-num">01</span>
   <strong>Scan RFID card</strong>
   <p>Hold one card against the RC522 reader. Its UID appears here after a successful read.</p>
   <div class="row">
    <button class="reg-action" onclick="scanRegistrationRFID()">Scan RFID Card</button>
    <span class="pill" id="registrationUID">No card scanned</span>
   </div>
   <div id="regRFIDStatus" class="status info reg-status">Waiting for RFID scan.</div>
  </div>

  <div class="reg-step">
   <span class="reg-step-num">02</span>
   <strong>Confirm voter details</strong>
   <p>Review the voter ID and scanned UID before selecting a verification method.</p>
   <div class="formgrid">
    <div class="field reg-field">
     <label for="voterId">Voter ID</label>
     <input id="voterId" placeholder="Auto-suggested voter ID">
    </div>
    <div class="field reg-field">
     <label for="regUID">Scanned RFID UID</label>
     <input id="regUID" placeholder="Scan a card first" readonly>
    </div>
   </div>
  </div>

  <div class="reg-step">
   <span class="reg-step-num">03</span>
   <strong>Choose verification method</strong>
   <p>Fingerprint is the standard method. Manual registration requires administrator approval and a reason.</p>

   <div class="row">
    <button id="methodFingerprint" class="success reg-method" onclick="chooseMethod('FINGERPRINT')">Fingerprint Registration</button>
    <button id="methodManual" class="secondary reg-method" onclick="chooseMethod('MANUAL')">Manual Verification</button>
   </div>

   <div id="fingerRegForm">
    <div class="field reg-field">
     <label for="templateId">R307S fingerprint template ID</label>
     <input id="templateId" type="number" min="1" max="255" value="4">
     <small class="muted">Use a verified, unused sensor template ID. Do not reuse an assigned template.</small>
    </div>
    <div id="registrationStatus" class="status info reg-status">Ready for fingerprint enrollment. Follow the two-capture prompts.</div>
    <div class="row">
     <button class="reg-action" onclick="registerFingerprint()">Enroll Fingerprint & Register Voter</button>
     <button class="secondary reg-action" onclick="linkExistingTemplate()">Link Existing Template</button>
    </div>
   </div>

   <div id="manualRegForm" class="hide">
    <div class="field reg-field">
     <label for="regAdminPassword">Administrator password</label>
     <input id="regAdminPassword" type="password" autocomplete="off" placeholder="Re-enter administrator password">
    </div>
    <div class="field reg-field">
     <label for="regReason">Reason for manual registration</label>
     <textarea id="regReason" placeholder="Explain why fingerprint enrollment is unavailable"></textarea>
    </div>
    <div id="manualRegStatus" class="status warning reg-status">Manual registration requires approval and an audit reason.</div>
    <button class="warning reg-action" onclick="registerManual()">Approve Manual Registration</button>
   </div>
  </div>
 </div>

 <div class="card span5">
  <h2 class="reg-card-title">Live registration status</h2>
  <p class="reg-card-sub">Operation progress and hardware responses appear here.</p>

  <div id="regProgress" class="status info reg-status">No registration operation is running.</div>

  <div class="reg-progress-list">
   <div class="reg-progress-row">
    <span class="reg-progress-dot"></span>
    <div><strong>Step 1 · RFID identification</strong><small>UID read from physical RC522 reader.</small></div>
   </div>
   <div class="reg-progress-row">
    <span class="reg-progress-dot"></span>
    <div><strong>Step 2 · Fingerprint capture</strong><small>Capture 1, capture 2, model creation and sensor acknowledgement.</small></div>
   </div>
   <div class="reg-progress-row">
    <span class="reg-progress-dot"></span>
    <div><strong>Step 3 · Database commit</strong><small>Voter record saved after required verification succeeds.</small></div>
   </div>
  </div>

  <h3>Fingerprint sensor progress</h3>
  <div id="regFingerprintProgress" class="status info reg-status">No fingerprint operation yet.</div>

  <h3>Latest removal operation</h3>
  <div id="regDeleteStatus" class="status info reg-status">No voter record removal requested.</div>

  <div class="reg-note">
   <strong>Deletion safeguards:</strong> voters with a recorded vote cannot be deleted. If a fingerprint is assigned, the R307S must acknowledge template deletion before the voter record is removed. The reason and action are saved in the audit log.
  </div>
 </div>

 <div class="card span12">
  <div class="row" style="justify-content:space-between;align-items:flex-end">
   <div>
    <h2 class="reg-card-title">Registered voter records</h2>
    <p class="reg-card-sub">Search and manage registrations. The table refreshes automatically.</p>
   </div>
   <span class="reg-chip" id="regTableCount">0 records</span>
  </div>

  <div class="reg-toolbar">
   <input class="reg-search" id="regVoterSearch" type="search"
          placeholder="Search by voter ID or RFID UID…"
          oninput="filterRegistrationVoters()">
   <span class="muted" style="font-size:13px">Removal is available only for unvoted records.</span>
  </div>

  <div class="tablewrap">
   <table class="reg-table">
    <thead>
     <tr>
      <th>Voter ID</th><th>RFID UID</th><th>Fingerprint</th>
      <th>Method</th><th>Voting status</th><th>Candidate</th>
      <th>Registered</th><th>Action</th>
     </tr>
    </thead>
    <tbody id="voterRowsReg"></tbody>
   </table>
  </div>
 </div>

</div>
</section>'''

if 'id="regEnhancedPatchPage"' not in HTML:
    reg_start = HTML.find('<section id="page-registration"')
    reg_end = HTML.find('<section id="page-voting"', reg_start)

    if reg_start < 0 or reg_end < 0:
        raise RuntimeError("Could not locate Registration/Voting sections.")

    HTML = HTML[:reg_start] + REG_PAGE + "\n" + HTML[reg_end:]


# ---------- 5. Confirmation dialog ----------

DELETE_MODAL = r'''
<div id="voterDeleteModal" class="modal-overlay hide"
     role="dialog" aria-modal="true" aria-labelledby="deleteModalTitle">
 <div class="modal-card">
  <div class="reg-kicker">Administrator action · Audit logged</div>
  <h2 id="deleteModalTitle">Remove voter registration?</h2>
  <p id="deleteVoterSummary">This action removes an unvoted registration.</p>

  <div class="field">
   <label for="deleteAdminPassword">Confirm administrator password</label>
   <input id="deleteAdminPassword" type="password" autocomplete="off"
          placeholder="Enter administrator password">
  </div>

  <div class="field">
   <label for="deleteReason">Reason for removal</label>
   <textarea id="deleteReason" placeholder="Enter reason (minimum 8 characters)"></textarea>
  </div>

  <div id="deleteModalStatus" class="status warning reg-status">
   Voted records are protected. A linked fingerprint template is deleted only after sensor acknowledgement.
  </div>

  <div class="row" style="justify-content:flex-end;margin-top:14px">
   <button class="secondary" onclick="closeVoterDelete()">Cancel</button>
   <button id="confirmDeleteButton" class="danger reg-action" onclick="confirmVoterDelete()">Confirm & Remove</button>
  </div>
 </div>
</div>
'''

if 'id="voterDeleteModal"' not in HTML:
    HTML = HTML.replace('<script>', DELETE_MODAL + '\n<script>', 1)


# ---------- 6. Interactive voter table, search and delete controls ----------

REG_JS = r"""
// REGISTRATION MANAGEMENT PATCH

let regPatchFilter = '';
let pendingRegPatchDelete = null;

const _evmBaseRenderVoters = renderVoters;

renderVoters = function(rows, target) {

  if (target !== 'voterRowsReg')
    return _evmBaseRenderVoters(rows, target);

  const q = regPatchFilter.toLowerCase();
  const all = rows || [];

  const filtered = all.filter(r =>
    !q || (String(r.voter_id||'') + ' ' + String(r.rfid_uid||''))
    .toLowerCase().includes(q)
  );

  const body = filtered.map(r => {

    const fp = r.fingerprint_id == null
      ? 'Not assigned'
      : 'Template ' + r.fingerprint_id;

    const method = r.verification_method ||
      (r.fingerprint_id == null ? 'MANUAL' : 'FINGERPRINT');

    const candidate = r.voted_candidate
      ? esc(state?.election?.candidates?.[r.voted_candidate]?.name || r.voted_candidate)
      : '—';

    const date = r.created_at || r.registered_at || '—';

    const action = r.has_voted
      ? '<span class="reg-delete-btn">VOTED · PROTECTED</span>'
      : `<button class="reg-delete-btn"
          data-voter-id="${esc(r.voter_id)}"
          onclick="openVoterDelete(this.dataset.voterId)">Delete record</button>`;

    return `<tr>
      <td><strong>${esc(r.voter_id)}</strong></td>
      <td>${esc(r.rfid_uid||'—')}</td>
      <td>${fp}</td>
      <td>${esc(method)}</td>
      <td><span class="pill">${r.has_voted?'VOTED':'ELIGIBLE'}</span></td>
      <td>${candidate}</td>
      <td>${esc(date)}</td>
      <td>${action}</td>
    </tr>`;
  }).join('');

  $('voterRowsReg').innerHTML = body ||
    `<tr><td colspan="8">${
      all.length ? 'No records match your search.' : 'No voter records saved.'
    }</td></tr>`;

  if ($('regTableCount'))
    $('regTableCount').textContent = filtered.length + ' of ' + all.length + ' records';

  if ($('regCountChip'))
    $('regCountChip').textContent = all.length + ' registered';

  if ($('regEligibleChip'))
    $('regEligibleChip').textContent = all.filter(r => !r.has_voted).length + ' eligible';
};


function filterRegistrationVoters() {
  regPatchFilter = String($('regVoterSearch')?.value || '').trim().toLowerCase();

  if (state)
    renderVoters(state.election.voter_records, 'voterRowsReg');
}


function openVoterDelete(voterId) {

  const row = (state?.election?.voter_records || [])
    .find(r => String(r.voter_id) === String(voterId));

  if (!row) {
    $('regDeleteStatus').textContent = 'Record not found. Refresh the voter list.';
    return;
  }

  if (row.has_voted) {
    $('regDeleteStatus').className = 'status warning reg-status';
    $('regDeleteStatus').textContent =
      'Deletion blocked: ' + row.voter_id + ' has already voted.';
    return;
  }

  pendingRegPatchDelete = String(row.voter_id);

  const fp = row.fingerprint_id == null
    ? 'No fingerprint template is assigned.'
    : 'R307S template ' + row.fingerprint_id + ' must be deleted first.';

  $('deleteVoterSummary').textContent =
    'Voter ' + row.voter_id + ' · RFID ' + row.rfid_uid + '. ' +
    fp + ' This cannot be undone. The reason will be saved in the audit log.';

  $('deleteAdminPassword').value = '';
  $('deleteReason').value = '';

  $('deleteModalStatus').textContent =
    'Enter administrator password and a reason of at least 8 characters.';

  $('confirmDeleteButton').disabled = false;
  $('voterDeleteModal').classList.remove('hide');
  $('deleteAdminPassword').focus();
}


function closeVoterDelete() {
  pendingRegPatchDelete = null;
  $('voterDeleteModal').classList.add('hide');
}


async function confirmVoterDelete() {

  if (!pendingRegPatchDelete) return;

  const password = $('deleteAdminPassword').value;
  const reason = $('deleteReason').value.trim();

  if (!password) {
    $('deleteModalStatus').textContent = 'Administrator password is required.';
    return;
  }

  if (reason.length < 8) {
    $('deleteModalStatus').textContent =
      'Enter a reason of at least 8 characters.';
    return;
  }

  const btn = $('confirmDeleteButton');
  btn.disabled = true;

  $('deleteModalStatus').textContent =
    'Submitting request. The voter record remains until any linked sensor template is deleted successfully.';

  try {
    const d = await api('/api/register/delete', {
      voter_id: pendingRegPatchDelete,
      password: password,
      reason: reason
    });

    $('regDeleteStatus').textContent =
      'Removal job ' + d.job_id + ' started for ' + d.voter_id + '.';

    closeVoterDelete();
    await refreshState();

  } catch (e) {
    $('deleteModalStatus').textContent = e.message;
    btn.disabled = false;
  }
}


function renderRegistrationDeleteJob(jobs) {

  const job = (jobs || [])
    .filter(j => j.name === 'REGISTRATION_DELETE')
    .slice(-1)[0];

  if (!job) return;

  const el = $('regDeleteStatus');
  if (!el) return;

  const level = job.status === 'SUCCESS'
    ? 'success'
    : job.status === 'ERROR' ? 'error' : 'info';

  el.className = 'status ' + level + ' reg-status';

  el.textContent =
    (job.status === 'RUNNING' ? 'Removal in progress: ' :
     job.status === 'SUCCESS' ? 'Removal complete: ' : 'Removal failed: ')
    + (job.message || '')
    + (job.finished_at ? ' · ' + job.finished_at : '');
}


document.addEventListener('keydown', e => {
  if (
    e.key === 'Escape' &&
    $('voterDeleteModal') &&
    !$('voterDeleteModal').classList.contains('hide')
  ) {
    closeVoterDelete();
  }
});
"""

if "// REGISTRATION MANAGEMENT PATCH" not in HTML:

    # Add delete-job status to the dashboard's existing refresh cycle.
    if "renderCandidates();renderResults();renderWorkflow" in HTML:
        HTML = HTML.replace(
            "renderCandidates();renderResults();renderWorkflow",
            "renderRegistrationDeleteJob(state.jobs);renderCandidates();renderResults();renderWorkflow",
            1
        )

    HTML = HTML.replace('</script>', REG_JS + '\n</script>', 1)


print("Registration page update applied.")
print("Delete API route installed.")
print("Existing database and voter records were not reset.")
print("Refresh your browser using Ctrl + F5.")

# ============================================================================
# ## Cell 9 | Header alignment and live fingerprint enrollment animation
# 
# Adds the six-stage visual tracker, driven by the existing backend status text.

# --- Notebook code cell 19 ---
# ============================================================
# EVM PATCH 2: HEADER ALIGNMENT + LIVE FINGERPRINT ANIMATION
# Integrated after Registration Management patch.
# ============================================================

ALIGN_CSS = r"""
/* Base alignment; final centered width is applied by Patch 4 */
html, body {
    width:100% !important;
    max-width:100% !important;
    overflow-x:hidden !important;
    margin:0 !important;
}

#app.layout {
    display:block !important;
    width:100% !important;
    max-width:none !important;
    min-height:100vh;
    margin:0 !important;
}

#app .side, #app .main {
    box-sizing:border-box !important;
    margin-left:auto !important;
    margin-right:auto !important;
}

#app .top, #app .grid, #app .page, #app .reg-head {
    width:100% !important;
    max-width:100% !important;
    box-sizing:border-box !important;
}

#app .reg-head {
    margin-left:0 !important;
    margin-right:0 !important;
}

#app .nav {
    width:100%;
    box-sizing:border-box;
}

#app .page.active {
    display:block !important;
}

/* Fingerprint capture animation */
.fp-live-panel {
    display:flex;
    align-items:center;
    gap:18px;
    padding:17px;
    margin:13px 0;
    background:rgba(12,22,66,.65);
    border:1px solid #7184dc;
    border-radius:14px;
}

.fp-scanner {
    width:92px;
    height:92px;
    flex:0 0 92px;
    border-radius:50%;
    display:grid;
    place-items:center;
    position:relative;
    background:radial-gradient(circle,#344d9c,#151c50 70%);
    border:2px solid #7184dc;
}

.fp-scanner:before, .fp-scanner:after {
    content:"";
    position:absolute;
    inset:-7px;
    border:2px solid #55b9ff;
    border-radius:50%;
    opacity:.5;
}

.fp-scanner:after {
    inset:-14px;
    border-color:#55e2bc;
    opacity:.25;
}

.fp-scanner.active:before { animation:fpPulse 1.5s infinite; }
.fp-scanner.active:after { animation:fpPulse 1.5s .4s infinite; }

.fp-icon {
    font-size:39px;
    line-height:1;
    color:#b8e6ff;
}

.fp-scan-line {
    position:absolute;
    left:12px;
    right:12px;
    height:2px;
    top:20px;
    opacity:0;
    background:#5ce4c1;
    box-shadow:0 0 12px #5ce4c1;
}

.fp-scanner.active .fp-scan-line {
    opacity:1;
    animation:fpScan 1.8s ease-in-out infinite;
}

.fp-live-copy strong {
    display:block;
    font-size:16px;
    margin-bottom:6px;
}

.fp-live-copy p {
    margin:0;
    color:#d0d9ff;
    font-size:13px;
    line-height:1.5;
}

.fp-stages {
    display:grid;
    grid-template-columns:repeat(3,minmax(0,1fr));
    gap:8px;
    margin:10px 0 15px;
}

.fp-stage {
    border:1px solid #5868ad;
    border-radius:9px;
    padding:9px;
    font-size:12px;
    color:#c5cbed;
    background:#20285d;
}

.fp-stage.current {
    border-color:#5bbcff;
    background:#254b87;
    color:white;
    box-shadow:0 0 12px #398de955;
}

.fp-stage.done {
    border-color:#3dc99d;
    color:#8ff0c9;
}

@keyframes fpPulse {
    0% {transform:scale(.94);opacity:.65}
    70% {transform:scale(1.14);opacity:0}
    100% {transform:scale(1.14);opacity:0}
}

@keyframes fpScan {
    0% {top:18px}
    50% {top:68px}
    100% {top:18px}
}

@media(max-width:650px) {
    .fp-live-panel {gap:12px;padding:12px}
    .fp-scanner {width:68px;height:68px;flex-basis:68px}
    .fp-icon {font-size:30px}
    .fp-stages {grid-template-columns:repeat(2,minmax(0,1fr))}
}
"""

if "/* Base alignment; final centered width is applied by Patch 4 */" not in HTML:
    HTML = HTML.replace("</style>", ALIGN_CSS + "\n</style>", 1)

FP_PANEL = r"""
<div id="fpLivePanel" class="fp-live-panel">
  <div id="fpScanner" class="fp-scanner">
    <span class="fp-icon">◎</span>
    <span class="fp-scan-line"></span>
  </div>
  <div class="fp-live-copy">
    <strong id="fpLiveTitle">Fingerprint scanner ready</strong>
    <p id="fpLiveMessage">The R307S is waiting for an enrollment request. No capture is running.</p>
  </div>
</div>

<div class="fp-stages">
  <div class="fp-stage" id="fpStage1">1 · First capture</div>
  <div class="fp-stage" id="fpStage2">2 · Finger removal</div>
  <div class="fp-stage" id="fpStage3">3 · Second capture</div>
  <div class="fp-stage" id="fpStage4">4 · Create model</div>
  <div class="fp-stage" id="fpStage5">5 · Store template</div>
  <div class="fp-stage" id="fpStage6">6 · Verify sensor</div>
</div>
"""

if 'id="fpLivePanel"' not in HTML:
    marker = '<div id="registrationStatus"'
    if marker not in HTML:
        raise RuntimeError("Fingerprint animation insertion point was not found.")
    HTML = HTML.replace(marker, FP_PANEL + "\n" + marker, 1)

FP_JS = r"""
// Live fingerprint animation follows actual backend status messages.
function updateFingerprintAnimation() {
    const text = [
        $('registrationStatus')?.textContent || '',
        $('regFingerprintProgress')?.textContent || '',
        $('fingerprintToolStatus')?.textContent || ''
    ].join(' ').toLowerCase();

    const title = $('fpLiveTitle');
    const message = $('fpLiveMessage');
    const scanner = $('fpScanner');
    if (!title || !message || !scanner) return;

    const stages = ['fpStage1','fpStage2','fpStage3','fpStage4','fpStage5','fpStage6'];
    stages.forEach(id => {
        const el = $(id);
        if (el) el.className = 'fp-stage';
    });

    let active = false, current = -1;
    let heading = 'Fingerprint scanner ready';
    let detail = 'The R307S is waiting for an enrollment request.';

    if (/failed|error|checksum mismatch|timeout|refused/.test(text)) {
        heading = 'Fingerprint operation failed';
        detail = text.slice(-260);
    } else if (/enrollment successful|template .*stored and verified|registration completed/.test(text)) {
        heading = 'Fingerprint enrollment successful';
        detail = 'The sensor confirmed the stored template.';
        current = 5;
    } else if (/verified|verification/.test(text) && /template|sensor/.test(text)) {
        heading = 'Verifying stored template';
        detail = 'Checking that the sensor can load the new template.';
        active = true; current = 5;
    } else if (/storing|store model/.test(text)) {
        heading = 'Storing fingerprint template';
        detail = 'The R307S is saving the generated model.';
        active = true; current = 4;
    } else if (/creating the fingerprint model|create model/.test(text)) {
        heading = 'Creating fingerprint model';
        detail = 'Both captures have been accepted. Generating the template.';
        active = true; current = 3;
    } else if (/second capture|same finger for second|second imag/.test(text)) {
        heading = 'Second fingerprint capture';
        detail = 'Place the same finger again for the second capture.';
        active = true; current = 2;
    } else if (/remove.*finger|finger.*removed/.test(text)) {
        heading = 'Remove your finger';
        detail = 'Lift your finger from the sensor before the second capture.';
        active = true; current = 1;
    } else if (/first capture|first image|same finger for first/.test(text)) {
        heading = 'First fingerprint capture';
        detail = 'Place the finger steadily on the R307S sensor.';
        active = true; current = 0;
    } else if (/enrollment.*starting|checking whether template slot|place.*finger/.test(text)) {
        heading = 'Preparing fingerprint capture';
        detail = 'Waiting for the R307S sensor to begin the capture sequence.';
        active = true; current = 0;
    }

    title.textContent = heading;
    message.textContent = detail;
    scanner.classList.toggle('active', active);

    if (current >= 0) {
        for (let i = 0; i <= current; i++) {
            const el = $(stages[i]);
            if (el) el.classList.add(i === current && active ? 'current' : 'done');
        }
    }
}

if (!window._fpAnimationObserverInstalled) {
    window._fpAnimationObserverInstalled = true;
    const watchIds = ['registrationStatus','regFingerprintProgress','fingerprintToolStatus'];
    const observer = new MutationObserver(updateFingerprintAnimation);
    watchIds.forEach(id => {
        const el = $(id);
        if (el) observer.observe(el, {
            childList:true, subtree:true, characterData:true, attributes:true
        });
    });
    updateFingerprintAnimation();
}
"""

if "// Live fingerprint animation follows actual backend status messages." not in HTML:
    HTML = HTML.replace("</script>", FP_JS + "\n</script>", 1)

print("Header alignment and live fingerprint animation installed.")
print("No database records or hardware settings were changed.")

# ============================================================================
# ## Cell 10 | Readability, deletion safeguards and fresh-election reset
# 
# Adds larger typography, maintenance locking, archived reset, and the R307S empty-database acknowledgement workflow. The reset is only performed after explicit confirmation in the dashboard.

# --- Notebook code cell 21 ---

# ================================================================
# EVM PATCH 3: BIGGER TEXT + DELETE FIX + FRESH ELECTION RESET
# Paste as ONE new cell at the bottom of the current notebook.
# Running this cell alone DOES NOT erase any data.
# ================================================================

import os, json, copy, threading
from datetime import datetime

# -------------------- A. GLOBAL READABILITY --------------------

READABLE_CSS = r"""
/* Larger, clearer typography across every dashboard page */
body { font-size:16px !important; line-height:1.55 !important; }
#app .side { padding:22px clamp(14px,2.2vw,30px) 12px !important; }
#app .brand { font-size:24px !important; }
#app .subbrand { font-size:12px !important; }
#app .nav { gap:8px !important; padding:12px !important; }
#app .nav button { font-size:14px !important; padding:12px 16px !important; min-height:42px; }
#app .main { max-width:1800px !important; padding:18px clamp(14px,2.2vw,30px) 32px !important; }
#app .top { padding:19px 22px !important; margin-bottom:18px !important;
  border:1px solid #7180d0; border-radius:16px;
  background:linear-gradient(115deg,#303b91,#252d70 65%,#35316f); }
#app .top h1 { font-size:30px !important; line-height:1.2 !important; }
#app #phaseText { font-size:14px !important; margin-top:6px; }
#app .card { padding:21px !important; border-radius:15px !important; }
#app .card h2 { font-size:21px !important; line-height:1.3 !important; }
#app .card h3 { font-size:18px !important; line-height:1.35 !important; }
#app .metric { font-size:38px !important; line-height:1.1 !important; }
#app .metriclabel { font-size:14px !important; }
#app .field label { font-size:15px !important; font-weight:750 !important; }
#app .field input, #app .field select, #app .field textarea,
#app input, #app select, #app textarea { font-size:16px !important; padding:12px 13px !important; }
#app button { font-size:14px !important; padding:12px 16px !important; min-height:42px; }
#app .status { font-size:15px !important; line-height:1.6 !important; padding:13px 15px !important; }
#app .pill { font-size:13px !important; padding:6px 10px !important; }
#app th, #app td { font-size:14px !important; padding:13px 12px !important; }
#app .muted { font-size:14px; }
#app .logtime { font-size:12px !important; }
#app .logmsg { font-size:14px !important; }
#app .reg-head { padding:22px !important; }
#app .reg-head h2 { font-size:28px !important; }
#app .reg-head p { font-size:15px !important; line-height:1.55 !important; }
#app .reg-step { padding:18px 18px 18px 62px !important; }
#app .reg-step strong { font-size:18px !important; }
#app .reg-step p { font-size:15px !important; line-height:1.5 !important; }
#app .reg-card-title { font-size:23px !important; }
#app .reg-card-sub { font-size:15px !important; }
#app .reg-status { font-size:15px !important; min-height:52px; }
#app .reg-search { font-size:16px !important; min-height:46px; }
#app .reg-delete-btn { font-size:13px !important; }
.fresh-reset-card { border:2px solid #e26a84 !important; background:linear-gradient(120deg,#482848,#25285e) !important; }
.fresh-reset-card h2 { color:#ffe4ea !important; }
.fresh-reset-card p { font-size:15px !important; line-height:1.55 !important; }
.fresh-reset-card .danger { background:#ad2949 !important; border:1px solid #ff9db0 !important; }
@media(max-width:760px) {
  #app .top { align-items:flex-start !important; flex-direction:column !important; }
  #app .top h1 { font-size:25px !important; }
  #app .card { padding:16px !important; }
  #app .metric { font-size:33px !important; }
  #app .reg-head h2 { font-size:24px !important; }
  #app .nav button { font-size:13px !important; padding:10px 11px !important; }
}
"""

if "Larger, clearer typography across every dashboard page" not in HTML:
    HTML = HTML.replace("</style>", READABLE_CSS + "\n</style>", 1)


# -------------------- B. MAINTENANCE LOCK --------------------

if "EVM_MAINTENANCE_LOCK" not in globals():
    EVM_MAINTENANCE_LOCK = threading.Lock()

# Separate admission lock for demo reset HTTP requests.
if "DEMO_RESET_REQUEST_LOCK" not in globals():
    DEMO_RESET_REQUEST_LOCK = threading.Lock()


def _evm_check_no_active_vote_and_jobs(current_job_name):
    with VOTE_LOCK:
        with UI_LOCK:
            session = copy.deepcopy(UI.get("vote_session"))
            pending = copy.deepcopy(UI.get("pending_manual"))

    if session:
        raise RuntimeError(
            "A voting session is genuinely active for "
            + str(session.get("voter_id", "an authenticated voter"))
            + ". Finish or cancel it before maintenance."
        )

    if pending:
        raise RuntimeError(
            "An RFID-authenticated voter is awaiting manual verification. "
            "Clear or finish that workflow before maintenance."
        )

    with JOB_LOCK:
        busy = [
            str(j.get("name", "operation"))
            for j in JOBS.values()
            if j.get("status") == "RUNNING"
            and j.get("name") != current_job_name
        ]

    if busy:
        raise RuntimeError(
            "Another hardware or voting operation is still running: "
            + ", ".join(busy)
            + ". Wait for it to finish and retry."
        )


# -------------------- C. REPAIR SINGLE-VOTER DELETION --------------------

def delete_voter_record(voter_id, password, reason):
    """Delete one unvoted voter after successful R307S template deletion."""

    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Voter deletion is locked because cryptographic integrity verification is not ready.")
    if password != ADMIN_PASSWORD:
        raise PermissionError("Administrator password is incorrect")

    vid = str(voter_id or "").strip()
    reason = str(reason or "").strip()

    if not vid:
        raise ValueError("Voter ID is required")

    if len(reason) < 8:
        raise ValueError("Enter a deletion reason of at least 8 characters")

    with EVM_MAINTENANCE_LOCK:
        _evm_check_no_active_vote_and_jobs("REGISTRATION_DELETE")

        with DB_LOCK:
            row = next(
                (copy.deepcopy(r) for r in STATE.get("voter_records", [])
                 if str(r.get("voter_id", "")).upper() == vid.upper()),
                None
            )

        if row is None:
            raise ValueError(f"Voter {vid} was not found. Refresh the voter table.")

        if row.get("has_voted"):
            raise PermissionError(
                f"{vid} is protected because a vote has already been recorded."
            )

        template_id = row.get("fingerprint_id")
        uid = row.get("rfid_uid", "")

        set_status(
            "registration_status",
            f"Removal 1/3: {vid} validated. Checking voting state and record protection.",
            "info"
        )

        if template_id is not None:
            tid = int(template_id)

            set_status(
                "registration_status",
                f"Removal 2/3: requesting R307S deletion of template {tid}. "
                "The voter record remains stored until the sensor acknowledges deletion.",
                "warning"
            )

            if not str(HARDWARE.get("fingerprint", "")).startswith("READY"):
                raise RuntimeError("R307S is not READY. Voter record was retained.")

            with FINGER_LOCK:
                code, _, _ = finger_delete_model(tid)

            if code != 0x00:
                raise RuntimeError(
                    f"R307S refused deletion of template {tid} (0x{code:02X}). "
                    "Voter record was retained."
                )
        else:
            tid = None
            set_status(
                "registration_status",
                f"Removal 2/3: {vid} has no assigned fingerprint template.",
                "info"
            )

        set_status(
            "registration_status",
            f"Removal 3/3: removing {vid} from the voter database.",
            "info"
        )

        with VOTE_LOCK, DB_LOCK:
            with UI_LOCK:
                if UI.get("vote_session"):
                    raise RuntimeError(
                        "A voting session started. Voter record was retained."
                    )

            current = next(
                (r for r in STATE.get("voter_records", [])
                 if str(r.get("voter_id", "")).upper() == vid.upper()),
                None
            )

            if current is None:
                raise RuntimeError("Voter record has already been removed.")

            if current.get("has_voted"):
                raise PermissionError("A vote was recorded. Voter record was retained.")

            if tid is not None and current.get("fingerprint_id") is not None:
                if int(current.get("fingerprint_id")) != tid:
                    raise RuntimeError(
                        "Fingerprint assignment changed. Voter record was retained."
                    )

            STATE["voter_records"].remove(current)
            _save_state_locked()

        event(
            f"Administrator removed unvoted voter {vid}; RFID {uid}; "
            f"fingerprint template {tid}; reason: {reason}",
            "VOTER_REMOVAL", "warning"
        )

        message = (
            f"SUCCESS: {vid} removed; R307S template {tid} acknowledged and deleted."
            if tid is not None else
            f"SUCCESS: {vid} removed; no fingerprint template was assigned."
        )

        set_status("registration_status", message, "success")
        return {"voter_id": vid, "fingerprint_id": tid, "message": message}


# -------------------- D. SAFE FRESH-ELECTION RESET --------------------

def perform_fresh_election_reset():
    """Archive current state, empty R307S library, then clear local test data."""

    global FINGER_SENSOR_INVENTORY
    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Demo reset is blocked because cryptographic integrity verification is not ready.")

    with EVM_MAINTENANCE_LOCK:
        _evm_check_no_active_vote_and_jobs("FRESH_ELECTION_RESET")

        if not str(HARDWARE.get("fingerprint", "")).startswith("READY"):
            raise RuntimeError(
                "R307S is not READY. Nothing was erased and the database is unchanged."
            )

        # Save an exact timestamped archive first.
        with DB_LOCK:
            old_state = copy.deepcopy(STATE)

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        archive_path = os.path.join(
            os.path.dirname(STATE_FILE) or "/root",
            f"evm_state_pre_reset_{stamp}.json"
        )

        pending_path = STATE_FILE + ".fresh_reset_pending"
        backup_tmp = BACKUP_FILE + ".fresh_reset_tmp"

        os.makedirs(os.path.dirname(STATE_FILE) or "/root", exist_ok=True)

        with open(archive_path, "w", encoding="utf-8") as f:
            json.dump(old_state, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())

        with open(backup_tmp, "w", encoding="utf-8") as f:
            json.dump(old_state, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())

        os.replace(backup_tmp, BACKUP_FILE)

        # Prepare clean database before issuing the sensor erase command.
        new_state = copy.deepcopy(old_state)
        new_state["voter_records"] = []
        new_state.pop("voters", None)

        candidate_ids = (
            list((new_state.get("candidates") or {}).keys())
            or ["1", "2", "3", "4"]
        )

        new_state["vote_counts"] = {
            str(cid): 0 for cid in candidate_ids
        }

        new_state["phase"] = "REGISTRATION_OPEN"
        new_state["last_reset_at"] = now_text()

        new_state.setdefault("audit_log", [])
        new_state["audit_log"].append({
            "time": now_text(),
            "category": "ADMIN_FRESH_RESET",
            "level": "warning",
            "message": (
                "Administrator started a fresh test election. All voter records and "
                "R307S fingerprint templates were cleared; vote counts reset to zero. "
                f"Archived prior state: {archive_path}"
            )
        })

        new_state["audit_log"] = new_state["audit_log"][-500:]

        with open(pending_path, "w", encoding="utf-8") as f:
            json.dump(new_state, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())

        set_status(
            "registration_status",
            "Fresh reset 1/2: archive saved. Asking R307S to empty its fingerprint library.",
            "warning"
        )

        try:
            # R307/R307S command 0x0D = Empty fingerprint library.
            with FINGER_LOCK:
                finger_verify_password()
                code, _, _ = finger_command(0x0D)

            if code != 0x00:
                raise RuntimeError(
                    f"R307S rejected EmptyDatabase (sensor code 0x{code:02X}). "
                    "Local voter records and votes were NOT cleared."
                )

        except Exception as exc:
            try:
                if os.path.exists(pending_path):
                    os.remove(pending_path)
            except Exception:
                pass

            raise RuntimeError(
                "Fingerprint library was not confirmed empty, so local voter data "
                "was NOT cleared. Sensor response: "
                + str(exc)
                + f". Archive: {archive_path}"
            )

        # Commit the new local database only after valid sensor ACK.
        try:
            with DB_LOCK:
                os.replace(pending_path, STATE_FILE)
                STATE.clear()
                STATE.update(new_state)

            sign_current_election_config()
            sign_current_tally()
            sign_current_registry()

        except Exception as exc:
            raise RuntimeError(
                "R307S acknowledged library erase, but the local state-file commit failed. "
                f"Previous state is archived at {archive_path}. Error: {exc}"
            )

        with UI_LOCK:
            UI["vote_session"] = None
            UI["pending_manual"] = None
            UI["current_uid"] = None
            UI["current_voter_id"] = None
            UI["last_rfid_uid"] = None

            UI["registration_status"] = {
                "level": "success",
                "message": "Fresh election ready. All voter records and fingerprint templates were cleared.",
                "time": now_text()
            }

            UI["voting_status"] = {
                "level": "info",
                "message": "No voter authenticated. Registration is open.",
                "time": now_text()
            }

            UI["fingerprint_status"] = {
                "level": "success",
                "operation": "EMPTY_DATABASE",
                "message": "R307S acknowledged EmptyDatabase. Template library cleared.",
                "time": now_text()
            }

            UI["rfid_status"] = {
                "level": "info",
                "message": "Waiting for a new voter RFID card.",
                "time": now_text()
            }

        FINGER_SENSOR_INVENTORY = {
            "status": "RESET_ACKNOWLEDGED",
            "message": "R307S acknowledged EmptyDatabase. Inventory readback has not been run.",
            "templates": [],
            "checked_at": now_text()
        }

        with JOB_LOCK:
            for old_job in JOBS.values():
                if (
                    old_job.get("name") == "REGISTRATION_DELETE"
                    and old_job.get("status") == "ERROR"
                ):
                    old_job["status"] = "SUPERSEDED"
                    old_job["message"] = (
                        "Previous deletion attempt superseded by successful fresh-election reset."
                    )
                    old_job["finished_at"] = now_text()

        reset_event = {
            "time": now_text(),
            "category": "ADMIN_FRESH_RESET",
            "level": "warning",
            "message": f"Fresh test election reset completed. Archive: {archive_path}"
        }

        with UI_LOCK:
            EVENTS.append(reset_event)
            del EVENTS[:-250]

        event("Fresh demo election reset completed after R307S acknowledgement.", "ADMIN_FRESH_RESET", "warning")
        return {
            "message": "Fresh test election reset completed. R307S acknowledged EmptyDatabase.",
            "archive": archive_path,
            "registered_voters": 0,
            "total_votes": 0,
            "phase": "REGISTRATION_OPEN"
        }


# -------------------- E. ADD RESET CONTROL TO REGISTRATION PAGE --------------------

RESET_CARD = r"""
<div class="card span12 fresh-reset-card" id="freshResetCard" style="margin-top:14px">
 <div class="row" style="justify-content:space-between;align-items:center;gap:14px">
  <div style="min-width:240px;flex:1">
   <h2>Start a fresh test election</h2>
   <p>This removes every registered voter, empties the R307S fingerprint library, resets all candidate vote counts to zero, and reopens registration. Candidate names/settings and audit history are retained. A timestamped backup is created first.</p>
   <div id="freshResetStatus" class="status warning">No reset requested. Existing data is unchanged.</div>
  </div>
  <button class="danger" onclick="openFreshResetModal()">Erase all voters & fingerprint templates</button>
 </div>
</div>
"""

if 'id="freshResetCard"' not in HTML:
    reg_marker = '<section id="page-registration" class="page">'
    reg_start = HTML.find(reg_marker)
    vote_start = HTML.find('<section id="page-voting"', reg_start)
    reg_end = HTML.rfind('</section>', reg_start, vote_start)

    if reg_start < 0 or vote_start < 0 or reg_end < 0:
        raise RuntimeError(
            "Could not find Registration and Voting page boundaries in HTML."
        )

    HTML = HTML[:reg_end] + RESET_CARD + "\n" + HTML[reg_end:]


RESET_MODAL = r"""
<div id="freshResetModal" class="modal-overlay hide" role="dialog" aria-modal="true" aria-labelledby="freshResetTitle">
 <div class="modal-card">
  <div class="reg-kicker">Irreversible test-data reset</div>
  <h2 id="freshResetTitle">Erase all voter and fingerprint data?</h2>
  <p>This removes all registered voters, clears all R307S fingerprint templates, and resets candidate vote counts to zero. Candidate names and audit history remain. A timestamped state backup is created first.</p>

  <div class="field">
   <label for="freshResetPassword">Administrator password</label>
   <input id="freshResetPassword" type="password" autocomplete="off" placeholder="Enter administrator password">
  </div>

  <div class="field">
   <label for="freshResetPhrase">Type exactly: RESET TEST ELECTION</label>
   <input id="freshResetPhrase" autocomplete="off" placeholder="RESET TEST ELECTION">
  </div>

  <div id="freshResetModalStatus" class="status warning">
   The reset will not run unless the R307S returns a valid success acknowledgement. If the sensor refuses, voter data remains unchanged.
  </div>

  <div class="row" style="justify-content:flex-end;margin-top:14px">
   <button class="secondary" onclick="closeFreshResetModal()">Cancel</button>
   <button id="freshResetConfirm" class="danger" onclick="submitFreshReset()">Confirm full reset</button>
  </div>
 </div>
</div>
"""

if 'id="freshResetModal"' not in HTML:
    HTML = HTML.replace('<script>', RESET_MODAL + '\n<script>', 1)


# -------------------- F. ADD RESET API ROUTE --------------------

if not globals().get("_EVM_FRESH_RESET_ROUTE_PATCHED", False):

    _EVM_POST_BEFORE_FRESH_RESET = EVMHandler.do_POST

    def _evm_do_post_fresh_reset(self):
        path = urlparse(self.path).path

        if path == "/api/admin/fresh-reset":
            try:
                body = self._body()
            except Exception as exc:
                self._json(400, {"error": f"Invalid JSON: {exc}"})
                return

            if not self._require():
                return

            try:
                if body.get("password") != ADMIN_PASSWORD:
                    raise PermissionError("Administrator password is incorrect")

                if str(body.get("confirm_phrase", "")).strip() != "RESET TEST ELECTION":
                    raise ValueError("Type RESET TEST ELECTION exactly to confirm.")

                if EVM_MAINTENANCE_LOCK.locked():
                    raise RuntimeError("Another maintenance operation is already running.")

                jid = start_job(
                    "FRESH_ELECTION_RESET",
                    perform_fresh_election_reset
                )

                self._json(202, {
                    "job_id": jid,
                    "message": "Fresh reset job started."
                })

            except PermissionError as exc:
                self._json(403, {"error": str(exc)})

            except Exception as exc:
                self._json(409, {"error": str(exc)})

            return

        guarded = {
            "/api/vote/start",
            "/api/vote/manual",
            "/api/register/fingerprint",
            "/api/register/manual",
            "/api/register/link-template",
            "/api/fingerprint/test",
            "/api/fingerprint/delete",
            "/api/fingerprint/inventory",
            "/api/register/delete"
        }

        if path in guarded and EVM_MAINTENANCE_LOCK.locked():
            if not self._require():
                return

            self._json(409, {
                "error": "A voter/fingerprint maintenance operation is running. Retry when it finishes."
            })
            return

        return _EVM_POST_BEFORE_FRESH_RESET(self)

    EVMHandler.do_POST = _evm_do_post_fresh_reset
    _EVM_FRESH_RESET_ROUTE_PATCHED = True


# -------------------- G. RESET FRONTEND BEHAVIOUR --------------------

RESET_JS = r"""
function openFreshResetModal() {
  const count = state?.stats?.registered ?? state?.election?.voter_records?.length ?? 0;
  const votes = state?.stats?.total_votes ?? 0;

  $('freshResetModalStatus').textContent =
    'Current data: ' + count + ' voter record(s), ' + votes +
    ' vote(s). A backup will be created before the sensor is cleared.';

  $('freshResetPassword').value = '';
  $('freshResetPhrase').value = '';
  $('freshResetConfirm').disabled = false;
  $('freshResetModal').classList.remove('hide');
  $('freshResetPassword').focus();
}

function closeFreshResetModal() {
  $('freshResetModal').classList.add('hide');
}

async function submitFreshReset() {
  const password = $('freshResetPassword').value;
  const phrase = $('freshResetPhrase').value.trim();

  if (!password) {
    $('freshResetModalStatus').textContent =
      'Administrator password is required.';
    return;
  }

  if (phrase !== 'RESET TEST ELECTION') {
    $('freshResetModalStatus').textContent =
      'Confirmation phrase does not match.';
    return;
  }

  const btn = $('freshResetConfirm');
  btn.disabled = true;

  $('freshResetModalStatus').textContent =
    'Submitting reset. Do not power off the PYNQ-Z2 or disconnect the R307S.';

  try {
    const d = await api('/api/admin/fresh-reset', {
      password: password,
      confirm_phrase: phrase
    });

    $('freshResetStatus').className = 'status info';
    $('freshResetStatus').textContent =
      'Reset job ' + d.job_id +
      ' started. Waiting for R307S acknowledgement and database commit.';

    closeFreshResetModal();
    await refreshState();

  } catch (e) {
    $('freshResetModalStatus').textContent = e.message;
    btn.disabled = false;
  }
}

function renderFreshResetJob(jobs) {
  const job = (jobs || []).find(j => j.name === 'FRESH_ELECTION_RESET');
  const el = $('freshResetStatus');

  if (!el || !job) return;

  const level =
    job.status === 'SUCCESS' ? 'success' :
    job.status === 'ERROR' ? 'error' : 'info';

  el.className = 'status ' + level;

  let msg =
    job.status === 'RUNNING' ? 'Reset in progress: ' :
    job.status === 'SUCCESS' ? 'Reset completed: ' : 'Reset failed: ';

  msg += job.message || '';

  if (job.result?.archive) {
    msg += ' · Backup: ' + job.result.archive;
  }

  if (job.finished_at) {
    msg += ' · ' + job.finished_at;
  }

  el.textContent = msg;
}


// Show the newest individual-deletion job, not an old status message.
const _evmRenderDeleteStatusV3 = renderRegistrationDeleteJob;

renderRegistrationDeleteJob = function(jobs) {
  const list = (jobs || []).filter(j => j.name === 'REGISTRATION_DELETE');

  if (!list.length) return _evmRenderDeleteStatusV3(jobs);

  const job = list[0];
  const el = $('regDeleteStatus');

  if (!el) return;

  const level =
    job.status === 'SUCCESS' ? 'success' :
    job.status === 'ERROR' ? 'error' :
    job.status === 'SUPERSEDED' ? 'info' : 'info';

  el.className = 'status ' + level + ' reg-status';

  const label =
    job.status === 'RUNNING' ? 'Removal in progress' :
    job.status === 'SUCCESS' ? 'Removal successful' :
    job.status === 'SUPERSEDED' ? 'Previous attempt superseded by fresh reset' :
    'Latest removal attempt failed';

  el.textContent =
    label + ' · Job ' + (job.id || '—') + ' · ' +
    (job.message || '') +
    (job.finished_at ? ' · ' + job.finished_at : '');
};


// Include fresh-reset progress in the existing live refresh cycle.
const _evmRefreshStateBeforeResetV3 = refreshState;

refreshState = async function() {
  await _evmRefreshStateBeforeResetV3();
  if (state) renderFreshResetJob(state.jobs || []);
};

document.addEventListener('keydown', e => {
  if (
    e.key === 'Escape' &&
    $('freshResetModal') &&
    !$('freshResetModal').classList.contains('hide')
  ) {
    closeFreshResetModal();
  }
});
"""

if "function openFreshResetModal()" not in HTML:
    HTML = HTML.replace("</script>", RESET_JS + "\n</script>", 1)


print("EVM readability + deletion + fresh-reset controls installed.")
print("Typography enlarged across all dashboard pages.")
print("Single-voter deletion now checks live voting state and reports the newest job.")
print("Fresh-reset button added. NO DATA HAS BEEN ERASED by running this cell.")
print("Refresh the dashboard using Ctrl + F5.")

# ============================================================================
# ## Cell 11 | Final responsive page-width alignment
# 
# Applies one centered 1380px maximum content width to the navigation and dashboard pages.

# --- Notebook code cell 23 ---
# ============================================================
# EVM PATCH 4: FINAL CENTERED WIDTH + PAGE ALIGNMENT
# CSS ONLY. No database or hardware changes.
# ============================================================

PAGE_WIDTH_FIX = r"""
:root { --evm-content-width: 1380px; }

#app {
    width:100% !important;
    max-width:100% !important;
    margin:0 auto !important;
    overflow-x:hidden !important;
}

#app .side, #app .main {
    width:calc(100% - 48px) !important;
    max-width:var(--evm-content-width) !important;
    margin-left:auto !important;
    margin-right:auto !important;
    box-sizing:border-box !important;
}

#app .side { padding:17px 0 10px !important; }
#app .main { padding:0 0 28px !important; }

#app .top {
    width:100% !important;
    max-width:100% !important;
    margin:0 0 16px !important;
    padding:17px 22px !important;
    box-sizing:border-box !important;
    border-radius:14px;
}

#app .page, #app .page.active, #app .page > .grid,
#app .grid, #app .card {
    width:100%;
    max-width:100% !important;
    min-width:0 !important;
    box-sizing:border-box !important;
}

#app .tablewrap {
    max-width:100% !important;
    overflow-x:auto !important;
}

@media(max-width:760px) {
    #app .side, #app .main { width:calc(100% - 24px) !important; }
    #app .side { padding-top:12px !important; }
    #app .main { padding-bottom:20px !important; }
    #app .top { padding:14px 15px !important; }
    #app .top h1 { font-size:23px !important; }
}
"""

if "EVM PATCH 4: FINAL CENTERED WIDTH" not in HTML:
    HTML = HTML.replace("</style>", PAGE_WIDTH_FIX + "\n</style>", 1)

print("Final dashboard width corrected.")
print("Header, navigation and page content share one centered responsive width.")
print("Database and hardware are unchanged.")

# --- Notebook code cell 24 ---
# ================================================================
# EVM FINAL REPAIR PATCH
# Fixes: voter deletion actions, bulk eligible deletion, demo reset lock,
# and defensive RFID mapping rendering.
# Run after all earlier notebook cells. Existing records are preserved.
# ================================================================

# A distinct request lock prevents two demo-reset requests from being queued
# together. EVM_MAINTENANCE_LOCK still protects the actual hardware/database work.
if "DEMO_RESET_REQUEST_LOCK" not in globals() or not hasattr(DEMO_RESET_REQUEST_LOCK, "acquire"):
    DEMO_RESET_REQUEST_LOCK = threading.Lock()


# -------------------- 1. Bulk deletion of unvoted registrations --------------------
def delete_all_eligible_voters(password, reason):
    """Delete every unvoted voter, deleting linked R307S templates first.

    Voted records are never removed by this operation. If a sensor operation
    fails part-way through, already-acknowledged removals remain committed and
    all not-yet-processed records remain in the database.
    """
    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError("Bulk voter deletion is locked because cryptographic integrity verification is not ready.")
    if password != ADMIN_PASSWORD:
        raise PermissionError("Administrator password is incorrect")

    clean_reason = str(reason or "").strip()
    if len(clean_reason) < 8:
        raise ValueError("Enter a reason of at least 8 characters")

    removed = []
    with EVM_MAINTENANCE_LOCK:
        _evm_check_no_active_vote_and_jobs("REGISTRATION_BULK_DELETE")

        with DB_LOCK:
            eligible = [
                copy.deepcopy(row)
                for row in STATE.get("voter_records", [])
                if not row.get("has_voted")
            ]

        if not eligible:
            raise ValueError("There are no eligible unvoted voter records to delete.")

        needs_sensor = any(row.get("fingerprint_id") is not None for row in eligible)
        if needs_sensor and not str(HARDWARE.get("fingerprint", "")).startswith("READY"):
            raise RuntimeError(
                "R307S is not READY. No voter records were deleted."
            )

        for row in eligible:
            voter_id = str(row.get("voter_id", "")).strip()
            template_id = row.get("fingerprint_id")
            uid = str(row.get("rfid_uid", ""))

            if template_id is not None:
                template_id = int(template_id)
                with FINGER_LOCK:
                    code, _, _ = finger_delete_model(template_id)
                if code != 0x00:
                    remaining = [
                        str(x.get("voter_id", "")) for x in eligible
                        if str(x.get("voter_id", "")) not in removed
                    ]
                    raise RuntimeError(
                        f"Bulk deletion stopped after {len(removed)} record(s). "
                        f"R307S refused template {template_id} for {voter_id} "
                        f"(0x{code:02X}). Remaining records were retained: "
                        + ", ".join(remaining)
                    )

            # Recheck voting state at commit time. Maintenance lock also blocks
            # new vote/register hardware requests through the final API wrapper.
            with VOTE_LOCK, DB_LOCK:
                with UI_LOCK:
                    if UI.get("vote_session") or UI.get("pending_manual"):
                        raise RuntimeError(
                            "A voting or pending manual-verification session appeared. "
                            "Unprocessed voter records were retained."
                        )

                current = next(
                    (
                        item for item in STATE.get("voter_records", [])
                        if str(item.get("voter_id", "")).upper() == voter_id.upper()
                    ),
                    None,
                )
                if current is None:
                    continue
                if current.get("has_voted"):
                    raise RuntimeError(
                        f"{voter_id} became a voted record and was protected."
                    )
                if template_id is not None:
                    current_tid = current.get("fingerprint_id")
                    if current_tid is not None and int(current_tid) != template_id:
                        raise RuntimeError(
                            f"Fingerprint assignment changed for {voter_id}; record retained."
                        )

                STATE["voter_records"].remove(current)
                _save_state_locked()

            removed.append(voter_id)
            event(
                f"Administrator bulk-removed unvoted voter {voter_id}; RFID {uid}; "
                f"fingerprint template {template_id}; reason: {clean_reason}",
                "VOTER_BULK_REMOVAL",
                "warning",
            )

        message = f"Bulk deletion complete: {len(removed)} unvoted voter record(s) removed."
        set_status("registration_status", message, "success")
        return {"removed": removed, "removed_count": len(removed), "message": message}


# -------------------- 2. Final API wrapper: bulk delete + demo reset --------------------
_EVM_POST_BEFORE_FINAL_REPAIR = EVMHandler.do_POST


def _evm_final_repair_do_post(self):
    path = urlparse(self.path).path

    if path == "/api/register/delete-bulk":
        try:
            body = self._body()
        except Exception as exc:
            self._json(400, {"error": f"Invalid JSON: {exc}"})
            return
        if not self._require():
            return
        try:
            if body.get("password") != ADMIN_PASSWORD:
                raise PermissionError("Administrator password is incorrect")
            if EVM_MAINTENANCE_LOCK.locked():
                raise RuntimeError("Another voter/fingerprint maintenance operation is already running.")
            reason = str(body.get("reason") or "").strip()
            if len(reason) < 8:
                raise ValueError("Enter a reason of at least 8 characters")
            jid = start_job(
                "REGISTRATION_BULK_DELETE",
                lambda: delete_all_eligible_voters(body.get("password"), reason),
            )
            self._json(202, {"job_id": jid, "message": "Bulk deletion job started."})
        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
        except Exception as exc:
            self._json(409, {"error": str(exc)})
        return

    # Accept both the current route and the route name used by the earlier demo UI.
    if path in ("/api/admin/demo-reset", "/api/admin/fresh-reset"):
        try:
            body = self._body()
        except Exception as exc:
            self._json(400, {"error": f"Invalid JSON: {exc}"})
            return
        if not self._require():
            return
        try:
            if body.get("password") != ADMIN_PASSWORD:
                raise PermissionError("Administrator password is incorrect")
            if EVM_MAINTENANCE_LOCK.locked():
                raise RuntimeError("Another voter/fingerprint maintenance operation is already running.")
            phrase = str(body.get("confirm_phrase", "")).strip()
            if phrase not in ("RESET DEMO ELECTION", "RESET TEST ELECTION"):
                raise ValueError("Type RESET DEMO ELECTION exactly to confirm.")

            if not DEMO_RESET_REQUEST_LOCK.acquire(blocking=False):
                raise RuntimeError("A demo-election reset is already being submitted.")

            def _run_demo_reset_job():
                try:
                    return perform_fresh_election_reset()
                finally:
                    DEMO_RESET_REQUEST_LOCK.release()

            try:
                jid = start_job("FRESH_ELECTION_RESET", _run_demo_reset_job)
            except Exception:
                DEMO_RESET_REQUEST_LOCK.release()
                raise

            self._json(
                202,
                {
                    "job_id": jid,
                    "message": "Demo-election reset job started. Waiting for R307S acknowledgement.",
                },
            )
        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
        except Exception as exc:
            self._json(409, {"error": str(exc)})
        return

    # Reject new voting/hardware work while maintenance is active.
    guarded_paths = {
        "/api/vote/start",
        "/api/vote/manual",
        "/api/register/fingerprint",
        "/api/register/manual",
        "/api/register/link-template",
        "/api/register/delete",
        "/api/register/delete-bulk",
        "/api/fingerprint/test",
        "/api/fingerprint/delete",
        "/api/fingerprint/inventory",
    }
    if path in guarded_paths and EVM_MAINTENANCE_LOCK.locked():
        if not self._require():
            return
        self._json(
            409,
            {"error": "A voter/fingerprint maintenance operation is running. Retry when it finishes."},
        )
        return

    return _EVM_POST_BEFORE_FINAL_REPAIR(self)


EVMHandler.do_POST = _evm_final_repair_do_post


# -------------------- 3. Make mapping rendering defensive --------------------
# Function declaration is deliberately included in the same dashboard script
# so refreshState can always resolve it in browsers serving the regenerated HTML.
MAPPING_FALLBACK_JS = r"""
function renderMappings(rows) {
    const body = $('rfidMappingRows');
    if (!body) return;
    const groups = {};
    (Array.isArray(rows) ? rows : []).forEach(function (row) {
        const uid = String(row && row.rfid_uid || 'UNKNOWN');
        if (!groups[uid]) groups[uid] = [];
        groups[uid].push(row);
    });
    body.innerHTML = Object.entries(groups).map(function (entry) {
        const uid = entry[0];
        const records = entry[1];
        return '<tr><td>' + esc(uid) + '</td><td>' +
            records.map(function (row) { return esc(row.voter_id || ''); }).join(', ') +
            '</td><td>' + records.filter(function (row) { return !row.has_voted; }).length +
            '</td></tr>';
    }).join('') || '<tr><td colspan="3">No RFID mappings.</td></tr>';
}
window.renderMappings = renderMappings;
"""

if "function renderMappings(rows)" not in HTML:
    HTML = HTML.replace("</script>", MAPPING_FALLBACK_JS + "\n</script>", 1)
else:
    # Replace the existing implementation even if it exists but is not defensive.
    import re as _evm_re
    HTML = _evm_re.sub(
        r"function renderMappings\(rows\)\s*\{.*?\}\s*(?=function renderInventory)",
        MAPPING_FALLBACK_JS + "\n",
        HTML,
        count=1,
        flags=_evm_re.S,
    )

HTML = HTML.replace(
    "renderMappings(voters);",
    "if (typeof renderMappings === 'function') renderMappings(voters);",
)


# -------------------- 4. Voter actions: visible protected state + bulk control --------------------
HTML = HTML.replace(
    '<span class="reg-delete-btn">VOTED · PROTECTED</span>',
    '<button type="button" class="reg-delete-btn protected" disabled '
    'title="Voted voter records are protected. Use Demo Election Reset for a test reset.">'
    'VOTED · PROTECTED</button>',
)

# Add the unvoted bulk-delete action alongside the search input once.
if 'id="bulkDeleteEligibleButton"' not in HTML:
    HTML = HTML.replace(
        'oninput="filterRegistrationVoters()">\n   <span class="muted"',
        'oninput="filterRegistrationVoters()">\n'
        '   <button id="bulkDeleteEligibleButton" class="danger reg-action" '
        'type="button" onclick="openBulkDeleteModal()">Delete all eligible</button>\n'
        '   <span class="muted"',
        1,
    )

BULK_DELETE_MODAL = r"""
<div id="bulkDeleteModal" class="modal-overlay hide" role="dialog" aria-modal="true" aria-labelledby="bulkDeleteTitle">
 <div class="modal-card">
  <div class="reg-kicker">Administrator action · Unvoted records only</div>
  <h2 id="bulkDeleteTitle">Delete all eligible voter records?</h2>
  <p>This removes only voters who have not voted. Voted records are protected. Each linked R307S template must acknowledge deletion before its voter record is removed. If a sensor operation fails, remaining records are retained.</p>
  <div class="field"><label for="bulkDeletePassword">Administrator password</label><input id="bulkDeletePassword" type="password" autocomplete="off" placeholder="Enter administrator password"></div>
  <div class="field"><label for="bulkDeleteReason">Reason for bulk deletion</label><textarea id="bulkDeleteReason" placeholder="Enter reason (minimum 8 characters)"></textarea></div>
  <div id="bulkDeleteModalStatus" class="status warning">This operation does not delete any voter who has already voted.</div>
  <div class="row" style="justify-content:flex-end;margin-top:14px">
   <button class="secondary" type="button" onclick="closeBulkDeleteModal()">Cancel</button>
   <button id="bulkDeleteConfirm" class="danger reg-action" type="button" onclick="submitBulkDelete()">Delete eligible records</button>
  </div>
 </div>
</div>
"""

if 'id="bulkDeleteModal"' not in HTML:
    HTML = HTML.replace("<script>", BULK_DELETE_MODAL + "\n<script>", 1)

# Standardize the visible demo-reset wording and the phrase sent by the browser.
HTML = HTML.replace("RESET TEST ELECTION", "RESET DEMO ELECTION")
HTML = HTML.replace("api('/api/admin/fresh-reset'", "api('/api/admin/demo-reset'")
HTML = HTML.replace("Start a fresh test election", "Demo Election Reset")
HTML = HTML.replace("Erase all voters & fingerprint templates", "Reset demo election")
HTML = HTML.replace("Fresh reset job started.", "Demo-election reset job started.")

FINAL_REPAIR_JS = r"""
function openBulkDeleteModal() {
    const rows = state?.election?.voter_records || [];
    const eligible = rows.filter(row => !row.has_voted).length;
    const voted = rows.length - eligible;
    $('bulkDeleteModalStatus').textContent =
        'Current dataset: ' + eligible + ' eligible/unvoted record(s), ' +
        voted + ' voted/protected record(s). Only eligible records will be removed.';
    $('bulkDeletePassword').value = '';
    $('bulkDeleteReason').value = '';
    $('bulkDeleteConfirm').disabled = eligible === 0;
    $('bulkDeleteModal').classList.remove('hide');
    $('bulkDeletePassword').focus();
}

function closeBulkDeleteModal() {
    $('bulkDeleteModal')?.classList.add('hide');
}

async function submitBulkDelete() {
    const password = $('bulkDeletePassword').value;
    const reason = $('bulkDeleteReason').value.trim();
    const rows = state?.election?.voter_records || [];
    const eligible = rows.filter(row => !row.has_voted).length;
    if (!password) {
        $('bulkDeleteModalStatus').textContent = 'Administrator password is required.';
        return;
    }
    if (reason.length < 8) {
        $('bulkDeleteModalStatus').textContent = 'Enter a reason of at least 8 characters.';
        return;
    }
    if (!eligible) {
        $('bulkDeleteModalStatus').textContent = 'No eligible unvoted records are available.';
        return;
    }
    const button = $('bulkDeleteConfirm');
    button.disabled = true;
    $('bulkDeleteModalStatus').textContent =
        'Submitting bulk deletion. Keep the PYNQ-Z2 powered and the R307S connected.';
    try {
        const result = await api('/api/register/delete-bulk', {password, reason});
        $('regDeleteStatus').className = 'status info reg-status';
        $('regDeleteStatus').textContent =
            'Bulk deletion job ' + result.job_id + ' started for ' + eligible + ' eligible record(s).';
        closeBulkDeleteModal();
        await refreshState();
    } catch (error) {
        $('bulkDeleteModalStatus').textContent = error.message;
        button.disabled = false;
    }
}

// Report the newest individual or bulk deletion job in the same status panel.
const _evmRenderDeleteStatusBeforeFinalRepair = renderRegistrationDeleteJob;
renderRegistrationDeleteJob = function (jobs) {
    const list = (jobs || []).filter(job =>
        job.name === 'REGISTRATION_DELETE' || job.name === 'REGISTRATION_BULK_DELETE'
    );
    if (!list.length) return _evmRenderDeleteStatusBeforeFinalRepair(jobs);
    const job = list[0];
    const el = $('regDeleteStatus');
    if (!el) return;
    const level = job.status === 'SUCCESS' ? 'success' : job.status === 'ERROR' ? 'error' : 'info';
    const label = job.name === 'REGISTRATION_BULK_DELETE' ? 'Bulk deletion' : 'Voter removal';
    el.className = 'status ' + level + ' reg-status';
    el.textContent = label + ' · ' + job.status + ' · Job ' + (job.id || '—') +
        ' · ' + (job.message || '') + (job.finished_at ? ' · ' + job.finished_at : '');
};

document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && $('bulkDeleteModal') &&
        !$('bulkDeleteModal').classList.contains('hide')) closeBulkDeleteModal();
});
"""

if "function openBulkDeleteModal()" not in HTML:
    HTML = HTML.replace("</script>", FINAL_REPAIR_JS + "\n</script>", 1)

# Final visual treatment for active and protected delete controls.
FINAL_ACTION_CSS = r"""
.reg-delete-btn { min-height:34px; border-radius:8px; padding:7px 10px; }
.reg-delete-btn.protected { background:#46516f; border:1px solid #7884a8; color:#e0e5f8; opacity:.8; }
#bulkDeleteEligibleButton { white-space:nowrap; }
@media(max-width:620px) { #bulkDeleteEligibleButton { width:100%; } }
"""
if "#bulkDeleteEligibleButton { white-space:nowrap; }" not in HTML:
    HTML = HTML.replace("</style>", FINAL_ACTION_CSS + "\n</style>", 1)

print("Final EVM repair patch installed.")
print("RFID mapping rendering has a guaranteed fallback.")
print("Individual deletion remains available for unvoted records; voted records stay protected.")
print("Bulk unvoted deletion and full demo-election reset routes are installed.")
print("Demo reset now initializes its request lock and accepts RESET DEMO ELECTION.")
print("No voter records, votes, or fingerprint templates were changed by installing this patch.")
print("Refresh the dashboard with Ctrl + F5 after all notebook cells finish.")


# ==========================================================================
# Re-voting round reset + participation-aware Results dashboard enhancement
# ==========================================================================

if "REVOTE_REQUEST_LOCK" not in globals() or not hasattr(REVOTE_REQUEST_LOCK, "acquire"):
    REVOTE_REQUEST_LOCK = threading.Lock()


def reset_voting_round():
    """Clear the current round's votes while retaining every voter registration.

    Preserves voter IDs, RFID UIDs, fingerprint template assignments,
    registration methods/timestamps, candidates and the activity/audit history.
    Clears only participation flags, candidate choices and candidate tallies,
    then reopens voting for all registered voters.
    """
    if not CRYPTO_STATUS.get("ready"):
        raise RuntimeError(
            "Re-voting is locked because cryptographic integrity checks are not ready. "
            "Verify the security status before changing election data."
        )

    with EVM_MAINTENANCE_LOCK:
        _evm_check_no_active_vote_and_jobs("REVOTE_ROUND_RESET")

        with VOTE_LOCK, DB_LOCK:
            with UI_LOCK:
                if UI.get("vote_session") or UI.get("pending_manual"):
                    raise RuntimeError(
                        "A voter session is active or awaiting manual verification. "
                        "Cancel or finish it before enabling re-voting."
                    )

            if not isinstance(STATE.get("voter_records"), list):
                raise RuntimeError("The voter registry is not in a valid format. No data was changed.")

            old_state = copy.deepcopy(STATE)
            registered_count = len(STATE["voter_records"])
            previous_total = sum(max(0, int(v or 0)) for v in STATE.get("vote_counts", {}).values())
            previous_voted_count = sum(1 for row in STATE["voter_records"] if row.get("has_voted"))

            try:
                for row in STATE["voter_records"]:
                    row["has_voted"] = False
                    row["voted_candidate"] = None

                candidate_ids = (
                    {str(cid) for cid in (STATE.get("candidates") or {}).keys()}
                    | {str(cid) for cid in (STATE.get("vote_counts") or {}).keys()}
                    | {"1", "2", "3", "4"}
                )
                STATE["vote_counts"] = {cid: 0 for cid in sorted(candidate_ids)}
                STATE["phase"] = "VOTING_OPEN"

                # The election phase is part of the signed configuration. The
                # vote totals and voter participation metadata have their own
                # signed documents and are refreshed before state is committed.
                sign_current_election_config()
                _crypto_write_signed_document(
                    CRYPTO_TALLY_SIGNATURE_FILE,
                    "election_tally",
                    _crypto_tally_payload(STATE),
                )
                CRYPTO_STATUS["tally_signature"] = True
                _save_state_locked()  # writes the database + refreshed voter-registry signature

            except Exception:
                STATE.clear()
                STATE.update(old_state)
                try:
                    sign_current_election_config()
                    _crypto_write_signed_document(
                        CRYPTO_TALLY_SIGNATURE_FILE,
                        "election_tally",
                        _crypto_tally_payload(STATE),
                    )
                    CRYPTO_STATUS["tally_signature"] = True
                    _save_state_locked()
                except Exception as rollback_exc:
                    CRYPTO_STATUS.update({
                        "ready": False,
                        "message": "Re-voting reset failed and rollback needs recovery: " + str(rollback_exc),
                    })
                raise

            with UI_LOCK:
                UI["vote_session"] = None
                UI["pending_manual"] = None
                UI["current_voter_id"] = None

        set_status(
            "voting_status",
            f"A new voting round is open. All {registered_count} registered voter(s) are eligible to vote again.",
            "success",
        )
        event(
            "Administrator enabled re-voting. Cleared "
            f"{previous_total} candidate vote(s) and reset participation for "
            f"{previous_voted_count} previously voted voter(s); retained all "
            f"{registered_count} voter registrations and fingerprint mappings.",
            "ADMIN_REVOTE_RESET",
            "warning",
        )

        return {
            "message": "Re-voting enabled. All registered voters are eligible again.",
            "registered_voters": registered_count,
            "previously_voted_voters": previous_voted_count,
            "votes_cleared": previous_total,
            "phase": "VOTING_OPEN",
        }


_EVM_POST_BEFORE_REVOTE_RESET = EVMHandler.do_POST


def _evm_post_with_revote_reset(self):
    path = urlparse(self.path).path

    if path == "/api/admin/revote-reset":
        try:
            body = self._body()
        except Exception as exc:
            self._json(400, {"error": f"Invalid JSON: {exc}"})
            return

        if not self._require():
            return

        try:
            if body.get("password") != ADMIN_PASSWORD:
                raise PermissionError("Administrator password is incorrect")
            if str(body.get("confirm_phrase", "")).strip() != "RESET VOTING ROUND":
                raise ValueError("Type RESET VOTING ROUND exactly to confirm.")
            if EVM_MAINTENANCE_LOCK.locked():
                raise RuntimeError("Another voter/fingerprint maintenance operation is already running.")
            if not REVOTE_REQUEST_LOCK.acquire(blocking=False):
                raise RuntimeError("A re-voting reset is already being submitted or processed.")

            try:
                # Preflight before creating the background job so the admin sees
                # active-session or busy-hardware conflicts immediately.
                _evm_check_no_active_vote_and_jobs("REVOTE_ROUND_RESET")
                jid = start_job(
                    "REVOTE_ROUND_RESET",
                    lambda: _run_revote_reset_with_lock(),
                )
            except Exception:
                if REVOTE_REQUEST_LOCK.locked():
                    REVOTE_REQUEST_LOCK.release()
                raise

            self._json(202, {
                "job_id": jid,
                "message": "Re-voting reset started. Registered voters and fingerprint assignments will be retained.",
            })
        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
        except Exception as exc:
            self._json(409, {"error": str(exc)})
        return

    # Close the short queueing window as well as the actual maintenance window.
    guarded_paths = {
        "/api/vote/start", "/api/vote/manual", "/api/vote/cancel",
        "/api/register/fingerprint", "/api/register/manual",
        "/api/register/link-template", "/api/register/delete",
        "/api/register/delete-bulk", "/api/fingerprint/test",
        "/api/fingerprint/delete", "/api/fingerprint/inventory",
        "/api/election/name", "/api/election/phase", "/api/candidates/save",
    }
    if REVOTE_REQUEST_LOCK.locked() and path in guarded_paths:
        if not self._require():
            return
        self._json(409, {"error": "A re-voting reset is running. Retry this action after it completes."})
        return

    return _EVM_POST_BEFORE_REVOTE_RESET(self)


def _run_revote_reset_with_lock():
    try:
        return reset_voting_round()
    finally:
        if REVOTE_REQUEST_LOCK.locked():
            REVOTE_REQUEST_LOCK.release()


EVMHandler.do_POST = _evm_post_with_revote_reset
