import sqlite3
import json
import time
import uuid
import threading
import logging
from typing import Dict, Any, Tuple, List
import requests
from cachetools import TTLCache
from cryptography.fernet import Fernet
from decimal import Decimal

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("credit_bureau_integration")

class RetryableError(Exception):
    pass

class PermanentError(Exception):
    pass

class OperationalError(Exception):
    pass

class CryptoService:
    def __init__(self, key: bytes = None):
        if key is None:
            key = Fernet.generate_key()
        self.fernet = Fernet(key)

    def encrypt(self, data: bytes) -> bytes:
        return self.fernet.encrypt(data)

    def decrypt(self, token: bytes) -> bytes:
        return self.fernet.decrypt(token)

class SqliteStore:
    def __init__(self, db_path: str = ":memory:"):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.lock = threading.Lock()
        self._init()

    def _init(self):
        cur = self.conn.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, application_id TEXT, customer_id TEXT, bureau_id TEXT, encrypted_report BLOB, metadata TEXT, created_at REAL, decision_flag TEXT, reason_codes TEXT)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS consents(id TEXT PRIMARY KEY, application_id TEXT, customer_id TEXT, consent_payload TEXT, expiry_ts REAL, created_at REAL)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS audits(id TEXT PRIMARY KEY, action TEXT, actor TEXT, application_id TEXT, details TEXT, created_at REAL)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS idempotency(id TEXT PRIMARY KEY, key TEXT, created_at REAL)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS internal_exposures(customer_id TEXT PRIMARY KEY, exposures TEXT)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS users(user_id TEXT PRIMARY KEY, role TEXT)""")
        cur.execute("""CREATE TABLE IF NOT EXISTS applications(application_id TEXT PRIMARY KEY, customer_id TEXT, stage TEXT)""")
        self.conn.commit()

    def insert_report(self, report_id: str, application_id: str, customer_id: str, bureau_id: str, encrypted_report: bytes, metadata: Dict[str, Any], created_at: float, decision_flag: str = None, reason_codes: List[str] = None):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("INSERT INTO reports(id, application_id, customer_id, bureau_id, encrypted_report, metadata, created_at, decision_flag, reason_codes) VALUES(?,?,?,?,?,?,?,?,?)",
                        (report_id, application_id, customer_id, bureau_id, encrypted_report, json.dumps(metadata), created_at, decision_flag, json.dumps(reason_codes or [])))
            self.conn.commit()

    def get_recent_report(self, application_id: str, ttl_seconds: int) -> Dict[str, Any]:
        with self.lock:
            cur = self.conn.cursor()
            cutoff = time.time() - ttl_seconds
            cur.execute("SELECT id, metadata, created_at, decision_flag, reason_codes FROM reports WHERE application_id=? AND created_at>? ORDER BY created_at DESC LIMIT 1", (application_id, cutoff))
            row = cur.fetchone()
            if not row:
                return None
            return {"report_id": row[0], "metadata": json.loads(row[1]), "created_at": row[2], "decision_flag": row[3], "reason_codes": json.loads(row[4])}

    def get_report_by_id(self, report_id: str) -> Dict[str, Any]:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("SELECT id, application_id, customer_id, bureau_id, encrypted_report, metadata, created_at, decision_flag, reason_codes FROM reports WHERE id=?", (report_id,))
            row = cur.fetchone()
            if not row:
                return None
            return {"id": row[0], "application_id": row[1], "customer_id": row[2], "bureau_id": row[3], "encrypted_report": row[4], "metadata": json.loads(row[5]), "created_at": row[6], "decision_flag": row[7], "reason_codes": json.loads(row[8])}

    def store_consent(self, consent_id: str, application_id: str, customer_id: str, consent_payload: Dict[str, Any], expiry_ts: float):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("INSERT INTO consents(id, application_id, customer_id, consent_payload, expiry_ts, created_at) VALUES(?,?,?,?,?,?)",
                        (consent_id, application_id, customer_id, json.dumps(concent_payload_safe(consent_payload)), expiry_ts, time.time()))
            self.conn.commit()

    def get_consent(self, application_id: str) -> Dict[str, Any]:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("SELECT id, customer_id, consent_payload, expiry_ts FROM consents WHERE application_id=? ORDER BY created_at DESC LIMIT 1", (application_id,))
            row = cur.fetchone()
            if not row:
                return None
            return {"consent_id": row[0], "customer_id": row[1], "consent_payload": json.loads(row[2]), "expiry_ts": row[3]}

    def audit(self, log_id: str, action: str, actor: str, application_id: str, details: Dict[str, Any]):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("INSERT INTO audits(id, action, actor, application_id, details, created_at) VALUES(?,?,?,?,?,?)",
                        (log_id, action, actor, application_id, json.dumps(details), time.time()))
            self.conn.commit()

    def record_idempotency(self, key: str):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("INSERT OR IGNORE INTO idempotency(id, key, created_at) VALUES(?,?,?)", (str(uuid.uuid4()), key, time.time()))
            self.conn.commit()

    def idempotency_exists(self, key: str) -> bool:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("SELECT 1 FROM idempotency WHERE key=?", (key,))
            return cur.fetchone() is not None

    def upsert_internal_exposure(self, customer_id: str, exposures: Dict[str, Any]):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("INSERT OR REPLACE INTO internal_exposures(customer_id, exposures) VALUES(?,?)", (customer_id, json.dumps(exposures)))
            self.conn.commit()

    def get_internal_exposure(self, customer_id: str) -> Dict[str, Any]:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("SELECT exposures FROM internal_exposures WHERE customer_id=?", (customer_id,))
            row = cur.fetchone()
            if not row:
                return {}
            return json.loads(row[0])

    def create_user(self, user_id: str, role: str):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("INSERT OR REPLACE INTO users(user_id, role) VALUES(?,?)", (user_id, role))
            self.conn.commit()

    def get_user_role(self, user_id: str) -> str:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("SELECT role FROM users WHERE user_id=?", (user_id,))
            row = cur.fetchone()
            return row[0] if row else None

    def create_application(self, application_id: str, customer_id: str, stage: str):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("INSERT OR REPLACE INTO applications(application_id, customer_id, stage) VALUES(?,?,?)", (application_id, customer_id, stage))
            self.conn.commit()

    def get_application(self, application_id: str) -> Dict[str, Any]:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("SELECT application_id, customer_id, stage FROM applications WHERE application_id=?", (application_id,))
            row = cur.fetchone()
            if not row:
                return None
            return {"application_id": row[0], "customer_id": row[1], "stage": row[2]}

def concent_payload_safe(payload: Dict[str, Any]) -> Dict[str, Any]:
    p = payload.copy()
    sensitive_keys = ["ssn", "pan", "dob", "phone", "email", "address"]
    for k in sensitive_keys:
        if k in p:
            p[k] = "REDACTED"
    return p

class RateLimiter:
    def __init__(self):
        self.lock = threading.Lock()
        self.calls = {}

    def allow(self, key: str, max_calls: int, per_seconds: int) -> bool:
        now = time.time()
        with self.lock:
            window = self.calls.get(key, [])
            window = [t for t in window if t > now - per_seconds]
            if len(window) >= max_calls:
                self.calls[key] = window
                return False
            window.append(now)
            self.calls[key] = window
            return True

class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.metrics = {"calls": 0, "success": 0, "fail": 0, "latency_sum": 0.0, "cache_hits": 0}

    def record_call(self, latency: float, success: bool, cache_hit: bool = False):
        with self.lock:
            self.metrics["calls"] += 1
            if success:
                self.metrics["success"] += 1
            else:
                self.metrics["fail"] += 1
            self.metrics["latency_sum"] += latency
            if cache_hit:
                self.metrics["cache_hits"] += 1

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            calls = self.metrics["calls"]
            success = self.metrics["success"]
            fail = self.metrics["fail"]
            latency = self.metrics["latency_sum"]
            cache_hits = self.metrics["cache_hits"]
            avg_latency = latency / success if success else 0.0
            return {"calls": calls, "success": success, "fail": fail, "avg_latency": avg_latency, "cache_hits": cache_hits}

class CreditBureauIntegrationController:
    def __init__(self, db_path: str = ":memory:"):
        self.crypto = CryptoService()
        self.store = SqliteStore(db_path)
        self.rate_limiter = RateLimiter()
        self.metrics = Metrics()
        self.cache = TTLCache(maxsize=10000, ttl=3600)
        self.ttl_seconds = 3600
        self.allowed_stages = ["post_initial_eligibility"]
        self.product_config = {"min_score": 650, "borderline_delta": 25}
        self.bureau_rate_limits = {"default": {"max_calls": 5, "per_seconds": 60}}
        self.idempotency_lock = threading.Lock()

    def audit_log(self, action: str, actor: str, application_id: str, details: Dict[str, Any]) -> str:
        log_id = str(uuid.uuid4())
        try:
            safe_details = dict(details)
            if "raw_report" in safe_details:
                safe_details["raw_report"] = "REDACTED"
            self.store.audit(log_id, action, actor, application_id, safe_details)
            logger.info("AUDIT %s %s %s", action, actor, application_id)
        except Exception as e:
            logger.exception("Failed to write audit log")
        return log_id

    def validate_and_store_consent(self, application_id: str, consent_payload: Dict[str, Any]) -> Dict[str, Any]:
        if not consent_payload or "scope" not in consent_payload:
            raise PermanentError("Invalid consent payload")
        customer_id = consent_payload.get("customer_id")
        expiry_ts = consent_payload.get("expiry_ts", time.time() + 30 * 24 * 3600)
        consent_id = str(uuid.uuid4())
        try:
            self.store.store_consent(consent_id, application_id, customer_id, consent_payload, expiry_ts)
        except Exception as e:
            raise OperationalError("Failed to persist consent")
        return {"consent_id": consent_id, "status": "STORED"}

    def list_dependencies(self) -> List[str]:
        return ["requests", "cryptography", "cachetools", "sqlite3"]

    def _get_application_and_validate_stage(self, application_id: str, stage: str):
        app = self.store.get_application(application_id)
        if not app:
            raise PermanentError("Application not found")
        allowed = stage in self.allowed_stages
        if not allowed:
            raise PermanentError("Stage not allowed for bureau call")
        return app

    def _validate_consent_for_application(self, application_id: str):
        consent = self.store.get_consent(application_id)
        if not consent:
            raise PermanentError("Consent missing")
        if consent["expiry_ts"] < time.time():
            raise PermanentError("Consent expired")
        return consent

    def _check_rbac(self, caller_id: str, action: str) -> bool:
        role = self.store.get_user_role(caller_id)
        role_perms = {
            "analyst": ["fetch"],
            "underwriter": ["fetch", "repull"],
            "admin": ["fetch", "repull", "override"]
        }
        perms = role_perms.get(role, [])
        return action in perms

    def _build_idempotency_key(self, application_id: str, bureau_id: str, customer_identifier: Dict[str, Any]) -> str:
        return f"{application_id}:{bureau_id}:{customer_identifier.get('id', '')}"

    def _check_and_record_idempotency(self, idempotency_key: str):
        with self.idempotency_lock:
            if self.store.idempotency_exists(idempotency_key):
                raise PermanentError("Duplicate request")
            self.store.record_idempotency(idempotency_key)

    def _prepare_headers_and_encrypted_payload(self, application_id: str, customer_identifier: Dict[str, Any], bureau_config: Dict[str, Any]) -> Tuple[Dict[str, str], bytes]:
        bureau_id = bureau_config.get("bureau_id", "default")
        idempotency_key = self._build_idempotency_key(application_id, bureau_id, customer_identifier)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {bureau_config.get('api_key', 'test')}",
            "Idempotency-Key": idempotency_key
        }
        payload = {"application_id": application_id, "customer": customer_identifier}
        payload_bytes = json.dumps(payload).encode("utf-8")
        encrypted_payload = self.crypto.encrypt(payload_bytes)
        return headers, encrypted_payload, idempotency_key

    def _should_allow_rate(self, bureau_id: str) -> bool:
        limits = self.bureau_rate_limits.get(bureau_id, self.bureau_rate_limits["default"])
        return self.rate_limiter.allow(f"bureau:{bureau_id}", limits['max_calls'], limits['per_seconds'])

    def _backoff_sleep(self, attempt: int):
        sleep_for = (2 ** attempt) + (0.1 * attempt)
        time.sleep(sleep_for)

    def _parse_and_record_success_response(self, resp: requests.Response, start_time: float) -> Dict[str, Any]:
        http_status = resp.status_code
        raw_response_bytes = resp.content
        try:
            decrypted = self.crypto.decrypt(raw_response_bytes)
        except Exception:
            decrypted = raw_response_bytes
        try:
            raw_response = json.loads(decrypted.decode("utf-8")) if isinstance(decrypted, (bytes, bytearray)) else json.loads(decrypted)
        except Exception:
            raw_response = {"raw": decrypted.decode("utf-8") if isinstance(decrypted, (bytes, bytearray)) else str(decrypted)}
        request_id = resp.headers.get("X-Request-Id") or str(uuid.uuid4())
        latency = time.time() - start_time
        self.metrics.record_call(latency, True)
        return {"raw_response": raw_response, "http_status": http_status, "request_id": request_id}

    def perform_bureau_api_call(self, application_id: str, customer_identifier: Dict[str, Any], bureau_config: Dict[str, Any]) -> Dict[str, Any]:
        endpoint = bureau_config.get("endpoint")
        bureau_id = bureau_config.get("bureau_id", "default")
        max_attempts = bureau_config.get("max_attempts", 4)
        timeout = bureau_config.get("timeout", 10)

        headers, encrypted_payload, idempotency_key = self._prepare_headers_and_encrypted_payload(application_id, customer_identifier, bureau_config)

        # idempotency atomic check + record
        self._check_and_record_idempotency(idempotency_key)

        attempt = 0
        last_error = None
        start_time = time.time()
        while attempt < max_attempts:
            attempt += 1
            try:
                if not self._should_allow_rate(bureau_id):
                    raise OperationalError("Rate limit exceeded for bureau")
                resp = requests.post(endpoint, data=encrypted_payload, headers=headers, timeout=timeout)
                http_status = resp.status_code
                if http_status == 429:
                    raise OperationalError("Bureau rate limited (429)")
                if http_status >= 500:
                    raise RetryableError(f"Server error {http_status}")
                if http_status >= 400:
                    raise PermanentError(f"Client error {http_status}")
                return self._parse_and_record_success_response(resp, start_time)
            except RetryableError as e:
                last_error = e
                self.audit_log("bureau_call_attempt", bureau_config.get("api_key", "system"), application_id, {"attempt": attempt, "error": str(e)})
                self._backoff_sleep(attempt)
                continue
            except OperationalError as e:
                last_error = e
                self.audit_log("bureau_call_operational_error", bureau_config.get("api_key", "system"), application_id, {"attempt": attempt, "error": str(e)})
                raise
            except PermanentError as e:
                last_error = e
                self.audit_log("bureau_call_permanent_error", bureau_config.get("api_key", "system"), application_id, {"attempt": attempt, "error": str(e)})
                raise
            except requests.RequestException as e:
                last_error = e
                self.audit_log("bureau_call_network_error", bureau_config.get("api_key", "system"), application_id, {"attempt": attempt, "error": str(e)})
                self._backoff_sleep(attempt)
                continue
        self.metrics.record_call(time.time() - start_time, False)
        raise RetryableError("Exceeded max attempts")

    def store_bureau_report(self, application_id: str, raw_response: Dict[str, Any], metadata: Dict[str, Any]) -> str:
        report_id = str(uuid.uuid4())
        try:
            raw_bytes = json.dumps(raw_response).encode("utf-8")
            encrypted = self.crypto.encrypt(raw_bytes)
            self.store.insert_report(report_id, application_id, metadata.get("customer_id"), metadata.get("bureau_id"), encrypted, metadata, time.time())
            return report_id
        except Exception as e:
            raise OperationalError("Failed to store bureau report")

    def parse_and_normalize_bureau_response(self, raw_response: Dict[str, Any]) -> Dict[str, Any]:
        data = raw_response.get("data") if isinstance(raw_response, dict) and "data" in raw_response else raw_response
        score = int(_safe_get(data, ["score", "credit_score"], 0))
        accounts = data.get("accounts", []) if isinstance(data, dict) else []
        active_loans = sum(1 for a in accounts if a.get("type") in ["loan"] and a.get("status") == "active")
        active_cards = sum(1 for a in accounts if a.get("type") in ["card"] and a.get("status") == "active")
        dpd_history = [int(d.get("dpd", 0)) for d in data.get("dpd_history", [])] if isinstance(data, dict) else []
        worst_dpd_24m = max(dpd_history[-24:]) if dpd_history else 0
        total_emi = Decimal(str(_safe_get(data, ["total_emi", "emi"], 0.0)))
        accounts_in_default = [a for a in accounts if a.get("status") == "default"]
        mapped_flags = []
        if score < 600:
            mapped_flags.append("LOW_SCORE")
        if accounts_in_default:
            mapped_flags.append("ACCT_IN_DEFAULT")
        raw_report_reference = raw_response.get("request_id") or str(uuid.uuid4())
        return {"score": score, "active_loans": active_loans, "active_cards": active_cards, "worst_dpd_24m": worst_dpd_24m, "total_emi_obligations": total_emi, "dpd_history": dpd_history, "accounts_in_default": [a.get("account_id") for a in accounts_in_default], "raw_report_reference": raw_report_reference, "mapped_flags": mapped_flags}

    def check_internal_exposure(self, customer_id: str) -> Dict[str, Any]:
        exposures = self.store.get_internal_exposure(customer_id)
        total_internal_emi = Decimal(str(exposures.get("total_internal_emi", 0)))
        watchlist_flags = exposures.get("watchlist_flags", [])
        delinquency_flags = exposures.get("delinquency_flags", [])
        return {"exposures": exposures.get("lines", []), "total_internal_emi": total_internal_emi, "watchlist_flags": watchlist_flags, "delinquency_flags": delinquency_flags}

    def evaluate_bureau_eligibility(self, application_id: str, customer_id: str, attributes: Dict[str, Any], internal_checks: Dict[str, Any], product_config: Dict[str, Any] = None) -> Dict[str, Any]:
        cfg = product_config or self.product_config
        min_score = cfg.get("min_score", 650)
        borderline_delta = cfg.get("borderline_delta", 25)
        score = attributes.get("score", 0)
        decision = "FAIL"
        next_action = "UNDERWRITE"
        reason_codes = []
        if score >= min_score and not internal_checks.get("watchlist_flags") and not internal_checks.get("delinquency_flags"):
            decision = "PASS"
            next_action = "STP"
        else:
            if score >= (min_score - borderline_delta) and score < min_score:
                decision = "BORDERLINE"
                next_action = "UNDERWRITE"
                reason_codes.append("SCORE_BORDERLINE")
            else:
                decision = "FAIL"
                next_action = "UNDERWRITE"
                reason_codes.append("SCORE_LOW")
        if internal_checks.get("watchlist_flags"):
            reason_codes.append("WATCHLIST_HIT")
        if internal_checks.get("delinquency_flags"):
            reason_codes.append("INTERNAL_DELINQ")
        if attributes.get("mapped_flags"):
            reason_codes.extend(attributes.get("mapped_flags"))
        return {"decision_flag": decision, "reason_codes": list(set(reason_codes)), "next_action": next_action}

    def notify_decision_engine(self, application_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        try:
            time.sleep(0.01)
            self.audit_log("notify_decision_engine", "system", application_id, {"payload": redact_payload_for_log(payload)})
            return {"ack": True}
        except Exception:
            raise OperationalError("Failed to notify decision engine")

    def emit_mis_and_audit_events(self, application_id: str, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        try:
            time.sleep(0.01)
            self.audit_log("emit_event", "system", application_id, {"event_type": event_type, "payload": redact_payload_for_log(payload)})
            return {"ack": True}
        except Exception:
            raise OperationalError("Failed to emit events")

    def raise_collections_event_if_score_drop(self, application_id: str, previous_score: int, new_score: int) -> Dict[str, Any]:
        delta = previous_score - new_score
        threshold = 50
        if delta >= threshold:
            payload = {"application_id": application_id, "previous_score": previous_score, "new_score": new_score, "delta": delta}
            return self.emit_mis_and_audit_events(application_id, "collections_score_drop", payload)
        return {"ack": False}

    def handle_bureau_error(self, application_id: str, error: Exception, context: Dict[str, Any]) -> Dict[str, Any]:
        if isinstance(error, RetryableError):
            self.audit_log("bureau_error", context.get("actor", "system"), application_id, {"error": str(error), "severity": "retryable"})
            return {"type": "RETRYABLE", "message": str(error)}
        if isinstance(error, OperationalError):
            self.audit_log("bureau_error", context.get("actor", "system"), application_id, {"error": str(error), "severity": "operational"})
            return {"type": "OPERATIONAL", "message": str(error)}
        self.audit_log("bureau_error", context.get("actor", "system"), application_id, {"error": str(error), "severity": "permanent"})
        return {"type": "PERMANENT", "message": str(error)}

    def _validate_application_and_consent(self, application_id: str, stage: str):
        app = self.store.get_application(application_id)
        if not app:
            raise PermanentError("Application not found")
        if stage not in self.allowed_stages:
            raise PermanentError("Stage not allowed")
        consent = self.store.get_consent(application_id)
        if not consent or consent.get("expiry_ts", 0) < time.time():
            raise PermanentError("Consent missing or expired")
        return app, consent

    def _get_cached_report(self, cache_key: str, caller_id: str, application_id: str):
        cached = self.cache.get(cache_key)
        if not cached:
            return None
        self.metrics.record_call(0.0, True, cache_hit=True)
        self.audit_log("cache_hit", caller_id, application_id, {"report_id": cached.get("report_id")})
        return {"status": "OK", "report_id": cached.get("report_id"), "score": cached.get("score"), "attributes": cached.get("attributes"), "decision_flag": cached.get("decision_flag"), "reason_codes": cached.get("reason_codes"), "metadata": cached.get("metadata")}

    def _prepare_bureau_request(self, app: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        bureau_config = {"endpoint": "https://httpbin.org/post", "api_key": "testkey", "bureau_id": "default", "max_attempts": 3}
        customer_identifier = {"id": app.get("customer_id")}
        return bureau_config, customer_identifier

    def _process_bureau_flow_and_persist(self, application_id: str, caller_id: str, stage: str, call_resp: Dict[str, Any], bureau_config: Dict[str, Any]) -> Dict[str, Any]:
        raw_response = call_resp.get("raw_response")
        metadata = {"timestamp": time.time(), "bureau_id": bureau_config.get("bureau_id"), "request_id": call_resp.get("request_id"), "actor": caller_id, "stage": stage, "customer_id": self.store.get_application(application_id).get("customer_id")}
        report_id = self.store_bureau_report(application_id, raw_response, metadata)
        parsed = self.parse_and_normalize_bureau_response(raw_response)
        internal_checks = self.check_internal_exposure(metadata.get("customer_id"))
        evaluation = self.evaluate_bureau_eligibility(application_id, metadata.get("customer_id"), parsed, internal_checks, self.product_config)
        # Preserve original double-insert behavior exactly as in original implementation
        self.store.insert_report(report_id, application_id, metadata.get("customer_id"), bureau_config.get("bureau_id"), self.crypto.encrypt(json.dumps(raw_response).encode("utf-8")), metadata, time.time(), evaluation.get("decision_flag"), evaluation.get("reason_codes"))
        out = {"status": "OK", "report_id": report_id, "score": parsed.get("score"), "attributes": parsed, "decision_flag": evaluation.get("decision_flag"), "reason_codes": evaluation.get("reason_codes"), "metadata": metadata}
        cache_key = f"report:{application_id}"
        self.cache[cache_key] = {"report_id": report_id, "score": parsed.get("score"), "attributes": parsed, "decision_flag": evaluation.get("decision_flag"), "reason_codes": evaluation.get("reason_codes"), "metadata": metadata}
        self.emit_mis_and_audit_events(application_id, "bureau_report_received", {"report_id": report_id, "attributes": redact_payload_for_log(parsed), "decision": evaluation})
        self.notify_decision_engine(application_id, {"application_id": application_id, "decision": evaluation, "attributes": parsed, "report_id": report_id})
        return out

    def fetch_credit_report(self, application_id: str, stage: str, caller_id: str) -> Dict[str, Any]:
        start_time = time.time()
        try:
            app, consent = self._validate_application_and_consent(application_id, stage)
            cache_key = f"report:{application_id}"
            cached_result = self._get_cached_report(cache_key, caller_id, application_id)
            if cached_result:
                return cached_result
            bureau_config, customer_identifier = self._prepare_bureau_request(app)
            call_resp = self.perform_bureau_api_call(application_id, customer_identifier, bureau_config)
            out = self._process_bureau_flow_and_persist(application_id, caller_id, stage, call_resp, bureau_config)
            self.metrics.record_call(time.time() - start_time, True)
            self.audit_log("fetch_credit_report_success", caller_id, application_id, {"report_id": out.get("report_id"), "decision": {"decision_flag": out.get("decision_flag"), "reason_codes": out.get("reason_codes")}})
            return out
        except Exception as e:
            self.metrics.record_call(time.time() - start_time, False)
            err = self.handle_bureau_error(application_id, e, {"actor": caller_id})
            self.audit_log("fetch_credit_report_failure", caller_id, application_id, {"error": err})
            raise

    def repull_credit_report(self, application_id: str, caller_id: str, reason: str) -> Dict[str, Any]:
        if not self._check_rbac(caller_id, "repull"):
            raise PermanentError("RBAC denied for repull")
        self.audit_log("repull_initiated", caller_id, application_id, {"reason": reason})
        cache_key = f"report:{application_id}"
        if cache_key in self.cache:
            del self.cache[cache_key]
        return self.fetch_credit_report(application_id, self.allowed_stages[0], caller_id)

def _safe_get(d: Dict[str, Any], path: List[str], default=None):
    cur = d
    for p in path:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return default
    return cur

def redact_payload_for_log(payload: Dict[str, Any]) -> Dict[str, Any]:
    p = json.loads(json.dumps(payload))
    for k in ["ssn", "pan", "phone", "email", "dob", "address"]:
        if k in p:
            p[k] = "REDACTED"
    return p