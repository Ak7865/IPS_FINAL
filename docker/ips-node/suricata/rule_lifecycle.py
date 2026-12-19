"""Fail-closed local lifecycle for operator-approved Suricata alert rules.

This module does not generate rules from model output. Rule installation is
disabled unless an operator explicitly enables it and configures an approval
token outside source control.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import json
import tempfile
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


SID_MIN = 9_000_000
SID_MAX = 9_999_999
MAX_RULE_BYTES = 4096
MAX_ROLLBACK_SNAPSHOT_BYTES = 12 * 1024 * 1024


class RuleLifecycleError(Exception):
    def __init__(self, code: str, http_status: int = 400):
        super().__init__(code)
        self.code = code
        self.http_status = http_status


@dataclass(frozen=True)
class RuleSetState:
    loaded: int
    failed: int


def stable_sid(candidate_id: str) -> int:
    """Return a deterministic SID in this service's reserved local range."""
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise ValueError("candidate_id_required")
    digest = hashlib.sha256(candidate_id.strip().encode("utf-8")).digest()
    return SID_MIN + int.from_bytes(digest[:8], "big") % (SID_MAX - SID_MIN + 1)


def rule_sid(rule: str, *, allow_drop_rules: bool = False) -> int:
    if not isinstance(rule, str) or not rule or len(rule.encode("utf-8")) > MAX_RULE_BYTES:
        raise RuleLifecycleError("invalid_rule_size")
    if any(character in rule for character in ("\r", "\n", "\x00")):
        raise RuleLifecycleError("one_rule_per_request")
    action_pattern = r"(?:alert|drop)" if allow_drop_rules else r"alert"
    match = re.fullmatch(
        rf"\s*{action_pattern}\s+\S+\s+\S+\s+\S+\s+->\s+\S+\s+\S+\s+\((.*)\)\s*",
        rule,
    )
    if not match:
        raise RuleLifecycleError("alert_only_rule_required")
    options = match.group(1)
    sid_matches = re.findall(r"(?:^|;)\s*sid\s*:\s*(\d+)\s*(?=;|$)", options)
    rev_matches = re.findall(r"(?:^|;)\s*rev\s*:\s*(\d+)\s*(?=;|$)", options)
    msg_matches = re.findall(r"(?:^|;)\s*msg\s*:\s*\"", options)
    if len(sid_matches) != 1 or len(rev_matches) != 1 or len(msg_matches) != 1:
        raise RuleLifecycleError("sid_rev_msg_required")
    sid = int(sid_matches[0])
    if not SID_MIN <= sid <= SID_MAX:
        raise RuleLifecycleError("sid_out_of_reserved_range")
    if int(rev_matches[0]) < 1:
        raise RuleLifecycleError("invalid_rule_revision")
    return sid


class RuleLifecycle:
    """Stage, validate, atomically replace, reload, verify, or roll back rules."""

    def __init__(
        self,
        *,
        rule_file: Path,
        enabled: bool,
        approval_token: str,
        approval_identity: str,
        validate_ruleset: Callable[[Path], bool],
        reload_rules: Callable[[], bool],
        active_state: Callable[[], RuleSetState],
        audit: Callable[[dict], None] | None = None,
        rollback_state_file: Path | None = None,
    ):
        self.rule_file = Path(rule_file)
        self.rollback_state_file = Path(
            rollback_state_file
            if rollback_state_file is not None
            else self.rule_file.with_name(self.rule_file.name + ".rollback.json")
        )
        self.enabled = bool(enabled)
        self.approval_token = approval_token
        self.approval_identity = approval_identity.strip()
        self.validate_ruleset = validate_ruleset
        self.reload_rules = reload_rules
        self.active_state = active_state
        self.audit = audit or (lambda _record: None)
        self._lock = threading.Lock()
        if self.enabled and len(self.approval_token) < 32:
            raise ValueError("rule_approval_token_must_be_at_least_32_characters")
        if self.enabled and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}", self.approval_identity):
            raise ValueError("rule_approval_identity_required")

    def status(self) -> dict:
        if not self.enabled:
            return {"enabled": False, "status": "disabled"}
        state = self.active_state()
        return {
            "enabled": True,
            "status": "ready" if state.failed == 0 else "degraded",
            "loaded_rules": state.loaded,
            "failed_rules": state.failed,
        }

    def validate_candidate(self, rule: str) -> bool:
        """Run syntax validation against the current rules without installing."""
        sid = rule_sid(rule)
        rule = rule.strip()
        with self._lock:
            self._ensure_regular_file()
            previous = self.rule_file.read_bytes()
            try:
                existing_text = previous.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RuleLifecycleError("active_rule_file_not_utf8", 503) from exc
            for line in existing_text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                existing_sid = self._existing_sid(stripped)
                if existing_sid == sid:
                    return stripped == rule
            staged = self._stage(previous, rule)
            try:
                return bool(self.validate_ruleset(staged))
            finally:
                try:
                    staged.unlink(missing_ok=True)
                except OSError:
                    pass

    def apply(
        self,
        *,
        rule: str,
        presented_token: str,
        approved_by: str,
        approval_ref: str,
    ) -> dict:
        if not self.enabled:
            raise RuleLifecycleError("rule_lifecycle_disabled", 503)
        if not hmac.compare_digest(presented_token or "", self.approval_token):
            raise RuleLifecycleError("approval_unauthorized", 403)
        approved_by = self._approval_field(approved_by, "approved_by_required")
        if not hmac.compare_digest(approved_by, self.approval_identity):
            raise RuleLifecycleError("approval_identity_mismatch", 403)
        approval_ref = self._approval_field(approval_ref, "approval_ref_required")
        sid = rule_sid(rule)
        rule = rule.strip()
        digest = hashlib.sha256(rule.encode("utf-8")).hexdigest()

        with self._lock:
            self._ensure_regular_file()
            previous = self.rule_file.read_bytes()
            try:
                current_text = previous.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RuleLifecycleError("active_rule_file_not_utf8", 503) from exc

            existing: dict[int, str] = {}
            for line in current_text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                try:
                    existing_sid = self._existing_sid(stripped)
                except RuleLifecycleError as exc:
                    raise RuleLifecycleError("active_rule_file_invalid", 503) from exc
                if existing_sid in existing:
                    raise RuleLifecycleError("active_rule_file_sid_conflict", 503)
                existing[existing_sid] = stripped

            if sid in existing:
                if existing[sid] == rule:
                    record = self._audit_record(
                        sid, digest, approved_by, approval_ref, "ALREADY_PRESENT",
                        verified=False,
                    )
                    self.audit(dict(record))
                    return {
                        "status": "ALREADY_PRESENT",
                        "sid": sid,
                        "verified": False,
                        "update_id": record["update_id"],
                    }
                raise RuleLifecycleError("sid_conflict", 409)

            before = self.active_state()
            if before.failed != 0:
                raise RuleLifecycleError("active_ruleset_has_failures", 503)

            if len(previous) > MAX_ROLLBACK_SNAPSHOT_BYTES:
                raise RuleLifecycleError("rollback_snapshot_too_large", 413)
            try:
                prior_journal = self._read_rollback_state_bytes()
            except Exception as exc:
                raise RuleLifecycleError("rollback_state_unavailable", 503) from exc

            staged = self._stage(previous, rule)
            try:
                if not self.validate_ruleset(staged):
                    try:
                        self.audit(self._audit_record(
                            sid, digest, approved_by, approval_ref,
                            "VALIDATION_FAILED", verified=False,
                        ))
                    except Exception as exc:
                        raise RuleLifecycleError("rule_audit_unavailable", 503) from exc
                    raise RuleLifecycleError("suricata_validation_failed", 422)
                record = self._audit_record(
                    sid, digest, approved_by, approval_ref, "PREPARED",
                    verified=False,
                )
                try:
                    self.audit(dict(record))
                except Exception as exc:
                    raise RuleLifecycleError("rule_audit_unavailable", 503) from exc
            except Exception as exc:
                try:
                    staged.unlink(missing_ok=True)
                except OSError:
                    pass
                if isinstance(exc, RuleLifecycleError):
                    raise
                raise RuleLifecycleError("rule_validation_failed", 503) from exc

            try:
                staged_bytes = staged.read_bytes()
                journal = {
                    "schema_version": 1,
                    "update_id": record["update_id"],
                    "sid": sid,
                    "rule_sha256": digest,
                    "before_sha256": hashlib.sha256(previous).hexdigest(),
                    "after_sha256": hashlib.sha256(staged_bytes).hexdigest(),
                    "loaded_before": before.loaded,
                    "loaded_after": before.loaded + 1,
                    "snapshot_b64": base64.b64encode(previous).decode("ascii"),
                    "status": "PREPARED",
                }
                self._write_rollback_state(journal)
            except Exception as exc:
                try:
                    staged.unlink(missing_ok=True)
                except OSError:
                    pass
                raise RuleLifecycleError("rollback_state_persist_failed", 503) from exc

            replaced = False
            try:
                os.replace(staged, self.rule_file)
                staged = None
                replaced = True
                self._fsync_directory(self.rule_file.parent)

                if not self.reload_rules():
                    raise RuleLifecycleError("suricata_reload_failed", 503)
                after = self.active_state()
                if after.failed != 0 or after.loaded != before.loaded + 1:
                    raise RuleLifecycleError("active_ruleset_verification_failed", 503)

                record.update({
                    "status": "ACTIVE_VERIFIED",
                    "loaded_before": before.loaded,
                    "loaded_after": after.loaded,
                    "verified": True,
                })
                journal["status"] = "ACTIVE_VERIFIED"
                self._write_rollback_state(journal)
                self.audit(dict(record))
                return {
                    "status": "ACTIVE_VERIFIED",
                    "sid": sid,
                    "verified": True,
                    "loaded_rules": after.loaded,
                    "update_id": record["update_id"],
                }
            except Exception as exc:
                rollback_ok = not replaced or self._rollback(previous, before)
                if rollback_ok:
                    try:
                        self._restore_rollback_state(prior_journal)
                    except Exception:
                        rollback_ok = False
                if not replaced:
                    final_status = "APPLY_FAILED"
                else:
                    final_status = "ROLLED_BACK" if rollback_ok else "ROLLBACK_FAILED"
                final_record = self._audit_record(
                    sid,
                    digest,
                    approved_by,
                    approval_ref,
                    final_status,
                    verified=False,
                )
                try:
                    self.audit(dict(final_record))
                except Exception:
                    rollback_ok = False
                if not rollback_ok:
                    raise RuleLifecycleError("rollback_failed", 503) from exc
                if isinstance(exc, RuleLifecycleError):
                    raise
                raise RuleLifecycleError("rule_update_failed_rolled_back", 503) from exc
            finally:
                if staged is not None:
                    try:
                        staged.unlink(missing_ok=True)
                    except OSError:
                        pass

    def rollback(
        self,
        *,
        update_id: str,
        presented_token: str,
        approved_by: str,
        approval_ref: str,
    ) -> dict:
        if not self.enabled:
            raise RuleLifecycleError("rule_lifecycle_disabled", 503)
        if not hmac.compare_digest(presented_token or "", self.approval_token):
            raise RuleLifecycleError("approval_unauthorized", 403)
        approved_by = self._approval_field(approved_by, "approved_by_required")
        if not hmac.compare_digest(approved_by, self.approval_identity):
            raise RuleLifecycleError("approval_identity_mismatch", 403)
        approval_ref = self._approval_field(approval_ref, "approval_ref_required")
        if not isinstance(update_id, str) or not re.fullmatch(r"[a-f0-9]{64}", update_id):
            raise RuleLifecycleError("rollback_update_id_invalid")

        with self._lock:
            self._ensure_regular_file()
            try:
                journal_bytes = self._read_rollback_state_bytes()
                journal = (
                    json.loads(journal_bytes.decode("utf-8"))
                    if journal_bytes is not None else None
                )
            except Exception as exc:
                raise RuleLifecycleError("rollback_state_unavailable", 503) from exc
            if not isinstance(journal, dict) or journal.get("schema_version") != 1:
                raise RuleLifecycleError("rollback_state_missing", 409)
            if journal.get("update_id") != update_id:
                raise RuleLifecycleError("rollback_reference_mismatch", 409)

            try:
                snapshot = base64.b64decode(journal["snapshot_b64"], validate=True)
                before_hash = str(journal["before_sha256"])
                after_hash = str(journal["after_sha256"])
                loaded_before = int(journal["loaded_before"])
                loaded_after = int(journal["loaded_after"])
                sid = int(journal["sid"])
                digest = str(journal["rule_sha256"])
            except (KeyError, TypeError, ValueError) as exc:
                raise RuleLifecycleError("rollback_state_invalid", 503) from exc
            if (
                len(snapshot) > MAX_ROLLBACK_SNAPSHOT_BYTES
                or hashlib.sha256(snapshot).hexdigest() != before_hash
            ):
                raise RuleLifecycleError("rollback_snapshot_invalid", 503)

            current = self.rule_file.read_bytes()
            current_hash = hashlib.sha256(current).hexdigest()
            status = journal.get("status")
            if status == "ROLLED_BACK":
                active_after_rollback = self.active_state()
                if current_hash != before_hash:
                    raise RuleLifecycleError("rollback_already_completed", 409)
                if (
                    journal.get("rollback_approved_by") == approved_by
                    and journal.get("rollback_approval_ref") == approval_ref
                    and active_after_rollback.failed == 0
                    and active_after_rollback.loaded == loaded_before
                ):
                    return {
                        "status": "ALREADY_ROLLED_BACK",
                        "update_id": update_id,
                        "sid": sid,
                        "verified": True,
                    }
                raise RuleLifecycleError("rollback_already_completed", 409)
            if status != "ACTIVE_VERIFIED":
                raise RuleLifecycleError("rollback_update_not_active_verified", 409)
            if current_hash != after_hash:
                raise RuleLifecycleError("rollback_state_changed", 409)

            active_before = self.active_state()
            if active_before.failed != 0 or active_before.loaded != loaded_after:
                raise RuleLifecycleError("active_ruleset_changed", 409)
            try:
                if not self._validate_snapshot(snapshot):
                    raise RuleLifecycleError("rollback_snapshot_validation_failed", 422)
            except RuleLifecycleError:
                raise
            except Exception as exc:
                raise RuleLifecycleError("rollback_validation_unavailable", 503) from exc

            rollback_id = hashlib.sha256(
                f"rollback:{update_id}:{approved_by}:{approval_ref}".encode("utf-8")
            ).hexdigest()
            audit_record = {
                "update_id": rollback_id,
                "target_update_id": update_id,
                "sid": sid,
                "rule_sha256": digest,
                "approved_by": approved_by,
                "approval_ref": f"rollback:{update_id}:{approval_ref}",
                "status": "ROLLBACK_PREPARED",
                "verified": False,
                "loaded_before": active_before.loaded,
                "loaded_after": loaded_before,
            }
            try:
                self.audit(dict(audit_record))
            except Exception as exc:
                raise RuleLifecycleError("rule_audit_unavailable", 503) from exc

            original_journal = journal_bytes
            try:
                self._atomic_write(snapshot)
                if not self.reload_rules():
                    raise RuleLifecycleError("suricata_reload_failed", 503)
                active_after = self.active_state()
                if active_after.failed != 0 or active_after.loaded != loaded_before:
                    raise RuleLifecycleError("active_ruleset_verification_failed", 503)

                journal.update({
                    "status": "ROLLED_BACK",
                    "rollback_approved_by": approved_by,
                    "rollback_approval_ref": approval_ref,
                    "rollback_id": rollback_id,
                })
                self._write_rollback_state(journal)
                audit_record.update({
                    "status": "ROLLED_BACK",
                    "verified": True,
                    "loaded_after": active_after.loaded,
                })
                self.audit(dict(audit_record))
                return {
                    "status": "ROLLED_BACK",
                    "update_id": update_id,
                    "rollback_id": rollback_id,
                    "sid": sid,
                    "verified": True,
                    "loaded_rules": active_after.loaded,
                }
            except Exception as exc:
                restored = self._restore_active_rules(current, loaded_after)
                if restored:
                    try:
                        self._restore_rollback_state(original_journal)
                    except Exception:
                        restored = False
                if not restored:
                    raise RuleLifecycleError("rollback_failed", 503) from exc
                if isinstance(exc, RuleLifecycleError):
                    raise exc
                raise RuleLifecycleError("rule_update_rollback_failed", 503) from exc

    def _read_rollback_state_bytes(self) -> bytes | None:
        if self.rollback_state_file.is_symlink():
            raise OSError("rollback_state_symlink")
        if not self.rollback_state_file.exists():
            return None
        if not self.rollback_state_file.is_file():
            raise OSError("rollback_state_not_regular_file")
        data = self.rollback_state_file.read_bytes()
        if len(data) > MAX_ROLLBACK_SNAPSHOT_BYTES * 2:
            raise OSError("rollback_state_too_large")
        decoded = json.loads(data.decode("utf-8"))
        if not isinstance(decoded, dict) or decoded.get("schema_version") != 1:
            raise ValueError("rollback_state_invalid")
        return data

    def _write_rollback_state(self, journal: dict) -> None:
        if self.rollback_state_file.is_symlink():
            raise OSError("rollback_state_symlink")
        data = json.dumps(
            journal, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        if len(data) > MAX_ROLLBACK_SNAPSHOT_BYTES * 2:
            raise OSError("rollback_state_too_large")
        self._atomic_write_path(self.rollback_state_file, data, ".ips-rule-journal-")

    def _restore_rollback_state(self, previous: bytes | None) -> None:
        if previous is None:
            if self.rollback_state_file.is_symlink():
                raise OSError("rollback_state_symlink")
            self.rollback_state_file.unlink(missing_ok=True)
            self._fsync_directory(self.rollback_state_file.parent)
            return
        decoded = json.loads(previous.decode("utf-8"))
        if not isinstance(decoded, dict) or decoded.get("schema_version") != 1:
            raise OSError("rollback_state_invalid")
        self._atomic_write_path(self.rollback_state_file, previous, ".ips-rule-journal-")

    def _validate_snapshot(self, snapshot: bytes) -> bool:
        file_descriptor, name = tempfile.mkstemp(
            prefix=".ips-rule-rollback-check-",
            suffix=".rules",
            dir=self.rule_file.parent,
        )
        staged = Path(name)
        try:
            with os.fdopen(file_descriptor, "wb") as stream:
                stream.write(snapshot)
                stream.flush()
                os.fsync(stream.fileno())
            staged.chmod(0o644)
            return bool(self.validate_ruleset(staged))
        finally:
            try:
                staged.unlink(missing_ok=True)
            except OSError:
                pass

    def _restore_active_rules(self, content: bytes, expected_loaded: int) -> bool:
        try:
            self._atomic_write(content)
            if not self.reload_rules():
                return False
            state = self.active_state()
            return state.failed == 0 and state.loaded == expected_loaded
        except Exception:
            return False

    def _atomic_write_path(self, target: Path, content: bytes, prefix: str) -> None:
        if target.is_symlink():
            raise OSError("rollback_state_symlink")
        file_descriptor, name = tempfile.mkstemp(
            prefix=prefix, suffix=".tmp", dir=target.parent
        )
        temporary = Path(name)
        try:
            with os.fdopen(file_descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.chmod(0o600)
            os.replace(temporary, target)
            self._fsync_directory(target.parent)
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    @staticmethod
    def _approval_field(value: str, error: str) -> str:
        if not isinstance(value, str):
            raise RuleLifecycleError(error, 400)
        value = value.strip()
        if not value or len(value) > 128 or any(ord(char) < 32 for char in value):
            raise RuleLifecycleError(error, 400)
        return value

    @staticmethod
    def _existing_sid(rule: str) -> int:
        match = re.fullmatch(
            r"\s*\S+\s+\S+\s+\S+\s+\S+\s+->\s+\S+\s+\S+\s+\((.*)\)\s*",
            rule,
        )
        if not match:
            raise RuleLifecycleError("invalid_existing_rule")
        matches = re.findall(r"(?:^|;)\s*sid\s*:\s*(\d+)\s*(?=;|$)", match.group(1))
        if len(matches) != 1:
            raise RuleLifecycleError("invalid_existing_sid")
        return int(matches[0])

    def _ensure_regular_file(self) -> None:
        if self.rule_file.is_symlink() or not self.rule_file.is_file():
            raise RuleLifecycleError("active_rule_file_unavailable", 503)
        if not self.rule_file.parent.is_dir():
            raise RuleLifecycleError("active_rule_directory_unavailable", 503)

    def _stage(self, previous: bytes, rule: str) -> Path:
        prefix = previous
        if prefix and not prefix.endswith(b"\n"):
            prefix += b"\n"
        candidate = prefix + rule.encode("utf-8") + b"\n"
        file_descriptor, name = tempfile.mkstemp(
            prefix=".ips-rule-stage-", suffix=".rules", dir=self.rule_file.parent
        )
        staged = Path(name)
        try:
            with os.fdopen(file_descriptor, "wb") as stream:
                stream.write(candidate)
                stream.flush()
                os.fsync(stream.fileno())
            staged.chmod(0o644)
            return staged
        except Exception:
            try:
                staged.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _rollback(self, previous: bytes, before: RuleSetState) -> bool:
        try:
            self._atomic_write(previous)
            if not self.reload_rules():
                return False
            after = self.active_state()
            return after.failed == 0 and after.loaded == before.loaded
        except Exception:
            return False

    def _atomic_write(self, content: bytes) -> None:
        file_descriptor, name = tempfile.mkstemp(
            prefix=".ips-rule-rollback-", suffix=".rules", dir=self.rule_file.parent
        )
        temporary = Path(name)
        try:
            with os.fdopen(file_descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.chmod(0o644)
            os.replace(temporary, self.rule_file)
            self._fsync_directory(self.rule_file.parent)
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        if os.name == "nt":
            return
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _audit_record(
        sid: int,
        digest: str,
        approved_by: str,
        approval_ref: str,
        status: str,
        *,
        verified: bool,
    ) -> dict:
        identity = f"{sid}:{digest}:{approval_ref}"
        return {
            "update_id": hashlib.sha256(identity.encode("utf-8")).hexdigest(),
            "sid": sid,
            "rule_sha256": digest,
            "approved_by": approved_by,
            "approval_ref": approval_ref,
            "status": status,
            "verified": verified,
        }


def _suricatasc_json(stdout: str) -> dict | list:
    text = stdout.strip()
    if text.startswith("Success:"):
        text = text[len("Success:"):].strip()
    try:
        decoded = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError("suricatasc_invalid_json") from exc
    if not isinstance(decoded, (dict, list)):
        raise RuntimeError("suricatasc_invalid_response")
    if isinstance(decoded, dict) and decoded.get("return", "OK") != "OK":
        raise RuntimeError("suricatasc_command_failed")
    return decoded


def create_system_rule_lifecycle(
    *,
    rule_file: Path,
    config_file: Path,
    interface: str,
    log_dir: Path,
    socket_path: Path,
    enabled: bool,
    approval_token: str,
    approval_identity: str,
    audit: Callable[[dict], None],
) -> RuleLifecycle:
    """Build the guarded manager using the node's pinned Suricata 8 CLI."""

    def validate(staged_file: Path) -> bool:
        result = subprocess.run(
            [
                "suricata", "-T", f"--af-packet={interface}",
                "-c", str(config_file), "-S", str(staged_file),
                "-l", str(log_dir), "--init-errors-fatal",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        return result.returncode == 0

    def socket_command(command: str) -> dict | list:
        result = subprocess.run(
            ["suricatasc", "-c", command, str(socket_path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("suricatasc_unavailable")
        return _suricatasc_json(result.stdout)

    def reload_rules() -> bool:
        response = socket_command("ruleset-reload-rules")
        if isinstance(response, dict):
            message = response.get("message")
            return response.get("return", "OK") == "OK" and message is not None
        return False

    def active_state() -> RuleSetState:
        response = socket_command("ruleset-stats")
        rows = response.get("message") if isinstance(response, dict) else response
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list) or not rows:
            raise RuntimeError("suricata_ruleset_stats_unavailable")
        loaded = 0
        failed = 0
        for row in rows:
            if not isinstance(row, dict):
                raise RuntimeError("suricata_ruleset_stats_invalid")
            try:
                loaded += int(row["rules_loaded"])
                failed += int(row["rules_failed"])
            except (KeyError, TypeError, ValueError) as exc:
                raise RuntimeError("suricata_ruleset_stats_invalid") from exc
        failed_response = socket_command("ruleset-failed-rules")
        failed_rows = (
            failed_response.get("message")
            if isinstance(failed_response, dict)
            else failed_response
        )
        if failed_rows not in ([], None):
            if not isinstance(failed_rows, list):
                raise RuntimeError("suricata_failed_rules_invalid")
            failed += len(failed_rows)
        return RuleSetState(loaded=loaded, failed=failed)

    return RuleLifecycle(
        rule_file=rule_file,
        enabled=enabled,
        approval_token=approval_token,
        approval_identity=approval_identity,
        validate_ruleset=validate,
        reload_rules=reload_rules,
        active_state=active_state,
        audit=audit,
    )

