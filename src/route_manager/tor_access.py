"""Describe a failed Tor operation without exposing session paths or bridge lines."""

import errno
from collections.abc import Iterator
from contextlib import contextmanager

from route_manager.operation_detail import REASONS, STEPS


class TorPackageError(ValueError):
    """Report missing or modified installation files without exposing their paths."""

    stage = "tor_packaged"
    incident_reason = "tor_packaged_invalid"

    def __init__(self) -> None:
        super().__init__(REASONS[self.incident_reason])


class TorAccessError(PermissionError):
    """Keep a typed cause for the journal and a safe message for the UI."""

    def __init__(self, stage: str, reason: str, cause: OSError) -> None:
        code = getattr(cause, "winerror", None)
        suffix = f" · Windows {code}" if code else f" · errno {cause.errno}" if cause.errno else ""
        super().__init__(f"{STEPS[stage]}{suffix}. {REASONS[reason]}")
        self.stage = stage
        self.incident_reason = reason
        if code:
            self.winerror = code
        elif cause.errno:
            self.errno = cause.errno

    @property
    def can_repair(self) -> bool:
        """Recognize both Win32 and CRT read denials without inventing a Windows code."""
        return self.incident_reason == "tor_read_denied" and (
            self.winerror == 5 or (not self.winerror and self.errno == errno.EACCES)
        )


@contextmanager
def tor_file_access(stage: str) -> Iterator[None]:
    """Differentiate an access denial from a sharing violation or invalid bundle."""
    try:
        yield
    except TorAccessError:
        raise
    except OSError as cause:
        code = getattr(cause, "winerror", None)
        if code in (32, 33):
            raise TorAccessError(stage, "tor_file_busy", cause) from cause
        if isinstance(cause, PermissionError) or code in (5, 740, 1314):
            reason = "tor_repair_denied" if stage.startswith("tor_repair") else "tor_read_denied"
            if stage == "tor_packaged":
                reason = "tor_packaged_denied"
            elif stage in ("tor_state", "tor_session"):
                reason = "tor_data_denied"
            elif stage == "tor_process":
                reason = "tor_process_denied"
            raise TorAccessError(stage, reason, cause) from cause
        raise
