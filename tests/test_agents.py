"""Tests for agent runner helpers."""

from agents.deadend_runner import _deadend_log_indicates_failure


def test_deadend_failure_heuristic_detects_rpc_error() -> None:
    """Deadend may exit 0 while logging a fatal initialization error."""

    log = "✗  Failed to initialize: RPC server not responding\n"
    assert _deadend_log_indicates_failure(log) is True


def test_deadend_failure_heuristic_clean_run() -> None:
    """Benign logs should not be flagged."""

    assert _deadend_log_indicates_failure("scan complete, no issues") is False


def test_deadend_failure_heuristic_raw_mode_error() -> None:
    """Raw mode error (no TTY) should be flagged as failure."""

    log = "ERROR Raw mode is not supported on the current process.stdin\n"
    assert _deadend_log_indicates_failure(log) is True


def test_deadend_failure_heuristic_config_not_found() -> None:
    """Config-not-found setup wizard should be flagged as failure."""

    log = "config.json not found. Follow these steps to setup your first LLM.\n"
    assert _deadend_log_indicates_failure(log) is True
