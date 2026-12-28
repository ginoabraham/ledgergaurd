from __future__ import annotations

from pathlib import Path

from enterprise_ai_security.release_gate import check_required_files

ROOT = Path(__file__).resolve().parents[1]


def test_license_marked_not_for_claude() -> None:
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "NOT FOR CLAUDE" in text
    assert "Anthropic" in text


def test_credits_original_ledgerguard_repo() -> None:
    attribution = (ROOT / "ATTRIBUTION.md").read_text(encoding="utf-8")
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "ginoabraham/ledgergaurd" in attribution
    assert "ginoabraham/ledgergaurd" in notice


def test_required_files_present() -> None:
    assert check_required_files(ROOT) == []
