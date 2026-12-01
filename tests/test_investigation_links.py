"""Tests for Shareable Investigation Links (v2.1.0).

Pins the ?tab=&target= contract between the copy control, the one-shot
prefill applier, the allowlists, the real control IDs in public/index.html,
the zero-inline-handler hardening rule, and the 2.1.0 release version pins.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HTML = (REPO / "public" / "index.html").read_text()


def test_share_button_present_and_delegated():
    assert 'id="copyInvestigationLinkBtn"' in HTML
    assert 'aria-label="Copy shareable investigation link"' in HTML
    assert "addEventListener('click', copyInvestigationLink)" in HTML


def test_oneshot_prefill_applier():
    assert "function applyInvestigationFromURL()" in HTML
    assert "function copyInvestigationLink()" in HTML
    assert "__investigationLinkConsumed" in HTML
    assert "applyInvestigationFromURL();" in HTML


def test_tab_allowlisted_and_target_capped():
    assert "INVESTIGATION_TABS.includes(tab)" in HTML
    assert ".slice(0, 200)" in HTML


def test_no_autoscan_on_shared_link_open():
    # Prefill must never trigger a scan by itself.
    idx = HTML.index("function applyInvestigationFromURL()")
    end = HTML.index("function currentInvestigationTab()")
    body = HTML[idx:end]
    assert "runMultiPivotScan" not in body


def test_zero_inline_handlers():
    assert HTML.count("onclick") == 0


def test_serialized_ids_exist_in_html():
    for cid in ("targetInput", "targetTypeBadge", "copyInvestigationLinkBtn",
                "solCopyBtn", "pivotTab", "arsenalTab", "dorksTab",
                "casesTab", "courseTab", "forensicsTab"):
        assert f'id="{cid}"' in HTML, f"missing control #{cid}"


def test_version_pinned():
    assert "Zoth OSINT v2.1" in HTML
