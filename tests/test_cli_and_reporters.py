"""Tests for CLI commands, SARIF v2.1.0 output, and CI exit-code gates."""

from __future__ import annotations

import json
from pathlib import Path

from zero_leak_netaudit.cli import main

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_cli_sanitize_and_rehydrate_roundtrip(tmp_path: Path) -> None:
    src = FIXTURES_DIR / "cisco_core.cfg"
    sanitized_file = tmp_path / "sanitized.cfg"
    map_file = tmp_path / "map.json"
    restored_file = tmp_path / "restored.cfg"

    rc = main(
        [
            "sanitize",
            str(src),
            "--out",
            str(sanitized_file),
            "--map-out",
            str(map_file),
        ]
    )
    assert rc == 0
    san_text = sanitized_file.read_text(encoding="utf-8")
    assert "LabSyntheticRO2026" not in san_text
    assert "LAB-CORE-SW01" not in san_text
    assert "EDGE-NODE-01" in san_text

    rc2 = main(
        [
            "rehydrate",
            str(sanitized_file),
            "--map",
            str(map_file),
            "--out",
            str(restored_file),
        ]
    )
    assert rc2 == 0
    restored = restored_file.read_text(encoding="utf-8")
    assert "LAB-CORE-SW01" in restored
    assert "10.128.110.2" in restored
    # Secrets are NEVER stored in the reversible map and must stay redacted
    assert "LabSyntheticRO2026" not in restored


def test_cli_audit_sarif_valid_and_zero_secret_leak(tmp_path: Path) -> None:
    src = FIXTURES_DIR / "cisco_core.cfg"
    sarif_file = tmp_path / "report.sarif"

    rc = main(
        [
            "audit",
            str(src),
            "--format",
            "sarif",
            "--fail-on",
            "high",
            "--out",
            str(sarif_file),
        ]
    )
    assert rc == 2  # High/Critical findings trigger non-zero CI gate

    sarif_raw = sarif_file.read_text(encoding="utf-8")
    assert "LabSyntheticRO2026" not in sarif_raw
    assert "0822455D0A1606181C" not in sarif_raw

    doc = json.loads(sarif_raw)
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "zero-leak-netaudit"
    assert len(run["tool"]["driver"]["rules"]) >= 5
    assert len(run["results"]) >= 5
    first = run["results"][0]
    assert first["level"] in {"error", "warning", "note"}
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_cli_audit_markdown_json_and_demo(tmp_path: Path, capsys: object) -> None:
    src = FIXTURES_DIR / "paloalto_fw.set"
    md_out = tmp_path / "report.md"
    json_out = tmp_path / "report.json"

    assert main(["audit", str(src), "--format", "markdown", "--out", str(md_out)]) == 0
    assert "| Severity | Rule |" in md_out.read_text(encoding="utf-8")

    assert main(["audit", str(src), "--format", "json", "--out", str(json_out)]) == 0
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["vendor"] == "paloalto"

    text_out = tmp_path / "report.txt"
    assert main(["audit", str(src), "--format", "text", "--out", str(text_out)]) == 0
    assert "Detailed Findings:" in text_out.read_text(encoding="utf-8")

    assert main(["demo", "--fixtures-dir", str(FIXTURES_DIR)]) == 0
