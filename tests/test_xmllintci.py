from pathlib import Path

from xmllintci.linter import lint_xml_path


def test_valid_xml_passes(tmp_path: Path) -> None:
    xml = tmp_path / "config.xml"
    xml.write_text('<?xml version="1.0" encoding="utf-8"?>\n<config><enabled>true</enabled></config>\n', encoding="utf-8")

    report = lint_xml_path(tmp_path)
    assert report.passed
    assert report.files_scanned == 1
    assert report.findings == []


def test_flags_xxe_doctype_and_malformed_xml(tmp_path: Path) -> None:
    xxe = tmp_path / "xxe.xml"
    xxe.write_text(
        '<?xml version="1.0"?>\n<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n<root>&xxe;</root>\n',
        encoding="utf-8",
    )
    bad = tmp_path / "broken.svg"
    bad.write_text("<svg><circle></svg>", encoding="utf-8")

    report = lint_xml_path(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert not report.passed
    assert "XL001" in rule_ids
    assert "XL002" in rule_ids
