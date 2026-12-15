"""Core XML well-formedness and XXE/DOCTYPE/ENTITY security linter."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import xml.etree.ElementTree as ET

XML_EXTENSIONS = {".xml", ".svg", ".xsd", ".pom", ".plist"}
IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
DANGEROUS_DECL_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    message: str


@dataclass
class Report:
    target: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not any(f.severity == "error" for f in self.findings)


def _iter_xml_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if not target.is_dir():
        return []
    found: list[Path] = []
    for item in sorted(target.rglob("*")):
        rel = item.relative_to(target)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        if item.is_file() and item.suffix.lower() in XML_EXTENSIONS:
            found.append(item)
    return found


def lint_xml_path(target: Path) -> Report:
    if not target.exists():
        return Report(
            target=str(target),
            files_scanned=0,
            findings=[Finding("XL000", "error", str(target), f"Target not found: {target}")],
        )

    files = _iter_xml_files(target)
    findings: list[Finding] = []

    for xml_file in files:
        label = xml_file.name if target.is_file() else xml_file.relative_to(target).as_posix()
        try:
            text = xml_file.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            findings.append(Finding("XL001", "error", label, f"Invalid UTF-8 encoding: {exc}"))
            continue

        if DANGEROUS_DECL_RE.search(text):
            findings.append(
                Finding(
                    "XL002",
                    "error",
                    label,
                    "Forbidden <!DOCTYPE or <!ENTITY declaration detected (XXE/entity expansion risk).",
                )
            )

        if xml_file.suffix.lower() == ".xml" and not text.lstrip().startswith("<?xml"):
            findings.append(
                Finding("XL003", "warning", label, "XML file is missing '<?xml ...?>' declaration.")
            )

        try:
            ET.fromstring(text)
        except ET.ParseError as exc:
            findings.append(Finding("XL001", "error", label, f"Malformed XML: {exc}"))

    return Report(target=str(target), files_scanned=len(files), findings=findings)
