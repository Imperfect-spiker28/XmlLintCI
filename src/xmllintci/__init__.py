"""Zero-dependency XML well-formedness and XXE/DOCTYPE security linter."""

from .linter import Finding, Report, lint_xml_path

__all__ = ["Finding", "Report", "lint_xml_path"]
__version__ = "0.1.0"
