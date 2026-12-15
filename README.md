# XmlLintCI

Zero-dependency XML, SVG, and config well-formedness plus XXE/DOCTYPE security linter for CI/CD.

## Rules
- `XL001`: Validates UTF-8 decoding and XML well-formedness via `xml.etree.ElementTree`.
- `XL002`: Flags `<!DOCTYPE` and `<!ENTITY` declarations (XXE / entity-expansion risk).
- `XL003`: Advisory check for missing `<?xml ...?>` declaration on `.xml` files.

## Quick Start

```bash
pip install -e .
xmllintci check . --format text
xmllintci check config.xml --strict --format json
```
