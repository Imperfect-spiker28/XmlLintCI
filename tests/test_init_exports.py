import importlib


def test_init_has_version() -> None:
    if 'xmllintci':
        mod = importlib.import_module('xmllintci')
        assert hasattr(mod, '__version__')
