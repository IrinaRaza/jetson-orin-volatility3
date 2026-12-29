"""Test helpers: make ``volatility3.plugins.jetson`` and ``rules`` importable without the vol CLI."""

import importlib.util
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO / "plugins"
TESTS_DIR = REPO / "tests"
sys.path.insert(0, str(REPO / "validation"))  # validation harnesses are importable by the tests
TOOLS_DIR = REPO / "tools"


def load_rules():
    """Import plugins/jetson/rules.py standalone (it has no Volatility dependency)."""
    spec = importlib.util.spec_from_file_location("jetson_rules", PLUGIN_DIR / "jetson" / "rules.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("jetson_rules", module)
    spec.loader.exec_module(module)
    return module


def enable_plugins():
    """Add the repository plugin directory to volatility3.plugins.__path__ (as --plugin-dirs does)."""
    import volatility3.plugins

    if str(PLUGIN_DIR) not in volatility3.plugins.__path__:
        volatility3.plugins.__path__.append(str(PLUGIN_DIR))


def load_harness():
    spec = importlib.util.spec_from_file_location("validate_pageowner", REPO / "validation" / "validate_pageowner.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("validate_pageowner", module)
    spec.loader.exec_module(module)
    return module
