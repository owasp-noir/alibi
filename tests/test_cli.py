import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("args", [["--help"], ["history", "--help"], ["--version"]])
def test_help_and_version_skip_command_imports(args):
    # pytest has already imported the command modules while collecting tests.
    # Check in a fresh interpreter without putting a clock threshold on CI.
    probe = """
import sys
from alibi.cli import main

try:
    main()
finally:
    assert "alibi.collect" not in sys.modules
    assert "alibi.rules" not in sys.modules
"""
    subprocess.run([sys.executable, "-c", probe, *args], check=True,
                   cwd=Path(__file__).resolve().parents[1] / "src")
