"""mcp_start.sh installs from the project's files or stops.

It used to fall back to a hand-written pin list when both requirements.txt and
pyproject.toml were missing. That list had rotted to `fastmcp>=0.1.0`, like the
one `test_the_server_bootstrap_holds_no_hand_written_pin_list` guards against.
The script runs here against a stub interpreter, so nothing is installed and no
server starts.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent

# Logs its arguments and has no pydantic, like a venv nobody installed into.
STUB_PYTHON = """#!/bin/bash
echo "$*" >> "$CALLS"
[ "$1" != "-c" ]
"""


def _run_start_script(
    tmp_path: pathlib.Path, *files: str
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run a copy of mcp_start.sh beside `files`; return it and the calls made."""
    project = tmp_path / "project"
    bin_dir = project / ".venv" / "bin"
    bin_dir.mkdir(parents=True)
    script = project / "mcp_start.sh"
    shutil.copy(REPO / "mcp_start.sh", script)
    for name in files:
        (project / name).touch()
    (bin_dir / "activate").write_text(f'export VIRTUAL_ENV="{project}/.venv"\n')
    python = bin_dir / "python3"
    python.write_text(STUB_PYTHON)
    python.chmod(0o755)

    calls = tmp_path / "calls"
    # An empty HOME keeps the script away from the real ~/.env.
    home = tmp_path / "home"
    home.mkdir()
    result = subprocess.run(
        ["/bin/bash", str(script)],
        env={"PATH": "/usr/bin:/bin", "HOME": str(home), "CALLS": str(calls)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return result, calls.read_text().splitlines()


def test_it_stops_when_no_dependency_file_is_present(tmp_path: pathlib.Path) -> None:
    """No list to install from: exit non-zero, install nothing, start nothing."""
    result, calls = _run_start_script(tmp_path)

    assert result.returncode != 0
    assert not [c for c in calls if "pip install" in c]
    assert not [c for c in calls if "server.py" in c]
    # stdout belongs to the MCP protocol.
    assert result.stdout == ""
    assert "requirements.txt" in result.stderr
    assert "pyproject.toml" in result.stderr


@pytest.mark.parametrize(
    ("files", "source"),
    [
        (("requirements.txt", "pyproject.toml"), "-r {project}/requirements.txt"),
        (("pyproject.toml",), "{project}"),
    ],
)
def test_it_installs_from_the_file_that_is_present(
    tmp_path: pathlib.Path, files: tuple[str, ...], source: str
) -> None:
    """The one install call names the project's file, then the server starts."""
    result, calls = _run_start_script(tmp_path, *files)

    assert result.returncode == 0, result.stderr
    expected = source.format(project=tmp_path / "project")
    assert [c for c in calls if "pip install" in c] == [
        f"-m pip install --no-cache-dir {expected}"
    ]
    assert calls[-1] == "opnsense_mcp/server.py"
