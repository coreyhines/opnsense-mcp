"""mcp_start.sh installs from the project's files or stops, off stdout.

It used to fall back to a hand-written pin list when both requirements.txt and
pyproject.toml were missing. That list had rotted to `fastmcp>=0.1.0`, like the
one `test_the_server_bootstrap_holds_no_hand_written_pin_list` guards against.
The script runs here against a stub interpreter, so nothing is installed and no
server starts.

stdout is the MCP channel: a client reads pip's `Collecting ...` there as a
broken JSON-RPC message. The stub is as chatty as the real installers, and
`_ensure_runtime_deps` in server.py is held to the same rule.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
from importlib import metadata

import pytest

from opnsense_mcp import server

REPO = pathlib.Path(__file__).resolve().parent.parent

# Logs its arguments. NO_PYDANTIC and NO_PIP make those lookups fail, like a
# venv nobody installed into. Installers print to stdout, as the real ones do.
STUB_PYTHON = """#!/bin/bash
echo "$*" >> "$CALLS"
case "$*" in
    "-c import pydantic") [ -z "$NO_PYDANTIC" ] ;;
    "-m pip --version") echo "pip 26.2"; [ -z "$NO_PIP" ] ;;
    "-m pip install"*) echo "Collecting something" ;;
    "-m ensurepip"*) echo "Looking in links" ;;
esac
"""


def _write_stub(python: pathlib.Path) -> None:
    """Put the stub interpreter at `python`."""
    python.write_text(STUB_PYTHON)
    python.chmod(0o755)


def _run_start_script(
    tmp_path: pathlib.Path, *files: str, dotenv: str = "", **stub_env: str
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
    _write_stub(bin_dir / "python3")

    calls = tmp_path / "calls"
    # A HOME of its own keeps the script away from the real ~/.env.
    home = tmp_path / "home"
    home.mkdir()
    (home / ".env").write_text(dotenv)
    result = subprocess.run(
        ["/bin/bash", str(script)],
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "CALLS": str(calls),
            **stub_env,
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return result, calls.read_text().splitlines()


def test_it_stops_when_no_dependency_file_is_present(tmp_path: pathlib.Path) -> None:
    """No list to install from: exit non-zero, install nothing, start nothing."""
    result, calls = _run_start_script(tmp_path, NO_PYDANTIC="1")

    assert result.returncode != 0
    assert not [c for c in calls if "pip install" in c]
    assert not [c for c in calls if "server.py" in c]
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
    result, calls = _run_start_script(tmp_path, *files, NO_PYDANTIC="1")

    assert result.returncode == 0, result.stderr
    expected = source.format(project=tmp_path / "project")
    assert [c for c in calls if "pip install" in c] == [
        f"-m pip install --no-cache-dir {expected}"
    ]
    assert calls[-1] == "opnsense_mcp/server.py"
    assert result.stdout == ""
    assert "Collecting something" in result.stderr


def test_ensurepip_stays_off_stdout(tmp_path: pathlib.Path) -> None:
    """A venv without pip gets one first, and that is as quiet on stdout."""
    result, calls = _run_start_script(
        tmp_path, "requirements.txt", NO_PYDANTIC="1", NO_PIP="1"
    )

    assert result.returncode == 0, result.stderr
    assert "-m ensurepip --upgrade --default-pip" in calls
    assert result.stdout == ""
    assert "Looking in links" in result.stderr


@pytest.mark.parametrize("files", [("requirements.txt", "pyproject.toml"), ()])
def test_a_healthy_venv_starts_without_installing(
    tmp_path: pathlib.Path, files: tuple[str, ...]
) -> None:
    """With pydantic present the script only starts the server.

    That holds without the dependency files too: they matter only to an install.
    """
    result, calls = _run_start_script(tmp_path, *files)

    assert result.returncode == 0, result.stderr
    assert calls == ["-c import pydantic", "opnsense_mcp/server.py"]
    assert result.stdout == ""


def test_a_printing_dotenv_stays_off_stdout(tmp_path: pathlib.Path) -> None:
    """~/.env is sourced as shell code, so a command in it can print.

    Its variables must still reach the script: NO_PYDANTIC triggers the install.
    """
    result, calls = _run_start_script(
        tmp_path, "requirements.txt", dotenv="echo from dotenv\nNO_PYDANTIC=1\n"
    )

    assert result.returncode == 0, result.stderr
    assert [c for c in calls if "pip install" in c]
    assert result.stdout == ""
    assert "from dotenv" in result.stderr


@pytest.mark.parametrize(
    ("files", "installed"),
    [
        (("requirements.txt",), "-r {root}/requirements.txt"),
        (("pyproject.toml",), "{root}"),
        ((), "fastmcp>=4"),
    ],
)
def test_the_server_bootstrap_stays_off_stdout(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    files: tuple[str, ...],
    installed: str,
) -> None:
    """Every install path of _ensure_runtime_deps, ensurepip included."""
    python = tmp_path / "python3"
    _write_stub(python)
    calls = tmp_path / "calls"
    root = tmp_path / "root"
    root.mkdir()
    for name in files:
        (root / name).touch()
    monkeypatch.setenv("CALLS", str(calls))
    monkeypatch.setenv("NO_PIP", "1")
    monkeypatch.setattr(sys, "executable", str(python))
    # None makes `import pydantic` raise ImportError.
    monkeypatch.setitem(sys.modules, "pydantic", None)
    monkeypatch.setattr(
        server, "_discover_project_root", lambda: root if files else None
    )
    monkeypatch.setattr(metadata, "requires", lambda _name: ["fastmcp>=4"])

    server._ensure_runtime_deps()

    out, err = capfd.readouterr()
    assert calls.read_text().splitlines() == [
        "-m pip --version",
        "-m ensurepip --upgrade --default-pip",
        f"-m pip install --no-cache-dir {installed.format(root=root)}",
    ]
    assert out == ""
    assert "Looking in links" in err
    assert "Collecting something" in err
