"""The firewall's certificate is always verified, and nothing turns that off.

Each request carries an API key that controls the firewall. Verification used to
be off by default, so anyone on the path could read the key. These tests talk to
a real TLS server, because what matters is whether a request reached it.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
import re
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from opnsense_mcp import server
from opnsense_mcp.utils.api import OPNsenseClient, RequestError, TLSVerificationError
from opnsense_mcp.utils.registry import build_tools

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

KEY = "api-key-value"
SECRET = "api-secret-value"  # noqa: S105 - not a credential
REPO = Path(__file__).resolve().parent.parent


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


class _CA:
    """A throwaway certificate authority."""

    def __init__(self, folder: Path, name: str) -> None:
        self.folder = folder
        self.name = name
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.bundle = folder / f"{name}.pem"
        cert = self._sign(name, self.key, [], ca=True, days=30)
        self.bundle.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def _sign(
        self,
        subject: str,
        key: ec.EllipticCurvePrivateKey,
        names: list[x509.GeneralName],
        *,
        ca: bool,
        days: int,
    ) -> x509.Certificate:
        end = dt.datetime.now(dt.UTC) + dt.timedelta(days=days)
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(subject))
            .issuer_name(_name(self.name))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(end - dt.timedelta(days=60))
            .not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
        )
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName(names), False)
        return builder.sign(self.key, hashes.SHA256())

    def issue(self, *names: x509.GeneralName, days: int = 30) -> Path:
        """Write a server certificate and its key to one PEM file."""
        key = ec.generate_private_key(ec.SECP256R1())
        cert = self._sign("server", key, list(names), ca=False, days=days)
        path = self.folder / f"server-{cert.serial_number}.pem"
        path.write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
            + key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return path


class _Firewall:
    """A TLS server that records every request it receives."""

    def __init__(self, cert: Path) -> None:
        self.requests: list[tuple[str, str | None]] = []
        self.redirect_to: str | None = None
        self.answers: dict[str, object] = {}
        firewall = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                firewall.requests.append((self.path, self.headers.get("Authorization")))
                self.send_response(307 if firewall.redirect_to else 200)
                if firewall.redirect_to:
                    self.send_header("Location", firewall.redirect_to)
                path = self.path.partition("?")[0]
                body = json.dumps(firewall.answers.get(path, {})).encode()
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _answer  # noqa: N815 - names the base class calls

            def log_message(self, *args: object) -> None:
                """Stay quiet."""

        class Server(ThreadingHTTPServer):
            def handle_error(self, *args: object) -> None:
                """A refused handshake is what several tests want."""

        self.server = Server(("127.0.0.1", 0), Handler)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert)
        self.server.socket = self.context.wrap_socket(
            self.server.socket, server_side=True
        )
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


LOCALHOST = x509.DNSName("localhost")
LOOPBACK = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """No setting of the machine running the tests decides what is trusted."""
    for name in (
        "OPNSENSE_CA_BUNDLE",
        "OPNSENSE_SSL_VERIFY",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "OPNSENSE_USE_MOCK",
        "OPNSENSE_FIREWALL_LOG_ENDPOINT",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def ca(tmp_path: Path) -> _CA:
    """The private CA the operator trusts."""
    return _CA(tmp_path, "test-ca")


@pytest.fixture
def start() -> Iterator[Callable[[Path], _Firewall]]:
    """Start firewalls and stop them afterwards."""
    running: list[_Firewall] = []

    def _start(cert: Path) -> _Firewall:
        running.append(_Firewall(cert))
        return running[-1]

    yield _start
    for firewall in running:
        firewall.server.shutdown()
        firewall.server.server_close()


def _client(firewall: _Firewall, host: str = "localhost", **extra: Any) -> Any:
    return OPNsenseClient(
        {
            "firewall_host": f"{host}:{firewall.port}",
            "api_key": KEY,
            "api_secret": SECRET,
            **extra,
        }
    )


async def _refusal(client: OPNsenseClient, firewall: _Firewall) -> str:
    """The error of a refused call, after checking nothing was sent or leaked."""
    messages = []
    for call_class in ("read", "apply"):
        with pytest.raises(TLSVerificationError) as caught:
            await client._make_request("POST", "/api/x", call_class=call_class)
        messages.append(str(caught.value))
    assert firewall.requests == []
    for secret in (KEY, SECRET, client._get_basic_auth()):
        assert secret not in messages[0]
    assert messages[0] == messages[1]
    return messages[0]


@pytest.mark.parametrize("extra", [{}, {"verify_ssl": False}])
async def test_an_untrusted_certificate_gets_no_request(
    ca: _CA, start: Callable[[Path], _Firewall], extra: dict[str, Any]
) -> None:
    """The default, and the option that used to switch verification off."""
    firewall = start(ca.issue(LOCALHOST))
    message = await _refusal(_client(firewall, **extra), firewall)
    assert "OPNSENSE_FIREWALL_HOST" in message
    assert "OPNSENSE_CA_BUNDLE" in message


@pytest.mark.parametrize("call_class", ["read", "apply"])
async def test_a_private_ca_is_accepted_through_its_bundle(
    ca: _CA, start: Callable[[Path], _Firewall], call_class: str
) -> None:
    """OPNSENSE_CA_BUNDLE is the way to use a certificate of one's own."""
    firewall = start(ca.issue(LOCALHOST))
    client = _client(firewall, ca_bundle=str(ca.bundle))
    assert await client._make_request("GET", "/api/x", call_class=call_class) == {}
    assert [path for path, _ in firewall.requests] == ["/api/x"]


async def test_the_bundle_comes_from_the_environment_for_every_client(
    ca: _CA, start: Callable[[Path], _Firewall], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tool that builds its own client must trust the same CA."""
    monkeypatch.setenv("OPNSENSE_CA_BUNDLE", str(ca.bundle))
    firewall = start(ca.issue(LOCALHOST))
    assert await _client(firewall)._make_request("GET", "/api/x") == {}


async def test_another_ca_is_refused(
    ca: _CA, tmp_path: Path, start: Callable[[Path], _Firewall]
) -> None:
    """A valid bundle with the wrong CA does not fall back to anything."""
    firewall = start(ca.issue(LOCALHOST))
    other = _CA(tmp_path, "other-ca")
    message = await _refusal(_client(firewall, ca_bundle=str(other.bundle)), firewall)
    assert str(other.bundle) in message


@pytest.mark.parametrize("variable", ["REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"])
@pytest.mark.parametrize("with_bundle", [True, False])
async def test_only_our_own_setting_decides_what_is_trusted(
    ca: _CA,
    tmp_path: Path,
    start: Callable[[Path], _Firewall],
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    with_bundle: bool,
) -> None:
    """``requests`` prefers those variables to ``True`` and to a session value."""
    extra = {"ca_bundle": str(_CA(tmp_path, "other-ca").bundle)} if with_bundle else {}
    monkeypatch.setenv(variable, str(ca.bundle))
    firewall = start(ca.issue(LOCALHOST))
    await _refusal(_client(firewall, **extra), firewall)


async def test_a_wrong_host_name_is_refused(
    ca: _CA, start: Callable[[Path], _Firewall]
) -> None:
    """A trusted certificate for another name is somebody else's."""
    firewall = start(ca.issue(x509.DNSName("fw.example")))
    message = await _refusal(_client(firewall, ca_bundle=str(ca.bundle)), firewall)
    assert "OPNSENSE_FIREWALL_HOST" in message
    assert "IP address, and" not in message


async def test_an_ip_address_needs_a_certificate_that_lists_it(
    ca: _CA, start: Callable[[Path], _Firewall]
) -> None:
    """The error says that the address is the problem."""
    firewall = start(ca.issue(LOCALHOST))
    client = _client(firewall, "127.0.0.1", ca_bundle=str(ca.bundle))
    message = await _refusal(client, firewall)
    assert "OPNSENSE_FIREWALL_HOST is an IP address" in message

    listed = start(ca.issue(LOOPBACK))
    client = _client(listed, "127.0.0.1", ca_bundle=str(ca.bundle))
    assert await client._make_request("GET", "/api/x") == {}


async def test_an_expired_certificate_is_refused(
    ca: _CA, start: Callable[[Path], _Firewall]
) -> None:
    """The reason is the date, not the CA."""
    firewall = start(ca.issue(LOCALHOST, days=-1))
    message = await _refusal(_client(firewall, ca_bundle=str(ca.bundle)), firewall)
    assert "expired" in message
    assert "OPNSENSE_CA_BUNDLE" not in message


def _bad_bundle(kind: str, folder: Path) -> Path:
    path = folder / "bundle.pem"
    if kind == "directory":
        path.mkdir()
    elif kind == "empty":
        path.touch()
    elif kind == "text":
        path.write_text("not a certificate\n")
    elif kind == "broken":
        path.write_text(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        )
    elif kind == "unreadable":
        path.write_text("x")
        path.chmod(0)
        if _readable(path):
            pytest.skip("root reads every file")
    return path


def _readable(path: Path) -> bool:
    try:
        path.read_bytes()
    except OSError:
        return False
    return True


@pytest.mark.parametrize(
    "kind", ["missing", "directory", "empty", "text", "broken", "unreadable"]
)
def test_a_bad_ca_file_stops_the_server(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Never a fallback, neither to no verification nor to the public CAs."""
    bundle = _bad_bundle(kind, tmp_path)
    _server_env(monkeypatch, "fw.example")
    monkeypatch.setenv("OPNSENSE_CA_BUNDLE", str(bundle))
    with pytest.raises(SystemExit) as caught:
        server.get_opnsense_client({})
    assert f"OPNSENSE_CA_BUNDLE={bundle}" in str(caught.value)
    assert SECRET not in str(caught.value)


async def test_a_ca_file_that_disappears_later_is_an_error(
    ca: _CA, start: Callable[[Path], _Firewall]
) -> None:
    """``requests`` raises a bare OSError here, which some tools swallow."""
    firewall = start(ca.issue(LOCALHOST))
    client = _client(firewall, ca_bundle=str(ca.bundle))
    ca.bundle.unlink()
    message = await _refusal(client, firewall)
    assert f"OPNSENSE_CA_BUNDLE={ca.bundle}" in message


@pytest.mark.parametrize("same_host", [True, False])
async def test_redirects_are_not_followed(
    ca: _CA, start: Callable[[Path], _Firewall], same_host: bool
) -> None:
    """Neither the key nor the body of a write goes to another address."""
    firewall = start(ca.issue(LOCALHOST))
    other = start(ca.issue(LOCALHOST, LOOPBACK))
    target = (
        "/elsewhere"
        if same_host
        else f"https://user:hidden@127.0.0.1:{other.port}/elsewhere"
    )
    firewall.redirect_to = target
    client = _client(firewall, ca_bundle=str(ca.bundle))
    with pytest.raises(RequestError) as caught:
        await client._make_request("POST", "/api/x", json={"password": "p"})
    assert [path for path, _ in firewall.requests] == ["/api/x"]
    assert other.requests == []
    assert "hidden" not in str(caught.value)
    assert ("127.0.0.1" in str(caught.value)) is not same_host


async def test_no_tool_reports_success_over_an_unverified_connection(
    ca: _CA, start: Callable[[Path], _Firewall]
) -> None:
    """Some tools turn a failed read into an empty list, or into mock data."""
    firewall = start(ca.issue(LOCALHOST))
    client = _client(firewall)
    tools = build_tools(client)
    for name, params in {
        "interface_list": {},
        "arp": {},
        "dhcp": {},
        "get_logs": {},
        "fw_rules": {},
        "lldp": {},
    }.items():
        result = await tools[name].execute(params)
        assert result["status"] == "error", name
        assert "certificate" in str(result), name
    assert client._dhcp_provider is None
    # `system` reports the findings of a call that ran, one level down.
    system = (await tools["system"].execute({}))["system"]
    assert system["status"] == "error"
    assert "certificate" in system["error"]
    assert firewall.requests == []


LATER_READS = {
    "interface_list": {},
    "arp": {},
    "dhcp": {},
    "get_logs": {},
    "fw_rules": {"interface": "servers"},
}


@pytest.mark.parametrize("name", LATER_READS)
async def test_a_certificate_that_goes_bad_later_is_an_error(
    name: str, ca: _CA, start: Callable[[Path], _Firewall]
) -> None:
    """Backend and log endpoint are known by then, so other code meets it."""
    firewall = start(ca.issue(LOCALHOST))
    wan = {"device": "igb0", "identifier": "wan", "description": "WAN"}
    rule = {"uuid": "u", "interface": "servers", "action": "pass"}
    firewall.answers = {
        "/api/interfaces/overview/export": [wan],
        "/api/diagnostics/interface/get_arp": [],
        "/api/diagnostics/interface/get_ndp": [],
        "/api/diagnostics/firewall/log": [],
        "/api/kea/service/status": {"status": "running"},
        "/api/kea/leases4/search": {"rows": []},
        "/api/kea/leases6/search": {"rows": []},
        "/api/firewall/filter/searchRule": {"rows": [rule], "total": 1},
    }
    client = _client(firewall, ca_bundle=str(ca.bundle))
    good = await build_tools(client)[name].execute(LATER_READS[name])
    assert good["status"] == "success"

    firewall.context.load_cert_chain(ca.issue(LOCALHOST, days=-1))
    firewall.requests.clear()
    bad = await build_tools(client)[name].execute(LATER_READS[name])
    assert bad["status"] == "error"
    assert "expired" in str(bad)
    assert firewall.requests == []


def _server_env(monkeypatch: pytest.MonkeyPatch, host: str) -> None:
    monkeypatch.setenv("OPNSENSE_FIREWALL_HOST", host)
    monkeypatch.setenv("OPNSENSE_API_KEY", KEY)
    monkeypatch.setenv("OPNSENSE_API_SECRET", SECRET)


@pytest.mark.parametrize("value", ["false", "0", "no", "FALSE", "off"])
async def test_an_old_opt_out_is_ignored_with_one_warning(
    value: str,
    ca: _CA,
    start: Callable[[Path], _Firewall],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The server starts, says so once, and verifies."""
    firewall = start(ca.issue(LOCALHOST))
    _server_env(monkeypatch, f"localhost:{firewall.port}")
    monkeypatch.setenv("OPNSENSE_SSL_VERIFY", value)
    with caplog.at_level(logging.WARNING):
        client = server.get_opnsense_client({})
        await _refusal(client, firewall)
    named = [r for r in caplog.records if "OPNSENSE_SSL_VERIFY" in r.getMessage()]
    assert len(named) == 1


@pytest.mark.parametrize("value", [None, "", "true", "1"])
def test_no_warning_without_an_opt_out(
    value: str | None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A setting that agrees with what happens needs no attention."""
    _server_env(monkeypatch, "fw.example")
    if value is not None:
        monkeypatch.setenv("OPNSENSE_SSL_VERIFY", value)
    with caplog.at_level(logging.WARNING):
        server.get_opnsense_client({})
    assert "OPNSENSE_SSL_VERIFY" not in caplog.text


def test_building_a_client_leaves_the_stdlib_default_context_alone() -> None:
    """Other libraries in the process must keep verifying certificates."""
    before = ssl.create_default_context
    OPNsenseClient({"firewall_host": "fw.example", "api_key": "k", "api_secret": "s"})
    assert ssl.create_default_context is before
    assert ssl.create_default_context().verify_mode == ssl.CERT_REQUIRED


_OFF_SWITCH = re.compile(
    r"""verify\s*=\s*False
    | \bCERT_NONE\b
    | _create_unverified_context
    | check_hostname\s*=\s*False
    | disable_warnings
    | InsecureRequestWarning
    | ["']?verify_ssl["']?\s*[:=]\s*(False|false)
    | OPNSENSE_SSL_VERIFY\s*[=:]\s*["']?(false|0|no|off)
    | --insecure\b
    | --no-check-certificate
    | \bcurl\b[^\n]*\s-[a-zA-Z]*k[a-zA-Z]*\s
    | -[a-zA-Z]*k\s+-sS
    """,
    re.VERBOSE | re.IGNORECASE,
)


def test_no_file_in_the_repository_switches_verification_off() -> None:
    """Code, scripts, docs and examples alike: a copied example is a setting."""
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO, capture_output=True, text=True, check=True
    ).stdout.split("\0")
    found = []
    for name in filter(None, listed):
        path = REPO / name
        if path == Path(__file__).resolve() or not path.is_file():
            continue
        text = path.read_bytes().decode("utf-8", "replace")
        found += [f"{name}: {match[0]}" for match in _OFF_SWITCH.finditer(text)]
    assert found == []
