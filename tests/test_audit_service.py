"""Tests for audit_service/main.py. They talk to a real server on 127.0.0.1.

Run: python -m pytest tests/
"""

import http.client
import json
import logging
import os
import pathlib
import re
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from importlib.metadata import version

import pytest
import uvicorn

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit_service"))
sys.path.insert(0, str(ROOT / "tests"))

import main as service  # noqa: E402  (audit_service/main.py)
from test_zip_validator import make_zip, patch_headers, special  # noqa: E402

TOKEN = "test-token"
MB = 1024 * 1024
GOOD = make_zip([("app/main.py", "print(1)\n"), ("logo.png", "p"), ("node_modules/x.js", "1")])


class Client:
    def __init__(self, port, temp_root):
        self.port, self.temp_root = port, temp_root

    def headers(self, **changes):
        headers = {"Host": f"127.0.0.1:{self.port}", "Origin": service.EXTENSION_ORIGIN,
                   "X-BrowseShield-Token": TOKEN}
        headers.update({name.replace("_", "-"): value for name, value in changes.items()})
        return {name: value for name, value in headers.items() if value is not None}

    def send(self, body=GOOD, method="POST", path="/audit/upload", chunked=False, **changes):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=150)
        connection.request(method, path, body=iter([body]) if chunked else body,
                           headers=self.headers(**changes), encode_chunked=chunked)
        response = connection.getresponse()
        text = response.read().decode()
        connection.close()
        return response, text

    def leftovers(self):
        return list(self.temp_root.iterdir())


@pytest.fixture
def start(tmp_path, monkeypatch):
    servers = []

    def _start(real_scan=False, **options):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        temp_root = tmp_path / "temp"
        temp_root.mkdir(exist_ok=True)
        if not real_scan:   # most tests are about the service; a real scan takes seconds
            monkeypatch.setattr(service, "scan_code", lambda project, work: ([], {
                "name": "stub", "status": "completed", "message": "", "details": []}))
        app = service.create_app(TOKEN, temp_root=temp_root, host=f"127.0.0.1:{port}", **options)
        server = uvicorn.Server(uvicorn.Config(app, log_level="trace"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]})
        thread.start()
        servers.append((server, thread, listener))
        while not server.started:
            time.sleep(0.01)
        return Client(port, temp_root)

    yield _start
    for server, thread, listener in servers:
        server.should_exit = True
        thread.join(10)
        listener.close()


@pytest.fixture
def client(start):
    return start()


# --- Uploads --------------------------------------------------------------------

def test_good_zip(client):
    response, text = client.send()
    result = json.loads(text)
    assert response.status == 200
    assert result["status"] == "accepted"
    assert "cannot find every vulnerability" in result["message"]
    assert [check["status"] for check in result["checks"]] == ["completed", "not_requested", "not_requested"]
    assert [check["name"] for check in result["checks"][1:]] == ["npm packages (npm audit)",
                                                                 "Python packages (pip-audit)"]
    age = datetime.now(timezone.utc) - datetime.fromisoformat(result["scanned_at"])
    assert timedelta(0) <= age < timedelta(minutes=1)
    assert result["rule_set"]["name"] == "BrowseShield local rules"
    assert (result["files_extracted"], result["entries_total"]) == (1, 3)
    assert result["skipped_files"] == ["logo.png"]
    assert result["skipped_folders"] == {"node_modules": 1}
    assert client.leftovers() == []


@pytest.mark.parametrize("body, code", [
    (make_zip([("../evil.py", "x")]), "path_traversal"),
    (make_zip([("/evil.py", "x")]), "absolute_path"),
    (make_zip([special("link.py", 0o120000)]), "special_file"),
    (make_zip([("zeros.txt", b"\0" * 10 * MB)]), "ratio_too_high"),
    (make_zip([(f"{i}.js", "") for i in range(5_001)]), "too_many_files"),
    (b"not a zip", "not_a_zip"),
    (b"", "not_a_zip"),
], ids=["traversal", "absolute", "symlink", "bomb", "too_many_files", "not_a_zip", "empty"])
# The ids matter: pytest puts them in an environment variable, and without them it would
# use the whole ZIP, which is too long for Windows.
def test_bad_zip_is_rejected_and_deleted(client, body, code):
    response, text = client.send(body)
    assert response.status == 422
    assert json.loads(text)["code"] == code
    assert client.leftovers() == []


@pytest.mark.parametrize("chunked", [False, True])   # chunked: no Content-Length at all
def test_upload_over_50_mb(client, chunked):
    try:
        response, text = client.send(b"\0" * (50 * MB + 1), chunked=chunked)
        assert (response.status, json.loads(text)["code"]) == (413, "zip_too_large")
    finally:
        assert client.leftovers() == []


def test_folder_is_really_used_then_deleted(client, monkeypatch):
    seen = []
    original = service.extract_zip

    def spy(zip_path, target, limits):
        result = original(zip_path, target, limits)
        seen.append((target / "app/main.py").read_text())
        return result

    monkeypatch.setattr(service, "extract_zip", spy)
    client.send()
    assert seen == ["print(1)\n"]
    assert client.leftovers() == []


def test_dropped_connection_is_cleaned_up_and_not_blocking(client):
    connection = socket.create_connection(("127.0.0.1", client.port))
    head = "".join(f"{name}: {value}\r\n" for name, value in client.headers().items())
    connection.sendall(f"POST /audit/upload HTTP/1.1\r\n{head}Content-Length: 1000\r\n\r\nabc".encode())
    for _ in range(500):
        if client.leftovers():
            break
        time.sleep(0.01)
    assert len(client.leftovers()) == 1
    assert client.send()[0].status == 409   # one upload at a time
    connection.close()
    for _ in range(500):
        if not client.leftovers():
            break
        time.sleep(0.01)
    assert client.leftovers() == []
    assert client.send()[0].status == 200


def test_failed_delete_is_reported(client, monkeypatch):
    monkeypatch.setattr(service, "delete_folder", lambda folder: False)
    response, text = client.send()
    assert (response.status, json.loads(text)["code"]) == (500, "cleanup_failed")


def test_leftover_of_a_scanner_is_reported(client, monkeypatch):
    def scan_code(project, work):
        raise service.LeftoverError

    monkeypatch.setattr(service, "scan_code", scan_code)
    response, text = client.send()
    assert (response.status, json.loads(text)["code"]) == (500, "cleanup_failed")
    assert client.leftovers() == []


def test_old_leftovers_are_deleted_at_start(tmp_path, start):
    temp_root = tmp_path / "temp"
    for name in ("browseshield-audit-old", "browseshield-audit-new", "other"):
        (temp_root / name).mkdir(parents=True)
    for name in ("browseshield-audit-old", "other"):
        os.utime(temp_root / name, (1, 1))
    client = start()
    assert sorted(p.name for p in client.leftovers()) == ["browseshield-audit-new", "other"]


# --- Who may call ------------------------------------------------------------------

@pytest.mark.parametrize("changes, status", [
    ({"Origin": "https://evil.example"}, 403),
    ({"Origin": "null"}, 403),
    ({"Origin": None}, 403),
    ({"Origin": "chrome-extension://" + "a" * 32}, 403),
    ({"Origin": service.EXTENSION_ORIGIN + ".evil.example"}, 403),
    ({"Host": "evil.example:8765"}, 403),   # DNS rebinding
    ({"Host": "localhost:8765"}, 403),
    ({"X_BrowseShield_Token": "wrong"}, 401),
    ({"X_BrowseShield_Token": None}, 401),
])
def test_wrong_caller(client, monkeypatch, changes, status):
    monkeypatch.setattr(service, "save_upload", lambda *a: pytest.fail("the body was read"))
    response, _ = client.send(**changes)
    assert response.status == status
    assert not [name for name, _ in response.getheaders() if name.lower().startswith("access-control")]


def test_website_preflight_is_refused(client):
    response, _ = client.send(b"", method="OPTIONS", Origin="https://evil.example",
                              X_BrowseShield_Token=None,
                              Access_Control_Request_Method="POST",
                              Access_Control_Request_Headers="x-browseshield-token")
    assert response.status == 403
    assert response.getheader("Access-Control-Allow-Origin") is None


@pytest.mark.parametrize("path", ["/", "/docs", "/redoc", "/openapi.json"])
def test_no_other_pages(client, path):
    assert client.send(b"", method="GET", path=path)[0].status == 404


def test_main_listens_on_loopback_only(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(service, "load_token", lambda: TOKEN)
    monkeypatch.setattr(service.uvicorn, "run", lambda app, **options: calls.append(options))
    service.main()
    assert (calls[0]["host"], calls[0]["port"]) == ("127.0.0.1", 8765)


def test_manifest_matches_the_service():
    import base64
    import hashlib
    manifest = json.loads((ROOT / "extension/manifest.json").read_text(encoding="utf-8"))
    digest = hashlib.sha256(base64.b64decode(manifest["key"])).hexdigest()[:32]
    assert service.EXTENSION_ORIGIN == "chrome-extension://" + "".join(chr(97 + int(c, 16)) for c in digest)
    assert manifest["host_permissions"] == [f"http://{service.HOST}:{service.PORT}/*"]


def test_token_is_created_once(tmp_path):
    path = tmp_path / "home" / "audit_token"
    token = service.load_token(path)
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
    assert service.load_token(path) == token
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    path.write_text("")
    assert service.load_token(path) not in ("", token)


# --- Privacy -------------------------------------------------------------------------

CANARY = "CANARY_SECRET_sk_live_1234567890"


def test_contents_never_reach_logs_or_answers(client, monkeypatch, caplog, capfd):
    caplog.set_level(logging.DEBUG)
    logging.getLogger("uvicorn").propagate = True
    secret_file = make_zip([("app/.env", f"KEY={CANARY}")], 0)
    bodies = [
        secret_file,
        secret_file.replace(b"KEY=", b"YEK="),                      # wrong checksum
        patch_headers(secret_file, 22, 24, "<L", 5),                # wrong size
        patch_headers(secret_file, 8, 10, "<H", 8),                 # stored text read as deflate
        patch_headers(secret_file, 6, 8, "<H", 1),                  # "encrypted"
        make_zip([("a.env", CANARY), ("../b.env", CANARY)], 0),
        make_zip([special("link.env", 0o120000, CANARY)], 0),
        make_zip([("zeros.txt", CANARY * 100_000)]),
        CANARY.encode() * 10,
        secret_file[:-10],
    ]
    answers = [client.send(body)[1] for body in bodies]
    assert [json.loads(text)["status"] for text in answers] == ["accepted"] + ["rejected"] * 9

    # An unexpected error whose own text quotes the project.
    def broken(*args):
        raise LookupError(f"could not parse {CANARY}")

    monkeypatch.setattr(service, "extract_zip", broken)
    response, text = client.send(secret_file)
    assert response.status == 500
    answers.append(text)
    answers.append(client.send(secret_file, Origin="https://evil.example")[1])

    output = capfd.readouterr()
    assert "Upload rejected: corrupt" in caplog.text   # the log was really captured
    assert "Upload failed: LookupError" in caplog.text
    for place in (*answers, caplog.text, output.out, output.err):
        assert CANARY not in place
        assert "app/.env" not in place or place in answers   # file names: answers only


def test_real_scan_answers_with_masked_findings(start, caplog):
    caplog.set_level(logging.DEBUG)
    client = start(real_scan=True)
    code = f'const password = "{CANARY}";\ndb.query("SELECT * FROM t WHERE p = \'{CANARY}\' AND id = " + id);\n'
    response, text = client.send(make_zip([("app.js", code), (".env", f"API_TOKEN={CANARY}\n")]))
    result = json.loads(text)
    assert response.status == 200
    assert sorted((f["file"], f["line"], f["category"]) for f in result["findings"]) == [
        (".env", 1, "secrets"), ("app.js", 1, "secrets"), ("app.js", 2, "sql")]
    assert (result["checks"][0]["tool"], result["checks"][0]["tool_version"]) == ("Semgrep", version("semgrep"))
    assert CANARY not in text
    assert CANARY not in caplog.text
    assert client.leftovers() == []


@pytest.mark.parametrize("header, called", [(None, False), ("no", False), ("true", False), ("yes", True)])
def test_online_checks_only_run_with_consent(client, monkeypatch, header, called):
    calls = []
    done = {"name": "n", "status": "completed", "message": "", "details": []}
    monkeypatch.setattr(service, "scan_npm", lambda *a: calls.append("npm") or ([], done))
    monkeypatch.setattr(service, "scan_pip", lambda *a: calls.append("pip") or ([], done))
    _, text = client.send(X_BrowseShield_Online=header)
    assert calls == (["npm", "pip"] if called else [])
    assert ("not_requested" in text) is not called


def test_no_outgoing_connections(client):
    connections = []
    main_thread = threading.get_ident()
    active = [True]

    def watch(event, args):   # Python calls this for every connect and name lookup
        if active[0] and event in ("socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"):
            connections.append((event, threading.get_ident() == main_thread))

    sys.addaudithook(watch)
    try:
        assert client.send()[0].status == 200
        assert client.send(b"bad")[0].status == 422
    finally:
        active[0] = False
    assert ("socket.connect", True) in connections            # the test's own request was seen
    assert [c for c in connections if not c[1]] == []         # the service made none
