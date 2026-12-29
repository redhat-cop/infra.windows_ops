"""Owned HTTP lifecycle service for compliance profile state tests."""

import argparse
import json
import os
import shutil
import signal
import ssl
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOKEN = "lifecycle-test-token"


def read_state(root):
    path = root / "state.json"
    if not path.exists():
        return {"profiles": {}}
    return json.loads(path.read_text())


def write_state(root, state):
    path = root / "state.json"
    path.write_text(json.dumps(state, indent=2, sort_keys=True))
    path.chmod(0o600)


def timestamp():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def setup(root, plain=False):
    write_state(root, {"profiles": {}})
    if not plain:
        cert_path = root / "server.crt"
        key_path = root / "server.key"
        if shutil.which("openssl") is None:
            raise RuntimeError(
                "OpenSSL is required for the lifecycle TLS fixture"
            )
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-subj", "/CN=127.0.0.1", "-days", "1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cert_path.chmod(0o600)
        key_path.chmod(0o600)
    log_name = "server-plain.log" if plain else "server.log"
    pid_name = "server-plain.pid" if plain else "server.pid"
    ready_name = "server-plain.json" if plain else "server.json"
    operation = "serve-plain" if plain else "serve"
    log = (root / log_name).open("wb")
    try:
        process = subprocess.Popen(
            [sys.executable, __file__, operation, str(root)],
            stdout=log,
            stderr=log,
            start_new_session=True,
        )
    finally:
        log.close()
    private_write(root / pid_name, str(process.pid))
    ready = root / ready_name
    for _attempt in range(100):
        if ready.exists():
            break
        if process.poll() is not None:
            raise RuntimeError("Owned lifecycle fixture did not start")
        time.sleep(0.05)
    else:
        raise RuntimeError("Owned lifecycle fixture readiness timed out")
    print(ready.read_text())


def private_write(path, text):
    path.write_text(text)
    path.chmod(0o600)


def serve(root, plain=False):
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def send_json(self, status, payload):
            body = b"" if payload is None else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1024 * 1024:
                return None
            try:
                return json.loads(self.rfile.read(length))
            except json.JSONDecodeError:
                return None

        def authorized(self):
            return self.headers.get("Authorization") == "Bearer " + TOKEN

        def do_POST(self):  # pylint: disable=invalid-name
            if not self.authorized():
                self.send_json(401, {"error": "invalid-token"})
                return
            body = self.read_json()
            if not isinstance(body, dict):
                self.send_json(400, {"error": "invalid-body"})
                return
            path = self.path.rstrip("/")
            with lock:
                state = read_state(root)
                profiles = state.setdefault("profiles", {})
                record = {"path": path, "body": body}
                if path == "/api/compliance/profiles/connect":
                    profile_id = body.get("profileId")
                    framework = body.get("framework")
                    version = body.get("version")
                    display_name = body.get("displayName")
                    if not all(
                        isinstance(value, str) and value
                        for value in (
                            profile_id, framework, version, display_name
                        )
                    ):
                        self.send_json(
                            400, {"error": "invalid-request-fields"}
                        )
                        return
                    profile = profiles.get(profile_id)
                    created = profile is None
                    changed = created
                    installed_at = timestamp()
                    if created:
                        profile = {
                            "framework": body.get("framework"),
                            "displayName": body.get("displayName"),
                            "connectionStatus": "connected",
                            "currentVersion": {
                                "version": body.get("version"),
                                "installedAt": installed_at,
                            },
                            "versionHistory": [
                                {
                                    "version": body.get("version"),
                                    "installedAt": installed_at,
                                    "previousVersion": None,
                                }
                            ],
                            "disconnectedAt": None,
                            "disconnectedBy": None,
                        }
                        profiles[profile_id] = profile
                    else:
                        previous_version = profile["currentVersion"]["version"]
                        requested_version = body.get("version")
                        if requested_version != previous_version:
                            changed = True
                            profile["versionHistory"].append(
                                {
                                    "version": requested_version,
                                    "installedAt": installed_at,
                                    "previousVersion": previous_version,
                                }
                            )
                            profile["currentVersion"] = {
                                "version": requested_version,
                                "installedAt": installed_at,
                            }
                        previous_framework = profile["framework"]
                        previous_name = profile["displayName"]
                        requested_framework = body.get(
                            "framework", previous_framework
                        )
                        requested_name = body.get("displayName", previous_name)
                        if (
                            requested_framework != previous_framework
                            or requested_name != previous_name
                        ):
                            changed = True
                            profile["framework"] = requested_framework
                            profile["displayName"] = requested_name
                        if profile["connectionStatus"] != "connected":
                            changed = True
                            profile["connectionStatus"] = "connected"
                            profile["disconnectedAt"] = None
                            profile["disconnectedBy"] = None
                    write_state(root, state)
                    record["profile"] = profile
                    record["changed"] = changed
                    status = 201 if changed else 200
                    record["status"] = status
                    self.send_json(status, profile)
                elif path == "/api/compliance/profiles/disconnect":
                    profile_id = body.get("profileId")
                    framework = body.get("framework")
                    if (
                        not isinstance(profile_id, str)
                        or not profile_id
                        or not isinstance(framework, str)
                        or not framework
                    ):
                        self.send_json(
                            400, {"error": "invalid-request-fields"}
                        )
                        return
                    profile = profiles.get(profile_id)
                    if profile is None:
                        self.send_json(404, {"error": "missing-profile"})
                        return
                    changed = profile["connectionStatus"] != "disconnected"
                    if changed:
                        profile["connectionStatus"] = "disconnected"
                        profile["disconnectedAt"] = timestamp()
                        profile["disconnectedBy"] = TOKEN
                        write_state(root, state)
                    status = 200 if changed else 204
                    record["profile"] = profile
                    record["changed"] = changed
                    record["status"] = status
                    self.send_json(
                        status, None if status == 204 else profile
                    )
                else:
                    self.send_json(404, {"error": "unknown-endpoint"})
                    return
                with (root / "requests.jsonl").open("a") as stream:
                    stream.write(json.dumps(record) + "\n")
                (root / "requests.jsonl").chmod(0o600)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if not plain:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            str(root / "server.crt"), str(root / "server.key")
        )
        server.socket = context.wrap_socket(server.socket, server_side=True)
    ready_name = "server-plain.json" if plain else "server.json"
    private_write(
        root / ready_name,
        json.dumps({"port": server.server_port}),
    )
    server.serve_forever()


def owned_server_command(pid):
    # Linux containers may not expose the expected BusyBox/procps command
    # format. Prefer /proc because AAP execution environments provide it.
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        if cmdline:
            return b" ".join(
                part for part in cmdline.split(b"\0") if part
            ).decode(errors="replace")
    except OSError:
        pass
    try:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "command="],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return ""
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def stop_one(root, pid_name, port_name):
    pid_path = root / pid_name
    if not pid_path.exists():
        return
    pid = int(pid_path.read_text())
    command = owned_server_command(pid)
    if command:
        if "serve" not in command or str(root) not in command:
            raise RuntimeError(
                "Refuse to signal a process outside the owned fixture"
            )
        os.kill(pid, signal.SIGTERM)
    port_path = root / port_name
    if port_path.exists():
        port = json.loads(port_path.read_text())["port"]
        for _attempt in range(100):
            try:
                with socket.create_connection(
                    ("127.0.0.1", port), timeout=0.1
                ):
                    pass
            except OSError:
                return
            time.sleep(0.05)
        raise RuntimeError("Owned lifecycle listener survived cleanup")


def stop(root):
    errors = []
    for pid_name, port_name in (
        ("server.pid", "server.json"),
        ("server-plain.pid", "server-plain.json"),
    ):
        try:
            stop_one(root, pid_name, port_name)
        except Exception as error:
            errors.append(error)
    if errors:
        raise RuntimeError("; ".join(str(error) for error in errors))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "operation",
        choices=["setup", "serve", "stop", "setup-plain", "serve-plain"],
    )
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    if args.operation == "setup":
        setup(args.root)
    elif args.operation == "serve":
        serve(args.root)
    elif args.operation == "setup-plain":
        setup(args.root, plain=True)
    elif args.operation == "serve-plain":
        serve(args.root, plain=True)
    else:
        stop(args.root)


if __name__ == "__main__":
    main()
