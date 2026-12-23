"""Owned TLS endpoint and independent receipts for CIS orchestration tests."""

import argparse
import ipaddress
import json
import os
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CASES = {
    "success": (0, 2, True),
    "legacy-counts": (0, 2, True),
    "bad-metadata": (2, 0, False),
    "bad-count": (2, 0, False),
    "bad-host": (2, 0, False),
    "empty": (2, 0, False),
    "missing": (2, 0, False),
    "evidence-failure": (2, 0, False),
    "stale": (2, 1, False),
    "unreachable": (2, 1, False),
    "reject-first": (2, 1, False),
    "reject-last": (2, 2, False),
    "redirect": (2, 1, False),
    "wrong-ca": (2, 0, False),
    "invalid-token": (2, 1, False),
    "timeout-first": (2, 1, False),
    "timeout-last": (2, 2, True),
}
TOKEN = "test-only-token"


def token_for(case):
    return TOKEN + "-" + case


def private_write(path, text):
    path.write_text(text)
    path.chmod(0o600)


def certificate(root, stem):
    """Issue a short-lived server certificate from an owned ephemeral CA."""
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "CIS fixture CA " + stem),
        ]
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CIS fixture")])
    now = datetime.now(timezone.utc)
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    private_write(
        root / f"{stem}.pem",
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    )
    private_write(
        root / f"{stem}.crt",
        ca.public_bytes(
            serialization.Encoding.PEM,
        ).decode(),
    )
    private_write(
        root / f"{stem}-chain.crt",
        (
            cert.public_bytes(serialization.Encoding.PEM)
            + ca.public_bytes(serialization.Encoding.PEM)
        ).decode(),
    )


def setup(root):
    certificate(root, "server")
    certificate(root, "other")
    log = (root / "server.log").open("wb")
    try:
        process = subprocess.Popen(
            [sys.executable, __file__, "serve", str(root)],
            stdout=log,
            stderr=log,
            start_new_session=True,
        )
    finally:
        log.close()
    private_write(root / "server.pid", str(process.pid))
    ready = root / "server.json"
    for _attempt in range(100):
        if ready.exists():
            break
        if process.poll() is not None:
            raise RuntimeError("Owned TLS fixture did not start")
        time.sleep(0.05)
    else:
        raise RuntimeError("Owned TLS fixture readiness timed out")
    endpoint = json.loads(ready.read_text())
    for case in CASES:
        prepare_case(root, endpoint["port"], case)
    print(json.dumps(dict(cases=list(CASES), **endpoint)))


def metadata():
    return {
        "benchmark": "CIS Microsoft Windows Server 2019 Benchmark",
        "version": "5.0.1",
        "pdf_sha256": "a" * 64,
        "source_recommendations": 2,
        "rules": [
            {
                "rule_id": f"1.1.{index}",
                "title": f"Synthetic policy {index}",
                "assessment": "Automated",
                "profiles": ["Level 1 - Member Server"],
                "sections": {
                    "Description": (
                        "Independently authored orchestration fixture."
                    ),
                    "Audit": "Read the synthetic fixture value.",
                    "Remediation": "Set the reviewed synthetic fixture value.",
                },
            }
            for index in (1, 2)
        ],
    }


def prepare_case(root, port, case):
    directory = root / case
    directory.mkdir(mode=0o700)
    (directory / "staging").mkdir(mode=0o700)
    (directory / "evidence").mkdir(mode=0o700)
    source = metadata()
    private_write(directory / "metadata.json", json.dumps(source))
    for host in ("fixture_a", "fixture_b"):
        report = {
            "report_metadata": {
                "benchmark_name": source["benchmark"],
                "benchmark_version": "5.0.1",
                "source_pdf_sha256": "a" * 64,
                "profile": "Level 1 - Member Server",
                "target_build": "17763",
                "target_host": host,
                "execution_start": "2026-12-20T12:00:00Z",
                "execution_id": f"fixture-{case}-{host}",
                "assessment_scope": ("standalone_configuration_only"),
            },
            "coverage": {
                "source_recommendations": 2,
                "profile_recommendations": 2,
                "selected_recommendations": 2,
                "member_server": False,
                "complete_profile_selected": True,
            },
            "compliance_summary": {
                "total_controls": 2,
                "passed_controls": 0,
                "failed_controls": 0,
            },
            "control_results": [
                {
                    "rule_id": rule["rule_id"],
                    "title": rule["title"],
                    "category": "synthetic",
                    "status": "AUDITED",
                    "scored": False,
                    "configuration_status": "PASS",
                    "benchmark_version": "5.0.1",
                    "publisher_profile": "Level 1 - Member Server",
                    "current_value": 1,
                    "expected_value": 1,
                }
                for rule in source["rules"]
            ],
        }
        if case == "legacy-counts":
            for section in ("coverage", "compliance_summary"):
                for key, value in list(report[section].items()):
                    if isinstance(value, int) and not isinstance(value, bool):
                        report[section][key] = str(value)
        if host == "fixture_b":
            if case == "missing":
                continue
            if case == "bad-metadata":
                report["report_metadata"]["source_pdf_sha256"] = "b" * 64
            elif case == "bad-count":
                report["coverage"]["selected_recommendations"] = 1
            elif case == "bad-host":
                report["report_metadata"]["target_host"] = "foreign_inventory"
            elif case == "empty":
                report["control_results"] = []
        private_write(
            directory / "staging" / f"{host}-raw.json", json.dumps(report)
        )
    if case == "evidence-failure":
        (directory / "evidence").rmdir()
    settings = {
        "fixture_failure": case,
        "fixture_run": f"fixture-{case}",
        "backstage_api_url": f"https://127.0.0.1:{port}/{case}",
        "scan_id": f"scan-{case}",
        "ingest_token": "test-only-invalid"
        if case == "invalid-token"
        else token_for(case),
        "compliance_ca_path": str(
            root / ("other.crt" if case == "wrong-ca" else "server.crt")
        ),
        "compliance_ingest_timeout": 1 if case.startswith("timeout-") else 120,
    }
    private_write(directory / "case.yml", yaml.safe_dump(settings))


def serve(root):
    lock = threading.Lock()
    counts = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):  # pylint: disable=invalid-name
            case = self.path.split("/")[1]
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1024 * 1024:
                self.send_error(400)
                return
            rows = [
                json.loads(line)
                for line in self.rfile.read(length).splitlines()
            ]
            preamble, findings = rows[0], rows[1:]
            authorized = (
                self.headers.get("Authorization")
                == "Bearer " + token_for(case)
                and preamble.get("ingestToken") == token_for(case)
                and preamble.get("scanId") == "scan-" + case
            )
            with lock:
                counts[case] = counts.get(case, 0) + 1
                status = 201 if authorized else 401
                if case == "reject-first" and counts[case] == 1:
                    status = 403
                if case == "reject-last" and counts[case] == 2:
                    status = 403
                if case == "redirect":
                    status = 307
                record = {
                    "case": case,
                    "path": self.path,
                    "authorized": authorized,
                    "scan_id": preamble.get("scanId"),
                    "framework": preamble.get("framework"),
                    "certification": preamble.get("certification"),
                    "accepted": status == 201,
                    "status": status,
                    "finalize": preamble.get("finalize"),
                    "hosts": sorted({r["host"] for r in findings}),
                    "findings": len(findings),
                    "scored": [r["scored"] for r in findings],
                    "statuses": [r["status"] for r in findings],
                }
                with (root / "requests.jsonl").open("a") as stream:
                    stream.write(json.dumps(record) + "\n")
                (root / "requests.jsonl").chmod(0o600)
                delay = (
                    case == "timeout-first"
                    and counts[case] == 1
                    or case == "timeout-last"
                    and counts[case] == 2
                )
            if delay:
                time.sleep(3)
            self.send_response(status)
            if status == 307:
                self.send_header(
                    "Location",
                    "/redirect-followed/api/compliance/findings/ingest",
                )
            try:
                self.end_headers()
                self.wfile.write(b'{"detail":"sensitive-test-marker"}')
            except (BrokenPipeError, ssl.SSLError):
                # Expected when the caller times out after remote acceptance.
                pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(root / "server-chain.crt", root / "server.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    private_write(
        root / "server.json", json.dumps({"port": server.server_port})
    )
    server.serve_forever()


def verify(root, case, returncode, log_path):
    expected_rc, expected_posts, finalized = CASES[case]
    assert returncode == expected_rc, (case, returncode, expected_rc)
    log = log_path.read_text()
    for secret in (TOKEN, "test-only-invalid", "sensitive-test-marker"):
        assert secret not in log, (
            "Authorization or response leaked into child output"
        )
    assert "Synthetic policy" not in log, (
        "Assessment evidence or source metadata leaked through diff mode"
    )
    requests = []
    if (root / "requests.jsonl").exists():
        requests = [
            json.loads(line)
            for line in (root / "requests.jsonl").read_text().splitlines()
        ]
    assert not any(r["case"] == "redirect-followed" for r in requests)
    sent = [r for r in requests if r["case"] == case]
    assert len(sent) == expected_posts, (case, sent)
    assert sum(r["accepted"] and r["finalize"] for r in sent) == int(finalized)
    for index, request in enumerate(sent):
        assert request["hosts"] == ["fixture_a" if index == 0 else "fixture_b"]
        assert request["findings"] == 2
        assert request["scan_id"] == "scan-" + case
        assert request["framework"] == "CIS_BENCHMARK"
        assert request["certification"]["status"] == "uncertified"
        assert request["authorized"] == (case != "invalid-token")
        assert request["scored"] == [False, False]
        assert request["statuses"] == ["not_checked", "not_checked"]
    if sent:
        assert not sent[0]["finalize"]
    if expected_rc == 0:
        assert "fixture_completed=true" in log
        assert sent[-1]["finalize"]
    else:
        if case == "missing":
            boundary = (
                "Retain current-run raw receipts when evidence was requested"
            )
        elif case == "evidence-failure":
            boundary = "Retain source and execution provenance"
        elif case in {"stale", "unreachable"}:
            boundary = "Require all selected hosts"
        elif case in {"bad-metadata", "bad-count", "bad-host", "empty"}:
            boundary = "Normalize per-host files"
        else:
            boundary = "Report the failed confirmation"
        assert "fixture_failure_boundary=CIS | " + boundary in log
    directory = root / case
    assert not (directory / "staging").exists(), (
        "Token-bearing staging survived"
    )
    if case == "evidence-failure":
        assert not (directory / "evidence").exists()
        print(json.dumps({"case": case, "verified": True}))
        return
    assert (directory / "evidence/provenance.json").is_file()
    provenance_path = directory / "evidence/provenance.json"
    provenance = json.loads(provenance_path.read_text())
    expected_unreachable = (
        ["fixture_b"] if case in {"stale", "unreachable"} else []
    )
    expected_retrieved = (
        ["fixture_a"] + ([] if expected_unreachable else ["fixture_b"])
    )
    if case in {"missing", "evidence-failure"}:
        expected_normalized = []
    elif case in {"bad-metadata", "bad-count", "bad-host", "empty"}:
        expected_normalized = ["fixture_a"]
    else:
        expected_normalized = expected_retrieved
    assert provenance["retrieved_hosts"] == expected_retrieved
    assert provenance["normalized_hosts"] == expected_normalized
    assert provenance["completed_hosts"] == expected_normalized
    assert provenance["validation_failed_hosts"] == [
        host
        for host in expected_retrieved
        if host not in expected_normalized
    ]
    assert provenance["unreachable_hosts"] == expected_unreachable
    assert provenance["failed_hosts"] == [
        host
        for host in ["fixture_a", "fixture_b"]
        if host not in expected_normalized
    ]
    assert all(
        stat.S_IMODE(path.stat().st_mode) == 0o600
        for path in (directory / "evidence").iterdir()
        if path.is_file()
    )
    for path in (directory / "evidence").iterdir():
        assert TOKEN not in path.read_text()
        if path.name.endswith("-cff.json"):
            data = json.loads(path.read_text())
            host = path.name[: -len("-cff.json")]
            assert data["scan_metadata"]["host"] == host
            assert data["summary"]["total"] == 2
            assert data["summary"]["not_checked"] == 2
            assert data["summary"]["pass"] == 0
    assert not list((directory / "evidence").glob("*.ndjson"))
    assert not list((directory / "evidence").glob("*.post.json"))
    print(
        json.dumps(
            {
                "case": case,
                "posts": len(sent),
                "finalized": finalized,
                "verified": True,
            }
        )
    )


def owned_server_command(pid):
    """Return the command line for a live PID without assuming /proc exists."""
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


def stop(root):
    pid_path = root / "server.pid"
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
    port_path = root / "server.json"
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
        raise RuntimeError("Owned TLS listener survived cleanup")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "operation", choices=["setup", "serve", "verify", "stop"]
    )
    parser.add_argument("root", type=Path)
    parser.add_argument("case", nargs="?")
    parser.add_argument("returncode", type=int, nargs="?")
    parser.add_argument("log_path", type=Path, nargs="?")
    args = parser.parse_args()
    if args.operation == "verify":
        verify(args.root, args.case, args.returncode, args.log_path)
    else:
        {"setup": setup, "serve": serve, "stop": stop}[args.operation](
            args.root
        )


if __name__ == "__main__":
    main()
