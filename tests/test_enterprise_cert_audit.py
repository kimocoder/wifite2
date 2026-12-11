import shutil
import subprocess
from unittest.mock import patch

import pytest

from wifite.util.enterprise_cert_audit import main, verify_certificate


@pytest.fixture
def certificates(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl is unavailable")
    ca_key, ca_cert = tmp_path / "ca.key", tmp_path / "ca.pem"
    key, request, cert = tmp_path / "server.key", tmp_path / "server.csr", tmp_path / "server.pem"
    extension = tmp_path / "extensions.cnf"
    extension.write_text("subjectAltName=DNS:radius.example.test\nextendedKeyUsage=serverAuth\n")
    commands = [
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
         "-out", str(ca_cert), "-days", "1", "-subj", "/CN=Test CA"],
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(request), "-subj", "/CN=radius.example.test"],
        ["openssl", "x509", "-req", "-in", str(request), "-CA", str(ca_cert), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(cert), "-days", "1", "-extfile", str(extension)],
    ]
    for command in commands:
        subprocess.run(command, check=True, capture_output=True, timeout=15)
    return cert, ca_cert


def test_trusted_certificate_and_expected_name(certificates):
    cert, ca = certificates
    assert verify_certificate(cert, ca, "radius.example.test")
    assert not verify_certificate(cert, ca, "wrong.example.test")


def test_rejects_untrusted_certificate(certificates, tmp_path):
    cert, _ = certificates
    other_ca = tmp_path / "other.pem"
    key = tmp_path / "other.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(other_ca), "-days", "1", "-subj", "/CN=Other CA"],
                   check=True, capture_output=True, timeout=15)
    assert not verify_certificate(cert, other_ca, "radius.example.test")


def test_cli_exit_statuses(certificates, capsys):
    cert, ca = certificates
    assert main([str(cert), "--ca", str(ca), "--hostname", "radius.example.test"]) == 0
    assert main([str(cert), "--ca", str(ca), "--hostname", "bad.example.test"]) == 1
    assert main([str(cert), "--ca", str(ca), "--hostname=bad..name"]) == 2
    assert "audit error" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["", "-option", "bad..name", "*.example.org", "a/b", "a" * 64 + ".test"])
def test_invalid_hostname_rejected(name, certificates):
    cert, ca = certificates
    with pytest.raises(ValueError):
        verify_certificate(cert, ca, name)


def test_timeout_is_not_reported_as_certificate_failure(certificates):
    cert, ca = certificates
    with patch("wifite.util.enterprise_cert_audit.subprocess.run", side_effect=subprocess.TimeoutExpired("openssl", 1)):
        with pytest.raises(RuntimeError, match="could not complete"):
            verify_certificate(cert, ca, "radius.example.test", timeout=1)
