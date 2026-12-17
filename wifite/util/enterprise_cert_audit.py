"""Offline validation of an EAP server certificate against an explicit policy.

Certificates must already be available as PEM files. No network connection is
made, and this does not establish what any client actually validates.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys


_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def verify_certificate(certificate, ca_file, hostname, intermediates=None, timeout=10):
    """Verify trust, server purpose, validity period, and expected DNS name.

    OpenSSL's hostname rules apply, including its common-name fallback when no
    subject alternative name is present. Revocation is not checked.
    """
    if not isinstance(hostname, str) or not hostname or len(hostname) > 253:
        raise ValueError("expected hostname must be a DNS name")
    if not all(_HOST_LABEL.fullmatch(label) for label in hostname.rstrip(".").split(".")):
        raise ValueError("expected hostname must be a DNS name")
    executable = shutil.which("openssl")
    if executable is None:
        raise RuntimeError("OpenSSL is required")
    for path in (certificate, ca_file, intermediates):
        if path is not None and not os.path.isfile(path):
            raise ValueError("certificate and CA inputs must be existing files")
    command = [executable, "verify", "-CAfile", os.path.abspath(ca_file),
               "-no-CApath", "-no-CAstore", "-purpose", "sslserver",
               "-verify_hostname", hostname.rstrip(".")]
    if intermediates is not None:
        command += ["-untrusted", os.path.abspath(intermediates)]
    command.append(os.path.abspath(certificate))
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("OpenSSL verification could not complete") from error
    if result.returncode not in (0, 2):
        raise RuntimeError("OpenSSL could not perform certificate verification")
    return result.returncode == 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("certificate", help="server certificate in PEM format")
    parser.add_argument("--ca", required=True, help="trusted CA certificates in PEM format")
    parser.add_argument("--hostname", required=True, help="expected authentication-server DNS name")
    parser.add_argument("--intermediates", help="optional untrusted intermediate certificates in PEM format")
    args = parser.parse_args(argv)
    try:
        verified = verify_certificate(args.certificate, args.ca, args.hostname, args.intermediates)
    except (ValueError, RuntimeError) as error:
        print("certificate audit error: %s" % error, file=sys.stderr)
        return 2
    print("Certificate matches the supplied trust and hostname policy." if verified else
          "Certificate did not match the supplied trust and hostname policy.")
    return 0 if verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
