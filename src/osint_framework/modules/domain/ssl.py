"""SSL/TLS certificate analysis module."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.backends import default_backend

from ...core.base import BaseOSINTModule


class SSLModule(BaseOSINTModule):
    """Analyze SSL/TLS certificates for security issues."""

    def __init__(self, config: Any) -> None:
        super().__init__("domain_ssl", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        port = kwargs.get("port", 443)
        timeout = kwargs.get("timeout", 10)

        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((target, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=target) as ssock:
                    cert_binary = ssock.getpeercert(binary_form=True)
                    cipher = ssock.cipher()
                    version = ssock.version()

                    if cert_binary:
                        cert = x509.load_der_x509_certificate(cert_binary, default_backend())

                        # Extract SANs
                        sans = []
                        try:
                            ext = cert.extensions.get_extension_for_oid(
                                x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                            )
                            sans = [str(s) for s in ext.value]
                        except x509.ExtensionNotFound:
                            pass

                        # Check validity
                        now = datetime.utcnow()
                        not_before = cert.not_valid_before
                        not_after = cert.not_valid_after
                        days_until_expiry = (not_after - now).days

                        # Check for weak algorithms
                        signature_algorithm = cert.signature_algorithm_oid._name
                        weak_algorithms = ["md5", "sha1", "md2", "md4"]
                        is_weak = any(alg in signature_algorithm.lower() for alg in weak_algorithms)

                        data = {
                            "subject": str(cert.subject),
                            "issuer": str(cert.issuer),
                            "serial_number": str(cert.serial_number),
                            "not_before": not_before.strftime("%Y-%m-%d %H:%M:%S UTC"),
                            "not_after": not_after.strftime("%Y-%m-%d %H:%M:%S UTC"),
                            "days_until_expiry": days_until_expiry,
                            "expired": days_until_expiry < 0,
                            "subject_alternative_names": sans,
                            "signature_algorithm": signature_algorithm,
                            "weak_signature": is_weak,
                            "key_size": cert.public_key().key_size if hasattr(cert.public_key(), "key_size") else None,
                            "tls_version": version,
                            "cipher": {
                                "name": cipher[0] if cipher else None,
                                "version": cipher[1] if cipher else None,
                                "bits": cipher[2] if cipher else None,
                            },
                            "fingerprint_sha256": cert.fingerprint(x509.hashes.SHA256()).hex(),
                            "fingerprint_sha1": cert.fingerprint(x509.hashes.SHA1()).hex(),
                            "self_signed": cert.subject == cert.issuer,
                        }

                        return self.format_result(data)
                    else:
                        return self.format_result({}, ["No certificate presented"])

        except socket.timeout:
            return self.format_result({}, ["Connection timed out"])
        except socket.gaierror:
            return self.format_result({}, ["Could not resolve hostname"])
        except Exception as e:
            return self.format_result({}, [f"SSL analysis failed: {str(e)}"])
