"""Persistent TLS identity for the local onion service."""

from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
import ssl
import stat
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from enigma.common.address import validate_onion_host
from enigma.common.crypto import ALPN


def server_tls(data_dir: Path, hostname: str) -> tuple[ssl.SSLContext, bytes]:
    validate_onion_host(hostname)
    path = data_dir / "onion_tls.pem"
    data_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    if not path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
        certificate = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=825))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256())
        )
        with tempfile.NamedTemporaryFile(dir=data_dir, delete=False) as handle:
            staged = Path(handle.name)
            try:
                handle.write(certificate.public_bytes(serialization.Encoding.PEM))
                handle.write(key.private_bytes(serialization.Encoding.PEM,
                                                serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
                handle.flush()
                os.fsync(handle.fileno())
                handle.close()
                # Link only when absent so simultaneous startup cannot replace a live identity.
                try:
                    if os.name == "nt":
                        staged.rename(path)  # Windows rename refuses an existing destination.
                    else:
                        os.link(staged, path)
                except FileExistsError:
                    pass
            finally:
                staged.unlink(missing_ok=True)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Invalid Enigma TLS identity file")
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise PermissionError("Enigma TLS identity must be owned by the service with mode 0600")
    certificate = x509.load_pem_x509_certificate(path.read_bytes())
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if hostname not in names.get_values_for_type(x509.DNSName):
        raise ValueError("Enigma TLS identity belongs to another onion address")
    if certificate.not_valid_after_utc <= datetime.now(UTC):
        raise ValueError("Enigma TLS identity expired; issue a new identity and share the new server link")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    context.set_alpn_protocols([ALPN])
    context.load_cert_chain(path)
    return context, certificate.public_bytes(serialization.Encoding.DER)
