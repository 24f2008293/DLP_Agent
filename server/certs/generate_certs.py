"""Create the private CA, the Collector's TLS certificate, and (for mTLS) one
certificate per laptop. Works on Windows, no openssl needed.

    python server/certs/generate_certs.py                       # CA + server cert (localhost)
    python server/certs/generate_certs.py --host 192.168.1.20 --host collector-pc
    python server/certs/generate_certs.py --client POOKIE       # mTLS: certificate for one laptop

An existing CA is reused (so certificates already given out stay valid);
--new-ca replaces it, which invalidates every certificate it issued.

Output (in this folder):
    ca.crt       give this to every agent (config.yaml -> server.ca_cert)
    ca.key       keep private; only needed to issue new certificates
    server.crt   Collector's certificate
    server.key   Collector's private key, keep private
    clients/NAME.crt, clients/NAME.key   one laptop's mTLS certificate and key
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DLP Agent Dev CA")])

HERE = Path(__file__).resolve().parent


def _write_key(key, path: Path) -> None:
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))


def _write_cert(cert, path: Path) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _load_or_create_ca(out: Path, days: int, new: bool):
    key_p, crt_p = out / "ca.key", out / "ca.crt"
    if key_p.exists() and crt_p.exists() and not new:
        key = serialization.load_pem_private_key(key_p.read_bytes(), password=None)
        cert = x509.load_pem_x509_certificate(crt_p.read_bytes())
        return key, cert, False
    now = dt.datetime.now(dt.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(CA_NAME).issuer_name(CA_NAME)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write_key(key, key_p)
    _write_cert(cert, crt_p)
    return key, cert, True


def _issue(ca_key, ca_cert, cn: str, days: int, usage, names=None):
    now = dt.datetime.now(dt.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
    )
    if names:
        b = b.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return key, b.sign(ca_key, hashes.SHA256())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", action="append", default=[],
                        help="extra hostname or IP of the Collector machine (repeatable)")
    parser.add_argument("--client", metavar="NAME",
                        help="issue an mTLS client certificate for one laptop (e.g. its computer name)")
    parser.add_argument("--new-ca", action="store_true", help="replace the CA (invalidates old certificates)")
    parser.add_argument("--days", type=int, default=825)
    parser.add_argument("--out", type=Path, default=HERE)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    ca_key, ca_cert, created = _load_or_create_ca(args.out, args.days, args.new_ca)
    print(("Created new CA" if created else "Using existing CA") + f" in {args.out}")

    if args.client:
        cn = "".join(c for c in args.client if c.isalnum() or c in "-_.") or "agent"
        key, cert = _issue(ca_key, ca_cert, cn, args.days, ExtendedKeyUsageOID.CLIENT_AUTH)
        cdir = args.out / "clients"
        cdir.mkdir(exist_ok=True)
        _write_key(key, cdir / f"{cn}.key")
        _write_cert(cert, cdir / f"{cn}.crt")
        print(f"Client certificate for {cn}: {cdir / (cn + '.crt')} (+ .key; copy both to that laptop)")
        return

    names: list[x509.GeneralName] = []
    for h in ["localhost", "127.0.0.1", *args.host]:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            names.append(x509.DNSName(h))
    key, cert = _issue(ca_key, ca_cert, "dlp-collector", args.days, ExtendedKeyUsageOID.SERVER_AUTH, names)
    _write_key(key, args.out / "server.key")
    _write_cert(cert, args.out / "server.crt")
    print(f"Server certificate written for: {', '.join(['localhost', '127.0.0.1', *args.host])}")


if __name__ == "__main__":
    main()
