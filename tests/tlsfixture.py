"""Throwaway CA + server certificates generated with the openssl CLI (skipped when unavailable)."""
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading

HAVE_OPENSSL = shutil.which("openssl") is not None
REAL_CREATE_CONTEXT = ssl.create_default_context
_dir = None


def _openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def cert_dir():
    """Directory with ca.pem plus good.{pem,key} (SAN localhost/127.0.0.1) and other.{pem,key} (SAN other.example)."""
    global _dir
    if _dir and os.path.isdir(_dir):
        return _dir
    d = tempfile.mkdtemp(prefix="sword-tls-")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
             "-subj", "/CN=Sword Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash", cwd=d)
    for name, san in (("good", "DNS:localhost,IP:127.0.0.1"), ("other", "DNS:other.example")):
        _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}", cwd=d)
        with open(os.path.join(d, f"{name}.ext"), "w") as handle:
            handle.write(f"subjectAltName={san}\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n"
                         "authorityKeyIdentifier=keyid\nbasicConstraints=CA:FALSE\n")
        _openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", f"{name}.pem",
                 "-days", "2", "-extfile", f"{name}.ext", cwd=d)
    _dir = d
    return d


def cleanup():
    global _dir
    if _dir:
        shutil.rmtree(_dir, ignore_errors=True)
        _dir = None


def trusting_context():
    context = REAL_CREATE_CONTEXT()
    context.load_verify_locations(os.path.join(cert_dir(), "ca.pem"))
    return context


def serve_tls(testcase, cert_name, handler=None):
    """Accept one TLS connection on a random loopback port; returns the port."""
    d = cert_dir()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(d, f"{cert_name}.pem"), os.path.join(d, f"{cert_name}.key"))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    testcase.addCleanup(listener.close)

    def loop():
        try:
            conn, _ = listener.accept()
            with context.wrap_socket(conn, server_side=True) as tls:
                if handler:
                    handler(tls)
                else:
                    tls.recv(1)
        except (OSError, ssl.SSLError):
            pass

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    testcase.addCleanup(thread.join, 2)
    return listener.getsockname()[1]
