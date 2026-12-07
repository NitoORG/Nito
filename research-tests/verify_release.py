import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def verify(artifact, signature, key, fingerprint, expected_hash):
    fingerprint = fingerprint.upper()
    if not re.fullmatch(r"[A-F0-9]{40}|[A-F0-9]{64}", fingerprint):
        raise ValueError("Supply the full primary key fingerprint without spaces")
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected_hash):
        raise ValueError("Expected SHA-256 must contain 64 hex digits")
    with tempfile.TemporaryDirectory(prefix="nito-release-") as tmp:
        home = Path(tmp)
        local = home / "artifact"
        calc = hashlib.sha256()
        with artifact.open("rb") as source, local.open("xb") as target:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                calc.update(chunk)
                target.write(chunk)
        if calc.hexdigest() != expected_hash.lower():
            raise ValueError("SHA-256 mismatch")
        common = ["gpg", "--no-options", "--homedir", tmp, "--batch", "--no-tty",
                  "--no-auto-key-retrieve", "--disable-dirmngr"]
        ring = home / "public.gpg"
        subprocess.run(common + ["--output", str(ring), "--dearmor", str(key.resolve())],
                       check=True, capture_output=True, timeout=60)
        sig = home / "signature.asc"
        shutil.copyfile(signature, sig)

        def inspect():
            cmd = common + ["--no-default-keyring", "--keyring", str(ring),
                            "--status-fd", "1", "--verify", str(sig), str(local)]
            proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=120)
            return proc.returncode, [s.split()[1:] for s in proc.stdout.splitlines()
                                     if s.startswith("[GNUPG:] ")]

        code, result = inspect()
        valid = [s for s in result if s and s[0] == "VALIDSIG"]
        bad = {"BADSIG", "ERRSIG", "REVKEYSIG", "EXPKEYSIG", "EXPSIG", "KEYEXPIRED", "SIGEXPIRED"}
        if code or len(valid) != 1 or len(valid[0]) != 11 or valid[0][-1] != fingerprint or any(
                s and s[0] in bad for s in result):
            raise ValueError("Signature did not validate with the expected primary key")
        print(f"PASS SHA-256 {calc.hexdigest()}")
        print(f"PASS signature primary={fingerprint} signer={valid[0][1]}")
        with local.open("ab") as target:
            target.write(b"\x00")
        code, result = inspect()
        if not code or not any(s and s[0] == "BADSIG" for s in result) or any(
                s and s[0] == "VALIDSIG" for s in result):
            raise ValueError("Expected BADSIG for modified copy")
        print("PASS one-byte change rejected by GnuPG (BADSIG)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Offline check of one Nito release and detached signature")
    for field in ("artifact", "signature", "public_key"):
        parser.add_argument(field, type=Path)
    parser.add_argument("--primary-fingerprint", required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        verify(args.artifact, args.signature, args.public_key, args.primary_fingerprint, args.sha256)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL: {error}")
