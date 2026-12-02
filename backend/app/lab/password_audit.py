"""Password audit (hashcat). Approval required; results stored encrypted only.

Plaintext is never logged, returned or stored in the clear. The default cracker
invokes hashcat via an argument list (never a shell).
"""

import json
import os
import subprocess
import tempfile

from cryptography.fernet import Fernet
from sqlalchemy.orm import Session

from app.models import PasswordAudit
from app.scope_store import policy_from_session


class ApprovalRequired(PermissionError):
    pass


class MissingKey(RuntimeError):
    pass


class HashcatCracker:
    def __init__(
        self,
        binary: str = "hashcat",
        wordlist: str = "/usr/share/wordlists/rockyou.txt",
    ):
        self.binary = binary
        self.wordlist = wordlist

    def __call__(self, hashes: list[str]) -> list[dict]:
        with tempfile.TemporaryDirectory() as workdir:
            hash_file = os.path.join(workdir, "hashes.txt")
            with open(hash_file, "w", encoding="utf-8") as handle:
                handle.write("\n".join(hashes))
            potfile = os.path.join(workdir, "hashcat.potfile")
            subprocess.run(
                [
                    self.binary,
                    "-m",
                    "0",
                    "-a",
                    "0",
                    hash_file,
                    self.wordlist,
                    "--potfile-path",
                    potfile,
                    "--quiet",
                ],
                check=False,
                shell=False,
                timeout=3600,
                capture_output=True,
            )
            results = []
            if os.path.exists(potfile):
                with open(potfile, encoding="utf-8") as handle:
                    for line in handle:
                        line = line.strip()
                        if ":" in line:
                            hashed, plaintext = line.split(":", 1)
                            results.append(
                                {"hash": hashed, "plaintext": plaintext}
                            )
            return results


def run_audit(
    session: Session,
    *,
    target: str,
    hashes: list[str],
    approved: bool,
    approved_by: str,
    cracker,
    key: str,
) -> tuple[PasswordAudit, int]:
    if not approved:
        raise ApprovalRequired("password audit requires explicit approval")
    if not key:
        raise MissingKey("AUDIT_ENCRYPTION_KEY")

    policy_from_session(session).check(target)
    results = cracker(hashes)
    token = Fernet(key.encode()).encrypt(json.dumps(results).encode("utf-8")).decode()

    audit = PasswordAudit(
        target=target,
        status="completed",
        approved_by=approved_by,
        encrypted_results=token,
    )
    session.add(audit)
    session.commit()
    session.refresh(audit)
    return audit, len(results)
