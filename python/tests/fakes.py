"""Key-shaped test data, assembled at run time so no key-like string is committed."""

import base64
import hashlib


def fake_private_key() -> str:
    begin = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    end = "-----END " + "OPENSSH PRIVATE KEY-----"
    return f"{begin}\nbm90LWEtcmVhbC1rZXk=\n{end}\n"


def fake_high_entropy() -> str:
    return base64.b64encode(hashlib.sha256(b"pluginspector-fixture").digest()).decode()[:40]
