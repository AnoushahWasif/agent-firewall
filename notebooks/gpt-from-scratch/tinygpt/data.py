"""The training text: MITRE ATT&CK descriptions (techniques, malware, tools, groups, campaigns,
mitigations), downloaded from a pinned commit and checked against a pinned SHA-256.

ATT&CK is MITRE's; its licence allows research and commercial use provided its copyright notice
and licence are reproduced (see NOTICE in this folder). The data itself isn't committed.
"""

import hashlib
import json
import re
import urllib.request
from pathlib import Path

COMMIT = "e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07"
SHA256 = "f92e8ec8b0e6f56fa310063332ba8f7524330ef51286c1b7e5315f4d2ee0b042"
URL = (
    f"https://raw.githubusercontent.com/mitre/cti/{COMMIT}/enterprise-attack/enterprise-attack.json"
)
MAX_BYTES = 80_000_000
TYPES = {"attack-pattern", "malware", "tool", "intrusion-set", "campaign", "course-of-action"}

LINK = re.compile(r"\[([^\]]{1,200})\]\((?:https?://)[^)\s]{1,500}\)")
CITATION = re.compile(r"\s?\(Citation: [^)]{1,300}\)")
CODE_TAG = re.compile(r"</?code>")
SPACES = re.compile(r"[ \t]+")


def download(dest: Path) -> Path:
    """The pinned file, fetched once; refused if its hash isn't the pinned one."""
    if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == SHA256:
        return dest
    with urllib.request.urlopen(URL, timeout=60) as response:  # noqa: S310 - fixed https URL
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("the ATT&CK file is larger than expected")
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("the ATT&CK file doesn't match the pinned SHA-256")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return dest


def clean(text: str) -> str:
    text = LINK.sub(r"\1", text)
    text = CITATION.sub("", text)
    text = CODE_TAG.sub("", text)
    return "\n".join(SPACES.sub(" ", line).strip() for line in text.splitlines()).strip()


def documents(raw: bytes) -> list[str]:
    """One cleaned description per current (not revoked, not deprecated) ATT&CK object."""
    bundle = json.loads(raw)
    docs = []
    for obj in bundle.get("objects", []):
        if obj.get("type") not in TYPES or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        text = clean(obj.get("description") or "")
        if len(text) >= 40:
            docs.append(text)
    return docs
