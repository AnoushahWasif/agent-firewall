"""The training text: MITRE ATT&CK descriptions (techniques, malware, tools, groups, campaigns,
mitigations), downloaded from a pinned commit and checked against a pinned SHA-256. Since #32,
also the descriptions of one year of CVE records, from a pinned commit of the official CVE list.

ATT&CK and CVE are MITRE's; both licences allow reuse provided MITRE's copyright notice and the
licence are reproduced (see NOTICE in this folder). The data itself isn't committed.
"""

import hashlib
import json
import re
import subprocess
import tempfile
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


CVE_REPO = "https://github.com/CVEProject/cvelistV5.git"
CVE_COMMIT = "3bdf4b7e610c2f879d97f6b34d9c5b6bb806c5c8"
CVE_YEAR = "2016"
CVE_SHA256 = "24137901e93accc43a4d28bf303f8ed8e43f77f201d13d3b4b0d508c1bc14c05"


def cve_description(record: dict) -> str | None:
    """The English description of a published CVE record, or None."""
    try:
        if record["cveMetadata"]["state"] != "PUBLISHED":
            return None
        descriptions = record["containers"]["cna"]["descriptions"]
    except (KeyError, TypeError):
        return None
    for entry in descriptions if isinstance(descriptions, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("value"), str):
            continue
        if str(entry.get("lang", "")).lower().startswith("en"):
            text = " ".join(entry["value"].split())
            return text if len(text) >= 40 else None
    return None


def cve_documents(folder: Path) -> list[str]:
    """One description per published record, in file-name order, exact repeats dropped: a
    repeat could land on both sides of the training/validation split."""
    seen: dict[str, None] = {}
    for path in sorted(folder.rglob("CVE-*.json")):
        try:
            text = cve_description(json.loads(path.read_bytes()))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if text is not None:
            seen.setdefault(text)
    return list(seen)


def _git(*args: str, cwd: Path) -> None:
    # Fixed arguments, no shell; git is already needed to work on this repository.
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, timeout=1800)  # noqa: S603, S607


def download_cves(dest: Path) -> Path:
    """One year's CVE descriptions as a JSON list, made once and refused if its hash isn't the
    pinned one. Only that year's folder is fetched (a partial, sparse checkout of the pinned
    commit, about 110 MB) instead of the whole list."""
    if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == CVE_SHA256:
        return dest
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        _git("init", "-q", cwd=repo)
        _git("fetch", "-q", "--depth", "1", "--filter=blob:none", CVE_REPO, CVE_COMMIT, cwd=repo)
        _git("sparse-checkout", "set", "--no-cone", f"cves/{CVE_YEAR}/", cwd=repo)
        _git("checkout", "-q", "FETCH_HEAD", cwd=repo)
        data = json.dumps(cve_documents(repo / "cves" / CVE_YEAR), ensure_ascii=False).encode()
    if hashlib.sha256(data).hexdigest() != CVE_SHA256:
        raise ValueError("the CVE descriptions don't match the pinned SHA-256")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return dest


def cve_documents_from(path: Path) -> list[str]:
    """The cached list written by download_cves."""
    docs = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(docs, list) or not all(isinstance(d, str) for d in docs):
        raise ValueError("the CVE file isn't a list of descriptions")
    return docs
