"""Fail if a sample manifest leaks local filesystem paths, names a
contributor by handle instead of DID, or points at anything but https URLs.
Used by the assemble job of deploy-pages.yml. Standard library only."""

import json
import re
import sys
from urllib.parse import urlsplit

# A local path anywhere except inside a URL path or a word: home, temp,
# cluster (scratch/project) and mount directories, ~/ and ~user/, drive
# letters (c:\ or D:/), UNC shares, file: URLs and relative ../ paths.
# Matched on the parsed strings, so JSON escapes (\u002f) can't hide one.
# A heuristic, not a guarantee.
LOCAL_PATH = re.compile(
    r"""(?i)(^|[^\w.:/-])(~[\w.-]*/|/(users|home|root|tmp|private|var|scratch|project|projappl|flash|mnt|media|volumes|opt|srv|data|content|workspace|run)/|[a-z]:[\\/]|\\\\|file:|\.\.[\\/])"""
)
# A home directory written without its leading slash ("Users/bob/clips",
# a path made relative to /), at the start or after a space, quote or
# bracket (never inside a URL path).
RELATIVE_HOME = re.compile(r"""(?:^|[\s"'(])(?:Users|home)/[^/\s]+/""")
DID = re.compile(r"did:[a-z]+:[A-Za-z0-9._:%-]+")
# A handle (a domain name) as a whole string or inside a dataset name.
HANDLE = re.compile(r"(?i)(?<![\w.-])[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}(?![\w-])")


def strings(value):
    """Every string in a parsed JSON value, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)


# Places a handle leaks outside the creator and name fields: a mention
# (@alice.example, not an e-mail address), a Bluesky profile URL by handle,
# an at:// URI whose authority is a handle rather than a DID.
HANDLE_IN_TEXT = re.compile(
    r"(?i)(?<![\w.])@[a-z0-9-]+(\.[a-z0-9-]+)+|/profile/(?!did:)[^/\s]+|at://(?!did:)[^/\s]+"
)
URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://\S+")
# A bare Bluesky-hosted handle anywhere ("clips by alice.bsky.social").
# Other domain handles can't be told from the domains and NSIDs manifests
# carry (consentvid.org, org.consentvid.video), so only this suffix is
# matched outside the creator, name and citeAs fields.
BSKY_HANDLE = re.compile(
    r"(?i)(?<![\w-])[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.bsky\.social(?![\w-])"
)


def handle_problems(manifest: dict) -> list[str]:
    """Manifests name contributors by DID; a handle (often a real name or
    domain) stays in every copy after the contributor withdraws."""
    out = []
    handles = []
    creators = manifest.get("creator") or []
    for c in creators if isinstance(creators, list) else [creators]:
        name = c.get("name") if isinstance(c, dict) else None
        if name is not None and not (isinstance(name, str) and DID.fullmatch(name)):
            out.append(f"creator name {name!r} is not a DID")
            if isinstance(name, str):
                handles.append(name.lower())
    for s in strings(manifest):
        if HANDLE_IN_TEXT.search(s) or BSKY_HANDLE.search(s):
            out.append(f"a handle in {s[:80]!r}")
    cite = manifest.get("citeAs")
    if isinstance(cite, str) and HANDLE.search(URL.sub(" ", cite)):
        out.append(f"citeAs {cite[:80]!r} contains a handle")
    name = manifest.get("name")
    if isinstance(name, str):
        lowered = name.lower()
        if HANDLE.search(name) or any(h in lowered or h.replace(".", "-") in lowered for h in handles):
            out.append(f"dataset name {name!r} contains a handle")
    return out


def problems(text: str) -> list[str]:
    try:
        manifest = json.loads(text)
    except ValueError as e:
        return [f"not JSON: {e}"]
    out = [
        f"contains a local path: {s!r}"
        for s in strings(manifest)
        if LOCAL_PATH.search(s) or RELATIVE_HOME.search(s)
    ]
    if not isinstance(manifest, dict):
        return [*out, "not a JSON object"]
    out += handle_problems(manifest)
    distribution = manifest.get("distribution")
    if not isinstance(distribution, list):
        return [*out, "no distribution list"]
    for fo in distribution:
        url = fo.get("contentUrl") if isinstance(fo, dict) else None
        if not (isinstance(url, str) and url.startswith("https://")):
            out.append(f"non-https contentUrl {url!r}")
        elif "@" in urlsplit(url).netloc:
            out.append("contentUrl with a user name or password")
    return out


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, encoding="utf-8") as f:
        found = problems(f.read())
    for p in found:
        print(f"{path}: {p}")
    sys.exit(1 if found else 0)
