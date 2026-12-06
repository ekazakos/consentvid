"""The pre-deploy manifest check (.github/check_dataset.py): local paths,
handles and contentUrls that must never reach the published sample."""

import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("check_dataset_r2", ROOT / ".github" / "check_dataset.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cd = _load()
BASE = json.loads((ROOT / "web" / "dataset.json").read_text(encoding="utf-8"))


def _problems(mutate):
    m = copy.deepcopy(BASE)
    mutate(m)
    return cd.problems(json.dumps(m))


def test_the_published_sample_is_clean():
    assert cd.problems(json.dumps(BASE)) == []


@pytest.mark.parametrize(
    "path",
    [
        "/scratch/project_1/clips/a.mp4",
        "/Volumes/T7/PXL_20261106.mp4",
        "/mnt/data/a.mp4",
        "/opt/x/a.mp4",
        "/data/x/a.mp4",
        "/content/drive/a.mp4",
        "/workspace/a.mp4",
        "(/Users/bob/x)",
        "path=/home/bob/x",
        "~/clips/a.mp4",
        "~bob/a.mp4",
        "C:\\clips\\a.mp4",
        "..\\x",
        "../x",
        "file:///tmp/a.mp4",
        "Users/bob/clips/a.mp4",
        "(home/bob/a.mp4)",
        '"Users/bob/x"',
    ],
)
def test_local_paths_are_refused(path):
    assert _problems(lambda m: m.__setitem__("description", f"from {path}"))


@pytest.mark.parametrize(
    "text",
    [
        "mail me@uni.example",
        "see https://host.example/data/x and https://h.example/content/y",
        "~5 minutes",
        "v1.2..3",
        "https://host.example/Users/bob/x and https://h.example/home/bob/y",  # a URL path, not a local one
        "users/admins are listed",
        "records org.consentvid.videoV2 on consentvid.org, posted to bsky.social",
    ],
)
def test_ordinary_text_passes(text):
    assert _problems(lambda m: m.__setitem__("description", text)) == []


@pytest.mark.parametrize(
    "field, value",
    [
        ("description", "by @alice.bsky.social"),
        ("description", "https://bsky.app/profile/alice.bsky.social"),
        ("description", "at://alice.bsky.social/app.bsky.feed.post/3abc"),
        ("citeAs", "alice.bsky.social (2026). Some dataset. https://example.org"),
        ("description", "Clips by alice.bsky.social"),
        ("description", "with thanks to Bob.Example.bsky.social."),
        ("rai:dataCollection", "recorded by alice-b.bsky.social"),
    ],
)
def test_handles_are_refused(field, value):
    assert _problems(lambda m: m.__setitem__(field, value))


def test_content_url_with_credentials_is_refused():
    def mutate(m):
        m["distribution"][0]["contentUrl"] = "https://user:pw@host.example/x.mp4"

    assert _problems(mutate) == ["contentUrl with a user name or password"]
