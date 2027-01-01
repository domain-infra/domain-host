"""Host storage authority tests. The clock and all objects are synthetic."""

from datetime import UTC, datetime, timedelta

import pytest

from domain_host import expiration as expiry
from domain_host.expiration import Refused, Response, Result, expire
from domain_host.leases import Refused as PolicyRefused
from domain_host.retention import Retention

BUCKET = "sample-store"
PREFIX = "daily/"
POLICY = Retention(BUCKET, PREFIX, 90 * 86400)


START = datetime(2031, 1, 1, tzinfo=UTC)
END = START + timedelta(days=90)
KEY = PREFIX + "a" * 32


class Library:
    def __init__(self) -> None:
        self.rows: dict[str, list[dict[str, object]]] = {
            "Versions": [],
            "DeleteMarkers": [],
            "Uploads": [],
        }
        self.requests: list[str] = []
        self.versioned = True
        self.ignore = False
        self.duplicate = False
        self.lose_reply = False

    def add(self, role: str, name: str, stamp: datetime = START) -> None:
        upload = role == "Uploads"
        self.rows[role].append(
            {
                "Key": KEY,
                "UploadId" if upload else "VersionId": name,
                "Initiated" if upload else "LastModified": stamp,
            }
        )

    def get_bucket_versioning(self, **args: object) -> Response:
        assert args == {"Bucket": BUCKET}
        return {"Status": "Enabled" if self.versioned else "Suspended"}

    def page(self, role: str, token: str, args: dict[str, object]) -> dict[str, object]:
        assert args["Bucket"] == BUCKET and args["Prefix"] == PREFIX
        upload = role == "Uploads"
        assert args["MaxUploads" if upload else "MaxKeys"] == expiry.PAGE
        start = int(str(args.get(token, 0)))
        stop = start + expiry.PAGE
        more = stop < len(self.rows[role])
        result: dict[str, object] = {
            "Prefix": PREFIX,
            "IsTruncated": more,
            role: self.rows[role][start:stop],
        }
        if more:
            result.update(
                {"NextKeyMarker": KEY, "Next" + token: str(0 if self.duplicate else stop)}
            )
        return result

    def list_object_versions(self, **args: object) -> Response:
        result = self.page("Versions", "VersionIdMarker", args)
        if not result["IsTruncated"]:
            result["DeleteMarkers"] = self.rows["DeleteMarkers"]
        return result

    def list_multipart_uploads(self, **args: object) -> Response:
        return self.page("Uploads", "UploadIdMarker", args)

    def discard(self, args: dict[str, object], token: str) -> Response:
        assert (
            set(args) == {"Bucket", "Key", token}
            and args["Key"] == KEY
            and args["Bucket"] == BUCKET
        )
        self.requests.append(str(args[token]))
        if not self.ignore:
            for role, entries in self.rows.items():
                self.rows[role] = [item for item in entries if item.get(token) != args[token]]
        if self.lose_reply:
            raise TimeoutError("private object")
        return {}

    def delete_object(self, **args: object) -> Response:
        return self.discard(args, "VersionId")

    def abort_multipart_upload(self, **args: object) -> Response:
        return self.discard(args, "UploadId")


def test_exact_boundary_and_independent_versions():
    store = Library()
    for kind in store.rows:
        store.add(kind, "old-" + kind)
        store.add(kind, "fresh-" + kind, START + timedelta(seconds=1))
    assert expire(store, POLICY, now=END - timedelta(seconds=1)) == Result(0, 0, 0, 0)
    assert expire(store, POLICY, now=END) == Result(1, 0, 1, 1)
    assert store.requests == ["old-Versions", "old-Uploads"]
    assert expire(store, POLICY, now=END) == Result(0, 1, 0, 0)
    assert expire(store, POLICY, now=END) == Result(0, 0, 0, 0)
    assert len(store.requests) == 3
    assert all(len(values) == 1 for values in store.rows.values())


@pytest.mark.parametrize("kind", ["Uploads", "Versions"])
def test_continuation_and_bounded_deletion(kind: str, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(expiry, "PAGE", 2)
    monkeypatch.setattr(expiry, "BATCH", 3)
    store = Library()
    for i in range(7):
        store.add(kind, str(i))
    assert expire(store, POLICY, now=END).remaining == 4
    assert expire(store, POLICY, now=END).remaining == 1
    assert expire(store, POLICY, now=END).remaining == 0
    assert store.requests == [str(i) for i in range(7)]


@pytest.mark.parametrize(
    "error",
    ["scope", "bad-date", "missing", "duplicate", "clock", "versioning", "overflow", "cursor"],
)
def test_invalid_inventory_cannot_expire_even_valid_earlier_rows(
    error: str, monkeypatch: pytest.MonkeyPatch
):
    store = Library()
    store.add("Versions", "eligible")
    store.add("Uploads", "pending")
    bad = store.rows["Uploads"][0]
    if error == "scope":
        bad["Key"] = "another/" + KEY
    elif error == "bad-date":
        bad["Initiated"] = START.replace(tzinfo=None)
    elif error == "missing":
        bad["UploadId"] = "null"
    elif error == "duplicate":
        store.add("Uploads", "pending")
    elif error == "versioning":
        store.versioned = False
    elif error in ("cursor", "overflow"):
        monkeypatch.setattr(expiry, "PAGE", 1)
        store.add("Uploads", "more")
        if error == "overflow":
            monkeypatch.setattr(expiry, "MAX_PAGES", 1)
        else:
            store.duplicate = True
    with pytest.raises(Refused):
        expire(store, POLICY, now=END.replace(tzinfo=None) if error == "clock" else END)
    assert not store.requests


@pytest.mark.parametrize("lost", [True, False])
def test_uncertain_delete_requires_relisting(lost: bool):
    store = Library()
    store.add("Versions", "old")
    store.add("DeleteMarkers", "marker")
    store.ignore = not lost
    store.lose_reply = lost
    with pytest.raises(Refused, match="Workspace expiration refused"):
        expire(store, POLICY, now=END)
    assert store.requests == ["old"]
    store.ignore = store.lose_reply = False
    assert expire(store, POLICY, now=END).markers == int(lost)
    assert expire(store, POLICY, now=END).markers == int(not lost)


@pytest.mark.parametrize(
    ("bucket", "prefix", "seconds"),
    [
        ("bad..name", PREFIX, 1),
        (BUCKET, "", 1),
        (BUCKET, "../", 1),
        (BUCKET, "all.*/", 1),
        (BUCKET, PREFIX, 0),
        (BUCKET, PREFIX, True),
    ],
)
def test_invalid_policy(bucket: str, prefix: str, seconds: int):
    with pytest.raises(PolicyRefused):
        Retention(bucket, prefix, seconds)


def test_shorter_retention_is_explicit():
    store = Library()
    store.add("Versions", "short")
    policy = Retention(BUCKET, PREFIX, 7200)
    assert expire(store, policy, now=START + timedelta(seconds=7199)) == Result(0, 0, 0, 0)
    assert expire(store, policy, now=START + timedelta(seconds=7200)) == Result(1, 0, 0, 0)
