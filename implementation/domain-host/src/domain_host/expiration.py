"""Storage-side lifecycle for the dedicated workspace archive bucket only."""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol, cast

from domain_host.retention import Retention

PAGE = 256
MAX_PAGES = 128
BATCH = 256

type Response = Mapping[str, object]


class Storage(Protocol):
    """Use a principal dedicated to version inventory and exact expiration."""

    def get_bucket_versioning(self, **args: object) -> Response: ...
    def list_object_versions(self, **args: object) -> Response: ...
    def list_multipart_uploads(self, **args: object) -> Response: ...
    def delete_object(self, **args: object) -> Response: ...
    def abort_multipart_upload(self, **args: object) -> Response: ...


class Refused(Exception):
    """An incomplete or inconsistent inventory is never a deletion plan."""


def check(ok: bool) -> None:
    if not ok:
        raise Refused


def opaque(value: object) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 1024
        or not value.isascii()
        or not value.isprintable()
        or value.strip() != value
        or value.lower() == "null"
    ):
        raise Refused
    return value


def key(policy: Retention, value: object) -> str:
    name = opaque(value)
    check(re.fullmatch(re.escape(policy.prefix) + "[a-f0-9]{32}", name) is not None)
    return name


@dataclass(frozen=True, repr=False)
class Object:
    key: str
    identifier: str
    timestamp: datetime
    kind: str


@dataclass(frozen=True)
class Result:
    versions: int
    markers: int
    uploads: int
    remaining: int


def pages(client: Storage, policy: Retention, *, multipart: bool) -> Iterator[Object]:
    cursor = "UploadIdMarker" if multipart else "VersionIdMarker"
    fetch = client.list_multipart_uploads if multipart else client.list_object_versions
    limit = "MaxUploads" if multipart else "MaxKeys"
    kinds = ("Uploads",) if multipart else ("Versions", "DeleteMarkers")
    parameters: dict[str, object] = {"Bucket": policy.bucket, "Prefix": policy.prefix, limit: PAGE}
    seen: set[tuple[str, str]] = set()
    for _ in range(MAX_PAGES):
        data = fetch(**parameters)
        check(data.get("Prefix") == policy.prefix and type(data.get("IsTruncated")) is bool)
        check(not data.get("CommonPrefixes"))
        count = 0
        for kind in kinds:
            raw = data.get(kind, [])
            check(type(raw) is list)
            for row in cast(list[Response], raw):
                count += 1
                check(count <= PAGE)
                timestamp = row["Initiated" if multipart else "LastModified"]
                if not isinstance(timestamp, datetime) or timestamp.utcoffset() != timedelta(0):
                    raise Refused
                name = key(policy, row["Key"])
                token = opaque(row["UploadId" if multipart else "VersionId"])
                yield Object(name, token, timestamp, kind)
        if not data["IsTruncated"]:
            return
        next_pair = (key(policy, data["NextKeyMarker"]), opaque(data["Next" + cursor]))
        check(count > 0 and next_pair not in seen)
        seen.add(next_pair)
        parameters["KeyMarker"], parameters[cursor] = next_pair
    raise Refused


def inventory(client: Storage, policy: Retention) -> list[Object]:
    check(client.get_bucket_versioning(Bucket=policy.bucket).get("Status") == "Enabled")
    items = [*pages(client, policy, multipart=False), *pages(client, policy, multipart=True)]
    check(
        len({(item.key, item.identifier, item.kind == "Uploads") for item in items}) == len(items)
    )
    return items


def expire(client: Storage, policy: Retention, *, now: datetime) -> Result:
    """Consider age independently per immutable version, marker and upload ID."""
    try:
        check(now.tzinfo is UTC)
        cutoff = now - timedelta(seconds=policy.seconds)
        before = inventory(client, policy)
        due = [item for item in before if item.timestamp <= cutoff]
        # Remove older data first. Never uncover an older version by removing a marker.
        due.sort(key=lambda item: (item.kind == "DeleteMarkers", item.timestamp))
        # A provider can acknowledge a delete before it is visible. Re-list before
        # ever retiring the marker that hides those data versions.
        older = {i.key for i in due if i.kind == "Versions"}
        chosen = [i for i in due if i.kind != "DeleteMarkers" or i.key not in older][:BATCH]
        for item in chosen:
            if item.kind == "Uploads":
                client.abort_multipart_upload(
                    Bucket=policy.bucket, Key=item.key, UploadId=item.identifier
                )
            else:
                client.delete_object(Bucket=policy.bucket, Key=item.key, VersionId=item.identifier)
        if chosen:
            after = set(inventory(client, policy))
            check(not after.intersection(chosen))
            check(set(before).difference(chosen) <= after)
        return Result(
            sum(i.kind == "Versions" for i in chosen),
            sum(i.kind == "DeleteMarkers" for i in chosen),
            sum(i.kind == "Uploads" for i in chosen),
            len(due) - len(chosen),
        )
    except Exception:
        raise Refused("Workspace expiration refused") from None
