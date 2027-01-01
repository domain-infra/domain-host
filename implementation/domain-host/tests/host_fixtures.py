"""Synthetic archive store and codec for host and downstream conformance checks."""

import hashlib
import io
from pathlib import Path
from typing import BinaryIO, cast

from domain_archive import Description, Limits, Receipt
from domain_archive.s3 import Response

HEADER = b"age-encryption.org/v1\n"


class ObjectStore:
    def __init__(self, bucket: str):
        self.bucket = bucket

    data = b""
    parts = 0
    commits = 0
    reads = 0
    fault = ""

    def create_multipart_upload(self, **kwargs: object) -> Response:
        assert kwargs["Bucket"] == self.bucket
        return {"UploadId": "id"}

    def upload_part(self, **kwargs: object) -> Response:
        self.parts += 1
        self.data = cast(BinaryIO, kwargs["Body"]).read(1024)
        if self.fault == "outage":
            raise TimeoutError
        return {"ETag": "part"}

    def complete_multipart_upload(self, **kwargs: object) -> Response:
        self.commits += 1
        assert kwargs["IfNoneMatch"] == "*"
        if self.fault == "lost":
            raise TimeoutError
        return {"VersionId": "exact"}

    def head_object(self, **kwargs: object) -> Response:
        return {"VersionId": "exact"}

    def get_object(self, **kwargs: object) -> Response:
        assert kwargs["VersionId"] == "exact"
        self.reads += 1
        data = b"x" * len(self.data) if self.fault == "wrong" else self.data
        return {"VersionId": "exact", "ContentLength": len(data), "Body": io.BytesIO(data)}


class Codec:
    limits = Limits(entries=5, payload=4096, catalog=4096)

    def create(
        self, source: Path, output: Path, info: Description, *, recipients: Path
    ) -> Receipt:
        data = HEADER + (source / "selected").read_bytes()
        output.write_bytes(data)
        output.chmod(0o600)
        return Receipt(len(data), hashlib.sha256(data).hexdigest())

    def extract(
        self,
        archive: Path,
        expected: Receipt,
        destination: Path,
        *,
        identity: Path,
        description: Description,
    ) -> Description:
        destination.mkdir(mode=0o700)
        (destination / "selected").write_bytes(archive.read_bytes()[len(HEADER) :])
        return description
