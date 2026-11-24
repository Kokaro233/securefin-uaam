from base64 import b64encode
from datetime import UTC, datetime
from typing import NamedTuple

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


class ArchiveUnverified(Exception):
    pass


class Receipt(NamedTuple):
    etag: str
    version_id: str
    retain_until: datetime


class Archive:
    def __init__(self, bucket, owner, region):
        if len(owner) != 12 or not owner.isascii() or not owner.isdigit():
            raise ValueError("Configure the audit bucket owner account ID")
        self.bucket = {"Bucket": bucket, "ExpectedBucketOwner": owner}
        self.s3 = boto3.client("s3", region_name=region, config=Config(
            signature_version="s3v4", connect_timeout=3, read_timeout=8,
            retries={"total_max_attempts": 1}, ignore_configured_endpoint_urls=True,
        ))

    def check_bucket(self):
        lock = self.s3.get_object_lock_configuration(**self.bucket)["ObjectLockConfiguration"]
        default = lock.get("Rule", {}).get("DefaultRetention", {})
        if lock.get("ObjectLockEnabled") != "Enabled" or default.get("Mode") != "COMPLIANCE":
            raise ArchiveUnverified
        if not (default.get("Days") or default.get("Years")):
            raise ArchiveUnverified

    def write(self, event_id, payload, digest):
        checksum = b64encode(bytes.fromhex(digest)).decode("ascii")
        key = f"events/{event_id}.json"
        try:
            written = self.s3.put_object(
                **self.bucket, Key=key, Body=payload.encode("utf-8"), ContentType="application/json",
                IfNoneMatch="*", ServerSideEncryption="AES256",
                ChecksumAlgorithm="SHA256", ChecksumSHA256=checksum,
            )
        except ClientError as exc:
            if exc.response["ResponseMetadata"]["HTTPStatusCode"] != 412:
                raise
            # A previous delivery may have written the object before acknowledging it.
            version = {}
        else:
            version_id = written.get("VersionId")
            if not version_id or version_id == "null":
                raise ArchiveUnverified
            version = {"VersionId": version_id}
        info = self.s3.head_object(**self.bucket, Key=key, ChecksumMode="ENABLED", **version)
        version_id, etag = info.get("VersionId"), info.get("ETag")
        retain_until = info.get("ObjectLockRetainUntilDate")
        if (
            not version_id or version_id == "null" or not etag
            or info.get("ChecksumSHA256") != checksum or info.get("ServerSideEncryption") != "AES256"
            or info.get("ObjectLockMode") != "COMPLIANCE" or not retain_until
            or retain_until <= datetime.now(UTC)
        ):
            raise ArchiveUnverified
        return Receipt(etag, version_id, retain_until)
