import asyncio
import json
import re
from base64 import b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import NamedTuple

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from app.integrations.storage.postgres_audit import ArchiveUnverified


class Receipt(NamedTuple):
    etag: str
    version_id: str
    checksum: str
    mode: str
    retain_until: datetime


class BackblazeArchive:
    def __init__(self, endpoint, bucket, region, days, key_id, application_key):
        match = re.fullmatch(r"https://s3\.([a-z0-9-]+)\.backblazeb2\.com", endpoint or "")
        if not match or match[1] != region or not bucket or not key_id or not application_key:
            raise ValueError("Configure the Backblaze endpoint, region, bucket and dedicated key")
        if not 1 <= days <= 3000:
            raise ValueError("Invalid Backblaze retention period")
        self.days, self.bucket = days, bucket
        self.client = boto3.client(
            "s3", endpoint_url=endpoint, region_name=region,
            aws_access_key_id=key_id, aws_secret_access_key=application_key,
            config=Config(signature_version="s3v4", connect_timeout=3, read_timeout=8,
                          retries={"total_max_attempts": 1}, proxies={},
                          s3={"addressing_style": "path"},
                          request_checksum_calculation="when_required",
                          response_checksum_validation="when_required"),
        )

    def store(self, event_id, payload, checksum):
        if len(payload.encode()) > 65536 or sha256(payload.encode()).hexdigest() != checksum:
            raise ArchiveUnverified
        key = f"events/{event_id}/{checksum}.json"
        event = json.loads(payload)
        if not isinstance(event, dict):
            raise ArchiveUnverified
        if event.get("event_id") != str(event_id):
            raise ArchiveUnverified
        timestamp = event.get("timestamp") or event.get("occurred_at")
        if not isinstance(timestamp, str):
            raise ArchiveUnverified
        event_time = datetime.fromisoformat(timestamp)
        if event_time.tzinfo is None:
            raise ArchiveUnverified
        minimum = (datetime.now(UTC) + timedelta(days=self.days, seconds=1)).replace(microsecond=0)
        required = event_time + timedelta(days=self.days)
        try:
            head = self.client.head_object(Bucket=self.bucket, Key=key)
        except ClientError as exc:
            if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 404:
                raise
            written = self.client.put_object(
                Bucket=self.bucket, Key=key, Body=payload.encode(), ContentType="application/json",
                ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=minimum,
                Metadata={"sha256": checksum}, ServerSideEncryption="AES256",
                ChecksumSHA256=b64encode(bytes.fromhex(checksum)).decode(),
            )
            version = written.get("VersionId")
        else:
            version = head.get("VersionId")
        if not version or version == "null":
            raise ArchiveUnverified
        read = self.client.get_object(Bucket=self.bucket, Key=key, VersionId=version)
        with read["Body"] as body:
            received = body.read(65537)
        if len(received) > 65536 or received != payload.encode() or sha256(received).hexdigest() != checksum:
            raise ArchiveUnverified
        retention = self.client.get_object_retention(Bucket=self.bucket, Key=key, VersionId=version)["Retention"]
        until = retention.get("RetainUntilDate")
        if (retention.get("Mode") != "COMPLIANCE" or until is None
                or until <= datetime.now(UTC) or until < required or not read.get("ETag")
                or read.get("VersionId") != version):
            raise ArchiveUnverified
        return Receipt(read["ETag"], version, checksum, "COMPLIANCE", until)

    async def write(self, event_id, payload, checksum):
        return await asyncio.to_thread(self.store, event_id, payload, checksum)

    def close(self):
        self.client.close()
