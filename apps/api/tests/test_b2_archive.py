import asyncio
import json
from base64 import b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO
from uuid import uuid4

import pytest
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber

from app.integrations.storage.backblaze import BackblazeArchive
from app.integrations.storage.postgres_audit import ArchiveUnverified


def test_b2_receipt_checks_locked_version_and_content():
    event_id = uuid4()
    payload = json.dumps({"event_id": str(event_id), "timestamp": datetime.now(UTC).isoformat()})
    checksum = sha256(payload.encode()).hexdigest()
    archive = BackblazeArchive("https://s3.us-west-004.backblazeb2.com", "fixture",
                               "us-west-004", 1, "fixture-key", "fixture-secret")
    key = f"events/{event_id}/{checksum}.json"
    try:
        with Stubber(archive.client) as stub:
            stub.add_client_error("head_object", service_error_code="404", http_status_code=404,
                                  expected_params={"Bucket": "fixture", "Key": key})
            stub.add_response("put_object", {"VersionId": "version-1"}, {
                "Bucket": "fixture", "Key": key, "Body": payload.encode(), "ContentType": "application/json",
                "ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": ANY,
                "Metadata": {"sha256": checksum}, "ServerSideEncryption": "AES256",
                "ChecksumSHA256": b64encode(bytes.fromhex(checksum)).decode(),
            })
            stub.add_response("get_object", {
                "Body": StreamingBody(BytesIO(payload.encode()), len(payload)),
                "ETag": "fixture-etag", "VersionId": "version-1",
            }, {"Bucket": "fixture", "Key": key, "VersionId": "version-1"})
            stub.add_response("get_object_retention", {"Retention": {
                "Mode": "COMPLIANCE", "RetainUntilDate": datetime.now(UTC) + timedelta(days=2),
            }}, {"Bucket": "fixture", "Key": key, "VersionId": "version-1"})
            receipt = asyncio.run(archive.write(event_id, payload, checksum))
            assert receipt.version_id == "version-1"
            assert receipt.checksum == checksum and receipt.mode == "COMPLIANCE"
            stub.assert_no_pending_responses()
        with pytest.raises(ArchiveUnverified):
            asyncio.run(archive.write(event_id, payload, "0" * 64))
        malformed = json.dumps({"event_id": str(event_id), "timestamp": 123})
        with pytest.raises(ArchiveUnverified):
            asyncio.run(archive.write(event_id, malformed, sha256(malformed.encode()).hexdigest()))
    finally:
        archive.close()


def test_b2_client_rejects_other_hosts_and_missing_credentials():
    for endpoint in ("https://s3.amazonaws.com", "http://s3.us-west-004.backblazeb2.com",
                     "https://s3.us-west-004.backblazeb2.com.evil.example"):
        with pytest.raises(ValueError):
            BackblazeArchive(endpoint, "fixture", "us-west-004", 1, "key", "secret")


@pytest.mark.parametrize("mode,expiry,content", [
    ("GOVERNANCE", 2, b"same"),
    ("COMPLIANCE", -1, b"same"),
    ("COMPLIANCE", 2, b"changed"),
])
def test_b2_rejects_wrong_retention_and_changed_content(mode, expiry, content):
    event_id = uuid4()
    payload = json.dumps({"event_id": str(event_id), "timestamp": datetime.now(UTC).isoformat()})
    checksum = sha256(payload.encode()).hexdigest()
    archive = BackblazeArchive("https://s3.us-west-004.backblazeb2.com", "fixture",
                               "us-west-004", 1, "fixture-key", "fixture-secret")
    key = f"events/{event_id}/{checksum}.json"
    received = payload.encode() if content == b"same" else content
    try:
        with Stubber(archive.client) as stub:
            stub.add_response("head_object", {"VersionId": "version-1"}, {"Bucket": "fixture", "Key": key})
            stub.add_response("get_object", {"Body": StreamingBody(BytesIO(received), len(received)),
                                           "ETag": "fixture", "VersionId": "version-1"},
                              {"Bucket": "fixture", "Key": key, "VersionId": "version-1"})
            if content == b"same":
                stub.add_response("get_object_retention", {"Retention": {
                    "Mode": mode, "RetainUntilDate": datetime.now(UTC) + timedelta(days=expiry),
                }}, {"Bucket": "fixture", "Key": key, "VersionId": "version-1"})
            with pytest.raises(ArchiveUnverified):
                asyncio.run(archive.write(event_id, payload, checksum))
            stub.assert_no_pending_responses()
    finally:
        archive.close()
