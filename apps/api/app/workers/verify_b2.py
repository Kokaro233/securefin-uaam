import argparse
import json
from base64 import b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from os import environ
from uuid import uuid4

import httpx
from botocore.exceptions import ClientError

from app.deployment import secret
from app.integrations.storage.backblaze import BackblazeArchive


def verify():
    archive = BackblazeArchive(
        environ["B2_ENDPOINT"], environ["B2_BUCKET"], environ["B2_REGION"],
        int(environ["B2_RETENTION_DAYS"]), secret("B2_VERIFY_KEY_ID"), secret("B2_VERIFY_APPLICATION_KEY"),
    )
    with httpx.Client(timeout=8, trust_env=False, follow_redirects=False) as client:
        response = client.get("https://api.backblazeb2.com/b2api/v4/b2_authorize_account",
                              auth=(secret("B2_VERIFY_KEY_ID"), secret("B2_VERIFY_APPLICATION_KEY")))
        response.raise_for_status()
        allowed = response.json()["apiInfo"]["storageApi"]["allowed"]
        capabilities = set(allowed["capabilities"])
        if not {"writeFiles", "readFiles", "deleteFiles", "writeFileRetentions", "readFileRetentions"} <= capabilities:
            raise ValueError("Verification key requires real delete and retention permissions")
        buckets = allowed.get("buckets")
        if not buckets or {entry["name"] for entry in buckets} != {archive.bucket}:
            raise ValueError("Verification key must be restricted to the dedicated test bucket")
        if allowed.get("namePrefix") != "events/":
            raise ValueError("Verification key must be restricted to the audit prefix")
    event_id = uuid4()
    payload = json.dumps({"event_id": str(event_id), "timestamp": datetime.now(UTC).isoformat(),
                          "action": "WORM_ACCEPTANCE", "result": "FIXTURE"})
    checksum = sha256(payload.encode()).hexdigest()
    try:
        control_key = f"events/{event_id}/unlocked-control.json"
        control = archive.client.put_object(
            Bucket=archive.bucket, Key=control_key, Body=b"{}",
            ChecksumSHA256=b64encode(sha256(b"{}").digest()).decode(),
            ServerSideEncryption="AES256",
        )
        control_version = control["VersionId"]
        archive.client.delete_object(Bucket=archive.bucket, Key=control_key, VersionId=control_version)
        receipt = archive.store(event_id, payload, checksum)
        repeated = archive.store(event_id, payload, checksum)
        if receipt.version_id != repeated.version_id:
            raise RuntimeError("Archive retry created a different version")
        key = f"events/{event_id}/{checksum}.json"
        extended_until = receipt.retain_until + timedelta(seconds=60)
        archive.client.put_object_retention(
            Bucket=archive.bucket, Key=key, VersionId=receipt.version_id,
            Retention={"Mode": "COMPLIANCE", "RetainUntilDate": extended_until},
        )
        denied = []
        for operation, values in (
            ("delete_object", {}),
            ("put_object_retention", {"Retention": {
                "Mode": "COMPLIANCE", "RetainUntilDate": datetime.now(UTC) + timedelta(minutes=5),
            }}),
        ):
            try:
                getattr(archive.client, operation)(Bucket=archive.bucket, Key=key,
                                                  VersionId=receipt.version_id, **values)
            except ClientError as exc:
                if (exc.response["ResponseMetadata"]["HTTPStatusCode"] != 403
                        or exc.response["Error"]["Code"] != "AccessDenied"):
                    raise
                denied.append({"operation": operation, "status": 403, "code": "AccessDenied"})
            else:
                raise RuntimeError("Object Lock acceptance failed")
        verified = archive.store(event_id, payload, checksum)
        if verified.version_id != receipt.version_id or verified.retain_until < extended_until:
            raise RuntimeError("Locked version changed after rejection checks")
        versions = archive.client.list_object_versions(Bucket=archive.bucket, Prefix=key).get("Versions", [])
        version_ids = [item["VersionId"] for item in versions if item["Key"] == key]
        if verified.version_id not in version_ids:
            raise RuntimeError("Verified version missing from object version reconciliation")
        print(json.dumps({"event_id": str(event_id), "version_id": verified.version_id,
                          "sha256": checksum, "retention_mode": receipt.mode,
                          "retain_until": verified.retain_until.isoformat(),
                          "unlocked_delete_succeeded": True, "retention_extension_succeeded": True,
                          "observed_version_ids": version_ids, "delivery_semantics": "at-least-once",
                          "denied": denied, "timestamp": datetime.now(UTC).isoformat()}))
    finally:
        archive.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock-test-object", action="store_true", required=True)
    parser.parse_args()
    verify()
