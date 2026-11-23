import asyncio
from uuid import uuid4

import boto3
from botocore.stub import Stubber

from app.integrations.ses.mailer import SesMailer


def test_ses_send_and_redacted_delivery_failure(monkeypatch, caplog):
    client = boto3.client("ses", region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    subject, body = "Verify your SecureFin email", "Your SecureFin verification code is 765432."
    params = {
        "Source": "sender@example.org", "Destination": {"ToAddresses": ["recipient@example.org"]},
        "Message": {"Subject": {"Data": subject, "Charset": "UTF-8"},
                    "Body": {"Text": {"Data": body, "Charset": "UTF-8"}}},
    }
    monkeypatch.setattr("app.integrations.ses.mailer.boto3.client", lambda *_, **__: client)
    mailer = SesMailer("sender@example.org", "us-east-1")
    with Stubber(client) as stub:
        stub.add_response("send_email", {"MessageId": "test-message"}, params)
        mailer.send("recipient@example.org", subject, body)
        stub.add_client_error("send_email", service_error_code="MessageRejected",
                              service_message="Rejected 765432 recipient@example.org", expected_params=params)
        asyncio.run(mailer.deliver("recipient@example.org", subject, body, uuid4()))
        stub.assert_no_pending_responses()
    assert "Mail delivery failed" in caplog.text
    assert "765432" not in caplog.text and "recipient@example.org" not in caplog.text
