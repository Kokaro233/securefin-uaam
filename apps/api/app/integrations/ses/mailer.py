import logging
from asyncio import to_thread
from contextlib import closing

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

log = logging.getLogger("securefin.mail")


class SesMailer:
    def __init__(self, sender: str, region: str):
        self.sender, self.region = sender, region

    def send(self, address, subject, body):
        with closing(boto3.client("ses", region_name=self.region, config=Config(
            connect_timeout=3, read_timeout=5, retries={"total_max_attempts": 2},
        ))) as client:
            client.send_email(
                Source=self.sender, Destination={"ToAddresses": [address]},
                Message={"Subject": {"Data": subject, "Charset": "UTF-8"},
                         "Body": {"Text": {"Data": body, "Charset": "UTF-8"}}},
            )

    async def deliver(self, address, subject, body, request_id):
        try:
            await to_thread(self.send, address, subject, body)
        except (BotoCoreError, ClientError) as exc:
            log.warning("Mail delivery failed for request %s (%s)", request_id, type(exc).__name__)
