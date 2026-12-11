"""Naver Cloud SENS domestic SMS transport."""

import base64
import hmac
import re
import time

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr


class SensSmsSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    service_id: str = Field(pattern=r"^ncp:sms:kr:[A-Za-z0-9:_-]+$")
    sender_number: str = Field(pattern=r"^0[0-9]{7,10}$")
    access_key: SecretStr = Field(min_length=1)
    secret_key: SecretStr = Field(min_length=1)


class SensSmsError(Exception):
    """The provider did not acknowledge the request."""


class SensSmsSender:
    def __init__(self, settings: SensSmsSettings) -> None:
        self.settings = settings

    async def send(self, number: str, code: str) -> None:
        if re.fullmatch(r"\+8210[0-9]{8}", number) is None:
            raise SensSmsError
        recipient = "0" + number[3:]
        path = f"/sms/v2/services/{self.settings.service_id}/messages"
        timestamp = str(time.time_ns() // 1_000_000)
        access_key = self.settings.access_key.get_secret_value()
        message = f"POST {path}\n{timestamp}\n{access_key}".encode()
        signature = base64.b64encode(
            hmac.digest(self.settings.secret_key.get_secret_value().encode(), message, "sha256")
        ).decode("ascii")
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                response = await client.post(
                    f"https://sens.apigw.ntruss.com{path}",
                    headers={
                        "x-ncp-apigw-timestamp": timestamp,
                        "x-ncp-iam-access-key": access_key,
                        "x-ncp-apigw-signature-v2": signature,
                    },
                    json={
                        "type": "SMS",
                        "contentType": "COMM",
                        "countryCode": "82",
                        "from": self.settings.sender_number,
                        "content": f"[Wise Lab] 인증번호: {code}",
                        "messages": [{"to": recipient}],
                    },
                )
        except httpx.HTTPError:
            raise SensSmsError from None
        if response.status_code != 202:
            raise SensSmsError
