"""Customer phone verification for the isolated lab. Account mutations hold the User row lock."""

import hmac
import json
import re
import secrets
import time
from base64 import urlsafe_b64encode
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cryptography.fernet import Fernet
from sqlalchemy import delete, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncConnection

from wiseacct_sso.domain.users import UserType
from wiseacct_sso.infrastructure.redis import RedisStateStore
from wiseacct_sso.infrastructure.sens_sms import SensSmsError, SensSmsSender
from wiseacct_sso.persistence.models import (
    CustomerPhone,
    PasswordCredential,
    SocialAccount,
    User,
    UserStatus,
    utc_now_ms,
)

_CODE_TTL = 300
_RESEND_DELAY = 60
_FAILURE_WINDOW = 900
_MAX_FAILURES = 5
_LAB_NUMBERS = {f"+82100000000{digit}" for digit in range(10)}


class PhoneVerificationError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


class PhoneAlreadyRegistered(PhoneVerificationError):
    def __init__(
        self,
        owner_user_id: str | None,
        *,
        masked_email: str | None = None,
        login_methods: tuple[str, ...] = (),
    ) -> None:
        message = "다른 계정에 등록된 휴대전화 번호입니다."
        if masked_email:
            message += f" 가입 이메일 {masked_email}."
        if login_methods:
            message += f" 기존 로그인 방법 {', '.join(login_methods)}."
        super().__init__(message, status=409)
        self.owner_user_id = owner_user_id
        self.masked_email = masked_email


def mask_email(email: str | None) -> str | None:
    if not email:
        return None
    local, separator, domain = email.rpartition("@")
    if not separator or not local or not domain:
        return None
    visible = local[: min(2, len(local) - 1)]
    return f"{visible}***@{domain}"


def normalize_phone(value: str) -> str:
    compact = value.strip().replace("-", "").replace(" ", "")
    if re.fullmatch(r"010[0-9]{8}", compact):
        return "+82" + compact[1:]
    if re.fullmatch(r"\+8210[0-9]{8}", compact):
        return compact
    raise PhoneVerificationError("국내 휴대전화 번호 형식을 확인해 주세요.")


def mask_phone(number: str) -> str:
    return f"010-****-{number[-4:]}"


class FakeSmsSender:
    """Simulate delivery to the session's lab inbox. Never calls a provider."""

    def send(self, _number: str, code: str) -> str:
        return code


@dataclass(frozen=True, slots=True)
class PhoneView:
    registered: str | None = None
    verified_at: datetime | None = None
    pending: str | None = None
    expires_at: int | None = None
    resend_at: int | None = None
    lab_code: str | None = field(default=None, repr=False)
    sends_sms: bool = False


@dataclass(frozen=True, slots=True)
class Challenge:
    session: str
    number: str = field(repr=False)
    digest: str = field(repr=False)
    issued_at: int
    delivery: str | None = field(repr=False)
    sends_sms: bool = False


class PhoneVerification:
    def __init__(
        self, secret: str, *, sens: SensSmsSender | None = None, number_daily_limit: int = 5
    ) -> None:
        self._secret = secret.encode("ascii")
        self._cipher = Fernet(self._derive_key())
        self._sender = FakeSmsSender()
        self._sens = sens
        self._number_daily_limit = number_daily_limit

    def _derive_key(self) -> bytes:
        return urlsafe_b64encode(hmac.digest(self._secret, b"phone encryption v1", "sha256"))

    def _tag(self, purpose: str, value: str) -> str:
        return hmac.digest(self._secret, f"{purpose}\0{value}".encode(), "sha256").hex()

    def _encrypt(self, value: str) -> str:
        return self._cipher.encrypt(value.encode()).decode("ascii")

    def _decrypt(self, value: bytes | str) -> str:
        return self._cipher.decrypt(value).decode()

    def _key(self, purpose: str, value: str) -> str:
        return f"wiseacct:lab-phone:{purpose}:{self._tag(purpose, value)}"

    def _pending(self, raw: bytes | None, token: str) -> Challenge | None:
        if raw is None:
            return None
        challenge = Challenge(**json.loads(self._decrypt(raw)))
        if challenge.sends_sms != (self._sens is not None) or not hmac.compare_digest(
            challenge.session, self._tag("session", token)
        ):
            return None
        return challenge

    async def view(
        self, connection: AsyncConnection, redis: RedisStateStore, user_id: str, token: str
    ) -> PhoneView:
        row = (
            await connection.execute(select(CustomerPhone).where(CustomerPhone.c.userId == user_id))
        ).one_or_none()
        pending_view = await self.pending_view(redis, user_id, token)
        return PhoneView(
            registered=mask_phone(self._decrypt(row.encryptedNumber)) if row else None,
            verified_at=row.verifiedAt.replace(tzinfo=UTC) if row else None,
            pending=pending_view.pending,
            expires_at=pending_view.expires_at,
            resend_at=pending_view.resend_at,
            lab_code=pending_view.lab_code,
            sends_sms=pending_view.sends_sms,
        )

    async def pending_view(self, redis: RedisStateStore, user_id: str, token: str) -> PhoneView:
        pending = self._pending(await redis.get_raw(self._key("pending", user_id)), token)
        return PhoneView(
            pending=mask_phone(pending.number) if pending else None,
            expires_at=pending.issued_at + _CODE_TTL if pending else None,
            resend_at=pending.issued_at + _RESEND_DELAY if pending else None,
            lab_code=pending.delivery if pending and self._sens is None else None,
            sends_sms=self._sens is not None,
        )

    async def issue(
        self,
        redis: RedisStateStore,
        user_id: str,
        token: str,
        address: str,
        request_id: str,
        value: str | None,
    ) -> None:
        key = self._key("pending", user_id)
        raw = await redis.get_raw(key)
        previous = self._pending(raw, token)
        if value is not None:
            number = normalize_phone(value)
        elif previous is not None:
            number = previous.number
        else:
            raise PhoneVerificationError("인증 요청이 만료되었습니다. 번호를 다시 입력해 주세요.")
        if self._sens is None and number not in _LAB_NUMBERS:
            raise PhoneVerificationError(
                "Wise Lab 테스트 번호(010-0000-0000~0009)를 입력해 주세요."
            )
        await self._check_failures(redis, user_id, number)
        if not await redis.set_if_absent(
            self._key("request", f"{user_id}:{request_id}"), b"1", _CODE_TTL
        ):
            return
        if not await redis.set_if_absent(self._key("cooldown", user_id), b"1", _RESEND_DELAY):
            raise PhoneVerificationError("60초 후 다시 발송할 수 있습니다.", 429)
        for purpose, subject, seconds, maximum in (
            ("number-window", number, 900, 3),
            ("number-day", number, 86400, self._number_daily_limit),
            ("account-day", user_id, 86400, 10),
            ("ip-window", address, 900, 20),
            ("lab-day", "all", 86400, 100),
        ):
            if await redis.increment_with_ttl(self._key(purpose, subject), seconds) > maximum:
                raise PhoneVerificationError(
                    "발송 한도에 도달했습니다. 나중에 다시 시도해 주세요.", 429
                )

        replaced = Challenge(**json.loads(self._decrypt(raw))) if raw is not None else None
        code = f"{secrets.randbelow(1_000_000):06d}"
        while replaced and hmac.compare_digest(replaced.digest, self._tag("code", code)):
            code = f"{secrets.randbelow(1_000_000):06d}"
        delivery = None
        if self._sens is None:
            delivery = self._sender.send(number, code)
        else:
            try:
                await self._sens.send(number, code)
            except SensSmsError:
                raise PhoneVerificationError(
                    "문자 발송을 확인하지 못했습니다. 잠시 후 재시도해 주세요.", 503
                ) from None
        if raw is not None:
            await redis.consume(key)
        payload = self._encrypt(
            json.dumps(
                {
                    "session": self._tag("session", token),
                    "number": number,
                    "digest": self._tag("code", code),
                    "issued_at": int(time.time()),
                    "delivery": delivery,
                    "sends_sms": self._sens is not None,
                }
            )
        )
        if not await redis.set_if_absent(key, payload.encode(), _CODE_TTL):
            raise PhoneVerificationError("인증 요청을 갱신할 수 없습니다.", 409)

    async def _check_failures(self, redis: RedisStateStore, user_id: str, number: str) -> None:
        count = await redis.get_raw(self._key("failures", f"{user_id}:{number}"))
        if count is not None and int(count) >= _MAX_FAILURES:
            raise PhoneVerificationError(
                "입력 한도를 초과했습니다. 15분 후 다시 시도해 주세요.", 429
            )

    async def verify(
        self,
        connection: AsyncConnection,
        redis: RedisStateStore,
        user_id: str,
        token: str,
        code: str,
    ) -> None:
        number = await self.consume_verified(redis, user_id, token, code)
        await self.save_verified(connection, user_id, number)

    async def consume_verified(
        self, redis: RedisStateStore, user_id: str, token: str, code: str
    ) -> str:
        key = self._key("pending", user_id)
        raw = await redis.get_raw(key)
        challenge = self._pending(raw, token)
        if raw is None or challenge is None:
            raise PhoneVerificationError("인증 요청이 만료되었습니다. 번호를 다시 입력해 주세요.")
        await self._check_failures(redis, user_id, challenge.number)
        matches = re.fullmatch(r"[0-9]{6}", code) and hmac.compare_digest(
            self._tag("code", code), challenge.digest
        )
        if not matches:
            count = await redis.increment_with_ttl(
                self._key("failures", f"{user_id}:{challenge.number}"), _FAILURE_WINDOW
            )
            if count >= _MAX_FAILURES:
                await redis.consume(key)
            raise PhoneVerificationError("인증번호가 올바르지 않습니다.")
        if await redis.consume_if_exact(key, raw) is None:
            raise PhoneVerificationError("인증 요청이 만료되었습니다. 번호를 다시 입력해 주세요.")
        return challenge.number

    def lookup_tag(self, number: str) -> str:
        return self._tag("lookup", normalize_phone(number))

    async def find_customer_owner(
        self, connection: AsyncConnection, number: str, *, exclude_user_id: str | None = None
    ) -> str | None:
        query = (
            select(CustomerPhone.c.userId)
            .join(User, User.c.id == CustomerPhone.c.userId)
            .where(
                CustomerPhone.c.numberTag == self.lookup_tag(number),
                User.c.userType == UserType.CUSTOMER,
                User.c.status != UserStatus.DELETED,
            )
            .limit(2)
        )
        if exclude_user_id is not None:
            query = query.where(CustomerPhone.c.userId != exclude_user_id)
        owners = (await connection.execute(query)).scalars().all()
        if len(owners) > 1:
            # A legacy duplicate cannot safely be assigned a single owner.
            raise PhoneAlreadyRegistered(None)
        return str(owners[0]) if owners else None

    async def registered_number_error(
        self, connection: AsyncConnection, owner_user_id: str
    ) -> PhoneAlreadyRegistered:
        owner = (
            await connection.execute(
                select(User.c.email, User.c.emailVerified, User.c.status)
                .where(
                    User.c.id == owner_user_id,
                    User.c.userType == UserType.CUSTOMER,
                    User.c.status != UserStatus.DELETED,
                )
            )
        ).one_or_none()
        if owner is None:
            return PhoneAlreadyRegistered(None)
        email = mask_email(owner.email) if owner.emailVerified else None
        if owner.status != UserStatus.ACTIVE:
            return PhoneAlreadyRegistered(owner_user_id, masked_email=email)

        labels = {"google": "Google", "kakao": "카카오", "naver": "네이버"}
        providers = set(
            (await connection.execute(
                select(SocialAccount.c.provider).where(SocialAccount.c.userId == owner_user_id)
            )).scalars().all()
        )
        methods = [label for provider, label in labels.items() if provider in providers]
        if owner.emailVerified and owner.email and await connection.scalar(
            select(PasswordCredential.c.id)
            .where(
                PasswordCredential.c.userId == owner_user_id,
                PasswordCredential.c.email == owner.email,
            )
            .limit(1)
        ) is not None:
            methods.insert(0, "비밀번호")
        return PhoneAlreadyRegistered(
            owner_user_id, masked_email=email, login_methods=tuple(methods)
        )

    async def save_verified(
        self, connection: AsyncConnection, user_id: str, number: str
    ) -> None:
        number = normalize_phone(number)
        user_type = await connection.scalar(select(User.c.userType).where(User.c.id == user_id))
        tag = None
        if user_type == UserType.CUSTOMER:
            tag = self.lookup_tag(number)
            # Until the final unique index is installed, serialize writers for this number.
            await connection.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:number_tag, 0))"),
                {"number_tag": tag},
            )
            owner = await self.find_customer_owner(connection, number, exclude_user_id=user_id)
            if owner is not None:
                raise await self.registered_number_error(connection, owner)
        values = {
            "encryptedNumber": self._encrypt(number),
            "verifiedAt": utc_now_ms(),
            "numberTag": tag,
        }
        await connection.execute(
            insert(CustomerPhone)
            .values(userId=user_id, **values)
            .on_conflict_do_update(index_elements=[CustomerPhone.c.userId], set_=values)
        )

    async def remove(
        self, connection: AsyncConnection, redis: RedisStateStore, user_id: str
    ) -> None:
        await redis.consume(self._key("pending", user_id))
        await connection.execute(delete(CustomerPhone).where(CustomerPhone.c.userId == user_id))
