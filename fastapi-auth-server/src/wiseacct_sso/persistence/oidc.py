"""Database primitives for the isolated OIDC provider flow."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol, cast

from sqlalchemy import delete, insert, select, text, update
from sqlalchemy.ext.asyncio import AsyncConnection

from wiseacct_sso.persistence.models import (
    PasswordCredential,
    Role,
    SocialAccount,
    User,
    UserRole,
    UserStatus,
    application_uuid,
)
from wiseacct_sso.persistence.stores import (
    DEFAULT_ROLE,
    DefaultRole,
    OAuthIdentityStore,
    OAuthProfileRecord,
    RoleAssignment,
)


@dataclass(frozen=True, slots=True)
class OidcUserRecord:
    id: str
    email: str | None
    email_verified: bool
    name: str | None
    status: UserStatus
    roles: tuple[RoleAssignment, ...]
    user_type: str | None = None
    session_version: int = 0
    account_expires_at: datetime | None = None


class _OidcUserRow(Protocol):
    id: object
    email: str | None
    emailVerified: object
    name: str | None
    status: str | UserStatus
    ssoSessionVersion: int
    userType: str | None
    accountExpiresAt: datetime | None


_ADMIN_ACCESS_USERS = text("""
SELECT u.id, u.email, u.name, u."userType", u."accountExpiresAt",
       COALESCE((
           SELECT jsonb_agg(jsonb_build_object(
               'id', r.id, 'serviceKey', r."serviceKey", 'name', r.name
           ) ORDER BY r."serviceKey", r.name, r.id)
           FROM "UserRole" ur
           JOIN "Role" r ON r.id = ur."roleId"
           WHERE ur."userId" = u.id
       ), '[]'::jsonb) AS roles
FROM "User" u
WHERE u.status = 'ACTIVE' AND u."emailVerified" AND u.email <> ''
ORDER BY u.id
""")


async def iter_admin_access_users(
    connection: AsyncConnection,
) -> AsyncIterator[tuple[OidcUserRecord, list[dict[str, str]]]]:
    async with connection.stream(_ADMIN_ACCESS_USERS) as result:
        async for row in result:
            roles = cast(list[dict[str, str]], row.roles)
            yield (
                OidcUserRecord(
                    id=row.id,
                    email=row.email,
                    email_verified=True,
                    name=row.name,
                    status=UserStatus.ACTIVE,
                    roles=tuple(
                        RoleAssignment(service_key=role["serviceKey"], name=role["name"])
                        for role in roles
                    ),
                    user_type=row.userType,
                    account_expires_at=row.accountExpiresAt,
                ),
                roles,
            )


class SocialSignupConflict(Exception):
    """Account state changed while resolving a confirmed signup."""


class SocialProviderAlreadyLinked(Exception):
    """A different identity from this provider is already linked to the account."""


class SocialEmailAlreadyRegistered(Exception):
    """Signup reached an existing account by email; linking needs a sign-in first."""

    def __init__(self, owner_user_id: str) -> None:
        super().__init__("social signup email belongs to an existing account")
        self.owner_user_id = owner_user_id


SocialLinkStatus = Literal["linked", "already_linked", "other_account", "provider_taken"]


class OidcIdentityStore:
    """Read OIDC identities without creating or linking accounts."""

    async def lock_user(
        self, connection: AsyncConnection, *, user_id: str
    ) -> OidcUserRecord | None:
        """Lock the user row before the final role check and success audit.

        Admin status changes lock this row directly. Role removal deletes the
        assignment first and then locks this row while revoking sessions. A plain
        MVCC role read after this lock therefore gives a linearizable decision
        without taking UserRole locks in the inverse order.
        """

        user = (
            await connection.execute(
                select(
                    User.c.id,
                    User.c.email,
                    User.c.emailVerified,
                    User.c.name,
                    User.c.status,
                    User.c.userType,
                    User.c.ssoSessionVersion,
                    User.c.accountExpiresAt,
                )
                .where(User.c.id == user_id)
                .with_for_update()
            )
        ).one_or_none()
        if user is None:
            return None
        return await self._with_roles(connection, user)

    async def find_existing_social_user_id(
        self,
        connection: AsyncConnection,
        *,
        provider: str,
        provider_user_id: str,
    ) -> str | None:
        """Resolve only an already-linked identity; OIDC never signs up or links."""

        row = (
            await connection.execute(
                select(SocialAccount.c.userId)
                .where(
                    SocialAccount.c.provider == provider,
                    SocialAccount.c.providerUserId == provider_user_id,
                )
                .limit(1)
            )
        ).one_or_none()
        return None if row is None else str(row.userId)

    async def enroll_verified_social_user(
        self,
        connection: AsyncConnection,
        *,
        profile: OAuthProfileRecord,
        email: str,
        now: datetime,
        signup_role: DefaultRole = DEFAULT_ROLE,
        require_new_user: bool = False,
    ) -> tuple[str, bool] | None:
        # Serialize competing confirmations for the same email, including first signup.
        await connection.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:email, 0))"),
            {"email": email},
        )
        linked = await self.find_existing_social_user_id(
            connection, provider=profile.provider, provider_user_id=profile.provider_user_id
        )
        owner = (
            await connection.execute(select(User.c.id).where(User.c.email == email))
        ).scalar_one_or_none()
        credential_owner = (
            await connection.execute(
                select(PasswordCredential.c.userId).where(PasswordCredential.c.email == email)
            )
        ).scalar_one_or_none()
        if credential_owner is not None and credential_owner != owner:
            return None
        if require_new_user and linked is not None:
            raise SocialSignupConflict()
        if linked is not None:
            user = await self.can_verify_social_email(
                connection, user_id=linked, now=now, signup_role=signup_role
            )
            if user is None or owner not in (None, linked) or user.email not in (None, email):
                return None
            await connection.execute(
                update(User)
                .where(User.c.id == linked)
                .values(email=email, emailVerified=True, updatedAt=now)
            )
            return linked, False
        if owner is None:
            created = await OAuthIdentityStore().resolve_or_create(
                connection,
                profile=OAuthProfileRecord(
                    profile.provider,
                    profile.provider_user_id,
                    email,
                    True,
                    profile.name,
                    profile.profile_url,
                ),
                default_role=signup_role,
                now=now,
            )
            if created.email != email:
                raise SocialSignupConflict()
            return created.id, True
        user = await self.lock_user(connection, user_id=str(owner))
        if (
            user is None
            or user.user_type != "CUSTOMER"
            or not user.email_verified
            or user.status is not UserStatus.ACTIVE
            or user.email != email
            or any(role.name in {"admin", "viewer"} for role in user.roles)
            or (signup_role.service_key, signup_role.name)
            not in {(role.service_key, role.name) for role in user.roles}
            or (user.account_expires_at is not None and user.account_expires_at <= now)
        ):
            return None
        if profile.provider in await self.social_providers(connection, user.id):
            raise SocialProviderAlreadyLinked()
        # An existing account is never linked from signup: the customer must sign in
        # with an existing method first (see OidcService email link offers).
        raise SocialEmailAlreadyRegistered(user.id)

    async def email_owner_for_social_signup(
        self,
        connection: AsyncConnection,
        *,
        email: str,
        profile: OAuthProfileRecord,
        now: datetime,
        signup_role: DefaultRole = DEFAULT_ROLE,
        allow_existing_provider: bool = False,
    ) -> tuple[str, bool] | None:
        """Return (owner id, can link after sign-in) when signup meets an existing account."""

        linked = await self.find_existing_social_user_id(
            connection, provider=profile.provider, provider_user_id=profile.provider_user_id
        )
        owner = (
            await connection.execute(select(User.c.id).where(User.c.email == email))
        ).scalar_one_or_none()
        if owner is None or str(owner) == linked:
            return None
        user = await self.lock_user(connection, user_id=str(owner))
        linkable = (
            linked is None
            and user is not None
            and user.user_type == "CUSTOMER"
            and user.email_verified
            and user.status is UserStatus.ACTIVE
            and user.email == email
            and not any(role.name in {"admin", "viewer"} for role in user.roles)
            and (signup_role.service_key, signup_role.name)
            in {(role.service_key, role.name) for role in user.roles}
            and (user.account_expires_at is None or user.account_expires_at > now)
            and (allow_existing_provider or profile.provider not in await self.social_providers(connection, user.id))
        )
        return str(owner), linkable

    async def can_verify_social_email(
        self, connection: AsyncConnection, *, user_id: str, now: datetime,
        signup_role: DefaultRole = DEFAULT_ROLE
    ) -> OidcUserRecord | None:
        user = await self.lock_user(connection, user_id=user_id)
        if (
            user is None
            or user.user_type != "CUSTOMER"
            or user.email_verified
            or user.status is not UserStatus.ACTIVE
            or (user.account_expires_at is not None and user.account_expires_at <= now)
            or {(role.service_key, role.name) for role in user.roles}
            != {(signup_role.service_key, signup_role.name)}
        ):
            return None
        password = await connection.execute(
            select(PasswordCredential.c.id).where(PasswordCredential.c.userId == user_id)
        )
        socials = await connection.execute(
            select(SocialAccount.c.id).where(SocialAccount.c.userId == user_id).limit(2)
        )
        return user if password.scalar_one_or_none() is None and len(socials.all()) == 1 else None

    async def has_other_social_identity_for_email(
        self,
        connection: AsyncConnection,
        *,
        email: str,
        provider: str,
        provider_user_id: str,
    ) -> bool:
        matched = (
            await connection.execute(
                select(SocialAccount.c.id)
                .join(User, User.c.id == SocialAccount.c.userId)
                .where(
                    User.c.email == email,
                    SocialAccount.c.provider == provider,
                    SocialAccount.c.providerUserId != provider_user_id,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        return matched is not None

    async def social_providers(self, connection: AsyncConnection, user_id: str) -> tuple[str, ...]:
        rows = await connection.execute(
            select(SocialAccount.c.provider)
            .where(SocialAccount.c.userId == user_id)
            .distinct()
            .order_by(SocialAccount.c.provider)
        )
        return tuple(rows.scalars())

    async def link_social_provider(
        self,
        connection: AsyncConnection,
        *,
        user_id: str,
        profile: OAuthProfileRecord,
        now: datetime,
    ) -> bool:
        status = await self.link_social_provider_status(
            connection, user_id=user_id, profile=profile, now=now
        )
        return status in ("linked", "already_linked")

    async def link_social_provider_status(
        self,
        connection: AsyncConnection,
        *,
        user_id: str,
        profile: OAuthProfileRecord,
        now: datetime,
    ) -> SocialLinkStatus:
        owner = await self.find_existing_social_user_id(
            connection,
            provider=profile.provider,
            provider_user_id=profile.provider_user_id,
        )
        if owner is not None:
            return "already_linked" if owner == user_id else "other_account"
        if profile.provider in await self.social_providers(connection, user_id):
            return "provider_taken"
        await connection.execute(
            insert(SocialAccount).values(
                id=application_uuid(),
                userId=user_id,
                provider=profile.provider,
                providerUserId=profile.provider_user_id,
                providerEmail=profile.email,
                createdAt=now,
            )
        )
        return "linked"

    async def unlink_social_provider(
        self,
        connection: AsyncConnection,
        *,
        user: OidcUserRecord,
        provider: str,
        active_providers: tuple[str, ...],
    ) -> Literal["unlinked", "not_linked", "last_method"]:
        providers = await self.social_providers(connection, user.id)
        if provider not in providers:
            return "not_linked"
        credential = (
            await connection.execute(
                select(PasswordCredential.c.id).where(
                    PasswordCredential.c.userId == user.id,
                    PasswordCredential.c.email == user.email,
                )
            )
        ).scalar_one_or_none()
        if credential is None and not any(
            other != provider and other in active_providers for other in providers
        ):
            return "last_method"
        await connection.execute(
            delete(SocialAccount).where(
                SocialAccount.c.userId == user.id,
                SocialAccount.c.provider == provider,
            )
        )
        return "unlinked"

    async def _with_roles(self, connection: AsyncConnection, user: object) -> OidcUserRecord:
        typed = cast(_OidcUserRow, user)
        user_id = str(typed.id)
        rows = (
            await connection.execute(
                select(Role.c.serviceKey, Role.c.name)
                .select_from(UserRole.join(Role, UserRole.c.roleId == Role.c.id))
                .where(UserRole.c.userId == user_id)
            )
        ).all()
        return OidcUserRecord(
            id=user_id,
            email=typed.email,
            email_verified=bool(typed.emailVerified),
            name=typed.name,
            status=UserStatus(typed.status),
            user_type=typed.userType,
            session_version=typed.ssoSessionVersion,
            account_expires_at=typed.accountExpiresAt,
            roles=tuple(
                RoleAssignment(service_key=str(row.serviceKey), name=str(row.name)) for row in rows
            ),
        )
