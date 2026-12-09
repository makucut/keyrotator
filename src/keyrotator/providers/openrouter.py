from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol

from keyrotator.providers.models import (
    ActivateOutcome,
    ActivateRequest,
    CreateOutcome,
    CreateRequest,
    OutcomeStatus,
    PlanOutcome,
    PlanRequest,
    PlanStep,
    ProviderCapability,
    ProviderOperation,
    ProviderResource,
    RevokeOutcome,
    RevokeRequest,
    RollbackOutcome,
    RollbackRequest,
    SecretMaterial,
    VerifyOutcome,
    VerifyRequest,
)


OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
OPENROUTER_MANAGEMENT_KEY_ENV = "KEYROTATOR_OPENROUTER_MANAGEMENT_KEY"
MAX_RESPONSE_BYTES = 64 * 1024
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class ProviderTransportError(RuntimeError):
    """Provider transport failure with deliberately minimal detail."""


class ProviderCredentialInvalidError(RuntimeError):
    """The submitted Provider credential cannot be used as a regular key."""


@dataclass(frozen=True)
class ProviderHttpResponse:
    status: int
    body: Mapping[str, object] | None = None


@dataclass(frozen=True)
class OpenRouterCredentialInspection:
    """Non-secret facts learned while validating one OpenRouter key."""

    resource_id: str | None
    provider_name: str | None
    metadata: Mapping[str, object]


class ProviderHttpTransport(Protocol):
    def request(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Mapping[str, object] | None = None,
    ) -> ProviderHttpResponse:
        """Perform one JSON request without logging headers or bodies."""


class UrllibProviderTransport:
    def __init__(self, *, timeout_seconds: float = 20.0) -> None:
        self.timeout_seconds = timeout_seconds

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Mapping[str, object] | None = None,
    ) -> ProviderHttpResponse:
        payload = (
            json.dumps(
                body,
                ensure_ascii=True,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            if body is not None
            else None
        )
        request = urllib.request.Request(
            url,
            data=payload,
            headers=dict(headers),
            method=method,
        )
        try:
            with urllib.request.urlopen(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                return ProviderHttpResponse(
                    status=int(response.status),
                    body=self._read_json(response),
                )
        except urllib.error.HTTPError as error:
            return ProviderHttpResponse(
                status=int(error.code),
                body=self._read_json(error),
            )
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ProviderTransportError(
                "the Provider transport failed"
            ) from error

    @staticmethod
    def _read_json(response: object) -> Mapping[str, object] | None:
        reader = getattr(response, "read", None)
        if reader is None:
            return None
        data = reader(MAX_RESPONSE_BYTES + 1)
        if len(data) > MAX_RESPONSE_BYTES:
            raise ProviderTransportError(
                "the Provider response exceeded the allowed size"
            )
        if not data:
            return None
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None


CredentialProvider = Callable[[], SecretMaterial | None]


def environment_management_credential() -> SecretMaterial | None:
    value = os.environ.get(OPENROUTER_MANAGEMENT_KEY_ENV, "").strip()
    return SecretMaterial(value) if value else None


class OpenRouterRotationAdapter:
    """Minimal OpenRouter Management API rotation adapter.

    The management credential is read only at the HTTP boundary. It is never
    included in plan metadata, audit records, command arguments, exceptions, or
    output.
    """

    def __init__(
        self,
        *,
        transport: ProviderHttpTransport | None = None,
        base_url: str = OPENROUTER_BASE_URL,
        management_credential: CredentialProvider | None = None,
    ) -> None:
        self._transport = transport or UrllibProviderTransport()
        self._base_url = base_url.rstrip("/")
        self._management_credential = (
            management_credential or environment_management_credential
        )

    @property
    def provider_id(self) -> str:
        return "openrouter"

    @property
    def capability(self) -> ProviderCapability:
        return ProviderCapability.AUTOMATIC

    def plan(self, request: PlanRequest) -> PlanOutcome:
        if request.target.provider_id.casefold() != self.provider_id:
            return PlanOutcome(
                status=OutcomeStatus.UNSUPPORTED,
                capability=ProviderCapability.MANUAL,
            )
        return PlanOutcome(
            status=OutcomeStatus.SUCCEEDED,
            capability=ProviderCapability.AUTOMATIC,
            steps=(
                PlanStep(
                    ProviderOperation.CREATE,
                    "create an OpenRouter replacement key",
                ),
                PlanStep(
                    ProviderOperation.VERIFY,
                    "verify the replacement with OpenRouter",
                ),
                PlanStep(
                    ProviderOperation.ACTIVATE,
                    "activate the stored replacement locally",
                ),
                PlanStep(
                    ProviderOperation.REVOKE,
                    "delete the previous OpenRouter key after handoff",
                ),
            ),
        )

    def _management_key(self) -> SecretMaterial | None:
        credential = self._management_credential()
        return credential if credential else None

    @staticmethod
    def _safe_current_key_metadata(
        data: Mapping[str, object],
    ) -> dict[str, object]:
        fields = (
            "allowed_data_regions",
            "byok_usage",
            "byok_usage_daily",
            "byok_usage_monthly",
            "byok_usage_weekly",
            "effective_budget",
            "expires_at",
            "free_model_daily_requests",
            "include_byok_in_limit",
            "is_free_tier",
            "limit",
            "limit_remaining",
            "limit_reset",
            "usage",
            "usage_daily",
            "usage_monthly",
            "usage_weekly",
            "workspace_id",
        )
        metadata: dict[str, object] = {}
        for field in fields:
            if field in data:
                metadata[field] = data[field]
        return metadata

    @staticmethod
    def _list_items(
        response: ProviderHttpResponse,
    ) -> tuple[Mapping[str, object], ...]:
        if response.body is None:
            return ()
        raw_items = response.body.get("data")
        if raw_items is None and isinstance(response.body.get("items"), list):
            raw_items = response.body.get("items")
        if not isinstance(raw_items, list):
            return ()
        return tuple(
            item
            for item in raw_items
            if isinstance(item, Mapping)
        )

    def _link_current_resource(
        self,
        *,
        data: Mapping[str, object],
    ) -> tuple[str | None, str | None]:
        management_credential = self._management_key()
        if management_credential is None:
            return None, None
        label = data.get("label")
        workspace_id = data.get("workspace_id")
        if not isinstance(label, str) or not label:
            return None, None
        try:
            response = self._request(
                method="GET",
                path="/keys",
                credential=management_credential,
            )
        except Exception:
            return None, None
        if response.status != 200:
            return None, None

        matches: list[Mapping[str, object]] = []
        for item in self._list_items(response):
            item_label = item.get("label")
            item_workspace = item.get("workspace_id")
            if item_label != label:
                continue
            if (
                workspace_id is not None
                and item_workspace != workspace_id
            ):
                continue
            matches.append(item)
        if len(matches) != 1:
            return None, None

        resource_id = matches[0].get("hash")
        provider_name = matches[0].get("name")
        return (
            resource_id if isinstance(resource_id, str) and resource_id else None,
            provider_name
            if isinstance(provider_name, str) and provider_name
            else None,
        )

    def inspect_credential(
        self,
        credential: SecretMaterial,
    ) -> OpenRouterCredentialInspection:
        """Validate one regular key and link its non-secret resource hash."""

        try:
            response = self._request(
                method="GET",
                path="/key",
                credential=credential,
            )
        except Exception as error:
            raise ProviderCredentialInvalidError(
                "the OpenRouter key could not be verified"
            ) from error
        data = self._data(response)
        if (
            response.status != 200
            or data is None
            or data.get("is_management_key") is not False
            or data.get("is_provisioning_key") is True
        ):
            raise ProviderCredentialInvalidError(
                "the OpenRouter key could not be verified"
            )
        resource_id, provider_name = self._link_current_resource(data=data)
        return OpenRouterCredentialInspection(
            resource_id=resource_id,
            provider_name=provider_name,
            metadata=self._safe_current_key_metadata(data),
        )

    def validate_management_credential(
        self,
        credential: SecretMaterial,
    ) -> int:
        """Validate one management key and return its key count."""

        try:
            response = self._request(
                method="GET",
                path="/keys",
                credential=credential,
            )
        except Exception as error:
            raise ProviderCredentialInvalidError(
                "the OpenRouter management key could not be verified"
            ) from error
        if response.status != 200 or response.body is None:
            raise ProviderCredentialInvalidError(
                "the OpenRouter management key could not be verified"
            )
        raw_items = response.body.get("data")
        if not isinstance(raw_items, list):
            raise ProviderCredentialInvalidError(
                "the OpenRouter management key could not be verified"
            )
        return len(raw_items)

    def _request(
        self,
        *,
        method: str,
        path: str,
        credential: SecretMaterial,
        body: Mapping[str, object] | None = None,
    ) -> ProviderHttpResponse:
        return self._transport.request(
            method=method,
            url=f"{self._base_url}{path}",
            headers={
                "Authorization": f"Bearer {credential.reveal()}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            body=body,
        )

    @staticmethod
    def _data(
        response: ProviderHttpResponse,
    ) -> Mapping[str, object] | None:
        if response.body is None:
            return None
        value = response.body.get("data")
        return value if isinstance(value, dict) else None

    @staticmethod
    def _replacement_name(request: CreateRequest) -> str:
        identity = _SAFE_NAME.sub(
            "-",
            request.target.key_id,
        ).strip(".-")[:64]
        identity = identity or "key"
        suffix = _SAFE_NAME.sub("", request.request_id)[-12:] or "rotation"
        return (
            f"keyrotator/{identity}/"
            f"v{request.target.current_version + 1}/{suffix}"
        )[:128]

    def _source_metadata(
        self,
        *,
        request: CreateRequest,
        credential: SecretMaterial,
    ) -> Mapping[str, object]:
        resource_id = request.target.current_resource_id
        if not resource_id:
            return {}
        encoded = urllib.parse.quote(resource_id, safe="")
        response = self._request(
            method="GET",
            path=f"/keys/{encoded}",
            credential=credential,
        )
        if response.status != 200:
            raise ProviderTransportError(
                "the existing Provider key metadata is unavailable"
            )
        return self._data(response) or {}

    @staticmethod
    def _create_body(
        *,
        name: str,
        source: Mapping[str, object],
    ) -> dict[str, object]:
        body: dict[str, object] = {"name": name}
        for field in (
            "include_byok_in_limit",
            "limit",
            "limit_reset",
            "workspace_id",
        ):
            if field in source:
                body[field] = source[field]
        return body

    def create(self, request: CreateRequest) -> CreateOutcome:
        credential = self._management_key()
        if credential is None:
            return CreateOutcome(status=OutcomeStatus.FAILED)
        try:
            source = self._source_metadata(
                request=request,
                credential=credential,
            )
            response = self._request(
                method="POST",
                path="/keys",
                credential=credential,
                body=self._create_body(
                    name=self._replacement_name(request),
                    source=source,
                ),
            )
        except Exception:
            return CreateOutcome(status=OutcomeStatus.FAILED)
        data = self._data(response)
        if response.status not in {200, 201} or data is None:
            return CreateOutcome(status=OutcomeStatus.FAILED)
        body = response.body or {}
        key = body.get("key")
        key_hash = data.get("hash")
        if (
            not isinstance(key, str)
            or not key
            or not isinstance(key_hash, str)
            or not key_hash
        ):
            return CreateOutcome(status=OutcomeStatus.FAILED)
        resource = ProviderResource(
            resource_id=key_hash,
            metadata={
                "provider": self.provider_id,
                "name": self._replacement_name(request),
            },
        )
        return CreateOutcome(
            status=OutcomeStatus.SUCCEEDED,
            resource=resource,
            secret=SecretMaterial(key),
        )

    def verify(self, request: VerifyRequest) -> VerifyOutcome:
        if request.candidate is None or request.resource is None:
            return VerifyOutcome(
                status=OutcomeStatus.FAILED,
                verified=False,
            )
        try:
            response = self._request(
                method="GET",
                path="/key",
                credential=request.candidate,
            )
        except Exception:
            return VerifyOutcome(
                status=OutcomeStatus.FAILED,
                verified=False,
            )
        data = self._data(response)
        verified = (
            response.status == 200
            and data is not None
            and data.get("is_management_key") is not True
        )
        return VerifyOutcome(
            status=(
                OutcomeStatus.SUCCEEDED
                if verified
                else OutcomeStatus.FAILED
            ),
            verified=verified,
            resource=request.resource if verified else None,
        )

    def activate(self, request: ActivateRequest) -> ActivateOutcome:
        activated = request.resource is not None
        return ActivateOutcome(
            status=(
                OutcomeStatus.SUCCEEDED
                if activated
                else OutcomeStatus.FAILED
            ),
            activated=activated,
            resource=request.resource,
        )

    def revoke(self, request: RevokeRequest) -> RevokeOutcome:
        credential = self._management_key()
        if credential is None or request.resource is None:
            return RevokeOutcome(
                status=OutcomeStatus.FAILED,
                revoked=False,
            )
        encoded = urllib.parse.quote(
            request.resource.resource_id,
            safe="",
        )
        try:
            response = self._request(
                method="DELETE",
                path=f"/keys/{encoded}",
                credential=credential,
            )
        except Exception:
            return RevokeOutcome(
                status=OutcomeStatus.FAILED,
                revoked=False,
            )
        revoked = (
            response.status == 404
            or (
                response.status == 200
                and response.body is not None
                and response.body.get("deleted") is True
            )
        )
        return RevokeOutcome(
            status=(
                OutcomeStatus.SUCCEEDED
                if revoked
                else OutcomeStatus.FAILED
            ),
            revoked=revoked,
            resource=request.resource if revoked else None,
        )

    def rollback(self, request: RollbackRequest) -> RollbackOutcome:
        return RollbackOutcome(
            status=OutcomeStatus.SUCCEEDED,
            restored=request.resource is not None,
            resource=request.resource,
        )
