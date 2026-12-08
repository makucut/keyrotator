from __future__ import annotations

import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from keyrotator.providers import (
    ActivateOutcome,
    ActivateRequest,
    CreateOutcome,
    CreateRequest,
    OutcomeStatus,
    PlanOutcome,
    PlanRequest,
    PlanStep,
    ProviderAdapter,
    ProviderCapability,
    ProviderKeyReference,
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
from keyrotator.rotation import RotationPlan
from makucut_keys.actions import (
    legacy_provider_dispatch,
    run_rotation_action,
)


SYNTHETIC_SECRET = "synthetic-provider-secret-value"


class FakeProviderAdapter:
    provider_id = "fake-provider"
    capability = ProviderCapability.AUTOMATIC

    def __init__(self) -> None:
        self.calls: list[ProviderOperation] = []
        self.resource = ProviderResource(
            "fake-resource-1",
            {"synthetic": True},
        )

    def plan(self, request: PlanRequest) -> PlanOutcome:
        self.calls.append(request.operation)
        return PlanOutcome(
            OutcomeStatus.SUCCEEDED,
            capability=self.capability,
            steps=(
                PlanStep(
                    ProviderOperation.CREATE,
                    "create replacement",
                ),
                PlanStep(
                    ProviderOperation.VERIFY,
                    "verify replacement",
                ),
                PlanStep(
                    ProviderOperation.ACTIVATE,
                    "activate replacement",
                ),
            ),
        )

    def create(self, request: CreateRequest) -> CreateOutcome:
        self.calls.append(request.operation)
        return CreateOutcome(
            OutcomeStatus.SUCCEEDED,
            resource=self.resource,
            secret=SecretMaterial(SYNTHETIC_SECRET),
        )

    def verify(self, request: VerifyRequest) -> VerifyOutcome:
        self.calls.append(request.operation)
        return VerifyOutcome(
            OutcomeStatus.SUCCEEDED,
            verified=True,
            resource=self.resource,
        )

    def activate(self, request: ActivateRequest) -> ActivateOutcome:
        self.calls.append(request.operation)
        return ActivateOutcome(
            OutcomeStatus.SUCCEEDED,
            activated=True,
            resource=self.resource,
        )

    def revoke(self, request: RevokeRequest) -> RevokeOutcome:
        self.calls.append(request.operation)
        return RevokeOutcome(
            OutcomeStatus.SUCCEEDED,
            revoked=True,
            resource=self.resource,
        )

    def rollback(self, request: RollbackRequest) -> RollbackOutcome:
        self.calls.append(request.operation)
        return RollbackOutcome(
            OutcomeStatus.SUCCEEDED,
            restored=True,
            resource=self.resource,
        )


class ProviderContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = ProviderKeyReference(
            provider_id="fake-provider",
            key_id="fake-key",
            profile="test",
            current_resource_id="fake-resource-0",
            current_version=1,
        )

    def test_contract_enum_values_are_stable(self) -> None:
        self.assertEqual(
            {capability.value for capability in ProviderCapability},
            {"automatic", "assisted", "manual"},
        )
        self.assertEqual(
            {operation.value for operation in ProviderOperation},
            {
                "plan",
                "create",
                "verify",
                "activate",
                "revoke",
                "rollback",
            },
        )

    def test_typed_requests_bind_their_operations(self) -> None:
        requests = (
            (PlanRequest(self.target), ProviderOperation.PLAN),
            (CreateRequest(self.target), ProviderOperation.CREATE),
            (VerifyRequest(self.target), ProviderOperation.VERIFY),
            (ActivateRequest(self.target), ProviderOperation.ACTIVATE),
            (RevokeRequest(self.target), ProviderOperation.REVOKE),
            (RollbackRequest(self.target), ProviderOperation.ROLLBACK),
        )
        for request, expected in requests:
            with self.subTest(expected=expected):
                self.assertIs(request.operation, expected)
                with self.assertRaises(TypeError):
                    request.parameters["mutation"] = True  # type: ignore[index]

    def test_fake_adapter_implements_every_typed_operation(self) -> None:
        adapter = FakeProviderAdapter()
        self.assertIsInstance(adapter, ProviderAdapter)

        plan = adapter.plan(PlanRequest(self.target))
        created = adapter.create(CreateRequest(self.target))
        verified = adapter.verify(VerifyRequest(self.target))
        activated = adapter.activate(ActivateRequest(self.target))
        revoked = adapter.revoke(RevokeRequest(self.target))
        rolled_back = adapter.rollback(RollbackRequest(self.target))

        self.assertIsInstance(plan, PlanOutcome)
        self.assertIsInstance(created, CreateOutcome)
        self.assertIsInstance(verified, VerifyOutcome)
        self.assertIsInstance(activated, ActivateOutcome)
        self.assertIsInstance(revoked, RevokeOutcome)
        self.assertIsInstance(rolled_back, RollbackOutcome)
        self.assertEqual(
            adapter.calls,
            [
                ProviderOperation.PLAN,
                ProviderOperation.CREATE,
                ProviderOperation.VERIFY,
                ProviderOperation.ACTIVATE,
                ProviderOperation.REVOKE,
                ProviderOperation.ROLLBACK,
            ],
        )
        self.assertTrue(all(outcome.succeeded for outcome in (
            plan,
            created,
            verified,
            activated,
            revoked,
            rolled_back,
        )))
        self.assertTrue(verified.verified)
        self.assertTrue(activated.activated)
        self.assertTrue(revoked.revoked)
        self.assertTrue(rolled_back.restored)

    def test_secret_material_is_redacted_from_representations(self) -> None:
        secret = SecretMaterial(SYNTHETIC_SECRET)
        created = CreateOutcome(
            OutcomeStatus.SUCCEEDED,
            secret=secret,
        )
        self.assertEqual(secret.reveal(), SYNTHETIC_SECRET)
        self.assertNotIn(SYNTHETIC_SECRET, repr(secret))
        self.assertNotIn(SYNTHETIC_SECRET, str(secret))
        self.assertNotIn(SYNTHETIC_SECRET, repr(created))
        self.assertNotIn(SYNTHETIC_SECRET, str(created))

    def test_rotation_plan_is_metadata_only_and_derives_human_requirement(
        self,
    ) -> None:
        automatic = RotationPlan.from_outcome(
            self.target,
            FakeProviderAdapter().plan(PlanRequest(self.target)),
        )
        manual = RotationPlan(
            self.target,
            ProviderCapability.MANUAL,
            (
                PlanStep(
                    ProviderOperation.CREATE,
                    "create in Provider console",
                    requires_human=True,
                ),
            ),
        )
        self.assertFalse(automatic.requires_human)
        self.assertTrue(manual.requires_human)
        self.assertNotIn(SYNTHETIC_SECRET, repr(automatic))
        self.assertNotIn(SYNTHETIC_SECRET, str(automatic.metadata()))

    def test_fake_adapter_has_no_local_state_side_effects(self) -> None:
        adapter = FakeProviderAdapter()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                patch(
                    "makucut_keys.actions.KeychainClient",
                    side_effect=AssertionError("adapter touched Keychain"),
                ),
                patch(
                    "sqlite3.connect",
                    side_effect=AssertionError("adapter touched SQLite"),
                ),
            ):
                adapter.plan(PlanRequest(self.target))
                adapter.create(CreateRequest(self.target))
                adapter.verify(VerifyRequest(self.target))
                adapter.activate(ActivateRequest(self.target))
                adapter.revoke(RevokeRequest(self.target))
                adapter.rollback(RollbackRequest(self.target))
            self.assertEqual(list(root.iterdir()), [])

    def test_legacy_dispatch_maps_capabilities_without_changing_actions(
        self,
    ) -> None:
        cases = {
            "deepseek_site": ProviderCapability.MANUAL,
            "volces-shared": ProviderCapability.ASSISTED,
            "minimax-cn": ProviderCapability.ASSISTED,
            "minimax-intl": ProviderCapability.ASSISTED,
            "dashscope_auto": ProviderCapability.AUTOMATIC,
            "gemini_auto": ProviderCapability.AUTOMATIC,
            "tokenhub_auto": ProviderCapability.AUTOMATIC,
            "openrouter_business": ProviderCapability.AUTOMATIC,
            "cloudflare_ai": ProviderCapability.AUTOMATIC,
        }
        for action, capability in cases.items():
            with self.subTest(action=action):
                dispatch = legacy_provider_dispatch(action)
                self.assertEqual(dispatch.action, action)
                self.assertIs(dispatch.capability, capability)
        with self.assertRaises(KeyError):
            legacy_provider_dispatch("unknown")

    def test_existing_provider_calls_still_route_through_dispatch(self) -> None:
        functions = {
            "volces-shared": "rotate_standby_key",
            "minimax-cn": "rotate_standby_key",
            "minimax-intl": "rotate_standby_key",
            "dashscope_auto": "rotate_dashscope",
            "gemini_auto": "rotate_gemini",
            "tokenhub_auto": "rotate_tokenhub",
            "openrouter_business": "rotate_openrouter_business",
            "cloudflare_ai": "rotate_cloudflare_ai",
        }
        for action, function_name in functions.items():
            with self.subTest(action=action):
                target = f"makucut_keys.actions.{function_name}"
                with patch(target, return_value=f"{action}-result") as provider:
                    self.assertEqual(
                        run_rotation_action(action),
                        f"{action}-result",
                    )
                if function_name == "rotate_standby_key":
                    provider.assert_called_once_with(action)
                else:
                    provider.assert_called_once_with()

    def test_unknown_action_keeps_key_error_behavior(self) -> None:
        with self.assertRaisesRegex(KeyError, "unknown-action"):
            run_rotation_action("unknown-action")

    def test_manual_dispatch_preserves_deepseek_script_path(self) -> None:
        script = Path("/synthetic/switch-deepseek.sh")
        with (
            patch(
                "makucut_keys.actions.resource_path",
                return_value=nullcontext(script),
            ),
            patch(
                "makucut_keys.actions.subprocess.run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="synthetic switched\n",
                    stderr="",
                ),
            ) as run,
        ):
            self.assertEqual(
                run_rotation_action("deepseek_site"),
                "synthetic switched",
            )
        run.assert_called_once_with(
            ["bash", str(script)],
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_no_network_primitives_are_used_by_fake_contract(self) -> None:
        adapter = FakeProviderAdapter()
        with patch(
            "urllib.request.urlopen",
            side_effect=AssertionError("unexpected network call"),
        ):
            adapter.plan(PlanRequest(self.target))
            adapter.create(CreateRequest(self.target))
            adapter.verify(VerifyRequest(self.target))
            adapter.activate(ActivateRequest(self.target))
            adapter.revoke(RevokeRequest(self.target))
            adapter.rollback(RollbackRequest(self.target))


if __name__ == "__main__":
    unittest.main()
