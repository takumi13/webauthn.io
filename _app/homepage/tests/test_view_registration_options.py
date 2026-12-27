from unittest.mock import MagicMock, patch

from django.test import TestCase
from django.urls import reverse

from homepage.services import CredentialService, RegistrationService, SessionService


class TestViewRegistrationOptions(TestCase):
    def test_refresh_excludes_only_other_credentials(self):
        SessionService().log_in_user(
            session=self.client.session,
            username="mmiller",
            credential_id=b"A",
        )
        credentials = [
            MagicMock(id="QQ", transports=None),
            MagicMock(id="Qg", transports=None),
        ]

        with (
            patch.object(
                CredentialService,
                "retrieve_credentials_by_username",
                return_value=credentials,
            ),
            patch.object(RegistrationService, "_save_options"),
        ):
            response = self.client.post(
                reverse("registration-options"),
                {
                    "username": "mmiller",
                    "refresh": True,
                    "algorithms": ["es384"],
                    "attachment": "all",
                    "attestation": "none",
                    "discoverable_credential": "required",
                    "user_verification": "required",
                },
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            [cred["id"] for cred in response.json()["excludeCredentials"]],
            ["Qg"],
        )

    def test_refresh_rejects_different_username(self):
        SessionService().log_in_user(
            session=self.client.session,
            username="mmiller",
            credential_id=b"A",
        )

        with patch.object(RegistrationService, "generate_registration_options") as generate:
            response = self.client.post(
                reverse("registration-options"),
                {
                    "username": "alice",
                    "refresh": True,
                    "algorithms": ["es384"],
                    "attachment": "all",
                    "attestation": "none",
                    "discoverable_credential": "required",
                    "user_verification": "required",
                },
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 400)
        generate.assert_not_called()

    def test_normal_registration_excludes_all_credentials_even_when_logged_in(self):
        SessionService().log_in_user(
            session=self.client.session,
            username="mmiller",
            credential_id=b"A",
        )
        credentials = [
            MagicMock(id="QQ", transports=None),
            MagicMock(id="Qg", transports=None),
        ]

        with (
            patch.object(
                CredentialService,
                "retrieve_credentials_by_username",
                return_value=credentials,
            ),
            patch.object(RegistrationService, "_save_options"),
        ):
            response = self.client.post(
                reverse("registration-options"),
                {
                    "username": "mmiller",
                    "algorithms": ["es384"],
                    "attachment": "all",
                    "attestation": "none",
                    "discoverable_credential": "required",
                    "user_verification": "required",
                },
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            [cred["id"] for cred in response.json()["excludeCredentials"]],
            ["QQ", "Qg"],
        )

    def test_refresh_rejects_missing_credential_id(self):
        SessionService().log_in_user(
            session=self.client.session,
            username="mmiller",
        )

        with patch.object(RegistrationService, "generate_registration_options") as generate:
            response = self.client.post(
                reverse("registration-options"),
                {
                    "username": "mmiller",
                    "refresh": True,
                    "algorithms": ["es384"],
                    "attachment": "all",
                    "attestation": "none",
                    "discoverable_credential": "required",
                    "user_verification": "required",
                },
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 400)
        generate.assert_not_called()

    def test_refresh_rejects_credential_no_longer_registered(self):
        SessionService().log_in_user(
            session=self.client.session,
            username="mmiller",
            credential_id=b"A",
        )
        credentials = [
            MagicMock(id="Qg", transports=None),
        ]

        with (
            patch.object(
                CredentialService,
                "retrieve_credentials_by_username",
                return_value=credentials,
            ),
            patch.object(RegistrationService, "_save_options"),
        ):
            response = self.client.post(
                reverse("registration-options"),
                {
                    "username": "mmiller",
                    "refresh": True,
                    "algorithms": ["es384"],
                    "attachment": "all",
                    "attestation": "none",
                    "discoverable_credential": "required",
                    "user_verification": "required",
                },
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 400)