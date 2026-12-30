from django.test import TestCase
from django.urls import reverse
from django.http.response import HttpResponseBadRequest
from unittest.mock import patch

from django.test import Client
from homepage.services import CredentialService, RegistrationService
from unittest.mock import MagicMock, patch
from homepage.services import CredentialService, RegistrationService, SessionService

class TestViewRegistrationVerification(TestCase):
    def setUp(self):
        self.route = reverse("registration-verification")
        self.client.get(reverse("index"))

    def test_returns_400_bad_argument(self):
        response = self.client.post(
            self.route,
            {},
        )

        options_json = response.json()

        self.assertEquals(response.status_code, HttpResponseBadRequest.status_code)
        self.assertEquals(
            options_json,
            {"error": "Could not parse request: Expecting value: line 1 column 1 (char 0)"},
        )

    def test_registration_challenges_are_separate_for_two_sessions(self):
        first = self.client
        second = Client()
        second.get(reverse("index"))

        payload = {
            "username": "mmiller",
            "algorithms": ["es384"],
            "attachment": "all",
            "attestation": "none",
            "discoverable_credential": "required",
            "user_verification": "required",
        }
        saved = {}

        def store(*, key, value, expiration_seconds):
            saved[key] = value

        with patch.object(
            CredentialService, "retrieve_credentials_by_username", return_value=[]
        ), patch.object(RegistrationService().redis, "store", side_effect=store):
            for client in (first, second):
                response = client.post(
                    reverse("registration-options"),
                    payload,
                    content_type="application/json",
                )
                self.assertEqual(response.status_code, 200)

        self.assertEqual(len(saved), 2)

    def test_refresh_rejects_response_after_signing_in_with_another_credential(self):
        session_service = SessionService()
        session_service.log_in_user(
            session=self.client.session, username="mmiller", credential_id=b"A"
        )
        credentials = [
            MagicMock(id="QQ", transports=None),
            MagicMock(id="Qg", transports=None),
        ]
        saved = {}
        redis = RegistrationService().redis

        def store(*, key, value, expiration_seconds):
            saved[key] = value

        with patch.object(
            CredentialService, "retrieve_credentials_by_username", return_value=credentials
        ), patch.object(redis, "store", side_effect=store), patch.object(
            redis, "retrieve", side_effect=lambda key: saved.get(key)
        ), patch.object(redis, "delete", side_effect=lambda key: saved.pop(key)), patch(
            "homepage.services.registration.parse_registration_credential_json"
        ), patch("homepage.services.registration.verify_registration_response"), patch.object(
            CredentialService, "store_credential"
        ) as store_credential:
            options = self.client.post(
                reverse("registration-options"),
                {
                    "username": "mmiller",
                    "refresh": True,
                    "algorithms": ["mldsa87", "mldsa65", "mldsa44"],
                    "attachment": "all",
                    "attestation": "none",
                    "discoverable_credential": "required",
                    "user_verification": "required",
                },
                content_type="application/json",
            )
            self.assertEqual(options.status_code, 200)

            session_service.log_in_user(
                session=self.client.session, username="mmiller", credential_id=b"B"
            )
            response = self.client.post(
                self.route,
                {"username": "mmiller", "response": {"id": "Qw"}},
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 400)
        store_credential.assert_not_called()