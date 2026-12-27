from django.test import TestCase

from homepage.services import SessionService


class TestSessionService(TestCase):
    def test_login_stores_authenticated_credential_id(self):
        session = self.client.session

        SessionService().log_in_user(
            session=session,
            username="mmiller",
            credential_id=b"A",
        )

        self.assertEqual(self.client.session["credential_id"], "QQ")

    def test_login_without_credential_id_clears_previous_id(self):
        session = self.client.session
        service = SessionService()

        service.log_in_user(session=session, username="mmiller", credential_id=b"A")
        service.log_in_user(session=session, username="alice")

        self.assertNotIn("credential_id", self.client.session)