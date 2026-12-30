from typing import Union, List, Optional

from django.conf import settings
from webauthn import (
    generate_registration_options,
    options_to_json,
    verify_registration_response,
)
from webauthn.helpers import (
    base64url_to_bytes,
    parse_registration_credential_json,
    parse_registration_options_json,
    bytes_to_base64url,
)
from webauthn.helpers.structs import (
    PublicKeyCredentialCreationOptions,
    UserVerificationRequirement,
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorAttachment,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialHint,
    ResidentKeyRequirement,
)
from webauthn.helpers.cose import COSEAlgorithmIdentifier

from homepage.services import RedisService
from homepage.exceptions import InvalidRegistrationSession
from homepage.models import WebAuthnCredential
import json


class RegistrationService:
    redis: RedisService

    def __init__(self, redis=RedisService(db=2)):
        self.redis = redis

    def generate_registration_options(
        self,
        *,
        username: str,
        attestation: str,
        attachment: str,
        user_verification: str,
        algorithms: List[str],
        existing_credentials: List[WebAuthnCredential],
        discoverable_credential: str,
        hints: List[str],
        refresh_credential_id: Optional[bytes] = None,
        session_key: str | None = None,
    ):
        _attestation = AttestationConveyancePreference.NONE

        if attestation == "direct":
            _attestation = AttestationConveyancePreference.DIRECT

        authenticator_selection = AuthenticatorSelectionCriteria(
            user_verification=UserVerificationRequirement.DISCOURAGED,
            resident_key=ResidentKeyRequirement.PREFERRED,
        )
        if attachment != "all":
            authenticator_attachment = AuthenticatorAttachment.CROSS_PLATFORM
            if attachment == "platform":
                authenticator_attachment = AuthenticatorAttachment.PLATFORM

            authenticator_selection.authenticator_attachment = authenticator_attachment

        if user_verification == "discouraged":
            authenticator_selection.user_verification = UserVerificationRequirement.DISCOURAGED
        elif user_verification == "preferred":
            authenticator_selection.user_verification = UserVerificationRequirement.PREFERRED
        elif user_verification == "required":
            authenticator_selection.user_verification = UserVerificationRequirement.REQUIRED

        if discoverable_credential == "discouraged":
            authenticator_selection.resident_key = ResidentKeyRequirement.DISCOURAGED
        elif discoverable_credential == "preferred":
            authenticator_selection.resident_key = ResidentKeyRequirement.PREFERRED
        elif discoverable_credential == "required":
            authenticator_selection.resident_key = ResidentKeyRequirement.REQUIRED

        supported_pub_key_algs: Optional[List[COSEAlgorithmIdentifier]] = None
        if len(algorithms) > 0:
            """
            Map algorithm IDs from the front end to proper COSE algorithm IDs
            """
            supported_pub_key_algs = []

            for alg in algorithms:
                if alg == "mldsa44":
                    supported_pub_key_algs.append(COSEAlgorithmIdentifier.ML_DSA_44)
                elif alg == "mldsa65":
                    supported_pub_key_algs.append(COSEAlgorithmIdentifier.ML_DSA_65)
                elif alg == "mldsa87":
                    supported_pub_key_algs.append(COSEAlgorithmIdentifier.ML_DSA_87)
                elif alg == "ed25519":
                    supported_pub_key_algs.append(COSEAlgorithmIdentifier.EDDSA)
                elif alg == "es256":
                    supported_pub_key_algs.append(COSEAlgorithmIdentifier.ECDSA_SHA_256)
                elif alg == "es384":
                    supported_pub_key_algs.append(COSEAlgorithmIdentifier.ECDSA_SHA_384)
                elif alg == "es512":
                    supported_pub_key_algs.append(COSEAlgorithmIdentifier.ECDSA_SHA_512)
                elif alg == "rs256":
                    supported_pub_key_algs.append(
                        COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256
                    )

        _hints = [PublicKeyCredentialHint(hint) for hint in hints]

        registration_options = generate_registration_options(
            rp_id=settings.RP_ID,
            rp_name=settings.RP_NAME,
            user_name=username,
            user_id=f"webauthnio-{username}".encode(),
            attestation=_attestation,
            authenticator_selection=authenticator_selection,
            supported_pub_key_algs=supported_pub_key_algs,
            exclude_credentials=[
                PublicKeyCredentialDescriptor(
                    id=base64url_to_bytes(cred.id), transports=cred.transports
                )
                for cred in existing_credentials
                if base64url_to_bytes(cred.id) != refresh_credential_id
            ],
            hints=_hints,
        )

        # py_webauthn will default to all supported algorithms on an empty `algorithms` list
        # so clear it manually so we can test out that scenario
        if len(algorithms) == 0:
            registration_options.pub_key_cred_params = []

        key = self._options_key(username, session_key)
        self._save_options(
            username=key,
            options=registration_options,
            refresh_credential_id=refresh_credential_id,
        )

        return registration_options

    def verify_registration_response(
        self,
        *,
        username: str,
        response: dict,
        session_key: str | None = None,
        authenticated_credential_id: str | None = None,
    ):
        credential = parse_registration_credential_json(response)
        key = self._options_key(username, session_key)
        options, refresh_credential_id = self._get_pending_registration(
            username=key,
            authenticated_credential_id=authenticated_credential_id,
        )

        if not options:
            raise InvalidRegistrationSession(f"no options for user {username}")

        require_user_verification = False
        if options.authenticator_selection:
            require_user_verification = (
                options.authenticator_selection.user_verification
                == UserVerificationRequirement.REQUIRED
            )

        self._delete_options(username=key)

        verification = verify_registration_response(
            credential=credential,
            expected_challenge=options.challenge,
            expected_rp_id=settings.RP_ID,
            expected_origin=settings.RP_EXPECTED_ORIGIN,
            require_user_verification=require_user_verification,
            supported_pub_key_algs=[param.alg for param in options.pub_key_cred_params],
        )

        return (
            verification,
            options,
            refresh_credential_id,
        )

    def _save_options(
        self,
        username: str,
        options: PublicKeyCredentialCreationOptions,
        refresh_credential_id: bytes | None = None,
    ):
        """
        Store registration options for the user so we can reference them later
        """
        expiration = options.timeout
        if type(expiration) is int:
            # Store them temporarily, for twice as long as we're telling WebAuthn how long it
            # should give the user to complete the WebAuthn ceremony
            expiration = int(expiration / 1000 * 2)
        else:
            # Default to two minutes since we default timeout to 60 seconds
            expiration = 120

        value = options_to_json(options)
        if refresh_credential_id is not None:
            value = json.dumps({
                "options": value,
                "refresh_credential_id": bytes_to_base64url(refresh_credential_id),
            })

        return self.redis.store(key=username, value=value, expiration_seconds=expiration)

    def _get_options(
        self, username: str, authenticated_credential_id: str | None = None
    ) -> PublicKeyCredentialCreationOptions | None:
        options, _ = self._get_pending_registration(username, authenticated_credential_id)
        return options

    def _get_pending_registration(
        self, username: str, authenticated_credential_id: str | None
    ) -> tuple[PublicKeyCredentialCreationOptions | None, str | None]:
        value = self.redis.retrieve(key=username)
        if value is None:
            return None, None

        data = json.loads(value)
        refresh_credential_id = data.get("refresh_credential_id")
        if refresh_credential_id is not None:
            if refresh_credential_id != authenticated_credential_id:
                raise InvalidRegistrationSession("Authenticated credential changed")
            value = data["options"]

        return parse_registration_options_json(value), refresh_credential_id

    def _delete_options(self, username: str) -> int:
        return self.redis.delete(key=username)

    def _options_key(self, username: str, session_key: str | None) -> str:
        if session_key is None:
            return username
        return f"{session_key}:{username}"