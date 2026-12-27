"""Serve browser requests through a single isolated Django test client."""

import json
import sys
from unittest.mock import patch

from django.test import Client, override_settings
from django.test.utils import setup_test_environment
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
    decode_credential_public_key,
    parse_attestation_object,
)
from webauthn.helpers.cose import COSEAlgorithmIdentifier

from homepage.services import RedisService


databases = {}


def database(redis):
    # Separate service instances can share a Redis database.
    db = redis._instance.connection_pool.connection_kwargs["db"]
    return databases.setdefault(db, {})


def store(self, *, key, value, expiration_seconds=None):
    database(self)[key] = value
    return True


def retrieve(self, *, key):
    return database(self).get(key)


def retrieve_all(self):
    return list(database(self).values())


def delete(self, *, key):
    return int(database(self).pop(key, None) is not None)


def replace(self, *, old_key, new_key, value, expiration_seconds):
    records = database(self)
    records[new_key] = value
    records.pop(old_key, None)


def registration_evidence(request, verification):
    credential = json.loads(request["body"])["response"]
    response = credential["response"]
    attestation = parse_attestation_object(base64url_to_bytes(response["attestationObject"]))
    data = attestation.auth_data.attested_credential_data
    if data is None:
        raise ValueError("Missing attested credential data")
    key = decode_credential_public_key(data.credential_public_key)
    algorithm = COSEAlgorithmIdentifier(key.alg)
    return {
        "verification": verification,
        "registrationResponse": credential,
        "decodedAttestation": {
            "format": attestation.fmt,
            "credentialId": bytes_to_base64url(data.credential_id),
            "coseAlgorithm": algorithm.value,
            "algorithm": algorithm.name,
        },
    }


def serve():
    setup_test_environment()
    client = Client(HTTP_HOST="localhost")
    for line in sys.stdin:
        request = json.loads(line)
        if request["method"] == "POST":
            response = client.post(
                request["path"], request["body"], content_type="application/json", secure=True
            )
        else:
            response = client.get(request["path"], secure=True)

        result = {
            "status": response.status_code,
            "contentType": response["Content-Type"],
            "body": response.content.decode(),
        }
        if request["path"] == "/profile" and response.status_code == 200:
            result["credentialIds"] = [
                credential["raw_id"] for credential in response.context["credentials"]
            ]
        if request["path"] == "/registration/verification" and response.status_code == 200:
            result["evidence"] = registration_evidence(request, response.json())
        print(json.dumps(result), flush=True)


cache = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
with override_settings(CACHES=cache), patch.multiple(
    RedisService, store=store, retrieve=retrieve, retrieve_all=retrieve_all, delete=delete,
    replace=replace,
):
    serve()
