"""Helpers of the read API tests (GET /wrp, /wrp/{identifier}, /wrp/{identifier}/services/{serviceIdentifier},
/wrp/check-intended-use): signing key, client, and verification of the signed responses."""
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptojwt.jwk.jwk import key_from_jwk_dict
from cryptojwt.jws.jws import JWS, factory

from app import create_app
from app import RPR_routes as routes

SERVICE_URL = "https://registry.test/"


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


@pytest.fixture(autouse=True)
def wrprc_key(tmp_path, monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    key_path = tmp_path / "wrprc_key.pem"
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    monkeypatch.setattr(routes.cfgserv, "wrprc_privateKey", str(key_path))
    monkeypatch.setattr(routes.cfgserv, "service_url", SERVICE_URL)


def signed_payload(client, response):
    """The payload of a read API response, after checking the compact JWS against GET /jwks.json."""
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.mimetype == "application/jwt"
    assert response.headers["x-jku-url"] == SERVICE_URL + "jwks.json"

    token = response.get_data(as_text=True)
    assert token.count(".") == 2, "compact JWS expected"

    jwks = client.get("/jwks.json").get_json()
    assert len(jwks["keys"]) == 1
    jwk = jwks["keys"][0]

    header = factory(token).jwt.headers
    assert header["alg"] == "ES256"
    assert header["kid"] == jwk["kid"]

    payload = JWS(alg="ES256").verify_compact(token, keys=[key_from_jwk_dict(jwk)])
    if isinstance(payload, (str, bytes)):
        payload = json.loads(payload)

    assert payload["iss"] == SERVICE_URL
    assert isinstance(payload["iat"], int)
    return payload


def error_message(response, status):
    assert response.status_code == status, response.get_data(as_text=True)
    return response.get_json()["message"]
