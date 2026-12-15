"""GET /wrp/check-intended-use (TS5 1.6.1 §3.1.2, OpenAPI v1.6.1) without a database: parameters, 400, 404
and the signed SignedIntendedUseCheckResult.

The matching rules (same Intended Use and Credential, revokedAt, claimPath compared as JSON, #55) run in SQL
and are tested against MariaDB in test_public_read_api_mariadb.py.
"""
from urllib.parse import urlencode

import pytest

from app import RPR_routes as routes
from tests.public_api import client, wrprc_key, signed_payload, error_message  # noqa: F401 (fixtures)

ROUTE = "/wrp/check-intended-use"


@pytest.fixture
def db(monkeypatch):
    class Db:
        registered = True
        identifiers = {"123456789", "VATPT-123456789"}
        checks = []
        lookups = []

    fake = Db()
    fake.checks, fake.lookups = [], []

    def check_intended_use(filters):
        fake.checks.append(filters)
        return fake.registered

    def wrp_identifier_exists(identifier):
        fake.lookups.append(identifier)
        return identifier["value"] in fake.identifiers

    monkeypatch.setattr(routes.db, "check_intended_use", check_intended_use)
    monkeypatch.setattr(routes.db, "wrp_identifier_exists", wrp_identifier_exists)
    return fake


def check(client, **params):
    return client.get(ROUTE + ("?" + urlencode(params) if params else ""))


def test_every_openapi_parameter_is_passed(client, db):
    payload = signed_payload(client, check(
        client,
        identifier="VATPT-123456789",
        serviceIdentifier="svc-login",
        intendedUseIdentifier="IU-1",
        credentialFormat="dc+sd-jwt",
        claimPath="given_name",
        credentialMeta="urn:eudi:pid:1",
        policy="https://example.com/privacy",
    ))
    assert payload["data"] == {"isRegistered": True, "details": "A matching intended use is registered and not revoked."}
    assert db.checks == [{
        "identifier": {"value": "VATPT-123456789", "semantic": [("http://data.europa.eu/eudi/id/VATIN", "PT", "123456789")]},
        "serviceIdentifier": "svc-login",
        "intendedUseIdentifier": "IU-1",
        "credentialFormat": "dc+sd-jwt",
        "claimPath": ["given_name"],
        "credentialMeta": "urn:eudi:pid:1",
        "policy": "https://example.com/privacy",
    }]


def test_not_registered_is_200_false(client, db):
    db.registered = False
    payload = signed_payload(client, check(client, identifier="123456789", intendedUseIdentifier="IU-9"))
    assert payload["data"] == {
        "isRegistered": False, "details": "No matching intended use is registered, or it is revoked.",
    }


def test_all_parameters_are_optional(client, db):
    signed_payload(client, check(client))
    assert db.checks == [{}]
    assert db.lookups == []


def test_unknown_identifier_is_404(client, db):
    response = check(client, identifier="nope", intendedUseIdentifier="IU-1")
    assert error_message(response, 404) == "Wallet Relying Party identifier not registered."
    assert db.checks == []


def test_claim_path_json_array(client, db):
    signed_payload(client, check(client, claimPath='["address", 0, null]'))
    assert db.checks[0]["claimPath"] == ["address", 0, None]


@pytest.mark.parametrize("name", [
    "claim_path", "credential_format", "credential_meta", "intended_use_identifier", "legalName", "limit",
])
def test_old_and_unknown_parameters_are_400(client, db, name):
    assert error_message(check(client, **{name: "x"}), 400).startswith(f"Unknown query parameter(s): {name}.")
    assert db.checks == []


@pytest.mark.parametrize("params, message", [
    ({"claimPath": "[]"}, "Invalid 'claimPath'. Expected a claim name or a non-empty JSON array of strings, "
                          "non-negative integers or nulls."),
    ({"claimPath": '["a", true]'}, "Invalid 'claimPath'. Expected a claim name or a non-empty JSON array of "
                                   "strings, non-negative integers or nulls."),
    ({"policy": "privacy"}, "Invalid 'policy'. Expected a URI."),
    ({"identifier": ""}, "Query parameter 'identifier' must not be empty."),
])
def test_invalid_parameters_are_400(client, db, params, message):
    assert error_message(check(client, **params), 400) == message
    assert db.checks == []


def test_repeated_parameter_is_400(client, db):
    response = client.get(ROUTE + "?intendedUseIdentifier=IU-1&intendedUseIdentifier=IU-2")
    assert error_message(response, 400) == "Query parameter 'intendedUseIdentifier' must be given once."
