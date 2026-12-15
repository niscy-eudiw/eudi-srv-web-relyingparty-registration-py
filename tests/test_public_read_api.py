"""Read API routes (TS5 1.6.1 §3.1) without a database: query parameter validation (400), pagination cursor,
404, 500, signed responses and GET /jwks.json. The SQL is covered by test_public_read_api_mariadb.py."""
import base64
import json
from urllib.parse import urlencode

import pymysql
import pytest

from app import RPR_routes as routes
from tests.public_api import client, wrprc_key, signed_payload, error_message  # noqa: F401 (fixtures)

WRP = {"tradeName": "Example Shop", "services": []}


@pytest.fixture
def search(monkeypatch):
    """Fake models.search_wrp_public: records the calls and returns .result."""
    class Search:
        calls = []
        result = ([WRP], None)

        def __call__(self, filters, limit, after=0):
            self.calls.append({"filters": filters, "limit": limit, "after": after})
            return self.result

    fake = Search()
    fake.calls = []
    monkeypatch.setattr(routes.db, "search_wrp_public", fake)
    return fake


def get(client, path, **params):
    return client.get(path + ("?" + urlencode(params) if params else ""))


# --- GET /wrp: parameters -------------------------------------------------------------------------

def test_every_openapi_parameter_is_passed_to_the_search(client, search):
    params = {
        "identifier": "VATPT-123456789",
        "serviceIdentifier": "svc-login",
        "legalName": "Example",
        "tradeName": "Shop",
        "policy": "https://example.com/policy",
        "entitlement": "https://uri.etsi.org/19475/Entitlement/Service_Provider",
        "providedAttestation": "urn:shop:loyalty:1",
        "credentialMeta": "urn:eudi:pid:1",
        "credentialFormat": "dc+sd-jwt",
        "claimPath": '["address", "street"]',
        "usesIntermediary": "svc-int",
        "isIntermediary": "false",
        "intendedUseIdentifier": "IU-1",
        "limit": "5",
    }
    signed_payload(client, get(client, "/wrp", **params))

    call = search.calls[0]
    assert call["limit"] == 5
    assert call["after"] == 0
    assert call["filters"] == {
        "identifier": {
            "value": "VATPT-123456789",
            "semantic": [("http://data.europa.eu/eudi/id/VATIN", "PT", "123456789")],
        },
        "serviceIdentifier": "svc-login",
        "legalName": "Example",
        "tradeName": "Shop",
        "policy": "https://example.com/policy",
        "entitlement": "https://uri.etsi.org/19475/Entitlement/Service_Provider",
        "providedAttestation": "urn:shop:loyalty:1",
        "credentialMeta": "urn:eudi:pid:1",
        "credentialFormat": "dc+sd-jwt",
        "claimPath": ["address", "street"],
        "usesIntermediary": "svc-int",
        "isIntermediary": False,
        "intendedUseIdentifier": "IU-1",
    }


def test_plus_must_be_percent_encoded(client, search):
    """TS5 3.1.2: dc+sd-jwt in a query string is form-decoded as 'dc sd-jwt'; %2B keeps the '+'."""
    client.get("/wrp?credentialFormat=dc%2Bsd-jwt")
    client.get("/wrp?credentialFormat=dc+sd-jwt")
    assert [c["filters"]["credentialFormat"] for c in search.calls] == ["dc+sd-jwt", "dc sd-jwt"]


@pytest.mark.parametrize("claim_path, expected", [
    ("IBAN", ["IBAN"]),
    ('["IBAN"]', ["IBAN"]),
    ('["address", 0, null]', ["address", 0, None]),
])
def test_claim_path_is_a_claim_name_or_a_json_path(client, search, claim_path, expected):
    signed_payload(client, get(client, "/wrp", claimPath=claim_path))
    assert search.calls[0]["filters"]["claimPath"] == expected


@pytest.mark.parametrize("value, expected", [("true", True), ("false", False)])
def test_is_intermediary_is_a_boolean(client, search, value, expected):
    signed_payload(client, get(client, "/wrp", isIntermediary=value))
    assert search.calls[0]["filters"]["isIntermediary"] is expected


@pytest.mark.parametrize("identifier, semantic", [
    ("123456789", []),
    ("VATPT-123456789", [("http://data.europa.eu/eudi/id/VATIN", "PT", "123456789")]),
    ("LEIXG-5493001KJTIIGC8Y1R12", [("http://data.europa.eu/eudi/id/LEI", None, "5493001KJTIIGC8Y1R12")]),
    ("LEIPT-5493001KJTIIGC8Y1R12", []),          # LEI is always XG
    ("NTRPT-PT.123-4", [("http://data.europa.eu/eudi/id/EUID", "PT", "PT.123-4")]),
    ("EORPT-PT123", [("http://data.europa.eu/eudi/id/EORI-No", "PT", "PT123")]),
    ("EXCPT-PT1", [("http://data.europa.eu/eudi/id/Excise", "PT", "PT1")]),
    ("TINES-X1234567", [("http://data.europa.eu/eudi/id/TIN", "ES", "X1234567")]),
    ("XYZPT-1", []),                              # unknown prefix
    ("VATpt-1", []),
])
def test_identifier_semantic_candidates(client, search, identifier, semantic):
    signed_payload(client, get(client, "/wrp", identifier=identifier))
    assert search.calls[0]["filters"]["identifier"] == {"value": identifier, "semantic": semantic}


def test_semantic_identifier_is_the_entity_sub_rule():
    """parse_semantic_identifier inverts semantic_identifier, which entity_sub uses."""
    for identifier_type in routes.TYPE_IDENTIFIER_PREFIX:
        value = routes.semantic_identifier(identifier_type, "PT", "12-3")
        country = None if routes.TYPE_IDENTIFIER_PREFIX[identifier_type] == "LEI" else "PT"
        assert routes.parse_semantic_identifier(value) == [(identifier_type, country, "12-3")]
        assert routes.entity_sub(
            {"country": "PT", "identifier": [{"identifier": "12-3", "type": identifier_type}]}, "WRP"
        ) == value
    assert routes.semantic_identifier("http://example.com/other", "PT", "1") is None


@pytest.mark.parametrize("name", [
    "legalname", "tradename", "providesattestation", "intendeduseidentifier", "isintermediary",
    "usesintermediary", "claim_path", "credential_format", "credential_meta", "intended_use_identifier", "page",
])
def test_old_and_unknown_parameters_are_400(client, search, name):
    message = error_message(get(client, "/wrp", **{name: "x"}), 400)
    assert message.startswith(f"Unknown query parameter(s): {name}.")
    assert search.calls == []


@pytest.mark.parametrize("query, message", [
    ("identifier=a&identifier=b", "Query parameter 'identifier' must be given once."),
    ("identifier=", "Query parameter 'identifier' must not be empty."),
    ("tradeName=%20", "Query parameter 'tradeName' must not be empty."),
    ("isIntermediary=True", "Invalid 'isIntermediary'. Expected true or false."),
    ("isIntermediary=1", "Invalid 'isIntermediary'. Expected true or false."),
    ("limit=0", "Invalid 'limit'. Expected an integer from 1 to 100."),
    ("limit=101", "Invalid 'limit'. Expected an integer from 1 to 100."),
    ("limit=-1", "Invalid 'limit'. Expected an integer from 1 to 100."),
    ("limit=1.5", "Invalid 'limit'. Expected an integer from 1 to 100."),
    ("limit=abc", "Invalid 'limit'. Expected an integer from 1 to 100."),
    ("limit=%C2%B2", "Invalid 'limit'. Expected an integer from 1 to 100."),
    ("policy=not%20a%20uri", "Invalid 'policy'. Expected a URI."),
    ("policy=example.com/policy", "Invalid 'policy'. Expected a URI."),
    ("entitlement=Service_Provider", "Invalid 'entitlement'. Expected a URI."),
    ("claimPath=%5B%5D", "Invalid 'claimPath'. Expected a claim name or a non-empty JSON array of strings, "
                         "non-negative integers or nulls."),
    ("claimPath=%5B%22a%22%2C-1%5D", "Invalid 'claimPath'. Expected a claim name or a non-empty JSON array of "
                                     "strings, non-negative integers or nulls."),
    ("claimPath=%5Bgiven_name", "Invalid 'claimPath'. Expected a claim name or a non-empty JSON array of strings, "
                                "non-negative integers or nulls."),
])
def test_invalid_parameters_are_400(client, search, query, message):
    assert error_message(client.get("/wrp?" + query), 400) == message
    assert search.calls == []


def test_limit_100_is_accepted(client, search):
    signed_payload(client, get(client, "/wrp", limit=100))
    assert search.calls[0]["limit"] == 100


# --- pagination -------------------------------------------------------------------------------------

def test_next_cursor_continues_after_the_last_wrp(client, search):
    search.result = ([WRP], 7)
    first = signed_payload(client, get(client, "/wrp", tradeName="Shop", limit=1))
    assert first["data"] == [WRP]
    assert first["pagination"]["has_next_page"] is True

    cursor = first["pagination"]["next_cursor"]
    search.result = ([WRP], None)
    second = signed_payload(client, get(client, "/wrp", tradeName="Shop", limit=1, cursor=cursor))
    assert second["pagination"] == {"has_next_page": False}
    assert search.calls[1]["after"] == 7
    assert search.calls[1]["filters"] == {"tradeName": "Shop"}


def test_cursor_may_be_used_with_another_limit(client, search):
    search.result = ([WRP], 7)
    cursor = signed_payload(client, get(client, "/wrp", limit=1))["pagination"]["next_cursor"]
    signed_payload(client, get(client, "/wrp", limit=50, cursor=cursor))
    assert search.calls[1]["after"] == 7 and search.calls[1]["limit"] == 50


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


@pytest.mark.parametrize("cursor", [
    "not-a-cursor",
    "%%%",
    b64([1, 2]),
    b64({"v": 2, "after": 7, "f": routes.query_fingerprint({})}),
    b64({"v": 1, "after": -1, "f": routes.query_fingerprint({})}),
    b64({"v": 1, "after": True, "f": routes.query_fingerprint({})}),
    b64({"v": 1, "after": "7", "f": routes.query_fingerprint({})}),
    b64({"v": 1, "after": 7, "f": routes.query_fingerprint({"tradeName": "Shop"})}),  # other filters
])
def test_invalid_cursor_is_400(client, search, cursor):
    message = error_message(get(client, "/wrp", cursor=cursor), 400)
    assert message == "Invalid 'cursor'. Use the next_cursor of a previous response with the same filters."
    assert search.calls == []


def test_valid_cursor_is_accepted(client, search):
    signed_payload(client, get(client, "/wrp", cursor=b64({"v": 1, "after": 3, "f": routes.query_fingerprint({})})))
    assert search.calls[0]["after"] == 3


def test_no_match_is_an_empty_signed_array(client, search):
    search.result = ([], None)
    payload = signed_payload(client, get(client, "/wrp", identifier="nope"))
    assert payload["data"] == []
    assert payload["pagination"] == {"has_next_page": False}


# --- GET /wrp/{identifier} and /wrp/{identifier}/services/{serviceIdentifier} --------------------

@pytest.fixture
def public_wrp(monkeypatch):
    calls = []

    def fake(identifier, service_identifier=None):
        calls.append((identifier, service_identifier))
        return WRP if identifier["value"] != "nope" and service_identifier != "nope" else None

    monkeypatch.setattr(routes.db, "get_public_wrp", fake)
    return calls


def test_wrp_by_identifier(client, public_wrp):
    payload = signed_payload(client, client.get("/wrp/VATPT-123456789"))
    assert payload["data"] == WRP
    assert "pagination" not in payload
    assert public_wrp == [({"value": "VATPT-123456789",
                            "semantic": [("http://data.europa.eu/eudi/id/VATIN", "PT", "123456789")]}, None)]


def test_wrp_service_route(client, public_wrp):
    payload = signed_payload(client, client.get("/wrp/123456789/services/svc-login"))
    assert payload["data"] == WRP
    assert public_wrp == [({"value": "123456789", "semantic": []}, "svc-login")]


def test_wrp_service_route_plus_in_service_identifier(client, public_wrp):
    """Path segments are not form-decoded: '+' stays '+'."""
    client.get("/wrp/123456789/services/svc+login")
    assert public_wrp[0][1] == "svc+login"


@pytest.mark.parametrize("path, message", [
    ("/wrp/nope", "Wallet Relying Party not found."),
    ("/wrp/nope/services/svc-login", "Wallet Relying Party or Wallet Relying Party Service not found."),
    ("/wrp/123456789/services/nope", "Wallet Relying Party or Wallet Relying Party Service not found."),
])
def test_not_found_is_404(client, public_wrp, path, message):
    assert error_message(client.get(path), 404) == message


# --- database errors -------------------------------------------------------------------------------

@pytest.mark.parametrize("path, function", [
    ("/wrp", "search_wrp_public"),
    ("/wrp/123456789", "get_public_wrp"),
    ("/wrp/123456789/services/svc-login", "get_public_wrp"),
    ("/wrp/check-intended-use", "check_intended_use"),
    ("/wrp/check-intended-use?identifier=123456789", "wrp_identifier_exists"),
])
def test_database_error_is_500_not_an_empty_result(client, monkeypatch, path, function):
    def fail(*args, **kwargs):
        raise routes.db.DatabaseError("down")

    monkeypatch.setattr(routes.db, function, fail)
    assert client.get(path).status_code == 500


def test_no_connection_is_500(client, monkeypatch):
    monkeypatch.setattr(routes.db, "conn", lambda: None)
    assert client.get("/wrp").status_code == 500
    assert client.get("/wrp/123456789").status_code == 500
    assert client.get("/wrp/check-intended-use").status_code == 500


# --- signing -----------------------------------------------------------------------------------------

def test_jwks_publishes_the_signing_key(client, search):
    jwks = client.get("/jwks.json").get_json()
    jwk = jwks["keys"][0]
    assert jwk["kty"] == "EC" and jwk["crv"] == "P-256"
    assert jwk["use"] == "sig" and jwk["alg"] == "ES256"
    assert jwk["kid"]
    assert "d" not in jwk
    # signed_payload verifies the response with this key and its kid
    signed_payload(client, client.get("/wrp"))


# --- database errors in the getters reused by the public object --------------------------------------

class BrokenCursor:
    def execute(self, query, params=None):
        raise pymysql.err.OperationalError(2013, "Lost connection to MySQL server during query")

    def close(self):
        pass


class BrokenConnection:
    def cursor(self):
        return BrokenCursor()

    def close(self):
        pass


GETTERS = ["get_legal_entity", "get_legal_person", "get_provider", "get_wrp", "get_wrp_service", "get_intended_use"]


@pytest.mark.parametrize("getter", GETTERS)
def test_getter_errors_are_empty_for_the_management_api_and_raise_for_the_public_api(monkeypatch, getter):
    monkeypatch.setattr(routes.db, "conn", lambda: BrokenConnection())
    function = getattr(routes.db, getter)

    assert function(1) == []                 # /list_full_info and the other management routes: unchanged

    with routes.db.strict_reads():
        with pytest.raises(routes.db.DatabaseError):
            function(1)

    assert function(1) == []                 # the flag does not leak out of the public path


def test_owner_records_without_connection_is_a_database_error(monkeypatch):
    monkeypatch.setattr(routes.db, "conn", lambda: None)
    with pytest.raises(routes.db.DatabaseError):
        routes.db._owner_records(1)
