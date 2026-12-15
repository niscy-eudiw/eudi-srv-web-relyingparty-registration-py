"""Read API (TS5 1.6.1 §3.1) against a real MariaDB: the SQL of every filter, the Wallet Relying Party
projection, pagination and /wrp/check-intended-use.

Runs only when RPR_TEST_MARIADB is set to host:port:user:password of a MariaDB 10.6+ server whose user may
create databases, e.g. RPR_TEST_MARIADB=127.0.0.1:33077:root:test. It creates (and drops) the database
rpr_public_read_test from app/relying_party_reg.sql. Never point it at a server holding data you need.
"""
import json
import os
import re
from pathlib import Path
from urllib.parse import urlencode

import pymysql
import pytest

from app import RPR_routes as routes
from tests.public_api import client, wrprc_key, signed_payload, error_message  # noqa: F401 (fixtures)

SETTINGS = os.environ.get("RPR_TEST_MARIADB")
pytestmark = pytest.mark.skipif(not SETTINGS, reason="RPR_TEST_MARIADB is not set")

DATABASE = "rpr_public_read_test"
SCHEMA = Path(__file__).resolve().parents[1] / "app" / "relying_party_reg.sql"

PRIVACY = "http://data.europa.eu/eudi/policy/privacy-policy"
SERVICE_PROVIDER = "https://uri.etsi.org/19475/Entitlement/Service_Provider"
PUB_EAA_PROVIDER = "https://uri.etsi.org/19475/Entitlement/PUB_EAA_Provider"
SUB_ENTITLEMENT = "https://uri.etsi.org/19475/SubEntitlement/psp/psp"
LEI = "5493001KJTIIGC8Y1R12"

# user 1: Example Corp SA (PT, VATIN 123456789 then TIN 999) with WRPs 1 and 4, and Ana Silva (natural
# person, ES, TIN X1234567) with WRP 3; user 2: Another_Org GmbH (DE, LEI) with WRP 2, an intermediary.
DATA = r"""
INSERT INTO user (user_id, hash_pid) VALUES (1, 'h1'), (2, 'h2');
INSERT INTO law (id, legislative_identifier, user_id) VALUES (1, 'Lei 1/2020', 1);
INSERT INTO law_legal_basis (law_id, legal_basis) VALUES (1, 'art. 1');
INSERT INTO legal_person (id, user_id) VALUES (1, 1), (2, 2);
INSERT INTO legal_person_law (legal_person_id, law_id) VALUES (1, 1);
INSERT INTO legal_person_name (legal_person_id, name) VALUES (1, 'Example Corp SA'), (2, 'Another_Org GmbH');
INSERT INTO natural_person (id, family_name, given_name, date_of_birth, place_of_birth, user_id)
    VALUES (1, 'Silva', 'Ana', '1990-01-01', 'Lisboa', 1);
INSERT INTO identifier (id, identifier, type, user_id) VALUES
    (1, '123456789', 'http://data.europa.eu/eudi/id/VATIN', 1),
    (2, '999', 'http://data.europa.eu/eudi/id/TIN', 1),
    (3, '5493001KJTIIGC8Y1R12', 'http://data.europa.eu/eudi/id/LEI', 2),
    (4, 'X1234567', 'http://data.europa.eu/eudi/id/TIN', 1);
INSERT INTO legal_entity (id, legal_person_id, natural_person_id, country, user_id) VALUES
    (1, 1, NULL, 'PT', 1), (2, 2, NULL, 'DE', 2), (3, NULL, 1, 'ES', 1);
INSERT INTO legal_entity_identifier (id, legal_entity_id, identifier_id) VALUES (1, 1, 1), (2, 1, 2), (3, 2, 3), (4, 3, 4);
INSERT INTO legal_entity_email (legal_entity_id, email) VALUES (1, 'info@example.com');
INSERT INTO legal_entity_phone (legal_entity_id, phone) VALUES (1, '+351210000000');
INSERT INTO legal_entity_info_uri (legal_entity_id, uri) VALUES (1, 'https://example.com');
INSERT INTO legal_entity_postal_address (legal_entity_id, address) VALUES (1, 'Rua X 1, Lisboa'), (3, 'Calle Y 2, Madrid');
INSERT INTO policy (id, policy_uri, type, user_id) VALUES
    (1, 'https://example.com/provider-policy', 'http://data.europa.eu/eudi/policy/privacy-policy', 1),
    (2, 'https://example.com/issuer-policy', 'http://data.europa.eu/eudi/policy/issuer-policy', 1),
    (3, 'https://example.com/iu-privacy', 'http://data.europa.eu/eudi/policy/privacy-policy', 1),
    (4, 'https://other.example/policy', 'http://data.europa.eu/eudi/policy/privacy-policy', 2);
INSERT INTO provider (id, legal_entity_id, provider_type, user_id) VALUES (1, 1, 'WRP', 1), (2, 2, 'WRP', 2), (3, 3, 'WRP', 1);
INSERT INTO provider_x5c (provider_id, certificate) VALUES (1, 'MIIBcert');
INSERT INTO provider_policy (provider_id, policy_id) VALUES (1, 1), (2, 4), (3, 1);
INSERT INTO supervisory_authority (id, name, country, user_id) VALUES (1, 'CNPD', 'PT', 1);
INSERT INTO supervisory_authority_email (authority_id, email) VALUES (1, 'geral@cnpd.pt');
INSERT INTO wallet_relying_party
    (id, provider_id, trade_name, is_psb, registry_uri, supervisory_authority_id, created_at, revoked_at, user_id) VALUES
    (1, 1, 'Example Shop', 0, 'https://registry.test/', 1, '2026-01-10', NULL, 1),
    (2, 2, 'Other Trade', 1, 'https://registry.test/', 1, '2026-02-01', NULL, 2),
    (3, 3, 'Padaria Ana', 0, 'https://registry.test/', 1, '2026-03-01', NULL, 1),
    (4, 1, 'Second WRP', 0, 'https://registry.test/', 1, '2026-04-01', NULL, 1);
INSERT INTO wallet_relying_party_service
    (id, wallet_relying_party_id, service_trade_name, service_identifier, email, phone, is_intermediary, status,
     created_at, suspended_at, user_id) VALUES
    (1, 1, 'Shop Login', 'svc-login', 'login@example.com', NULL, 0, 'active', '2026-01-10', NULL, 1),
    (2, 1, 'Loyalty Issuer', 'svc-issuer', NULL, '+351210000001', 0, 'suspended', '2026-01-11', '2026-05-01', 1),
    (3, 2, 'Intermediary Hub', 'svc-int', NULL, NULL, 1, 'active', '2026-02-01', NULL, 2),
    (4, 3, 'Bakery Orders', 'svc-bakery', 'bakery@example.es', NULL, 0, 'active', '2026-03-01', NULL, 1);
INSERT INTO wrp_support_uri (id, wrp_service_id, uri) VALUES
    (1, 1, 'https://example.com/support'), (2, 1, 'https://example.com/help'), (3, 3, 'https://hub.example/support');
INSERT INTO multilanguage_string (id, lang, content, user_id) VALUES
    (1, 'en', 'Login with the wallet', 1), (2, 'en', 'Loyalty card issuer', 1), (3, 'en', 'Intermediary', 2),
    (4, 'es', 'Pedidos', 1), (5, 'en', 'Age check at login', 1), (6, 'es', 'Pago', 1);
INSERT INTO wrp_srv_description (wrp_service_id, mls_id) VALUES (1, 1), (2, 2), (3, 3), (4, 4);
INSERT INTO wrp_entitlement (wrp_service_id, entitlement) VALUES
    (1, 'https://uri.etsi.org/19475/Entitlement/Service_Provider'),
    (2, 'https://uri.etsi.org/19475/Entitlement/PUB_EAA_Provider'),
    (3, 'https://uri.etsi.org/19475/Entitlement/Service_Provider'),
    (4, 'https://uri.etsi.org/19475/Entitlement/Service_Provider');
INSERT INTO wrp_sub_entitlement (wrp_service_id, sub_entitlement) VALUES (2, 'https://uri.etsi.org/19475/SubEntitlement/psp/psp');
INSERT INTO wrp_uses_intermediary (wrp_service_id, identifier, service_identifier, registry_uri) VALUES
    (1, 'LEIXG-5493001KJTIIGC8Y1R12', 'svc-int', 'https://registry.test/');
INSERT INTO wrp_served_wrp_service (wrp_service_id, identifier, service_identifier, registry_uri) VALUES
    (3, 'VATPT-123456789', 'svc-login', 'https://registry.test/');
INSERT INTO wrp_service_policy (wrp_service_id, policy_id) VALUES (2, 2), (1, 1);
INSERT INTO provided_attestation (id, format, type, user_id) VALUES (1, 'dc+sd-jwt', 'urn:shop:loyalty:1', 1);
INSERT INTO provided_attestation_trusted_authority (provided_attestation_id, framework_type, value, is_lote) VALUES
    (1, 'etsi_tl', 'https://tl.example/lote.xml', 1), (1, 'aki', 's9tIpPmhxdiuNkHMEWNpYim8S8Y', NULL);
INSERT INTO wrp_provided_attestation (wrp_service_id, provided_attestation_id) VALUES (2, 1);
INSERT INTO intended_use (id, intended_use_identifier, created_at, revoked_at, user_id) VALUES
    (1, 'IU-1', '2026-01-10', NULL, 1),
    (2, 'IU-2', '2026-03-01', CURDATE() - INTERVAL 1 DAY, 1),
    (3, 'IU-3', '2026-03-01', CURDATE() + INTERVAL 30 DAY, 1),
    (4, 'IU-4', '2026-03-01', CURDATE(), 1);
INSERT INTO intended_use_purpose (intended_use_id, mls_id) VALUES (1, 5), (2, 6), (3, 6), (4, 6);
INSERT INTO intended_use_policy (intended_use_id, policy_id) VALUES (1, 3), (2, 1), (3, 1), (4, 1);
INSERT INTO credential (id, format, meta, user_id) VALUES
    (1, 'dc+sd-jwt', '{"vct_values": ["urn:eudi:pid:1"]}', 1),
    (2, 'mso_mdoc', '{"doctype_value": "eu.europa.ec.eudi.pid.1"}', 1),
    (3, 'dc+sd-jwt', '{"vct_values": ["urn:eudi:pid:1"]}', 1),
    (4, 'dc+sd-jwt', '{"vct_values": ["urn:bakery:1"]}', 1),
    (5, 'dc+sd-jwt', 'pid', 1),
    (6, 'dc+sd-jwt', '{"vct_values": ["urn:eudi:pid:1"]}', 1);
INSERT INTO claim (credential_id, path) VALUES
    (1, '["given_name"]'), (1, '["address", "street"]'), (1, '["nome_\\u00e7"]'),
    (2, '["eu.europa.ec.eudi.pid.1", "family_name"]'),
    (3, '["IBAN"]'), (4, '["IBAN"]'), (5, '$.address'), (6, '["IBAN"]');
INSERT INTO intended_use_credential (intended_use_id, credential_id) VALUES (1, 1), (1, 2), (2, 3), (3, 4), (3, 5), (4, 6);
INSERT INTO wrp_intended_use (wrp_service_id, intended_use_id) VALUES (1, 1), (4, 2), (4, 3), (4, 4);
"""


def connect(database=None):
    host, port, user, password = SETTINGS.split(":", 3)
    return pymysql.connect(host=host, port=int(port), user=user, password=password, database=database,
                           autocommit=True, client_flag=pymysql.constants.CLIENT.MULTI_STATEMENTS)


@pytest.fixture(scope="module")
def database():
    schema = SCHEMA.read_text(encoding="latin-1")
    schema = schema.replace("CREATE DATABASE IF NOT EXISTS `wrp`", f"CREATE DATABASE IF NOT EXISTS `{DATABASE}`")
    schema = re.sub(r"^USE `wrp`;", f"USE `{DATABASE}`;", schema, flags=re.M)
    # the mariadb client accepts "----" comment lines, the server needs "-- ": drop the comment lines
    schema = re.sub(r"^\s*--.*$", "", schema, flags=re.M)

    connection = connect()
    with connection.cursor() as cursor:
        cursor.execute(f"DROP DATABASE IF EXISTS `{DATABASE}`")
        cursor.execute(schema)
        while cursor.nextset():
            pass
        cursor.execute(f"USE `{DATABASE}`")
        cursor.execute(DATA)
        while cursor.nextset():
            pass
    yield
    with connection.cursor() as cursor:
        cursor.execute(f"DROP DATABASE IF EXISTS `{DATABASE}`")
    connection.close()


@pytest.fixture(autouse=True)
def mariadb(database, monkeypatch):
    monkeypatch.setattr(routes.db, "conn", lambda: connect(DATABASE))


def wrps(client, **params):
    return signed_payload(client, client.get("/wrp?" + urlencode(params)))


def found(client, **params):
    """{tradeName: [serviceIdentifier, ...]} of GET /wrp."""
    return {wrp["tradeName"]: [s["serviceIdentifier"] for s in wrp["services"]] for wrp in wrps(client, **params)["data"]}


def check(client, **params):
    payload = signed_payload(client, client.get("/wrp/check-intended-use?" + urlencode(params)))
    return payload["data"]["isRegistered"]


ALL = {
    "Example Shop": ["svc-login", "svc-issuer"],
    "Other Trade": ["svc-int"],
    "Padaria Ana": ["svc-bakery"],
    "Second WRP": [],
}


# --- GET /wrp: one test per parameter -----------------------------------------------------------

def test_without_parameters_every_wrp_with_all_its_services(client):
    payload = wrps(client)
    assert {wrp["tradeName"]: [s["serviceIdentifier"] for s in wrp["services"]] for wrp in payload["data"]} == ALL
    assert payload["pagination"] == {"has_next_page": False}


@pytest.mark.parametrize("identifier, expected", [
    ("123456789", ["Example Shop", "Second WRP"]),        # raw Identifier.identifier
    ("999", ["Example Shop", "Second WRP"]),              # any identifier of the Legal Entity
    ("VATPT-123456789", ["Example Shop", "Second WRP"]),  # semantic (ServiceReference identifier)
    ("TINPT-999", ["Example Shop", "Second WRP"]),
    (LEI, ["Other Trade"]),
    ("LEIXG-" + LEI, ["Other Trade"]),
    ("TINES-X1234567", ["Padaria Ana"]),
    ("VATES-123456789", []),                              # wrong country
    ("LEIDE-" + LEI, []),                                 # LEI is always XG
    ("12345678", []),                                     # exact, not a substring
])
def test_identifier_raw_or_semantic(client, identifier, expected):
    assert list(found(client, identifier=identifier)) == expected


def test_service_identifier_isolates_the_service(client):
    assert found(client, serviceIdentifier="svc-issuer") == {"Example Shop": ["svc-issuer"]}
    assert found(client, serviceIdentifier="svc") == {}


@pytest.mark.parametrize("legal_name, expected", [
    ("example corp", ["Example Shop", "Second WRP"]),  # case-insensitive substring
    ("ORG", ["Other Trade"]),
    ("_", ["Other Trade"]),                            # literal underscore, not a LIKE wildcard
    ("%", []),
    ("Ana", []),                                       # natural persons have no legalName
])
def test_legal_name(client, legal_name, expected):
    assert list(found(client, legalName=legal_name)) == expected


def test_trade_name_matches_the_wrp_or_a_service(client):
    # WRP tradeName: all its services
    assert found(client, tradeName="EXAMPLE") == {"Example Shop": ["svc-login", "svc-issuer"]}
    # serviceTradeName only: only the matching services
    assert found(client, tradeName="orders") == {"Padaria Ana": ["svc-bakery"]}
    assert found(client, tradeName="loyalty issuer") == {"Example Shop": ["svc-issuer"]}
    assert found(client, tradeName="hub") == {"Other Trade": ["svc-int"]}


def test_trade_name_matched_by_the_wrp_prevails_over_the_services(client):
    """"shop" is in the WRP tradeName "Example Shop" and in "Shop Login" only: all services are returned."""
    assert found(client, tradeName="shop") == {"Example Shop": ["svc-login", "svc-issuer"]}


def test_services_is_empty_only_for_a_wrp_without_services(client):
    assert found(client, tradeName="second") == {"Second WRP": []}
    for wrp in wrps(client)["data"]:
        assert wrp["services"] or wrp["tradeName"] == "Second WRP"


def test_policy_matches_provider_issuer_and_privacy_policies(client):
    # Provider.policy: all the services of the WRP
    assert found(client, policy="https://example.com/provider-policy") == {
        "Example Shop": ["svc-login", "svc-issuer"], "Padaria Ana": ["svc-bakery"], "Second WRP": [],
    }
    # issuerPolicies / IntendedUse.privacyPolicy only: only the matching services
    assert found(client, policy="https://example.com/issuer-policy") == {"Example Shop": ["svc-issuer"]}
    assert found(client, policy="https://example.com/iu-privacy") == {"Example Shop": ["svc-login"]}
    assert found(client, policy="https://example.com/iu") == {}


def test_policy_matched_by_the_wrp_prevails_over_the_services(client):
    """provider-policy is the Provider.policy of Example Shop and an issuer policy of svc-login only."""
    shop = wrps(client, policy="https://example.com/provider-policy", identifier="123456789", limit=1)["data"][0]
    assert [s["serviceIdentifier"] for s in shop["services"]] == ["svc-login", "svc-issuer"]


def test_entitlement_matches_entitlements_and_sub_entitlements(client):
    assert found(client, entitlement=PUB_EAA_PROVIDER) == {"Example Shop": ["svc-issuer"]}
    assert found(client, entitlement=SUB_ENTITLEMENT) == {"Example Shop": ["svc-issuer"]}
    assert found(client, entitlement=SERVICE_PROVIDER) == {
        "Example Shop": ["svc-login"], "Other Trade": ["svc-int"], "Padaria Ana": ["svc-bakery"],
    }


def test_provided_attestation_is_the_type(client):
    assert found(client, providedAttestation="urn:shop:loyalty:1") == {"Example Shop": ["svc-issuer"]}
    assert found(client, providedAttestation="dc+sd-jwt") == {}


def test_credential_meta_is_a_vct_or_doctype_value(client):
    assert found(client, credentialMeta="urn:eudi:pid:1") == {"Example Shop": ["svc-login"], "Padaria Ana": ["svc-bakery"]}
    assert found(client, credentialMeta="eu.europa.ec.eudi.pid.1") == {"Example Shop": ["svc-login"]}
    assert found(client, credentialMeta="urn:eudi:pid") == {}
    assert found(client, credentialMeta="pid") == {}  # legacy meta stored as text: no match, no error


def test_credential_format(client):
    assert found(client, credentialFormat="mso_mdoc") == {"Example Shop": ["svc-login"]}
    assert found(client, credentialFormat="dc+sd-jwt") == {"Example Shop": ["svc-login"], "Padaria Ana": ["svc-bakery"]}


@pytest.mark.parametrize("claim_path, expected", [
    ("IBAN", {"Padaria Ana": ["svc-bakery"]}),                        # a claim name: ["IBAN"]
    ('["IBAN"]', {"Padaria Ana": ["svc-bakery"]}),
    ('["address","street"]', {"Example Shop": ["svc-login"]}),         # compact JSON matches stored json.dumps
    ('[ "address" ,  "street" ]', {"Example Shop": ["svc-login"]}),
    ('["nome_ç"]', {"Example Shop": ["svc-login"]}),                   # stored as ç by json.dumps
    ('["address"]', {}),
    ("$.address", {}),                                                  # legacy path stored as text: no match
])
def test_claim_path(client, claim_path, expected):
    assert found(client, claimPath=claim_path) == expected


def test_credential_filters_hold_for_the_same_credential(client):
    assert found(client, credentialFormat="mso_mdoc", claimPath="given_name") == {}
    assert found(client, credentialFormat="dc+sd-jwt", claimPath="given_name") == {"Example Shop": ["svc-login"]}
    assert found(client, credentialMeta="eu.europa.ec.eudi.pid.1", credentialFormat="dc+sd-jwt") == {}


def test_uses_intermediary_is_the_service_identifier_of_a_reference(client):
    assert found(client, usesIntermediary="svc-int") == {"Example Shop": ["svc-login"]}
    assert found(client, usesIntermediary="LEIXG-" + LEI) == {}


def test_is_intermediary(client):
    assert found(client, isIntermediary="true") == {"Other Trade": ["svc-int"]}
    assert found(client, isIntermediary="false") == {
        "Example Shop": ["svc-login", "svc-issuer"], "Padaria Ana": ["svc-bakery"],
    }


def test_intended_use_identifier(client):
    assert found(client, intendedUseIdentifier="IU-1") == {"Example Shop": ["svc-login"]}
    # /wrp does not filter by revocation or status in this phase
    assert found(client, intendedUseIdentifier="IU-2") == {"Padaria Ana": ["svc-bakery"]}
    assert found(client, intendedUseIdentifier="IU") == {}


def test_filters_are_combined(client):
    assert found(client, identifier="VATPT-123456789", entitlement=SERVICE_PROVIDER) == {"Example Shop": ["svc-login"]}
    assert found(client, tradeName="shop", isIntermediary="true") == {}
    # tradeName matched by the WRP does not isolate; isIntermediary (service layer) does
    assert found(client, tradeName="shop", entitlement=PUB_EAA_PROVIDER) == {"Example Shop": ["svc-issuer"]}
    assert found(client, legalName="example", credentialFormat="dc+sd-jwt") == {"Example Shop": ["svc-login"]}
    assert found(client, legalName="another", credentialFormat="dc+sd-jwt") == {}


def test_no_match_is_an_empty_signed_array(client):
    payload = wrps(client, identifier="nope")
    assert payload["data"] == []
    assert payload["pagination"] == {"has_next_page": False}


# --- pagination ---------------------------------------------------------------------------------

def test_pagination_with_cursor(client):
    first = wrps(client, limit=2)
    assert [w["tradeName"] for w in first["data"]] == ["Example Shop", "Other Trade"]
    assert first["pagination"]["has_next_page"] is True

    second = wrps(client, limit=2, cursor=first["pagination"]["next_cursor"])
    assert [w["tradeName"] for w in second["data"]] == ["Padaria Ana", "Second WRP"]
    assert second["pagination"] == {"has_next_page": False}


def test_pagination_keeps_the_filters(client):
    first = wrps(client, limit=1, entitlement=SERVICE_PROVIDER)
    assert [w["tradeName"] for w in first["data"]] == ["Example Shop"]

    cursor = first["pagination"]["next_cursor"]
    second = wrps(client, limit=1, entitlement=SERVICE_PROVIDER, cursor=cursor)
    assert [w["tradeName"] for w in second["data"]] == ["Other Trade"]

    response = client.get("/wrp?" + urlencode({"limit": 1, "cursor": cursor}))
    assert "Invalid 'cursor'" in error_message(response, 400)


def test_default_limit_is_20(client, monkeypatch):
    seen = {}
    original = routes.db.search_wrp_public

    def spy(filters, limit, after=0):
        seen["limit"] = limit
        return original(filters, limit, after)

    monkeypatch.setattr(routes.db, "search_wrp_public", spy)
    wrps(client)
    assert seen["limit"] == 20


# --- the Wallet Relying Party object ------------------------------------------------------------

def test_wallet_relying_party_object(client):
    shop = wrps(client, identifier="123456789", limit=1)["data"][0]

    assert shop == {
        "country": "PT",
        "email": ["info@example.com"],
        "identifier": [
            {"identifier": "123456789", "type": "http://data.europa.eu/eudi/id/VATIN"},
            {"identifier": "999", "type": "http://data.europa.eu/eudi/id/TIN"},
        ],
        "infoURI": ["https://example.com"],
        "legalPerson": {
            "legalName": ["Example Corp SA"],
            "establishedByLaw": [{"legislativeIdentifier": "Lei 1/2020", "legalBasis": ["art. 1"]}],
        },
        "phone": ["+351210000000"],
        "policy": [{"policyURI": "https://example.com/provider-policy", "type": PRIVACY}],
        "providerType": "WRP",
        "x5c": ["MIIBcert"],
        "isPSB": False,
        "supervisoryAuthority": {
            "name": "CNPD", "country": "PT", "email": ["geral@cnpd.pt"], "phone": [], "formURI": [],
        },
        "tradeName": "Example Shop",
        "registryURI": "https://registry.test/",
        "createdAt": "2026-01-10",
        "services": [
            {
                "serviceTradeName": "Shop Login",
                "serviceIdentifier": "svc-login",
                "supportURI": "https://example.com/support",
                "email": "login@example.com",
                "srvDescription": [{"lang": "en", "content": "Login with the wallet"}],
                "intendedUses": [{
                    "purpose": [{"lang": "en", "content": "Age check at login"}],
                    "privacyPolicy": [{"policyURI": "https://example.com/iu-privacy", "type": PRIVACY}],
                    "intendedUseIdentifier": "IU-1",
                    "createdAt": "2026-01-10",
                    "credentials": [
                        {
                            "format": "dc+sd-jwt",
                            "meta": {"vct_values": ["urn:eudi:pid:1"]},
                            "claims": [{"path": ["given_name"]}, {"path": ["address", "street"]}, {"path": ["nome_ç"]}],
                        },
                        {
                            "format": "mso_mdoc",
                            "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
                            "claims": [{"path": ["eu.europa.ec.eudi.pid.1", "family_name"]}],
                        },
                    ],
                }],
                "entitlements": [SERVICE_PROVIDER],
                "subEntitlements": [],
                "providesAttestations": [],
                "issuerPolicies": [{"policyURI": "https://example.com/provider-policy", "type": PRIVACY}],
                "usesIntermediaries": [
                    {"identifier": "LEIXG-" + LEI, "serviceIdentifier": "svc-int", "registryURI": "https://registry.test/"}
                ],
                "isIntermediary": False,
                "status": "active",
                "createdAt": "2026-01-10",
            },
            {
                "serviceTradeName": "Loyalty Issuer",
                "serviceIdentifier": "svc-issuer",
                "phone": "+351210000001",
                "srvDescription": [{"lang": "en", "content": "Loyalty card issuer"}],
                "intendedUses": [],
                "entitlements": [PUB_EAA_PROVIDER],
                "subEntitlements": [SUB_ENTITLEMENT],
                "providesAttestations": [{
                    "format": "dc+sd-jwt",
                    "type": "urn:shop:loyalty:1",
                    "trustedAuthorities": [
                        {"frameworkType": "etsi_tl", "value": "https://tl.example/lote.xml", "isLOTE": True},
                        {"frameworkType": "aki", "value": "s9tIpPmhxdiuNkHMEWNpYim8S8Y"},
                    ],
                }],
                "issuerPolicies": [{"policyURI": "https://example.com/issuer-policy",
                                    "type": "http://data.europa.eu/eudi/policy/issuer-policy"}],
                "usesIntermediaries": [],
                "isIntermediary": False,
                "status": "suspended",
                "createdAt": "2026-01-11",
                "suspendedAt": "2026-05-01",
            },
        ],
    }


def test_intermediary_has_served_wrp_services(client):
    hub = wrps(client, isIntermediary="true")["data"][0]
    service = hub["services"][0]
    assert service["servedWRPServices"] == [
        {"identifier": "VATPT-123456789", "serviceIdentifier": "svc-login", "registryURI": "https://registry.test/"}
    ]
    assert hub["isPSB"] is True
    assert hub["legalPerson"] == {"legalName": ["Another_Org GmbH"], "establishedByLaw": []}


def test_natural_person_without_personal_data_and_no_postal_address(client):
    ana = wrps(client, identifier="TINES-X1234567")["data"][0]
    assert ana["naturalPerson"] == {"familyName": "Silva", "givenName": "Ana"}
    assert "legalPerson" not in ana
    assert "postalAddress" not in ana
    # the legacy credential (meta and path stored as text, #51) is returned as stored
    credentials = [c for iu in ana["services"][0]["intendedUses"] for c in iu["credentials"]]
    assert {"format": "dc+sd-jwt", "meta": "pid", "claims": [{"path": "$.address"}]} in credentials
    assert {iu["intendedUseIdentifier"]: iu.get("revokedAt") is not None for iu in ana["services"][0]["intendedUses"]} == {
        "IU-2": True, "IU-3": True, "IU-4": True,
    }


def test_no_internal_ids_and_no_nulls(client):
    text = json.dumps(wrps(client)["data"])
    for key in ("_id", "wrp_service", "legal_entity", "provider_id", "null"):
        assert key not in text


# --- GET /wrp/{identifier} and /wrp/{identifier}/services/{serviceIdentifier} --------------------

@pytest.mark.parametrize("identifier", ["123456789", "VATPT-123456789", "TINPT-999"])
def test_wrp_by_identifier_raw_or_semantic(client, identifier):
    payload = signed_payload(client, client.get(f"/wrp/{identifier}"))
    # several WRPs have the identifier: the first one (lowest id)
    assert payload["data"]["tradeName"] == "Example Shop"
    assert [s["serviceIdentifier"] for s in payload["data"]["services"]] == ["svc-login", "svc-issuer"]


@pytest.mark.parametrize("identifier", ["nope", "VATES-123456789", "12345678"])
def test_wrp_by_identifier_not_found_is_404(client, identifier):
    assert error_message(client.get(f"/wrp/{identifier}"), 404) == "Wallet Relying Party not found."


@pytest.mark.parametrize("identifier", ["123456789", "VATPT-123456789"])
def test_wrp_service_route_returns_only_that_service(client, identifier):
    payload = signed_payload(client, client.get(f"/wrp/{identifier}/services/svc-issuer"))
    assert payload["data"]["tradeName"] == "Example Shop"
    assert [s["serviceIdentifier"] for s in payload["data"]["services"]] == ["svc-issuer"]


def test_wrp_service_route_follows_a_service_reference(client):
    """usesIntermediaries of svc-login -> /wrp/{identifier}/services/{serviceIdentifier}."""
    login = wrps(client, serviceIdentifier="svc-login")["data"][0]["services"][0]
    ref = login["usesIntermediaries"][0]
    payload = signed_payload(client, client.get(f"/wrp/{ref['identifier']}/services/{ref['serviceIdentifier']}"))
    assert payload["data"]["tradeName"] == "Other Trade"
    assert [s["serviceIdentifier"] for s in payload["data"]["services"]] == ["svc-int"]


@pytest.mark.parametrize("path", [
    "/wrp/nope/services/svc-login",
    "/wrp/123456789/services/svc-bakery",   # the service of another WRP
    "/wrp/123456789/services/nope",
])
def test_wrp_service_route_not_found_is_404(client, path):
    assert error_message(client.get(path), 404) == "Wallet Relying Party or Wallet Relying Party Service not found."


# --- GET /wrp/check-intended-use ------------------------------------------------------------------

@pytest.mark.parametrize("params, expected", [
    ({}, True),
    ({"identifier": "VATPT-123456789", "intendedUseIdentifier": "IU-1"}, True),
    ({"identifier": "123456789", "credentialFormat": "dc+sd-jwt", "claimPath": "given_name"}, True),
    ({"identifier": "123456789", "credentialMeta": "urn:eudi:pid:1", "claimPath": '["address","street"]'}, True),
    ({"credentialMeta": "eu.europa.ec.eudi.pid.1", "claimPath": '["eu.europa.ec.eudi.pid.1", "family_name"]'}, True),
    ({"credentialFormat": "mso_mdoc", "claimPath": "given_name"}, False),      # same credential
    ({"intendedUseIdentifier": "IU-1", "policy": "https://example.com/iu-privacy"}, True),
    ({"intendedUseIdentifier": "IU-1", "policy": "https://example.com/provider-policy"}, False),  # privacyPolicy only
    ({"intendedUseIdentifier": "IU-1", "serviceIdentifier": "svc-login"}, True),
    ({"intendedUseIdentifier": "IU-1", "serviceIdentifier": "svc-issuer"}, False),
    ({"intendedUseIdentifier": "IU-1", "identifier": "LEIXG-" + LEI}, False),
    ({"intendedUseIdentifier": "IU-2"}, False),   # revoked yesterday
    ({"intendedUseIdentifier": "IU-4"}, False),   # revoked today
    ({"intendedUseIdentifier": "IU-3"}, True),    # revocation in the future
    ({"identifier": "TINES-X1234567", "claimPath": "IBAN", "credentialMeta": "urn:eudi:pid:1"}, False),  # IU-2/IU-4
    ({"identifier": "TINES-X1234567", "claimPath": "IBAN"}, True),                                       # IU-3
    ({"credentialMeta": "pid"}, False),           # legacy row: no match, no error
    ({"claimPath": "$.address"}, False),
])
def test_check_intended_use(client, params, expected):
    assert check(client, **params) is expected


def test_check_intended_use_details(client):
    payload = signed_payload(client, client.get("/wrp/check-intended-use?intendedUseIdentifier=IU-2"))
    assert payload["data"] == {
        "isRegistered": False, "details": "No matching intended use is registered, or it is revoked.",
    }


@pytest.mark.parametrize("identifier", ["nope", "VATES-123456789"])
def test_check_intended_use_unknown_identifier_is_404(client, identifier):
    response = client.get("/wrp/check-intended-use?" + urlencode({"identifier": identifier}))
    assert error_message(response, 404) == "Wallet Relying Party identifier not registered."


# --- database errors on the public path ----------------------------------------------------------

class FailingCursor:
    """A real cursor that fails the queries containing `marker`, as a database error would."""

    def __init__(self, cursor, marker):
        self._cursor, self._marker = cursor, marker

    def execute(self, query, params=None):
        if self._marker in query:
            raise pymysql.err.OperationalError(2013, "Lost connection to MySQL server during query")
        return self._cursor.execute(query, params)

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class FailingConnection:
    def __init__(self, marker):
        self._connection, self._marker = connect(DATABASE), marker

    def cursor(self):
        return FailingCursor(self._connection.cursor(), self._marker)

    def __getattr__(self, name):
        return getattr(self._connection, name)


# one query of each getter of /list_full_info reused by the public object
GETTER_QUERIES = {
    "get_legal_entity": "LEFT JOIN legal_entity_postal_address",
    "get_legal_person": "LEFT JOIN legal_person_law",
    "get_provider": "LEFT JOIN provider_x5c",
    "get_wrp": "LEFT JOIN supervisory_authority_formuri",
    "get_wrp_service": "LEFT JOIN wrp_served_wrp_service",
    "get_intended_use": "LEFT JOIN intended_use_purpose",
}


@pytest.mark.parametrize("getter", list(GETTER_QUERIES))
@pytest.mark.parametrize("path", ["/wrp", "/wrp/123456789", "/wrp/123456789/services/svc-login"])
def test_a_failing_getter_is_500_not_an_incomplete_signed_200(client, monkeypatch, getter, path):
    monkeypatch.setattr(routes.db, "conn", lambda: FailingConnection(GETTER_QUERIES[getter]))
    response = client.get(path)
    assert response.status_code == 500, response.get_data(as_text=True)
    assert response.mimetype == "application/json"


def test_the_management_api_getters_still_return_empty_on_errors(monkeypatch):
    monkeypatch.setattr(routes.db, "conn", lambda: FailingConnection(GETTER_QUERIES["get_intended_use"]))
    assert routes.db.get_intended_use(1) == []
