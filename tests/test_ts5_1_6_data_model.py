"""TS5 1.6.1 data model: WalletRelyingParty / WalletRelyingPartyService lifecycle, ServiceReference
(usesIntermediaries, servedWRPServices), issuerPolicies and ProvidedAttestation (format, type,
trustedAuthorities, TS11 4.3.3).

The database is mocked: routes get the model functions replaced, and the models run on a fake cursor.
"""
from datetime import date

import pytest

from app import create_app
from app import RPR_routes as routes

models = routes.db

USER = (7,)
WRP_POLICY_TYPE = routes.cfgserv.relying_party["Type of Policy"][0]

REF = {"identifier": "VATPT-123456789", "serviceIdentifier": "svc-intermediary", "registryURI": "https://registry.test/"}


class FakeCursor:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.queries = []
        self.lastrowid = 0
        self.rowcount = 0

    def execute(self, query, params=None):
        self.queries.append((" ".join(query.split()), params))
        self.lastrowid += 1

    def fetchall(self):
        return list(self.rows)

    def close(self):
        pass


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self):
        return self._cursor

    def commit(self):
        pass

    def close(self):
        pass


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


@pytest.fixture
def owned(monkeypatch):
    """Every record belongs to USER; policy 5 is a WRP policy of USER."""
    for name in ("check_user", "check_supervisory_authority", "check_provider", "check_provided_attestation",
                 "check_intendedUse", "check_wrp", "check_wrp_service"):
        monkeypatch.setattr(models, name, lambda *args: USER)
    monkeypatch.setattr(models, "check_wrp_intendedUse", lambda *args: [])
    monkeypatch.setattr(models, "check_policy", lambda policy_id: (USER[0], WRP_POLICY_TYPE))


@pytest.fixture
def created(monkeypatch, owned):
    """Captures what /wallet_rp/create and /wallet_rp_service/create would write."""
    calls = []

    def insert_wrps_with_services_atomic(wrps, user_id):
        calls.append(wrps)
        return [(1, list(range(10, 10 + len(wrps[0]["WalletRelyingPartyService"]))))]

    def insert_wrp_services_atomic(wrp_id, services, user_id):
        calls.append(services)
        return list(range(10, 10 + len(services)))

    monkeypatch.setattr(models, "insert_wrps_with_services_atomic", insert_wrps_with_services_atomic)
    monkeypatch.setattr(models, "insert_wrp_services_atomic", insert_wrp_services_atomic)
    return calls


def service(**changes):
    svc = {
        "serviceTradeName": "Service",
        "serviceIdentifier": "svc-1",
        "srvDescription": [{"lang": "en", "content": "A service"}],
        "supportURIs": ["https://rp.test/support"],
    }
    svc.update(changes)
    return {key: value for key, value in svc.items() if value is not None}


def create_wrp(client, *services, **wrp_changes):
    wrp = {"provider_id": 1, "isPSB": False, "supervisoryAuthority": 2, "WalletRelyingPartyService": list(services)}
    wrp.update(wrp_changes)
    return client.post("/wallet_rp/create", json={"hash_pid": "hash-pid", "WalletRelyingParty": [wrp]})


def assert_400(response, message):
    assert response.status_code == 400, response.get_data(as_text=True)
    assert response.get_json()["message"] == message


# --- WalletRelyingParty -------------------------------------------------------------

def test_registry_uri_of_the_request_is_ignored(client, created):
    """TS5 2.1: registryURI is provided by the Registrar."""
    response = create_wrp(client, service(), registryURI="https://elsewhere.test/")

    assert response.status_code == 201, response.get_data(as_text=True)
    [wrps] = created
    assert "registryURI" not in wrps[0]


def test_insert_wrp_uses_the_service_url_and_today(monkeypatch):
    monkeypatch.setattr(models.ConfService, "service_url", "https://registry.test/")
    cursor = FakeCursor()

    models.insert_wrp(41, "Trade", True, 2, 7, cursor=cursor)

    [(query, params)] = cursor.queries
    assert "registry_uri" in query and "created_at" in query
    assert params == (41, "Trade", True, "https://registry.test/", 2, date.today(), 7)


# --- WalletRelyingPartyService ------------------------------------------------------

def test_insert_wrp_service_is_active_and_created_today():
    cursor = FakeCursor()

    models.insert_wrp_service(1, "Service", "svc-1", None, None, False, 7, cursor=cursor)

    [(query, params)] = cursor.queries
    assert params == (1, "Service", "svc-1", None, None, False, "active", date.today(), 7)


def test_insert_wrp_service_refuses_an_unknown_status():
    with pytest.raises(models.InvalidDataError, match="Must be one of: active, suspended, revoked"):
        models.insert_wrp_service(1, "Service", "svc-1", None, None, False, 7, status="paused", cursor=FakeCursor())


@pytest.mark.parametrize("contacts", [
    {"supportURIs": ["https://rp.test/support"]},
    {"supportURIs": None, "email": "support@rp.test"},
    {"supportURIs": None, "phone": "+351210000000"},
])
def test_one_contact_is_enough(client, created, contacts):
    response = create_wrp(client, service(**contacts))

    assert response.status_code == 201, response.get_data(as_text=True)
    [[wrp]] = created
    [svc] = wrp["WalletRelyingPartyService"]
    assert svc["email"] == contacts.get("email")
    assert svc["phone"] == contacts.get("phone")


def test_service_without_contact_is_400(client, created):
    """TS5 2.4.1 / CIR Annex I (7): at least one of supportURI, email or phone."""
    response = create_wrp(client, service(supportURIs=None))

    assert response.status_code == 400, response.get_data(as_text=True)
    assert response.get_json()["data"]["missing_fields"] == "supportURIs, email or phone"
    assert created == []


def test_repeated_service_identifier_is_400(client, created):
    """TS5 2.4.1.1: serviceIdentifier is unique within the Wallet Relying Party."""
    response = create_wrp(client, service(), service(serviceTradeName="Other"))

    assert_400(response, "serviceIdentifier repeated in this request: svc-1.")
    assert created == []


# --- ServiceReference -----------------------------------------------------------------

def test_service_references_are_stored_as_given(client, created):
    served = dict(REF, serviceIdentifier="svc-served")
    response = create_wrp(
        client,
        service(usesIntermediaries=[REF]),
        service(serviceIdentifier="svc-2", isIntermediary=True, servedWRPServices=[served]),
    )

    assert response.status_code == 201, response.get_data(as_text=True)
    [[wrp]] = created
    first, second = wrp["WalletRelyingPartyService"]
    assert first["usesIntermediaries"] == [REF] and first["isIntermediary"] is False
    assert second["servedWRPServices"] == [served] and second["isIntermediary"] is True


def test_intermediary_cannot_use_intermediaries(client, created):
    """TS5 2.4.1: isIntermediary SHALL be FALSE if usesIntermediaries is present."""
    response = create_wrp(client, service(isIntermediary=True, usesIntermediaries=[REF]))

    assert_400(response, "isIntermediary must be false when usesIntermediaries is present.")


def test_served_services_only_in_intermediaries(client, created):
    response = create_wrp(client, service(servedWRPServices=[REF]))

    assert_400(response, "servedWRPServices can only be used when isIntermediary is true.")


@pytest.mark.parametrize("refs, message", [
    ([1], "usesIntermediaries must be an array of objects with identifier, serviceIdentifier and registryURI."),
    ([REF, dict(REF)], f"usesIntermediaries contains a repeated reference: {REF}."),
    ([dict(REF, identifier="x" * 129)], "usesIntermediaries.identifier must be a non-empty string with at most 128 characters."),
    ([dict(REF, registryURI="https://" + "x" * 250)], "usesIntermediaries.registryURI must be a non-empty string with at most 255 characters."),
])
def test_invalid_service_references_are_400(client, created, refs, message):
    response = create_wrp(client, service(usesIntermediaries=refs))

    assert_400(response, message)
    assert created == []


def test_service_reference_without_registry_uri_is_400(client, created):
    ref = {key: value for key, value in REF.items() if key != "registryURI"}

    response = create_wrp(client, service(usesIntermediaries=[ref]))

    assert response.status_code == 400
    assert response.get_json()["data"]["missing_fields"] == ["registryURI"]


def test_service_tree_writes_references_and_issuer_policies():
    cursor = FakeCursor()
    svc = {
        "serviceTradeName": "Service", "serviceIdentifier": "svc-1", "email": None, "phone": "+351210000000",
        "isIntermediary": True, "entitlements": [], "subEntitlements": [], "usesIntermediaries": [],
        "supportURIs": [], "srvDescription": [], "providesAttestations_ids": [], "issuerPolicies_ids": [5],
        "intendedUse_ids": [], "servedWRPServices": [REF],
    }

    models._insert_wrp_service_tree(cursor, 1, svc, 7)

    tables = [query.split()[2] for query, _ in cursor.queries]
    assert tables == ["wallet_relying_party_service", "wrp_service_policy", "wrp_served_wrp_service"]
    assert cursor.queries[1][1] == (1, 5)
    assert cursor.queries[2][1] == (1, REF["identifier"], REF["serviceIdentifier"], REF["registryURI"])


# --- issuerPolicies -------------------------------------------------------------------

def test_issuer_policy_of_another_user_is_400(client, created, monkeypatch):
    monkeypatch.setattr(models, "check_policy", lambda policy_id: (99, WRP_POLICY_TYPE))

    response = create_wrp(client, service(issuerPolicies_ids=[5]))

    assert_400(response, "The Policy ID 5 does not belong to this user")


def test_issuer_policy_of_another_type_is_400(client, created, monkeypatch):
    monkeypatch.setattr(models, "check_policy", lambda policy_id: (USER[0], "https://policy.test/other"))

    response = create_wrp(client, service(issuerPolicies_ids=[5]))

    assert response.status_code == 400
    assert response.get_json()["message"].startswith("The policy has an incorrect type")


# --- /wallet_rp_service/update_uses_intermediary and remove_uses_intermediary ---------

def test_update_uses_intermediary_inserts_the_references(client, owned, monkeypatch):
    inserted = []
    monkeypatch.setattr(models, "get_wrp_service_id", lambda wrp_service_id: [{"wrp_service_isIntermediary": False}])
    monkeypatch.setattr(models, "check_wrp_uses_intermediary", lambda *args: [])
    monkeypatch.setattr(models, "transaction", lambda: _NullTransaction())
    monkeypatch.setattr(models, "insert_wrp_uses_intermediary", lambda *args, cursor=None: inserted.append(args))

    response = client.post("/wallet_rp_service/update_uses_intermediary",
                           json={"hash_pid": "hash-pid", "wrp_service_id": 21, "usesIntermediaries": [REF]})

    assert response.status_code == 201, response.get_data(as_text=True)
    assert inserted == [(21, REF["identifier"], REF["serviceIdentifier"], REF["registryURI"])]


def test_intermediary_service_cannot_get_intermediaries(client, owned, monkeypatch):
    monkeypatch.setattr(models, "get_wrp_service_id", lambda wrp_service_id: [{"wrp_service_isIntermediary": True}])

    response = client.post("/wallet_rp_service/update_uses_intermediary",
                           json={"hash_pid": "hash-pid", "wrp_service_id": 21, "usesIntermediaries": [REF]})

    assert_400(response, "Wallet Relying Party Service id 21 is an intermediary; it cannot use intermediaries")


def test_remove_uses_intermediary_deletes_by_reference(client, owned, monkeypatch):
    cursor = FakeCursor()
    monkeypatch.setattr(models, "conn", lambda: FakeConnection(cursor))

    response = client.post("/wallet_rp_service/remove_uses_intermediary",
                           json={"hash_pid": "hash-pid", "wrp_service_id": 21, "usesIntermediaries": [REF]})

    assert response.status_code == 201, response.get_data(as_text=True)
    [(query, params)] = cursor.queries
    assert query.startswith("DELETE FROM wrp_uses_intermediary WHERE wrp_service_id = %s")
    assert params == [21, REF["identifier"], REF["serviceIdentifier"], REF["registryURI"]]


class _NullTransaction:
    def __enter__(self):
        return FakeCursor()

    def __exit__(self, *exc):
        return False


# --- ProvidedAttestation --------------------------------------------------------------

def create_provided_attestation(client, **changes):
    attestation = {"format": "dc+sd-jwt", "type": "urn:eudi:pid:1"}
    attestation.update(changes)
    attestation = {key: value for key, value in attestation.items() if value is not None}
    return client.post("/provided_attestation/create", json={"hash_pid": "hash-pid", "providesAttestations": [attestation]})


@pytest.fixture
def attestation_writes(monkeypatch, owned):
    writes = []
    monkeypatch.setattr(models, "transaction", lambda: _NullTransaction())
    monkeypatch.setattr(models, "insert_provided_attestation",
                        lambda *args, cursor=None: writes.append(("pa", args)) or 61)
    monkeypatch.setattr(models, "insert_provided_attestation_trusted_authority",
                        lambda *args, cursor=None: writes.append(("ta", args)))
    return writes


def test_provided_attestation_is_format_type_and_trusted_authorities(client, attestation_writes):
    response = create_provided_attestation(client, trustedAuthorities=[
        {"frameworkType": "aki", "value": "s9tIpPmhxdiuNkHMEWNpYim8S8Y"},
        {"frameworkType": "etsi_tl", "value": "https://tl.test/lotl.xml", "isLOTE": True},
    ])

    assert response.status_code == 201, response.get_data(as_text=True)
    assert attestation_writes == [
        ("pa", ("dc+sd-jwt", "urn:eudi:pid:1", USER)),
        ("ta", (61, "aki", "s9tIpPmhxdiuNkHMEWNpYim8S8Y", None)),
        ("ta", (61, "etsi_tl", "https://tl.test/lotl.xml", True)),
    ]


def test_provided_attestation_without_type_is_400(client, attestation_writes):
    response = create_provided_attestation(client, type=None)

    assert response.status_code == 400
    assert response.get_json()["data"]["missing_fields"] == ["type"]
    assert attestation_writes == []


@pytest.mark.parametrize("authority, message", [
    ({"frameworkType": "x509", "value": "v"},
     "Invalid trustedAuthorities.frameworkType. Must be one of: aki, etsi_tl, openid_federation"),
    ({"frameworkType": "aki", "value": "v", "isLOTE": False},
     "trustedAuthorities.isLOTE can only be used with frameworkType 'etsi_tl'."),
    ({"frameworkType": "etsi_tl", "value": "v", "isLOTE": "yes"},
     "trustedAuthorities.isLOTE must be a boolean."),
    ({"frameworkType": "openid_federation", "value": 42},
     "trustedAuthorities.value must be a non-empty string."),
])
def test_invalid_trusted_authority_is_400(client, attestation_writes, authority, message):
    response = create_provided_attestation(client, trustedAuthorities=[authority])

    assert_400(response, message)
    assert attestation_writes == []


def test_provided_attestation_list_nests_trusted_authorities(monkeypatch, client, owned):
    cursor = FakeCursor([
        (1, "dc+sd-jwt", "urn:eudi:pid:1", "etsi_tl", "https://tl.test/lotl.xml", 1),
        (1, "dc+sd-jwt", "urn:eudi:pid:1", "aki", "s9tIpPmhxdiuNkHMEWNpYim8S8Y", None),
        (2, "mso_mdoc", "eu.europa.ec.eudi.pid.1", None, None, None),
    ])
    monkeypatch.setattr(models, "conn", lambda: FakeConnection(cursor))

    response = client.post("/provided_attestation/list", json={"hash_pid": "hash-pid"})

    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["data"]["provided_attestation"] == [
        {"provided_attestation_id": 1, "format": "dc+sd-jwt", "type": "urn:eudi:pid:1", "trustedAuthorities": [
            {"frameworkType": "etsi_tl", "value": "https://tl.test/lotl.xml", "isLOTE": True},
            {"frameworkType": "aki", "value": "s9tIpPmhxdiuNkHMEWNpYim8S8Y"},
        ]},
        {"provided_attestation_id": 2, "format": "mso_mdoc", "type": "eu.europa.ec.eudi.pid.1", "trustedAuthorities": []},
    ]


# --- reading a service ------------------------------------------------------------------

def test_wrp_service_json(monkeypatch):
    """get_wrp_service: lifecycle, ServiceReference objects, issuerPolicies and nested trustedAuthorities."""
    base = (
        21, "Service", "svc-1", 1, None, "+351210000000", "active", date(2026, 1, 2), None, None,
        31, 41, "WRP",
        "https://rp.test/support", None,
        None, None, None,
        "en", "A service",
        None, None,
    )
    cursor = FakeCursor([
        base + (61, "dc+sd-jwt", "urn:eudi:pid:1", "aki", "AKI", None, None,
                "VATPT-1", "svc-a", "https://registry.test/", 5, "https://rp.test/policy", WRP_POLICY_TYPE),
        base + (61, "dc+sd-jwt", "urn:eudi:pid:1", "etsi_tl", "https://tl.test", 0, None,
                "VATPT-2", "svc-b", "https://registry.test/", 5, "https://rp.test/policy", WRP_POLICY_TYPE),
    ])
    monkeypatch.setattr(models, "conn", lambda: FakeConnection(cursor))

    [svc] = models.get_wrp_service(7)

    assert svc["status"] == "active"
    assert (svc["createdAt"], svc["suspendedAt"], svc["revokedAt"]) == ("2026-01-02", None, None)
    assert (svc["email"], svc["phone"]) == (None, "+351210000000")
    assert svc["usesIntermediaries"] == []
    assert svc["servedWRPServices"] == [
        {"identifier": "VATPT-1", "serviceIdentifier": "svc-a", "registryURI": "https://registry.test/"},
        {"identifier": "VATPT-2", "serviceIdentifier": "svc-b", "registryURI": "https://registry.test/"},
    ]
    assert svc["issuerPolicies"] == [{"policy_id": 5, "policyURI": "https://rp.test/policy", "type": WRP_POLICY_TYPE}]
    assert svc["provides_attestations"] == [{
        "id": 61, "format": "dc+sd-jwt", "type": "urn:eudi:pid:1", "trustedAuthorities": [
            {"frameworkType": "aki", "value": "AKI"},
            {"frameworkType": "etsi_tl", "value": "https://tl.test", "isLOTE": False},
        ],
    }]
