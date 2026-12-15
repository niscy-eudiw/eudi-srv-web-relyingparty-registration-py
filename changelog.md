# Changelog

## [Unreleased]

### Changed
- Data model updated to TS5 1.6.1 (WRP Service lifecycle, ServiceReference, issuerPolicies, ProvidedAttestation `type` + `trustedAuthorities`). Existing databases must run `app/migrations/ts5_1_6_migration.sql` (MariaDB 10.6+, back up first, pass `@registry_uri` on the command line); new databases are created by `app/relying_party_reg.sql`. Breaking changes:
  - Wallet Relying Party: new `createdAt` / `revokedAt`. `registryURI` is set by the Registrar to `SERVICE_URL` (the WRPRC `registry_uri`); a `registryURI` in `/wallet_rp/create` is ignored.
  - Wallet Relying Party Service: new `status` (`active`, `suspended`, `revoked`; new services are `active`), `createdAt`, `suspendedAt`, `revokedAt`. `email`, `phone` and `supportURIs` are optional, but at least one of them is required. `serviceIdentifier` is unique within the Wallet Relying Party (409 if already used, 400 if repeated in the request).
  - `usesIntermediary` (ids) is now `usesIntermediaries`, and `servedWRPServices` holds ServiceReferences (`identifier`, `serviceIdentifier`, `registryURI`) instead of local service ids; the referenced service may be in another registry. `isIntermediary: true` with `usesIntermediaries` is now rejected (400) instead of being stored as false, and `servedWRPServices` is only accepted when `isIntermediary` is true. `/wallet_rp_service/update_uses_intermediary` and `/wallet_rp_service/remove_uses_intermediary` take `usesIntermediaries` instead of `uses_intermediary_ids`.
  - New `issuerPolicies_ids` in the service (issuerPolicies, Wallet Relying Party policy types).
  - Provided attestation: `meta` replaced by `type` (scheme URI, or vct / doctype) and optional `trustedAuthorities` (TS11 4.3.3) in `/provided_attestation/create` and `/provided_attestation/list`; there are no legacy provided attestation rows anymore. The WRPRC `provides_attestations` keeps the ETSI TS 119 475 `{format, meta}` form, built from the type for `dc+sd-jwt` and `mso_mdoc`; other formats answer 422.
  - `/intended_use/certificate(_error)` with `intermediary_id`: the intermediary must be an intermediary service listed in the service's `usesIntermediaries`.
  - `/wallet_rp/certificate(_error)` answer 400 when the service has no support URI (needed in the WRPAC); they no longer answer 422.
- Read API updated to TS5 1.6.1 §3.1 (OpenAPI `ts5-openapi31-registrar-api.yml` v1.6.1). Breaking changes for API clients:
  - Responses are compact JWS (`application/jwt`, ES256, `kid` in the header) instead of the JWS JSON serialization, with the payload `{iss, iat, data}` (`SignedWRP` / `SignedWRPArray` / `SignedIntendedUseCheckResult`) and an `x-jku-url` header. New `GET /jwks.json` publishes the signing key (the WRPRC key).
  - `data` holds complete TS5 `WalletRelyingParty` objects (Provider and LegalEntity attributes, `legalPerson` as fixed by errata #244, `services` with Intended Uses, `usesIntermediaries` / `servedWRPServices` as ServiceReferences, `status` and dates) instead of the previous per-WRP summary. Deviations, documented in the swagger: `postalAddress` (TS5 §3.1.1) and `naturalPerson.dateOfBirth` / `placeOfBirth` (personal data in an open API) are not returned; `supportURI` is the first support URI of the service.
  - `GET /wrp` parameters are camelCase as in the OpenAPI: `legalName`, `tradeName`, `providedAttestation`, `intendedUseIdentifier`, `isIntermediary`, `usesIntermediary`, plus the new `serviceIdentifier`, `credentialMeta`, `credentialFormat`, `claimPath`, `limit` (1 to 100, default 20) and `cursor` (`pagination: {next_cursor, has_next_page}`). The old lowercase names answer 400 (unknown parameter). Filters are exact unless the OpenAPI says otherwise (`legalName`, `tradeName`: case-insensitive substring; `identifier`, `intendedUseIdentifier`, `entitlement`, `policy` were substring matches); `providedAttestation` matches the attestation `type` (it matched the format); `usesIntermediary` is a `serviceIdentifier` (any value used to mean "has intermediaries"). Service layer filters return each WRP with the matching services only.
  - `GET /wrp/check-intended-use` parameters: `identifier`, `serviceIdentifier`, `intendedUseIdentifier`, `credentialFormat`, `claimPath`, `credentialMeta` (a `vct` / `doctype` value, it was a JSON object) and `policy`; all optional. It now answers false for a revoked Intended Use (`revokedAt` today or earlier) and 404 for an identifier that is not registered.
  - `identifier` (query and path) accepts the registered value or its semantic form (`VATPT-123456789`, the ServiceReference identifier). `GET /wrp/{identifier}` answers 404 (it answered 400); new `GET /wrp/{identifier}/services/{serviceIdentifier}`.
  - Unknown, repeated or empty parameters, `isIntermediary` other than `true`/`false`, invalid `limit`, `cursor` or `claimPath` answer 400. Database errors answer 500 instead of an empty or incomplete result (also when a read of the Wallet Relying Party object fails part-way).
  - Known limitation: credentials stored by old versions (legacy rows, #51: `meta` that is not an object, claim `path` that is not an array) are returned in the public `/wrp` objects as stored, so those objects do not conform to the TS5 schema. They do not match the `credentialMeta` / `claimPath` filters. To be fixed by a migration script of the old rows (to be decided with the team).
- `trustedAuthorities[].isLoTE` is now `isLOTE` in `/provided_attestation/create`, `/provided_attestation/list` and the read API, as in the TS5 OpenAPI and JSON data model v1.6.1 (TS11 4.3.3 names it `isLoTE`; the TS5 API is followed). Breaking change, no alias.
- The `intermediary` object of the WRPRC now uses `name` instead of `sname` for the intermediary's name (EC errata #679). Breaking change for consumers that read `intermediary.sname`.
- The Management CA environment variable is now `MANAGEMENT_CA` in the code and in `docker/docker-compose.yml` (the code read `managementCA` and the compose file set `MANAGMENT_CA`). Breaking change: deployments must rename the variable.
- README: new Deploy section (files to copy by hand, database creation, required environment variables); `EJBCA_URL` corrected to `CA_HOST`.

### Fixed
- Requests for Age Verification (`AV`) access certificates failed because `avCertificateProfile` and `avEndEntityProfile` were missing from the EJBCA configuration. They are back, read from `AV_CERTIFICATE_PROFILE` and `AV_END_ENTITY_PROFILE` (defaults: `mDL_Reader_Auth_AgeV_ISO_18013-7`, `IACA_AgeV-mdocReader_ISO-18013-7`).
- `/wallet_rp/certificate` and `/wallet_rp/certificate_error` crashed with `UnboundLocalError` when the EJBCA Management CA file was missing or invalid. They now answer HTTP 500 with a JSON error, before EJBCA is called.
- The p12 returned by /wallet_rp/certificate and /wallet_rp/certificate_error now includes the issuing CA chain returned by EJBCA instead of omitting it or including the Management CA (#56).
- /wrp/check-intended-use compared credential_meta and claim_path as text, so compact or reordered JSON returned false (#55).
- Credentials, claims and provided attestations stored by old versions of /credential/create and /provided_attestation/create (path as text such as `$.address`, meta as a plain string) made /credential/list, /list_claim and /provided_attestation/list fail with HTTP 500. The lists now return those rows as stored, marked with `"legacy": true` (#51).
- /intended_use/certificate, /intended_use/certificate_error, /wallet_rp/certificate and /wallet_rp/certificate_error failed with HTTP 500 on those rows, and a path or meta stored as valid JSON of the wrong type (`"address"`, `42`) was signed into the WRPRC. They now answer HTTP 422 naming the credential, claim or provided attestation to fix, and nothing is signed (#51).
- Claim path elements are validated against DCQL (string, non-negative integer or null) in /credential/create and /wrp/check-intended-use; other elements are rejected with HTTP 400 (#52).
- /pid_authorization answered HTTP 500 while the wallet had not yet presented the PID and for unknown ids, and crashed when `presentation_id` was missing. It now answers 202 (`status: pending`, poll again; also for a presentation that expired without being presented), 404 for an invalid or expired `presentation_id`, 400 when `presentation_id` is missing, and 502 when the verifier answers with an error or cannot be reached. /getpidoid4vp, which answered 400 with the verifier's status code, now answers 409 while the presentation is pending, 404 for an invalid or expired `presentation_id` and 502 for a verifier error. Requests from both endpoints to the verifier now time out (5 s to connect, 30 s to read) and answer 502 (#18).

---

## [0.2.2]

21 Jul 2026

### Added
- Modify the database and add new tables (access_certificate, registration_certificate) to store the certificate history.

### Fixed
- Fix for the error when entering dates in the “Intended Uses” field.

### Changed
- Changes to the database to support changes to the meta format in the provided attestations and credentials.
- The “meta” field is now an object instead of a string in the “provided attestation”.
- The “meta” field is now an object instead of a string in the “Credential.
- Swagger Update.
- Update to the registration certificate endpoint (/intended_use/certificate), if you want the certificate to include intermediary information, you must now specify the intermediary id.

---

## [0.2.1]

06 Jul 2026

### Fixed
- Fixed Certificate Authority fallback selection in the EJBCA integration when the country code is not configured.
- Fixed the `credential/create` section in the Guide documentation.

### Changed
- Updated Docker configuration and environment variables.
- Improved API error handling and validation messages.
- Minor improvements to the authentication flow documentation.

---

## [0.2.0]

03 Jun 2026

### Added
- Full implementation aligned with **EU Technical Specification 5** (Common formats and API for Relying Party Registration Information).
- Full implementation aligned with **EU Technical Specification 6** (Common Set of Relying Party Information to be Registered).
- Support for Wallet Relying Party registration.
- Registration certificate generation.
- Wallet access certificate generation.
- Public WRP search endpoints.
- Swagger API documentation.
- HTML User Guide.
- Complete REST API for:
  - Authentication
  - Legal Persons
  - Natural Persons
  - Legal Entities
  - Providers
  - Wallet Relying Parties
  - Intended Uses
  - Credentials
  - Policies
  - Laws
  - Identifiers
  - Supervisory Authorities
  - Provided Attestations

### Changed
- Refactored the registration workflow to comply with ETSI TS 119 475.
- Updated API responses to provide a consistent structure across endpoints.
- Improved certificate generation workflow.
- Improved validation and ownership checks for protected resources.