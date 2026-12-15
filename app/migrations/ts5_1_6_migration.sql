-- coding: latin-1
-- ###############################################################################
-- Copyright (c) 2023 European Commission
--
-- Licensed under the Apache License, Version 2.0 (the "License");
-- you may not use this file except in compliance with the License.
-- You may obtain a copy of the License at
--
--    http://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing, software
-- distributed under the License is distributed on an "AS IS" BASIS,
-- WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
-- See the License for the specific language governing permissions and
-- limitations under the License.
--
-- ###############################################################################
--
-- TS5 1.6.1 migration: WalletRelyingParty / WalletRelyingPartyService lifecycle, ServiceReference,
-- issuerPolicies and ProvidedAttestation (format + type + trustedAuthorities).
--
-- Upgrades a database already migrated with ts5_ts6_migration.sql (TS5 1.4/1.5) to the TS5 1.6.1 schema.
-- New databases do not need it: relying_party_reg.sql already creates the TS5 1.6.1 schema.
--
-- Requirements: MariaDB 10.6 or later (checked in step 0; the script stops otherwise).
--
-- Usage:
--     1. Back up the database first (DDL cannot be rolled back):
--            mariadb-dump -u <user> -p --single-transaction --routines <database> > wrp_before_ts5_1_6.sql
--     2. Run it from the repository root, passing @registry_uri, this registry's API URI, on the command
--        line (the file does not need to be edited). It is the same value as SERVICE_URL
--        (ConfService.service_url), e.g. 'https://registry.serviceproviders.eudiw.dev/'.
--        TS5 2.1: the national Registrar provides registryURI upon registration.
--            mariadb -u <user> -p <database> -e "SET @registry_uri='<service_url>'; SOURCE app/migrations/ts5_1_6_migration.sql;"
--        Without @registry_uri (e.g. mariadb -u <user> -p <database> < app/migrations/ts5_1_6_migration.sql)
--        it runs with an empty value: registry_uri is not updated and references are not converted.
--
-- What it does:
--   0. Stops unless the server is MariaDB 10.6 or later.
--   1. wallet_relying_party: + created_at, + revoked_at.
--   2. wallet_relying_party_service: + status ('active'), + created_at, + suspended_at, + revoked_at;
--      email and phone become NULL-able and the '' left by ts5_ts6_migration.sql becomes NULL.
--   3. created_at of the existing rows:
--          service = MIN(intended_use.created_at) of its Intended Uses,
--                    else DATE(MIN(access_certificate.created_at)) of its Wallet Relying Party,
--                    else CURDATE() (listed for review)
--          WRP     = MIN(created_at) of its services, else CURDATE() (listed for review)
--   4. UNIQUE (wallet_relying_party_id, service_identifier), only when there are no duplicates.
--   5. If @registry_uri is set: wallet_relying_party.registry_uri = @registry_uri for every WRP.
--   6. ServiceReference: wrp_intermediary / wrp_servedwrpservices (local service ids) are converted into
--      wrp_uses_intermediary / wrp_served_wrp_service (identifier, service_identifier, registry_uri) of the
--      referenced service, in a single transaction. Only when @registry_uri is set.
--          identifier         = semantic identifier of the referenced service's Legal Entity, as in the
--                               WRPAC organizationIdentifier / serialNumber and the WRPRC sub:
--                               <prefix><country, or XG for LEI>-<identifier>, first identifier (lowest
--                               legal_entity_identifier.id), prefix EOR | LEI | NTR | VAT | TIN | EXC
--          service_identifier = the referenced service's service_identifier
--          registry_uri       = registry_uri of the referenced service's WRP (= @registry_uri after step 5)
--      Each old table is dropped only when every one of its rows has been converted.
--   7. Creates wrp_service_policy (issuerPolicies).
--   8. provided_attestation: + type, filled from meta:
--          dc+sd-jwt with exactly one vct_values -> that value
--          mso_mdoc with doctype_value           -> that value
--      Anything else (several vct_values, other formats, legacy meta) keeps type NULL and is listed
--      for review together with its meta. meta is dropped, and type becomes NOT NULL, only when no
--      type is NULL. Until then meta is NULL-able, so the application can insert new rows.
--   9. Creates provided_attestation_trusted_authority.
--  10. Lists what needs manual review.
--
-- Transactions / re-runs:
--   MariaDB commits implicitly on every DDL statement, so the migration as a whole cannot be one
--   transaction. Every step is idempotent and checks the current state before acting: if the script
--   stops half-way, or something is listed for review, fix it and run the script again; it continues
--   where it stopped. Running it on a migrated database changes nothing and prints the review list again.
--   The created_at review entries are recalculated from the data on every run (no intended use and no
--   access certificate), so on a re-run they can also list services created later by the application:
--   check their created_at.

-- Registry API URI (step 2 of Usage), set by the caller before SOURCE. Unset or empty: registry_uri is not
-- updated and references are not converted.
SET @registry_uri = COALESCE(@registry_uri, '');

DELIMITER $$

DROP PROCEDURE IF EXISTS ts5_1_6_check_version $$
CREATE PROCEDURE ts5_1_6_check_version()
BEGIN
    DECLARE v_major INT;
    DECLARE v_minor INT;
    DECLARE v_message VARCHAR(255);

    SET v_major = CAST(SUBSTRING_INDEX(VERSION(), '.', 1) AS UNSIGNED);
    SET v_minor = CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 2), '.', -1) AS UNSIGNED);

    IF VERSION() NOT LIKE '%MariaDB%' OR v_major < 10 OR (v_major = 10 AND v_minor < 6) THEN
        SET v_message = CONCAT('ts5_1_6_migration: MariaDB 10.6 or later is required (server: ', VERSION(), '). Nothing was changed.');
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = v_message;
    END IF;
END $$

DROP PROCEDURE IF EXISTS ts5_1_6_add_service_unique $$
-- UNIQUE (wallet_relying_party_id, service_identifier) when there are no duplicates (otherwise: review list).
CREATE PROCEDURE ts5_1_6_add_service_unique()
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.STATISTICS
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wallet_relying_party_service'
          AND INDEX_NAME = 'wrp_service_identifier'
    ) AND NOT EXISTS (
        SELECT 1 FROM wallet_relying_party_service
        WHERE wallet_relying_party_id IS NOT NULL
        GROUP BY wallet_relying_party_id, service_identifier
        HAVING COUNT(*) > 1
    ) THEN
        ALTER TABLE `wallet_relying_party_service`
            ADD UNIQUE KEY `wrp_service_identifier` (`wallet_relying_party_id`, `service_identifier`);
    END IF;
END $$

DROP PROCEDURE IF EXISTS ts5_1_6_set_registry_uri $$
CREATE PROCEDURE ts5_1_6_set_registry_uri(IN p_registry_uri VARCHAR(1024))
BEGIN
    IF p_registry_uri <> '' THEN
        IF CHAR_LENGTH(p_registry_uri) > 255 THEN
            SIGNAL SQLSTATE '45000'
                SET MESSAGE_TEXT = 'ts5_1_6_migration: @registry_uri is longer than 255 characters (registry_uri of a service reference).';
        END IF;

        UPDATE wallet_relying_party SET registry_uri = p_registry_uri WHERE NOT (registry_uri <=> p_registry_uri);
    END IF;
END $$

DROP PROCEDURE IF EXISTS ts5_1_6_convert_references $$
-- wrp_intermediary / wrp_servedwrpservices -> wrp_uses_intermediary / wrp_served_wrp_service (one transaction).
CREATE PROCEDURE ts5_1_6_convert_references(IN p_registry_uri VARCHAR(1024))
BEGIN
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    IF p_registry_uri <> '' THEN
        START TRANSACTION;

        IF EXISTS (SELECT 1 FROM information_schema.TABLES
                   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wrp_intermediary') THEN
            INSERT IGNORE INTO wrp_uses_intermediary (wrp_service_id, identifier, service_identifier, registry_uri)
            SELECT wi.wrp_service_id, ref.identifier, ref.service_identifier, ref.registry_uri
            FROM wrp_intermediary wi
            JOIN ts5_1_6_service_ref ref ON ref.wrp_service_id = wi.intermediary_wrp_id
            WHERE ref.resolvable = 1;
        END IF;

        IF EXISTS (SELECT 1 FROM information_schema.TABLES
                   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wrp_servedwrpservices') THEN
            INSERT IGNORE INTO wrp_served_wrp_service (wrp_service_id, identifier, service_identifier, registry_uri)
            SELECT ws.wrp_service_id, ref.identifier, ref.service_identifier, ref.registry_uri
            FROM wrp_servedwrpservices ws
            JOIN ts5_1_6_service_ref ref ON ref.wrp_service_id = ws.servedWRPServices
            WHERE ref.resolvable = 1;
        END IF;

        COMMIT;
    END IF;
END $$

DROP PROCEDURE IF EXISTS ts5_1_6_drop_converted $$
-- Drops wrp_intermediary / wrp_servedwrpservices once every row has its converted counterpart.
CREATE PROCEDURE ts5_1_6_drop_converted()
BEGIN
    -- nested IFs: MariaDB opens every table of an IF condition, even after AND, so the old table
    -- must be known to exist before it is queried
    IF EXISTS (SELECT 1 FROM information_schema.TABLES
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wrp_intermediary') THEN
        IF NOT EXISTS (
            SELECT 1
            FROM wrp_intermediary wi
            LEFT JOIN ts5_1_6_service_ref ref ON ref.wrp_service_id = wi.intermediary_wrp_id
            WHERE NOT EXISTS (
                SELECT 1 FROM wrp_uses_intermediary n
                WHERE n.wrp_service_id = wi.wrp_service_id
                  AND n.identifier = ref.identifier
                  AND n.service_identifier = ref.service_identifier
                  AND n.registry_uri = ref.registry_uri
            )
        ) THEN
            DROP TABLE `wrp_intermediary`;
        END IF;
    END IF;

    IF EXISTS (SELECT 1 FROM information_schema.TABLES
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wrp_servedwrpservices') THEN
        IF NOT EXISTS (
            SELECT 1
            FROM wrp_servedwrpservices ws
            LEFT JOIN ts5_1_6_service_ref ref ON ref.wrp_service_id = ws.servedWRPServices
            WHERE NOT EXISTS (
                SELECT 1 FROM wrp_served_wrp_service n
                WHERE n.wrp_service_id = ws.wrp_service_id
                  AND n.identifier = ref.identifier
                  AND n.service_identifier = ref.service_identifier
                  AND n.registry_uri = ref.registry_uri
            )
        ) THEN
            DROP TABLE `wrp_servedwrpservices`;
        END IF;
    END IF;
END $$

DROP PROCEDURE IF EXISTS ts5_1_6_convert_provided_attestations $$
-- provided_attestation.meta -> type, while meta exists. Rows that cannot be converted keep type NULL.
CREATE PROCEDURE ts5_1_6_convert_provided_attestations()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'provided_attestation' AND COLUMN_NAME = 'meta') THEN

        -- the application no longer writes meta: it must accept NULL until it is dropped
        ALTER TABLE `provided_attestation` MODIFY COLUMN `meta` longtext NULL;

        UPDATE provided_attestation
        SET type = CASE
            WHEN format = 'dc+sd-jwt'
                 AND JSON_VALID(meta)
                 AND JSON_TYPE(JSON_EXTRACT(meta, '$.vct_values')) = 'ARRAY'
                 AND JSON_LENGTH(meta, '$.vct_values') = 1
                 AND JSON_TYPE(JSON_EXTRACT(meta, '$.vct_values[0]')) = 'STRING'
                THEN NULLIF(TRIM(JSON_VALUE(meta, '$.vct_values[0]')), '')
            WHEN format = 'mso_mdoc'
                 AND JSON_VALID(meta)
                 AND JSON_TYPE(JSON_EXTRACT(meta, '$.doctype_value')) = 'STRING'
                THEN NULLIF(TRIM(JSON_VALUE(meta, '$.doctype_value')), '')
            ELSE NULL
        END
        WHERE type IS NULL;

        IF NOT EXISTS (SELECT 1 FROM provided_attestation WHERE type IS NULL) THEN
            ALTER TABLE `provided_attestation`
                DROP COLUMN `meta`,
                MODIFY COLUMN `type` text NOT NULL;
        END IF;
    END IF;
END $$

DROP PROCEDURE IF EXISTS ts5_1_6_review $$
-- Everything that needs manual review, in a single result.
CREATE PROCEDURE ts5_1_6_review(IN p_registry_uri VARCHAR(1024))
BEGIN
    DROP TEMPORARY TABLE IF EXISTS ts5_1_6_review_list;
    CREATE TEMPORARY TABLE ts5_1_6_review_list (
        `object` VARCHAR(64) NOT NULL,
        `id` INT NULL,
        `detail` TEXT NULL,
        `needs_review` VARCHAR(255) NOT NULL
    );

    IF p_registry_uri = '' THEN
        INSERT INTO ts5_1_6_review_list VALUES
            ('migration', NULL, NULL,
             '@registry_uri is empty: wallet_relying_party.registry_uri not updated, references not converted');
    END IF;

    -- created_at = CURDATE(): no Intended Use and no access certificate
    INSERT INTO ts5_1_6_review_list
    SELECT 'wallet_relying_party_service', s.id, CONCAT('created_at = ', s.created_at),
           'created_at set to the migration date (no intended use, no access certificate)'
    FROM wallet_relying_party_service s
    WHERE NOT EXISTS (SELECT 1 FROM wrp_intended_use wiu JOIN intended_use iu ON iu.id = wiu.intended_use_id
                      WHERE wiu.wrp_service_id = s.id)
      AND NOT EXISTS (SELECT 1 FROM access_certificate ac WHERE ac.wrp_id = s.wallet_relying_party_id);

    INSERT INTO ts5_1_6_review_list
    SELECT 'wallet_relying_party', wrp.id, CONCAT('created_at = ', wrp.created_at),
           'created_at set to the migration date (no service with an intended use, no access certificate)'
    FROM wallet_relying_party wrp
    WHERE NOT EXISTS (SELECT 1 FROM wallet_relying_party_service s
                      JOIN wrp_intended_use wiu ON wiu.wrp_service_id = s.id
                      JOIN intended_use iu ON iu.id = wiu.intended_use_id
                      WHERE s.wallet_relying_party_id = wrp.id)
      AND NOT EXISTS (SELECT 1 FROM access_certificate ac WHERE ac.wrp_id = wrp.id);

    -- TS5 2.4.1 / CIR Annex I (7): at least one of supportURI, email or phone
    INSERT INTO ts5_1_6_review_list
    SELECT 'wallet_relying_party_service', s.id, NULL, 'no supportURI, email or phone'
    FROM wallet_relying_party_service s
    WHERE s.email IS NULL AND s.phone IS NULL
      AND NOT EXISTS (SELECT 1 FROM wrp_support_uri su WHERE su.wrp_service_id = s.id);

    -- TS5 2.4.1.1: serviceIdentifier unique within the Wallet Relying Party
    INSERT INTO ts5_1_6_review_list
    SELECT 'wallet_relying_party_service', s.id,
           CONCAT('wallet_relying_party_id = ', s.wallet_relying_party_id, ', service_identifier = ', s.service_identifier),
           'service_identifier repeated in the same Wallet Relying Party (UNIQUE key not created)'
    FROM wallet_relying_party_service s
    JOIN (SELECT wallet_relying_party_id, service_identifier
          FROM wallet_relying_party_service
          WHERE wallet_relying_party_id IS NOT NULL
          GROUP BY wallet_relying_party_id, service_identifier
          HAVING COUNT(*) > 1) d
      ON d.wallet_relying_party_id = s.wallet_relying_party_id AND d.service_identifier = s.service_identifier;

    -- references not converted (the old table is kept while any is listed)
    IF EXISTS (SELECT 1 FROM information_schema.TABLES
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wrp_intermediary') THEN
        INSERT INTO ts5_1_6_review_list
        SELECT 'wrp_intermediary', wi.id,
               CONCAT('wrp_service_id = ', wi.wrp_service_id, ', intermediary_wrp_id = ', wi.intermediary_wrp_id),
               CASE
                   WHEN ref.wrp_service_id IS NULL THEN 'not converted: the referenced service has no Wallet Relying Party'
                   WHEN ref.identifier IS NULL THEN 'not converted: the Legal Entity has no identifier of a supported type'
                   WHEN ref.resolvable = 0 THEN 'not converted: registry_uri empty, or identifier / registry_uri too long'
                   ELSE 'not converted yet (run the migration with @registry_uri set)'
               END
        FROM wrp_intermediary wi
        LEFT JOIN ts5_1_6_service_ref ref ON ref.wrp_service_id = wi.intermediary_wrp_id
        WHERE NOT EXISTS (
            SELECT 1 FROM wrp_uses_intermediary n
            WHERE n.wrp_service_id = wi.wrp_service_id AND n.identifier = ref.identifier
              AND n.service_identifier = ref.service_identifier AND n.registry_uri = ref.registry_uri
        );
    END IF;

    IF EXISTS (SELECT 1 FROM information_schema.TABLES
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'wrp_servedwrpservices') THEN
        INSERT INTO ts5_1_6_review_list
        SELECT 'wrp_servedwrpservices', ws.id,
               CONCAT('wrp_service_id = ', ws.wrp_service_id, ', servedWRPServices = ', ws.servedWRPServices),
               CASE
                   WHEN ref.wrp_service_id IS NULL THEN 'not converted: the referenced service has no Wallet Relying Party'
                   WHEN ref.identifier IS NULL THEN 'not converted: the Legal Entity has no identifier of a supported type'
                   WHEN ref.resolvable = 0 THEN 'not converted: registry_uri empty, or identifier / registry_uri too long'
                   ELSE 'not converted yet (run the migration with @registry_uri set)'
               END
        FROM wrp_servedwrpservices ws
        LEFT JOIN ts5_1_6_service_ref ref ON ref.wrp_service_id = ws.servedWRPServices
        WHERE NOT EXISTS (
            SELECT 1 FROM wrp_served_wrp_service n
            WHERE n.wrp_service_id = ws.wrp_service_id AND n.identifier = ref.identifier
              AND n.service_identifier = ref.service_identifier AND n.registry_uri = ref.registry_uri
        );
    END IF;

    -- TS5 2.4.1: isIntermediary SHALL be FALSE if usesIntermediaries is present
    INSERT INTO ts5_1_6_review_list
    SELECT DISTINCT 'wallet_relying_party_service', s.id, NULL, 'isIntermediary is TRUE but the service uses intermediaries'
    FROM wallet_relying_party_service s
    JOIN wrp_uses_intermediary u ON u.wrp_service_id = s.id
    WHERE s.is_intermediary = 1;

    -- TS5 2.4.1: servedWRPServices only in intermediary services
    INSERT INTO ts5_1_6_review_list
    SELECT DISTINCT 'wallet_relying_party_service', s.id, NULL, 'servedWRPServices in a service that is not an intermediary'
    FROM wallet_relying_party_service s
    JOIN wrp_served_wrp_service w ON w.wrp_service_id = s.id
    WHERE s.is_intermediary = 0;

    -- provided attestations whose meta could not be converted to type
    IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'provided_attestation' AND COLUMN_NAME = 'meta') THEN
        INSERT INTO ts5_1_6_review_list
        SELECT 'provided_attestation', pa.id, CONCAT('format = ', pa.format, ', meta = ', COALESCE(pa.meta, 'NULL')),
               'type not set (meta is not one vct_values / doctype_value): set type, then run the migration again'
        FROM provided_attestation pa
        WHERE pa.type IS NULL;
    END IF;

    SELECT `object`, `id`, `detail`, `needs_review` FROM ts5_1_6_review_list ORDER BY `object`, `id`;

    DROP TEMPORARY TABLE IF EXISTS ts5_1_6_review_list;
END $$

DELIMITER ;

-- 0. MariaDB 10.6 or later ---------------------------------------------------------------------
CALL ts5_1_6_check_version();

SET @registry_uri = TRIM(COALESCE(@registry_uri, ''));

-- 1. Wallet Relying Party: lifecycle dates -----------------------------------------------------
ALTER TABLE `wallet_relying_party`
    ADD COLUMN IF NOT EXISTS `created_at` date NULL AFTER `supervisory_authority_id`,
    ADD COLUMN IF NOT EXISTS `revoked_at` date NULL AFTER `created_at`;

-- 2. Wallet Relying Party Service: status, lifecycle dates, optional email / phone --------------
ALTER TABLE `wallet_relying_party_service`
    ADD COLUMN IF NOT EXISTS `status` varchar(20) NOT NULL DEFAULT 'active' AFTER `is_intermediary`,
    ADD COLUMN IF NOT EXISTS `created_at` date NULL AFTER `status`,
    ADD COLUMN IF NOT EXISTS `suspended_at` date NULL AFTER `created_at`,
    ADD COLUMN IF NOT EXISTS `revoked_at` date NULL AFTER `suspended_at`,
    MODIFY COLUMN `email` varchar(255) NULL,
    MODIFY COLUMN `phone` varchar(255) NULL;

UPDATE wallet_relying_party_service SET email = NULL WHERE TRIM(email) = '';
UPDATE wallet_relying_party_service SET phone = NULL WHERE TRIM(phone) = '';

-- 3. created_at of the existing rows -------------------------------------------------------------
UPDATE wallet_relying_party_service s
SET s.created_at = COALESCE(
    (SELECT MIN(iu.created_at)
     FROM wrp_intended_use wiu
     JOIN intended_use iu ON iu.id = wiu.intended_use_id
     WHERE wiu.wrp_service_id = s.id),
    (SELECT DATE(MIN(ac.created_at))
     FROM access_certificate ac
     WHERE ac.wrp_id = s.wallet_relying_party_id),
    CURDATE())
WHERE s.created_at IS NULL;

UPDATE wallet_relying_party wrp
SET wrp.created_at = COALESCE(
    (SELECT MIN(s.created_at)
     FROM wallet_relying_party_service s
     WHERE s.wallet_relying_party_id = wrp.id),
    CURDATE())
WHERE wrp.created_at IS NULL;

ALTER TABLE `wallet_relying_party` MODIFY COLUMN `created_at` date NOT NULL;
ALTER TABLE `wallet_relying_party_service` MODIFY COLUMN `created_at` date NOT NULL;

-- 4. serviceIdentifier unique within the Wallet Relying Party -----------------------------------
CALL ts5_1_6_add_service_unique();

-- 5. registryURI is provided by the Registrar ------------------------------------------------------
CALL ts5_1_6_set_registry_uri(@registry_uri);

-- 6. ServiceReference ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `wrp_uses_intermediary` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `wrp_service_id` int(11) NOT NULL,
  `identifier` varchar(128) NOT NULL,
  `service_identifier` varchar(255) NOT NULL,
  `registry_uri` varchar(255) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `wrp_uses_intermediary_ref` (`wrp_service_id`,`identifier`,`service_identifier`,`registry_uri`),
  CONSTRAINT `wrp_uses_intermediary_ibfk_1` FOREIGN KEY (`wrp_service_id`) REFERENCES `wallet_relying_party_service` (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `wrp_served_wrp_service` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `wrp_service_id` int(11) NOT NULL,
  `identifier` varchar(128) NOT NULL,
  `service_identifier` varchar(255) NOT NULL,
  `registry_uri` varchar(255) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `wrp_served_wrp_service_ref` (`wrp_service_id`,`identifier`,`service_identifier`,`registry_uri`),
  CONSTRAINT `wrp_served_wrp_service_ibfk_1` FOREIGN KEY (`wrp_service_id`) REFERENCES `wallet_relying_party_service` (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- ServiceReference of every local service that belongs to a Wallet Relying Party (dropped at the end).
-- identifier: same as entity_sub() in RPR_routes.py (WRPRC sub, WRPAC organizationIdentifier / serialNumber).
CREATE OR REPLACE VIEW ts5_1_6_service_ref AS
SELECT
    r.wrp_service_id,
    r.identifier,
    r.service_identifier,
    r.registry_uri,
    (r.identifier IS NOT NULL AND CHAR_LENGTH(r.identifier) <= 128
     AND CHAR_LENGTH(r.service_identifier) <= 255
     AND r.registry_uri <> '' AND CHAR_LENGTH(r.registry_uri) <= 255) AS resolvable
FROM (
    SELECT
        s.id AS wrp_service_id,
        CASE i.type
            WHEN 'http://data.europa.eu/eudi/id/EORI-No' THEN CONCAT('EOR', le.country, '-', i.identifier)
            WHEN 'http://data.europa.eu/eudi/id/LEI'     THEN CONCAT('LEIXG-', i.identifier)
            WHEN 'http://data.europa.eu/eudi/id/EUID'    THEN CONCAT('NTR', le.country, '-', i.identifier)
            WHEN 'http://data.europa.eu/eudi/id/VATIN'   THEN CONCAT('VAT', le.country, '-', i.identifier)
            WHEN 'http://data.europa.eu/eudi/id/TIN'     THEN CONCAT('TIN', le.country, '-', i.identifier)
            WHEN 'http://data.europa.eu/eudi/id/Excise'  THEN CONCAT('EXC', le.country, '-', i.identifier)
            ELSE NULL
        END AS identifier,
        s.service_identifier,
        COALESCE(wrp.registry_uri, '') AS registry_uri
    FROM wallet_relying_party_service s
    JOIN wallet_relying_party wrp ON wrp.id = s.wallet_relying_party_id
    JOIN provider p ON p.id = wrp.provider_id
    JOIN legal_entity le ON le.id = p.legal_entity_id
    LEFT JOIN legal_entity_identifier lei
        ON lei.id = (SELECT MIN(lei2.id) FROM legal_entity_identifier lei2 WHERE lei2.legal_entity_id = le.id)
    LEFT JOIN identifier i ON i.id = lei.identifier_id
) r;

CALL ts5_1_6_convert_references(@registry_uri);
CALL ts5_1_6_drop_converted();

-- 7. issuerPolicies -------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `wrp_service_policy` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `wrp_service_id` int(11) NOT NULL,
  `policy_id` int(11) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `wrp_service_id` (`wrp_service_id`),
  KEY `policy_id` (`policy_id`),
  CONSTRAINT `wrp_service_policy_ibfk_1` FOREIGN KEY (`wrp_service_id`) REFERENCES `wallet_relying_party_service` (`id`),
  CONSTRAINT `wrp_service_policy_ibfk_2` FOREIGN KEY (`policy_id`) REFERENCES `policy` (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- 8. ProvidedAttestation: meta -> type ------------------------------------------------------------
ALTER TABLE `provided_attestation` ADD COLUMN IF NOT EXISTS `type` text NULL AFTER `format`;

CALL ts5_1_6_convert_provided_attestations();

-- 9. trustedAuthorities ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `provided_attestation_trusted_authority` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `provided_attestation_id` int(11) NOT NULL,
  `framework_type` varchar(30) NOT NULL,
  `value` text NOT NULL,
  `is_lote` tinyint(1) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `provided_attestation_id` (`provided_attestation_id`),
  CONSTRAINT `provided_attestation_trusted_authority_ibfk_1` FOREIGN KEY (`provided_attestation_id`) REFERENCES `provided_attestation` (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- 10. Review list -------------------------------------------------------------------------------
CALL ts5_1_6_review(@registry_uri);

DROP VIEW IF EXISTS ts5_1_6_service_ref;
DROP PROCEDURE IF EXISTS ts5_1_6_check_version;
DROP PROCEDURE IF EXISTS ts5_1_6_add_service_unique;
DROP PROCEDURE IF EXISTS ts5_1_6_set_registry_uri;
DROP PROCEDURE IF EXISTS ts5_1_6_convert_references;
DROP PROCEDURE IF EXISTS ts5_1_6_drop_converted;
DROP PROCEDURE IF EXISTS ts5_1_6_convert_provided_attestations;
DROP PROCEDURE IF EXISTS ts5_1_6_review;
