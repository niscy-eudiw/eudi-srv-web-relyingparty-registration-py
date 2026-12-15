# coding: latin-1
###############################################################################
# Copyright (c) 2023 European Commission
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
###############################################################################
"""
This models.py file contains functions related to queries to add data to DB (user, Relying Party, access_certificate).

"""
import json
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import date

import pymysql
from app_config.config import ConfService
from db import get_db_connection as conn

from app import logger

class DatabaseError(Exception):
    """Database error """

class DuplicateError(DatabaseError):
    """Duplicate key violation (errno 1062)."""

class InvalidDataError(DatabaseError):
    """Error caused by the submitted data (NULL, format, length, foreign key, check constraint)."""

class DuplicateCredentialError(DuplicateError):
    """Single-key violation when entering a credential."""

# TS5 2.4.1 WalletRelyingPartyService.status
WRP_SERVICE_STATUS_ACTIVE = "active"
WRP_SERVICE_STATUSES = (WRP_SERVICE_STATUS_ACTIVE, "suspended", "revoked")

# TS11 4.3.3 TrustAuthority.frameworkType; isLOTE (TS11 isLoTE) is only used with etsi_tl
TRUST_FRAMEWORK_TYPES = ("aki", "etsi_tl", "openid_federation")
TRUST_FRAMEWORK_TYPE_LOTE = "etsi_tl"

_DUPLICATE_ERRNOS = (1062,)
# 3819 = CHECK violation on MySQL 8, 4025 = CHECK violation on MariaDB
_INVALID_DATA_ERRNOS = (1048, 1292, 1366, 1406, 1452, 3819, 4025)

def _map_db_error(e):
    errno = e.args[0] if e.args else None
    if errno in _DUPLICATE_ERRNOS:
        return DuplicateError(str(e))
    if errno in _INVALID_DATA_ERRNOS:
        return InvalidDataError(str(e))
    return DatabaseError(str(e))

@contextmanager
def transaction():
    connection = conn()
    if connection is None:
        raise DatabaseError("Could not connect to the database")

    cursor = connection.cursor()
    try:
        yield cursor
        connection.commit()
    except pymysql.MySQLError as e:
        connection.rollback()
        logger.error(f"Database error, transaction rolled back: {e}")
        raise _map_db_error(e) from e
    except Exception:
        connection.rollback()
        logger.exception("Unexpected error, transaction rolled back")
        raise
    finally:
        cursor.close()
        connection.close()

def serialize_json(value):
    return json.dumps(value) if value is not None else None

def deserialize_json(value):
    return json.loads(value) if value else None

def format_date(value):
    """A DATE column as TS5 YYYY-MM-DD (ISO 8601-1), None when NULL."""
    return str(value) if value else None

def service_reference(identifier, service_identifier, registry_uri):
    """TS5 2.4.14 ServiceReference."""
    return {"identifier": identifier, "serviceIdentifier": service_identifier, "registryURI": registry_uri}

def trust_authority(framework_type, value, is_lote):
    """TrustAuthority (TS5 OpenAPI v1.6.1, from TS11 4.3.3); isLOTE only when it is set (etsi_tl).

    The TS5 OpenAPI and JSON data model name it isLOTE (TS11: isLoTE); the TS5 API is followed."""
    obj = {"frameworkType": framework_type, "value": value}
    if is_lote is not None:
        obj["isLOTE"] = bool(is_lote)
    return obj

def is_claim_path(value):
    """A DCQL claims path pointer (OpenID4VP 1.0, §7): a non-empty list whose elements
    are strings, non-negative integers or null (#52). bool is not an integer here."""
    return isinstance(value, list) and bool(value) and all(
        element is None
        or isinstance(element, str)
        or (isinstance(element, int) and not isinstance(element, bool) and element >= 0)
        for element in value
    )

def deserialize_stored_json(value, expected_type):
    """Decode a credential meta (dict) or a claim path (list).

    Returns (value, legacy). Rows written by old versions of /credential/create
    (path as text such as "$.address", meta as a plain string) are not JSON of
    the expected type: they are returned as stored, with legacy=True (#51).
    """
    try:
        decoded = deserialize_json(value)
    except ValueError:
        return value, True
    if not isinstance(decoded, expected_type) or (expected_type is list and not decoded):
        return value, True
    return decoded, False

def check_user(hash_pid):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            select_query = """
                SELECT user_id
                FROM user
                WHERE hash_pid = %s
            """
            
            cursor.execute(select_query, (hash_pid,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return None
            
            if result:
                user_id = result[0]
                logger.info(f"User, {user_id}, already exists.")
                return user_id
            else:
                logger.info("User with hash_pid not found.")
                return None
        else:
            return None

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error checking user: {e}")
        return None
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_user(hash_pid):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            insert_query = "INSERT INTO user (hash_pid) VALUES (%s)"
            
            cursor.execute(insert_query, (hash_pid,))
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"User successfully added. New User ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting User: {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -legal person-insert
def insert_legal_person(user_id, cursor=None):
    insert_query = "INSERT INTO legal_person (" \
    "user_id) " \
    "VALUES (%s)"
    params = (user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Person successfully added. New Legal Person  ID: {cursor.lastrowid} - {user_id}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Legal Person : {e} - {user_id}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_legal_person_name(legal_person_id, name, cursor=None):
    insert_query = "INSERT INTO legal_person_name (" \
    "legal_person_id, " \
    "name) " \
    "VALUES (%s, %s)"
    params = (legal_person_id, name,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Person Name successfully added. New Legal Person Name ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Legal Person Name: {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -legal person-update
def associate_legal_person_law(legal_person_id, law_id, cursor=None):
    insert_query = "INSERT INTO legal_person_law (" \
    "legal_person_id, " \
    "law_id) " \
    "VALUES (%s, %s)"
    params = (legal_person_id, law_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Person - Law successfully added. New Legal Person - Law ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Legal Person - Law: {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def delete_legal_person_laws(legal_person_id, law_ids):
    if not law_ids:
        return 0

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            placeholders = ','.join(['%s'] * len(law_ids))

            delete_query = "DELETE FROM legal_person_law " \
                "WHERE legal_person_id = %s " \
                f"AND law_id IN ({placeholders})"

            params = [legal_person_id] + law_ids

            cursor.execute(delete_query, params)

            connection.commit()

            deleted_count = cursor.rowcount

            extra = {'code'}
            logger.info(f"Legal Person - Law associations removed successfully. Rows affected: {deleted_count}")

            return deleted_count

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error deleting Legal Person - Law associations: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()

## -legal person-get
def get_legal_person(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    lp.id,
                    lpn.name,
                    law.id,
                    law.legislative_identifier,
                    llb.legal_basis
                FROM legal_person lp

                LEFT JOIN legal_person_name lpn 
                    ON lpn.legal_person_id = lp.id

                LEFT JOIN legal_person_law lpl 
                    ON lpl.legal_person_id = lp.id

                LEFT JOIN law 
                    ON law.id = lpl.law_id

                LEFT JOIN law_legal_basis llb
                    ON llb.law_id = law.id

                WHERE lp.user_id = %s
            """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for lp_id, name, law_id, legislative_identifier, legal_basis in rows:

                if lp_id not in result:
                    result[lp_id] = {
                        "legal_person_id": lp_id,
                        "legal_names": [],
                        "laws": {}
                    }

                if name and name not in result[lp_id]["legal_names"]:
                    result[lp_id]["legal_names"].append(name)

                if law_id:
                    laws = result[lp_id]["laws"]

                    if law_id not in laws:
                        laws[law_id] = {
                            "law_id": law_id,
                            "legislative_identifier": legislative_identifier,
                            "legal_basis": []
                        }

                    if legal_basis and legal_basis not in laws[law_id]["legal_basis"]:
                        laws[law_id]["legal_basis"].append(legal_basis)

            final_result = []

            for lp in result.values():
                lp["laws"] = list(lp["laws"].values())
                final_result.append(lp)

            return final_result

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        raise_on_public_read(e)
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
def insert_legal_person_law(legal_person_id, law_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            insert_query = "INSERT INTO legal_person_law (" \
            "legal_person_id, " \
            "law_id) " \
            "VALUES (%s, %s)"
            
            cursor.execute(insert_query, (legal_person_id, law_id,))
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Person - Law successfully added. New Law ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Law: {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_legal_person(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    lp.user_id
                FROM legal_person lp
                WHERE lp.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
            
## -law-insert
def insert_law(legislative_identifier, user_id, cursor=None):
    insert_query = "INSERT INTO law (" \
    "legislative_identifier, " \
    "user_id) " \
    "VALUES (%s, %s)"
    params = (legislative_identifier, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            logger.info(f"Law successfully added. New Law ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Law: {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_law_legal_basis(law_id, legal_basis, cursor=None):
    insert_query = "INSERT INTO law_legal_basis (" \
    "law_id, " \
    "legal_basis) " \
    "VALUES (%s, %s)"
    params = (law_id, legal_basis,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Law Legal Basis successfully added. New Law Legal Basis ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Law Legal Basis: {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -law-get
def get_law(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    l.id,
                    l.legislative_identifier,
                    llb.legal_basis

                FROM law l

                LEFT JOIN law_legal_basis llb 
                    ON llb.law_id = l.id

                WHERE l.user_id = %s
            """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for l_id, legislative_identifier, legal_basis in rows:

                if l_id not in result:
                    result[l_id] = {
                        "law_id": l_id,
                        "legislativeIdentifier": legislative_identifier,
                        "legalBasis": []
                    }

                if legal_basis and legal_basis not in result[l_id]["legalBasis"]:
                    result[l_id]["legalBasis"].append(legal_basis)

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []

    finally:
        if connection:
            cursor.close()
            connection.close()


def check_law(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    l.user_id

                FROM law l

                WHERE l.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []

    finally:
        if connection:
            cursor.close()
            connection.close()


## -natural person-insert
def insert_natural_person(family_name, given_name, date_of_birth, place_of_birth, user_id, cursor=None):
    insert_query = "INSERT INTO natural_person (" \
    "family_name, " \
    "given_name, " \
    "date_of_birth, " \
    "place_of_birth, " \
    "user_id) " \
    "VALUES (%s, %s, %s, %s, %s)"
    params = (family_name, given_name, date_of_birth, place_of_birth, user_id)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Natural Person successfully added. New Natural Person ID: {cursor.lastrowid} - {user_id}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Natural Person: {e} - {user_id}")
    finally:
        if connection:
            cursor.close()
            connection.close()
           
## -natural person-get
def get_natural_person(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    np.id,
                    np.family_name,
                    np.given_name,
                    np.date_of_birth,
                    np.place_of_birth
                FROM natural_person np
                WHERE np.user_id = %s
            """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = []

            for np_id, family_name, given_name, date_of_birth, place_of_birth in rows:
                result.append({
                    "natural_person_id": np_id,
                    "family_name": family_name,
                    "given_name": given_name,
                    "date_of_birth": str(date_of_birth) if date_of_birth else None,
                    "place_of_birth": place_of_birth
                })

            return result

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
def get_natural_person_id(natural_person_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    np.id,
                    np.family_name,
                    np.given_name,
                    np.date_of_birth,
                    np.place_of_birth
                FROM natural_person np
                WHERE np.id = %s
            """

            cursor.execute(query, (natural_person_id,))
            rows = cursor.fetchall()

            result = []

            for np_id, family_name, given_name, date_of_birth, place_of_birth in rows:
                result.append({
                    "natural_person_id": np_id,
                    "family_name": family_name,
                    "given_name": given_name,
                    "date_of_birth": str(date_of_birth) if date_of_birth else None,
                    "place_of_birth": place_of_birth
                })

            return result

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
def check_natural_person(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    np.user_id
                FROM natural_person np
                WHERE np.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []
            
    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
## -legal entity-insert
def insert_legal_entity(legalPerson, naturalPerson, country, user_id, cursor=None):
    insert_query = "INSERT INTO legal_entity (" \
    "legal_person_id, " \
    "natural_person_id, " \
    "country, " \
    "user_id) " \
    "VALUES (%s, %s, %s, %s)"
    params = (legalPerson, naturalPerson, country, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Entity successfully added. New Legal Entity  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Legal Entity : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_legal_entity_identifier(legal_entity_id, identifier_id, cursor=None):
    insert_query = "INSERT INTO legal_entity_identifier (" \
    "legal_entity_id, " \
    "identifier_id) " \
    "VALUES (%s, %s)"
    params = (legal_entity_id, identifier_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Identifier successfully added. New Identifier  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Identifier : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_legal_entity_postal_address(legal_entity_id, address, cursor=None):
    insert_query = "INSERT INTO legal_entity_postal_address (" \
    "legal_entity_id, " \
    "address) " \
    "VALUES (%s, %s)"
    params = (legal_entity_id, address,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Entity Address successfully added. New Legal Entity Address  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Legal Entity Address : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
            
def insert_legal_entity_info_uri(legal_entity_id, uri, cursor=None):
    insert_query = "INSERT INTO legal_entity_info_uri (" \
    "legal_entity_id, " \
    "uri) " \
    "VALUES (%s, %s)"
    params = (legal_entity_id, uri,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Entity Info Uri successfully added. New Legal Entity Info Uri  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Legal Entity Info Uri : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()  

def insert_legal_entity_email(legal_entity_id, email, cursor=None):
    insert_query = "INSERT INTO legal_entity_email (" \
    "legal_entity_id, " \
    "email) " \
    "VALUES (%s, %s)"
    params = (legal_entity_id, email,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Entity Email successfully added. New Legal Entity Email  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Legal Entity Email : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
            
def insert_legal_entity_phone(legal_entity_id, phone, cursor=None):
    insert_query = "INSERT INTO legal_entity_phone (" \
    "legal_entity_id, " \
    "phone) " \
    "VALUES (%s, %s)"
    params = (legal_entity_id, phone,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Legal Entity Phone successfully added. New Legal Entity Phone  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Legal Entity Phone : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def delete_legal_entity_identifier(legal_entity_id, identifier_ids):
    if not identifier_ids:
        return 0

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            placeholders = ','.join(['%s'] * len(identifier_ids))

            delete_query = "DELETE FROM legal_entity_identifier " \
                "WHERE legal_entity_id = %s " \
                f"AND identifier_id IN ({placeholders})"

            params = [legal_entity_id] + identifier_ids

            cursor.execute(delete_query, params)

            connection.commit()

            deleted_count = cursor.rowcount

            extra = {'code'}
            logger.info(f"Legal Entity - Identifier associations removed successfully. Rows affected: {deleted_count}")

            return deleted_count

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error deleting Legal Entity - Identifier associations: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()

## -legal entity-get
def get_legal_entity(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                    SELECT 
                        le.id,
                        le.country,
                        le.legal_person_id,

                        lepa.address,
                        leiu.uri,
                        lee.email,
                        lep.phone,

                        i.id,
                        i.identifier,
                        i.type,

                        lpn.name,

                        np.given_name,
                        np.family_name

                    FROM legal_entity le

                    LEFT JOIN legal_entity_postal_address lepa
                        ON lepa.legal_entity_id = le.id
                        
                    LEFT JOIN legal_entity_info_uri leiu
                        ON leiu.legal_entity_id = le.id
                        
                    LEFT JOIN legal_entity_email lee
                        ON lee.legal_entity_id = le.id
                        
                    LEFT JOIN legal_entity_phone lep
                        ON lep.legal_entity_id = le.id
                        
                    LEFT JOIN legal_person_name lpn
                        ON lpn.legal_person_id = le.legal_person_id
                        
                    LEFT JOIN natural_person np
                        ON np.id = le.natural_person_id
                        
                    LEFT JOIN legal_entity_identifier lei
                        ON lei.legal_entity_id = le.id

                    LEFT JOIN identifier i
                        ON i.id = lei.identifier_id

                    WHERE le.user_id = %s

                    -- identifier[0] is the semantic identifier of the certificates and of the ServiceReferences
                    ORDER BY le.id, lei.id;
                    """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                le_id, country, legal_person_id,
                address, uri, email, phone,
                i_id, identifier, id_type,
                legal_name,
                given_name, family_name
            ) in rows:

                if le_id not in result:
                    result[le_id] = {
                        "legal_entity_id": le_id,
                        "legal_person_id": legal_person_id,
                        "country": country,
                        "postalAddress": [],
                        "infoURI": [],
                        "email": [],
                        "phone": [],
                        "identifier": [],
                        "LegalPerson": None,
                        "NaturalPerson": None
                    }

                entity = result[le_id]

                # arrays simples
                if address and address not in entity["postalAddress"]:
                    entity["postalAddress"].append(address)

                if uri and uri not in entity["infoURI"]:
                    entity["infoURI"].append(uri)

                if email and email not in entity["email"]:
                    entity["email"].append(email)

                if phone and phone not in entity["phone"]:
                    entity["phone"].append(phone)

                # identifiers
                if identifier:
                    id_obj = {
                        "identifier_id": i_id,
                        "identifier": identifier,
                        "type": id_type
                    }
                    if id_obj not in entity["identifier"]:
                        entity["identifier"].append(id_obj)

                # LegalPerson (opcional)
                if legal_name:
                    if entity["LegalPerson"] is None:
                        entity["LegalPerson"] = {
                            "legalName": []
                        }

                    if legal_name not in entity["LegalPerson"]["legalName"]:
                        entity["LegalPerson"]["legalName"].append(legal_name)

                # NaturalPerson (opcional)
                if given_name or family_name:
                    entity["NaturalPerson"] = {
                        "givenName": given_name,
                        "familyName": family_name
                    }

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        raise_on_public_read(e)
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_legal_entity(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                    SELECT 
                        le.user_id

                    FROM legal_entity le

                    WHERE le.id = %s;
                    """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def get_legal_entity_id(provider_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                    SELECT 
                        le.id,
                        le.country,

                        lepa.address,
                        leiu.uri,
                        lee.email,
                        lep.phone,

                        i.id,
                        i.identifier,
                        i.type,

                        lpn.name,

                        np.given_name,
                        np.family_name

                    FROM legal_entity le

                    LEFT JOIN provider p
                        ON p.legal_entity_id = le.id

                    LEFT JOIN legal_entity_postal_address lepa
                        ON lepa.legal_entity_id = le.id
                        
                    LEFT JOIN legal_entity_info_uri leiu
                        ON leiu.legal_entity_id = le.id
                        
                    LEFT JOIN legal_entity_email lee
                        ON lee.legal_entity_id = le.id
                        
                    LEFT JOIN legal_entity_phone lep
                        ON lep.legal_entity_id = le.id
                        
                    LEFT JOIN legal_person_name lpn
                        ON lpn.legal_person_id = le.legal_person_id
                        
                    LEFT JOIN natural_person np
                        ON np.id = le.natural_person_id
                        
                    LEFT JOIN legal_entity_identifier lei
                        ON lei.legal_entity_id = le.id

                    LEFT JOIN identifier i
                        ON i.id = lei.identifier_id

                    WHERE p.id = %s

                    -- identifier[0] is the semantic identifier of the certificates and of the ServiceReferences
                    ORDER BY lei.id;
                    """

            cursor.execute(query, (provider_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                le_id, country,
                address, uri, email, phone,
                i_id, identifier, id_type,
                legal_name,
                given_name, family_name
            ) in rows:

                if le_id not in result:
                    result[le_id] = {
                        "legal_entity_id": le_id,
                        "country": country,
                        "postalAddress": [],
                        "infoURI": [],
                        "email": [],
                        "phone": [],
                        "identifier": [],
                        "LegalPerson": None,
                        "NaturalPerson": None
                    }

                entity = result[le_id]

                # arrays simples
                if address and address not in entity["postalAddress"]:
                    entity["postalAddress"].append(address)

                if uri and uri not in entity["infoURI"]:
                    entity["infoURI"].append(uri)

                if email and email not in entity["email"]:
                    entity["email"].append(email)

                if phone and phone not in entity["phone"]:
                    entity["phone"].append(phone)

                # identifiers
                if identifier:
                    id_obj = {
                        "identifier_id": i_id,
                        "identifier": identifier,
                        "type": id_type
                    }
                    if id_obj not in entity["identifier"]:
                        entity["identifier"].append(id_obj)

                # LegalPerson (opcional)
                if legal_name:
                    if entity["LegalPerson"] is None:
                        entity["LegalPerson"] = {
                            "legalName": []
                        }

                    if legal_name not in entity["LegalPerson"]["legalName"]:
                        entity["LegalPerson"]["legalName"].append(legal_name)

                # NaturalPerson (opcional)
                if given_name or family_name:
                    entity["NaturalPerson"] = {
                        "givenName": given_name,
                        "familyName": family_name
                    }

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
   
def get_identifiers_legal_entity(legal_entity_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                    SELECT 
                        lei.identifier_id

                    FROM legal_entity_identifier lei

                    WHERE lei.legal_entity_id = %s;
                    """

            cursor.execute(query, (legal_entity_id,))
            row = cursor.fetchall()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

## -identifier-insert
def insert_identifier(identifier, type, user_id, cursor=None):
    insert_query = "INSERT INTO identifier (" \
    "identifier, " \
    "type, " \
    "user_id) " \
    "VALUES (%s, %s, %s)"
    params = (identifier, type, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Identifier successfully added. New Identifier  ID: {cursor.lastrowid} - {user_id}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Identifier : {e} - {user_id}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -identifier-get
def get_identifier(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    i.id,
                    i.identifier,
                    i.type
                FROM identifier i
                WHERE i.user_id = %s
            """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = []

            for i_id, i_identifier, i_type in rows:
                result.append({
                    "identifier_id": i_id,
                    "identifier": i_identifier,
                    "type": i_type,
                })

            return result

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
def check_identifier(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    i.user_id
                FROM identifier i
                WHERE i.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
## -provider-insert
def insert_provider(legal_entity_id, provider_type, user_id, cursor=None):
    insert_query = "INSERT INTO provider (" \
    "legal_entity_id, " \
    "provider_type, " \
    "user_id) " \
    "VALUES (%s, %s, %s)"
    params = (legal_entity_id, provider_type, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Provider successfully added. New Provider ID: {cursor.lastrowid} - {user_id}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Provider : {e} - {user_id}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_provider_x5c(provider_id, certificate, cursor=None):
    insert_query = "INSERT INTO provider_x5c (" \
    "provider_id, " \
    "certificate) " \
    "VALUES (%s, %s)"
    params = (provider_id, certificate,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Provider x5c successfully added. New Provider x5c  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Provider x5c : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -provider-get
def get_provider(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """ 
                SELECT 
                    p.id,
                    p.provider_type,
                    p.legal_entity_id,

                    px.certificate,

                    pol.id,
                    pol.policy_uri,
                    pol.type

                FROM provider p

                LEFT JOIN provider_x5c px
                    ON px.provider_id = p.id

                LEFT JOIN provider_policy pp
                    ON pp.provider_id = p.id

                LEFT JOIN policy pol
                    ON pol.id = pp.policy_id

                WHERE p.user_id = %s
            """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                p_id, provider_type, legal_entity_id,
                certificate,
                pol_id, policy_uri, policy_type
            ) in rows:

                if p_id not in result:
                    result[p_id] = {
                        "provider_id": p_id,
                        "provider_type": provider_type,
                        "legal_entity_id": legal_entity_id,
                        "x5c": [],
                        "policy": []
                    }

                provider = result[p_id]

                # certificates
                if certificate and certificate not in provider["x5c"]:
                    provider["x5c"].append(certificate)

                # policies
                if policy_uri:
                    policy_obj = {
                        "policy_id": pol_id,
                        "policyURI": policy_uri,
                        "type": policy_type
                    }

                    if policy_obj not in provider["policy"]:
                        provider["policy"].append(policy_obj)

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        raise_on_public_read(e)
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_provider(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """ 
                SELECT 
                    p.user_id
                FROM provider p
                WHERE p.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def get_provider_policy(provider_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """ 
                SELECT 
                    pp.policy_id
                    
                FROM provider_policy pp

                WHERE pp.provider_id = %s
            """

            cursor.execute(query, (provider_id,))
            row = cursor.fetchall()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

## -policy-insert
def insert_policy(policy_uri, type, user_id, cursor=None):
    insert_query = "INSERT INTO policy (" \
    "policy_uri, " \
    "type, " \
    "user_id) " \
    "VALUES (%s, %s, %s)"
    params = (policy_uri, type, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Policy successfully added. New Policy ID: {cursor.lastrowid} - {user_id}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Policy : {e} - {user_id}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -policy-get
def get_policy(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    p.id,
                    p.policy_uri,
                    p.type
                FROM policy p
                WHERE p.user_id = %s
            """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = []

            for p_id, p_policy_uri, p_type in rows:
                result.append({
                    "policy_id": p_id,
                    "policy_uri": p_policy_uri,
                    "type": p_type,
                })

            return result

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
def check_policy(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    p.user_id,
                    p.type
                FROM policy p
                WHERE p.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return [None, None]

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_provider_policy(provider_id, policy_id, cursor=None):
    insert_query = "INSERT INTO provider_policy (" \
    "provider_id, " \
    "policy_id) " \
    "VALUES (%s, %s)"
    params = (provider_id, policy_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Provider - Policy successfully added. New Provider - Policy  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Provider - Policy : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def delete_provider_policy(provider_id, policy_ids):
    if not policy_ids:
        return 0

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            placeholders = ','.join(['%s'] * len(policy_ids))

            delete_query = "DELETE FROM provider_policy " \
                "WHERE provider_id = %s " \
                f"AND policy_id IN ({placeholders})"

            params = [provider_id] + policy_ids

            cursor.execute(delete_query, params)

            connection.commit()

            deleted_count = cursor.rowcount

            extra = {'code'}
            logger.info(f"Provider - Policy associations removed successfully. Rows affected: {deleted_count}")

            return deleted_count

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error deleting Provider - Policy associations: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()

## -supervisory authority-insert
def insert_supervisory_authority(name, country, user_id, cursor=None):
    insert_query = "INSERT INTO supervisory_authority (" \
    "name, " \
    "country, " \
    "user_id) " \
    "VALUES (%s, %s, %s)"
    params = (name, country, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Supervisory Authority successfully added. New Supervisory Authority ID: {cursor.lastrowid} - {user_id}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Supervisory Authority : {e} - {user_id}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_supervisory_authority_phone(authority_id, phone, cursor=None):
    insert_query = "INSERT INTO supervisory_authority_phone (" \
    "authority_id, " \
    "phone) " \
    "VALUES (%s, %s)"
    params = (authority_id, phone,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Supervisory Authority Phone successfully added. New Supervisory Authority Phone  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Supervisory Authority Phone : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
            
def insert_supervisory_authority_formuri(authority_id, formURI, cursor=None):
    insert_query = "INSERT INTO supervisory_authority_formuri (" \
    "authority_id, " \
    "formURI) " \
    "VALUES (%s, %s)"
    params = (authority_id, formURI,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Supervisory Authority Form URI successfully added. New Supervisory Authority Form URI  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Supervisory Authority Form URI : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
                        
def insert_supervisory_authority_email(authority_id, email, cursor=None):
    insert_query = "INSERT INTO supervisory_authority_email (" \
    "authority_id, " \
    "email) " \
    "VALUES (%s, %s)"
    params = (authority_id, email,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Supervisory Authority Email successfully added. New Supervisory Authority Email  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Supervisory Authority Email : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -supervisory authority-get
def get_supervisory_authority(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    sa.id,
                    sa.name,
                    sa.country,
                    sae.email,
                    sap.phone,
                    saf.formURI
                FROM supervisory_authority sa
                LEFT JOIN supervisory_authority_email sae
                    ON sae.authority_id = sa.id
                LEFT JOIN supervisory_authority_phone sap
                    ON sap.authority_id = sa.id
                LEFT JOIN supervisory_authority_formuri saf
                    ON saf.authority_id = sa.id
                WHERE sa.user_id = %s
            """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for sa_id, name, country, email, phone, formURI in rows:

                if sa_id not in result:
                    result[sa_id] = {
                        "supervisory_authority_id": sa_id,
                        "name": name,
                        "country": country,
                        "email": [],
                        "phone": [],
                        "formURI": []
                    }

                sa = result[sa_id]

                if email and email not in sa["email"]:
                    sa["email"].append(email)

                if phone and phone not in sa["phone"]:
                    sa["phone"].append(phone)

                if formURI and formURI not in sa["formURI"]:
                    sa["formURI"].append(formURI)

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_supervisory_authority(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    sa.user_id
                FROM supervisory_authority sa
                WHERE sa.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

## -wrp-insert
def insert_wrp(provider_id, trade_name, ispsb, supervisory_authority_id, user_id, cursor=None):
    # TS5 2.1: registryURI is provided by the Registrar (the same URI as the WRPRC registry_uri) and
    # createdAt is the registration date.
    insert_query = "INSERT INTO wallet_relying_party (" \
    "provider_id, " \
    "trade_name, " \
    "is_psb, " \
    "registry_uri, " \
    "supervisory_authority_id, " \
    "created_at, " \
    "user_id) " \
    "VALUES (%s, %s, %s, %s, %s, %s, %s)"
    params = (provider_id, trade_name, ispsb, ConfService.service_url, supervisory_authority_id, date.today(), user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party successfully added. New Wallet Relying Party ID: {cursor.lastrowid} - {user_id}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party : {e} - {user_id}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_service(wallet_relying_party_id, service_trade_name, service_identifier, email, phone, is_intermediary, user_id,
                       status=WRP_SERVICE_STATUS_ACTIVE, cursor=None):
    # TS5 2.4.1: email and phone are optional; createdAt is the registration date.
    if status not in WRP_SERVICE_STATUSES:
        raise InvalidDataError(f"Invalid Wallet Relying Party Service status {status!r}. Must be one of: {', '.join(WRP_SERVICE_STATUSES)}")

    insert_query = "INSERT INTO wallet_relying_party_service (" \
    "wallet_relying_party_id, " \
    "service_trade_name, " \
    "service_identifier, " \
    "email, " \
    "phone, " \
    "is_intermediary, " \
    "status, " \
    "created_at, " \
    "user_id) " \
    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"
    params = (wallet_relying_party_id, service_trade_name, service_identifier, email, phone, is_intermediary,
              status, date.today(), user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Service successfully added. New Wallet Relying Party Service ID: {cursor.lastrowid} - {user_id}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party Service : {e} - {user_id}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_entitlement(wrp_service_id, entitlement, cursor=None):
    insert_query = "INSERT INTO wrp_entitlement (" \
    "wrp_service_id, " \
    "entitlement) " \
    "VALUES (%s, %s)"
    params = (wrp_service_id, entitlement,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Entitlement successfully added. New Wallet Relying Party Entitlement  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party Entitlement : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_uses_intermediary(wrp_service_id, identifier, service_identifier, registry_uri, cursor=None):
    """TS5 2.4.14 ServiceReference of an intermediary used by the service (may be in another registry)."""
    insert_query = "INSERT INTO wrp_uses_intermediary (" \
    "wrp_service_id, " \
    "identifier, " \
    "service_identifier, " \
    "registry_uri) " \
    "VALUES (%s, %s, %s, %s)"
    params = (wrp_service_id, identifier, service_identifier, registry_uri,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Service uses Intermediary successfully added. New ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party Service uses Intermediary : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_served_wrp_service(wrp_service_id, identifier, service_identifier, registry_uri, cursor=None):
    """TS5 2.4.14 ServiceReference of a service served by this intermediary service (may be in another registry)."""
    insert_query = "INSERT INTO wrp_served_wrp_service (" \
    "wrp_service_id, " \
    "identifier, " \
    "service_identifier, " \
    "registry_uri) " \
    "VALUES (%s, %s, %s, %s)"
    params = (wrp_service_id, identifier, service_identifier, registry_uri,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party served WRP Service successfully added. New ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party served WRP Service : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_service_policy(wrp_service_id, policy_id, cursor=None):
    """TS5 2.4.1 issuerPolicies."""
    insert_query = "INSERT INTO wrp_service_policy (" \
    "wrp_service_id, " \
    "policy_id) " \
    "VALUES (%s, %s)"
    params = (wrp_service_id, policy_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Service - Policy successfully added. New ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party Service - Policy : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_srv_description(wrp_service_id, mls_id, cursor=None):
    insert_query = "INSERT INTO wrp_srv_description (" \
    "wrp_service_id, " \
    "mls_id) " \
    "VALUES (%s, %s)"
    params = (wrp_service_id, mls_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Srv Description successfully added. New Wallet Relying Party Srv Description  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party Srv Description : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_support_uri(wrp_service_id, uri, cursor=None):
    insert_query = "INSERT INTO wrp_support_uri (" \
    "wrp_service_id, " \
    "uri) " \
    "VALUES (%s, %s)"
    params = (wrp_service_id, uri,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Support Uri successfully added. New Wallet Relying Party Support Uri  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party Support Uri : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_provided_attestation(wrp_service_id, provided_attestation_id, cursor=None):
    insert_query = "INSERT INTO wrp_provided_attestation (" \
    "wrp_service_id, " \
    "provided_attestation_id) " \
    "VALUES (%s, %s)"
    params = (wrp_service_id, provided_attestation_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Service Provided Attestation successfully added. New Wallet Relying Party Service Provided Attestation ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party Provided Attestation : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_intended_use(wrp_service_id, intended_use_id, cursor=None):
    insert_query = "INSERT INTO wrp_intended_use (" \
    "wrp_service_id, " \
    "intended_use_id) " \
    "VALUES (%s, %s)"
    params = (wrp_service_id, intended_use_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Intended Use successfully added. New Wallet Relying Party Intended Use  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Wallet Relying Party Intended Use : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def _insert_wrp_service_tree(cursor, wallet_relying_party_id, svc, user_id):
    """Writes a Wallet Relying Party Service and all its child rows using the given cursor (no commit)."""
    wrp_service_id = insert_wrp_service(wallet_relying_party_id, svc["serviceTradeName"], svc["serviceIdentifier"],
                                        svc["email"], svc["phone"], svc["isIntermediary"], user_id, cursor=cursor)

    for entitlement in svc["entitlements"]:
        insert_wrp_entitlement(wrp_service_id, entitlement, cursor=cursor)

    for sub_entitlement in svc["subEntitlements"]:
        insert_wrp_sub_entitlement(wrp_service_id, sub_entitlement, cursor=cursor)

    for ref in svc["usesIntermediaries"]:
        insert_wrp_uses_intermediary(wrp_service_id, ref["identifier"], ref["serviceIdentifier"], ref["registryURI"], cursor=cursor)

    for policy_id in svc["issuerPolicies_ids"]:
        insert_wrp_service_policy(wrp_service_id, policy_id, cursor=cursor)

    for uri in svc["supportURIs"]:
        insert_wrp_support_uri(wrp_service_id, uri, cursor=cursor)

    for srv_description in svc["srvDescription"]:
        mls_id = insert_multilanguage_string(srv_description["lang"], srv_description["content"], user_id, cursor=cursor)
        insert_wrp_srv_description(wrp_service_id, mls_id, cursor=cursor)

    for provided_attestation_id in svc["providesAttestations_ids"]:
        insert_wrp_provided_attestation(wrp_service_id, provided_attestation_id, cursor=cursor)

    for intended_use_id in svc["intendedUse_ids"]:
        insert_wrp_intended_use(wrp_service_id, intended_use_id, cursor=cursor)

    for ref in svc["servedWRPServices"]:
        insert_wrp_served_wrp_service(wrp_service_id, ref["identifier"], ref["serviceIdentifier"], ref["registryURI"], cursor=cursor)

    return wrp_service_id

def insert_wrps_with_services_atomic(wrps, user_id):
    """Creates Wallet Relying Parties and their services in a single transaction.

    Returns a list of (wrp_id, [wrp_service_id, ...]) in request order.
    """
    created = []

    with transaction() as cursor:
        for wrp in wrps:
            wrp_id = insert_wrp(wrp["provider_id"], wrp["tradeName"], wrp["isPSB"],
                                wrp["supervisoryAuthority"], user_id, cursor=cursor)
            wrp_service_ids = []

            for svc in wrp["WalletRelyingPartyService"]:
                wrp_service_ids.append(_insert_wrp_service_tree(cursor, wrp_id, svc, user_id))

            created.append((wrp_id, wrp_service_ids))

    logger.info(f"Wallet Relying Parties successfully added. IDs: {created} - {user_id}")
    return created

def insert_wrp_services_atomic(wallet_relying_party_id, services, user_id):
    """Creates Wallet Relying Party Services for an existing Wallet Relying Party in a single transaction."""
    wrp_service_ids = []

    with transaction() as cursor:
        for svc in services:
            wrp_service_ids.append(_insert_wrp_service_tree(cursor, wallet_relying_party_id, svc, user_id))

    logger.info(f"Wallet Relying Party Services successfully added. IDs: {wrp_service_ids} - {user_id}")
    return wrp_service_ids

def delete_wrp_intended_use(wrp_service_id, intended_use_ids):
    if not intended_use_ids:
        return 0

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            placeholders = ','.join(['%s'] * len(intended_use_ids))

            delete_query = "DELETE FROM wrp_intended_use " \
                "WHERE wrp_service_id = %s " \
                f"AND intended_use_id IN ({placeholders})"

            params = [wrp_service_id] + intended_use_ids

            cursor.execute(delete_query, params)

            connection.commit()

            deleted_count = cursor.rowcount

            extra = {'code'}
            logger.info(f"Wrp Intended Use associations removed successfully. Rows affected: {deleted_count}")

            return deleted_count

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error deleting Wrp Intended Use associations: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()

def delete_wrp_provided_attestion(wrp_service_id, provided_attestation_ids):
    if not provided_attestation_ids:
        return 0

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            placeholders = ','.join(['%s'] * len(provided_attestation_ids))

            delete_query = "DELETE FROM wrp_provided_attestation " \
                "WHERE wrp_service_id = %s " \
                f"AND provided_attestation_id IN ({placeholders})"

            params = [wrp_service_id] + provided_attestation_ids

            cursor.execute(delete_query, params)

            connection.commit()

            deleted_count = cursor.rowcount

            extra = {'code'}
            logger.info(f"Wrp Service Intended Use associations removed successfully. Rows affected: {deleted_count}")

            return deleted_count

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error deleting Wrp Service Intended Use associations: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()
            
def delete_wrp_uses_intermediary(wrp_service_id, refs):
    """Removes ServiceReferences (dicts with identifier, serviceIdentifier, registryURI) from usesIntermediaries."""
    if not refs:
        return 0

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            conditions = " OR ".join(["(identifier = %s AND service_identifier = %s AND registry_uri = %s)"] * len(refs))

            delete_query = "DELETE FROM wrp_uses_intermediary " \
                "WHERE wrp_service_id = %s " \
                f"AND ({conditions})"

            params = [wrp_service_id]
            for ref in refs:
                params.extend([ref["identifier"], ref["serviceIdentifier"], ref["registryURI"]])

            cursor.execute(delete_query, params)

            connection.commit()

            deleted_count = cursor.rowcount

            extra = {'code'}
            logger.info(f"Wrp Service uses Intermediary associations removed successfully. Rows affected: {deleted_count}")

            return deleted_count

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error deleting Wrp Service uses Intermediary associations: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_wrp_sub_entitlement(wrp_service_id, sub_entitlement, cursor=None):
    insert_query = "INSERT INTO wrp_sub_entitlement (" \
    "wrp_service_id, " \
    "sub_entitlement) " \
    "VALUES (%s, %s)"
    params = (wrp_service_id, sub_entitlement,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Wallet Relying Party sub Entitlement successfully added. New Wallet Relying Party sub Entitlement  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Wallet Relying Party sub Entitlement : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
## -wrp-get
def get_wrp(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    wrp.id,
                    wrp.provider_id,
                    wrp.trade_name,
                    wrp.is_psb,
                    wrp.registry_uri,
                    wrp.supervisory_authority_id,
                    wrp.created_at,
                    wrp.revoked_at,

                    sa.name,
                    sa.country,
                    sae.email,
                    sap.phone,
                    saf.formURI,

                    wrps.id,
                    wrps.service_trade_name,
                    wrps.service_identifier,
                    wrps.is_intermediary,
                    wrps.status,
                    wrps.created_at,
                    wrps.suspended_at,
                    wrps.revoked_at

                FROM wallet_relying_party wrp

                LEFT JOIN supervisory_authority sa
                    ON sa.id = wrp.supervisory_authority_id

                LEFT JOIN supervisory_authority_email sae
                    ON sae.authority_id = sa.id

                LEFT JOIN supervisory_authority_phone sap
                    ON sap.authority_id = sa.id
                
                LEFT JOIN supervisory_authority_formuri saf
                    ON saf.authority_id = sa.id
                
                LEFT JOIN wallet_relying_party_service wrps
                    ON wrps.wallet_relying_party_id = wrp.id

                WHERE wrp.user_id = %s;
                """
            
            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                wrp_id, provider_id, trade_name,
                is_psb, registry_uri, sa_id, wrp_created_at, wrp_revoked_at,
                sa_name, sa_country,
                sa_email, sa_phone, sa_form,
                wrps_id, wrps_service_trade_name, wrps_service_identifier, wrps_is_intermediary,
                wrps_status, wrps_created_at, wrps_suspended_at, wrps_revoked_at
            ) in rows:

                if wrp_id not in result:
                    result[wrp_id] = {
                        "wrp_id": wrp_id,
                        "provider_id": provider_id,
                        "trade_name": trade_name,
                        "isPSB": bool(is_psb),
                        "registryURI": registry_uri,
                        "createdAt": format_date(wrp_created_at),
                        "revokedAt": format_date(wrp_revoked_at),

                        "SupervisoryAuthority": None,
                        "wallet_relying_party_service": []
                    }

                wrp = result[wrp_id]

                # Supervisory Authority
                if sa_name:
                    if wrp["SupervisoryAuthority"] is None:
                        wrp["SupervisoryAuthority"] = {
                            "name": sa_name,
                            "country": sa_country,
                            "email": [],
                            "phone": [],
                            "formURI": []
                        }

                    sa = wrp["SupervisoryAuthority"]

                    if sa_email and sa_email not in sa["email"]:
                        sa["email"].append(sa_email)

                    if sa_phone and sa_phone not in sa["phone"]:
                        sa["phone"].append(sa_phone)

                    if sa_form and sa_form not in sa["formURI"]:
                        sa["formURI"].append(sa_form)

                # Wallet Relying Party Services
                if wrps_id:
                    service = {
                        "wrp_service_id": wrps_id,
                        "serviceTradeName": wrps_service_trade_name,
                        "serviceIdentifier": wrps_service_identifier,
                        "isIntermediary": bool(wrps_is_intermediary),
                        "status": wrps_status,
                        "createdAt": format_date(wrps_created_at),
                        "suspendedAt": format_date(wrps_suspended_at),
                        "revokedAt": format_date(wrps_revoked_at)
                    }

                    if service not in wrp["wallet_relying_party_service"]:
                        wrp["wallet_relying_party_service"].append(service)

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        raise_on_public_read(e)
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_wrp(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    wrp.user_id

                FROM wallet_relying_party wrp

                WHERE wrp.id = %s;
                """
            
            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def get_wrp_service(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT
                    wrps.id,
                    wrps.service_trade_name,
                    wrps.service_identifier,
                    wrps.is_intermediary,
                    wrps.email,
                    wrps.phone,
                    wrps.status,
                    wrps.created_at,
                    wrps.suspended_at,
                    wrps.revoked_at,

                    wrp.id,
                    wrp.provider_id,
                    wrp.trade_name,

                    su.uri,
                    we.entitlement,

                    wui.identifier,
                    wui.service_identifier,
                    wui.registry_uri,

                    mls.lang,
                    mls.content,

                    iu.id,
                    iu.intended_use_identifier,

                    pa.id,
                    pa.format,
                    pa.type,

                    pata.framework_type,
                    pata.value,
                    pata.is_lote,

                    wse.sub_entitlement,

                    wsws.identifier,
                    wsws.service_identifier,
                    wsws.registry_uri,

                    pol.id,
                    pol.policy_uri,
                    pol.type

                FROM wallet_relying_party_service wrps

                LEFT JOIN wallet_relying_party wrp
                    ON wrp.id = wrps.wallet_relying_party_id
    
                LEFT JOIN wrp_support_uri su
                    ON su.wrp_service_id = wrps.id

                LEFT JOIN wrp_entitlement we
                    ON we.wrp_service_id = wrps.id

                LEFT JOIN wrp_uses_intermediary wui
                    ON wui.wrp_service_id = wrps.id

                LEFT JOIN wrp_srv_description wsd
                    ON wsd.wrp_service_id = wrps.id

                LEFT JOIN multilanguage_string mls
                    ON mls.id = wsd.mls_id

                LEFT JOIN wrp_intended_use wrpiu
                    ON wrpiu.wrp_service_id = wrps.id
                    
                LEFT JOIN intended_use iu
                    ON iu.id = wrpiu.intended_use_id

                LEFT JOIN wrp_provided_attestation wpa
                    ON wpa.wrp_service_id = wrps.id
                    
                LEFT JOIN provided_attestation pa
                    ON pa.id = wpa.provided_attestation_id

                LEFT JOIN provided_attestation_trusted_authority pata
                    ON pata.provided_attestation_id = pa.id

                LEFT JOIN wrp_sub_entitlement wse
                    ON wse.wrp_service_id = wrps.id

                LEFT JOIN wrp_served_wrp_service wsws
                    ON wsws.wrp_service_id = wrps.id

                LEFT JOIN wrp_service_policy wsp
                    ON wsp.wrp_service_id = wrps.id

                LEFT JOIN policy pol
                    ON pol.id = wsp.policy_id

                WHERE wrp.user_id = %s

                -- supportURI[0] is the public supportURI; stable order of the arrays
                ORDER BY wrps.id, su.id, iu.id, pa.id, pata.id;
                """
            
            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                wrps_id, wrps_service_trade_name, wrps_service_identifier, wrps_isIntermediary,
                wrps_email, wrps_phone, wrps_status, wrps_created_at, wrps_suspended_at, wrps_revoked_at,
                wrp_id, wrp_provider_id, wrp_trade_name,
                support_uri, entitlement,
                uses_identifier, uses_service_identifier, uses_registry_uri,
                lang, content,
                iu_id, iu_intended_use_identifier,
                pa_id, pa_format, pa_type,
                ta_framework_type, ta_value, ta_is_lote,
                sub_entitlement,
                served_identifier, served_service_identifier, served_registry_uri,
                pol_id, policy_uri, policy_type
            ) in rows:

                if wrps_id not in result:
                    result[wrps_id] = {
                        "wrp_service_id": wrps_id,
                        "wrp_service_trade_name": wrps_service_trade_name,
                        "wrp_service_identifier": wrps_service_identifier,
                        "wrp_service_isIntermediary": bool(wrps_isIntermediary),
                        "email": wrps_email,
                        "phone": wrps_phone,
                        "status": wrps_status,
                        "createdAt": format_date(wrps_created_at),
                        "suspendedAt": format_date(wrps_suspended_at),
                        "revokedAt": format_date(wrps_revoked_at),
                        "wrp_id": wrp_id,
                        "wrp_provider_id": wrp_provider_id,
                        "wrp_trade_name": wrp_trade_name,

                        "supportURI": [],
                        "entitlements": [],
                        "srvDescription": [],
                        "usesIntermediaries": [],

                        "intendedUses": [],

                        "provides_attestations": [],
                        "issuerPolicies": [],

                        "subEntitlements": [],
                        "servedWRPServices": []
                    }

                wrp = result[wrps_id]

                # supportURI
                if support_uri and support_uri not in wrp["supportURI"]:
                    wrp["supportURI"].append(support_uri)

                # entitlements
                if entitlement and entitlement not in wrp["entitlements"]:
                    wrp["entitlements"].append(entitlement)

                # usesIntermediaries (TS5 2.4.14 ServiceReference)
                if uses_identifier:
                    obj = service_reference(uses_identifier, uses_service_identifier, uses_registry_uri)
                    if obj not in wrp["usesIntermediaries"]:
                        wrp["usesIntermediaries"].append(obj)

                # srvDescription
                if lang and content:
                    obj = {"lang": lang, "content": content}
                    if obj not in wrp["srvDescription"]:
                        wrp["srvDescription"].append(obj)

                # Intended Uses
                if iu_id:
                    obj = {
                        "id": iu_id,
                        "identifier": iu_intended_use_identifier
                    }

                    if obj not in wrp["intendedUses"]:
                        wrp["intendedUses"].append(obj)

                # Provided Attestation (TS5 2.4.8) and its trustedAuthorities
                if pa_id:
                    attestation = next((pa for pa in wrp["provides_attestations"] if pa["id"] == pa_id), None)
                    if attestation is None:
                        attestation = {
                            "id": pa_id,
                            "format": pa_format,
                            "type": pa_type,
                            "trustedAuthorities": []
                        }
                        wrp["provides_attestations"].append(attestation)

                    if ta_framework_type:
                        obj = trust_authority(ta_framework_type, ta_value, ta_is_lote)
                        if obj not in attestation["trustedAuthorities"]:
                            attestation["trustedAuthorities"].append(obj)

                # issuerPolicies
                if pol_id:
                    obj = {
                        "policy_id": pol_id,
                        "policyURI": policy_uri,
                        "type": policy_type
                    }
                    if obj not in wrp["issuerPolicies"]:
                        wrp["issuerPolicies"].append(obj)

                # sub entitlements
                if sub_entitlement and sub_entitlement not in wrp["subEntitlements"]:
                    wrp["subEntitlements"].append(sub_entitlement)

                # servedWRPServices (TS5 2.4.14 ServiceReference)
                if served_identifier:
                    obj = service_reference(served_identifier, served_service_identifier, served_registry_uri)
                    if obj not in wrp["servedWRPServices"]:
                        wrp["servedWRPServices"].append(obj)


            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        raise_on_public_read(e)
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def get_wrp_service_id(wrp_service_id):
    # get_wrps_intended_use returns [] when the Intended Use has no service: nothing to query
    if not wrp_service_id:
        return []

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT
                    wrps.id,
                    wrps.service_trade_name,
                    wrps.service_identifier,
                    wrps.is_intermediary,

                    wrp.id,
                    wrp.provider_id,
                    wrp.trade_name,

                    su.uri,
                    we.entitlement,

                    mls.lang,
                    mls.content,

                    iu.id,
                    iu.intended_use_identifier,

                    pa.id,
                    pa.format,
                    pa.type

                FROM wallet_relying_party_service wrps

                LEFT JOIN wallet_relying_party wrp
                    ON wrp.id = wrps.wallet_relying_party_id
    
                LEFT JOIN wrp_support_uri su
                    ON su.wrp_service_id = wrps.id

                LEFT JOIN wrp_entitlement we
                    ON we.wrp_service_id = wrps.id

                LEFT JOIN wrp_srv_description wsd
                    ON wsd.wrp_service_id = wrps.id

                LEFT JOIN multilanguage_string mls
                    ON mls.id = wsd.mls_id

                LEFT JOIN wrp_intended_use wrpiu
                    ON wrpiu.wrp_service_id = wrps.id
                    
                LEFT JOIN intended_use iu
                    ON iu.id = wrpiu.intended_use_id

                LEFT JOIN wrp_provided_attestation wpa
                    ON wpa.wrp_service_id = wrps.id
                    
                LEFT JOIN provided_attestation pa
                    ON pa.id = wpa.provided_attestation_id

                WHERE wrps.id = %s;
                """
            
            cursor.execute(query, (wrp_service_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                wrps_id, wrps_service_trade_name, wrps_service_identifier, wrps_isIntermediary,
                wrp_id, wrp_provider_id, wrp_trade_name,
                support_uri, entitlement,
                lang, content,
                iu_id, iu_intended_use_identifier,
                pa_id, pa_format, pa_type
            ) in rows:

                if wrps_id not in result:
                    result[wrps_id] = {
                        "wrp_service_id": wrps_id,
                        "wrp_service_trade_name": wrps_service_trade_name,
                        "wrp_service_identifier": wrps_service_identifier,
                        "wrp_service_isIntermediary": bool(wrps_isIntermediary),
                        "wrp_id": wrp_id,
                        "wrp_provider_id": wrp_provider_id,
                        "wrp_trade_name": wrp_trade_name,

                        "supportURI": [],
                        "entitlements": [],
                        "srvDescription": [],

                        "intendedUses": [],

                        "provides_attestations": [] 
                    }

                wrp = result[wrps_id]

                # supportURI
                if support_uri and support_uri not in wrp["supportURI"]:
                    wrp["supportURI"].append(support_uri)

                # entitlements
                if entitlement and entitlement not in wrp["entitlements"]:
                    wrp["entitlements"].append(entitlement)

                # srvDescription
                if lang and content:
                    obj = {"lang": lang, "content": content}
                    if obj not in wrp["srvDescription"]:
                        wrp["srvDescription"].append(obj)

                # Intended Uses
                if iu_id:
                    obj = {
                        "id": iu_id,
                        "identifier": iu_intended_use_identifier
                    }

                    if obj not in wrp["intendedUses"]:
                        wrp["intendedUses"].append(obj)

                # Provided Attestation (TS5 2.4.8): the WRPRC builds its ETSI TS 119 475 meta from format + type
                if pa_id is not None:
                    obj = {
                        "format": pa_format,
                        "type": pa_type
                    }
                    if obj not in wrp["provides_attestations"]:
                        wrp["provides_attestations"].append(obj)

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_wrp_service(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    wrps.user_id

                FROM wallet_relying_party_service wrps

                WHERE wrps.id = %s;
                """
            
            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
            
def get_wrp_id(wrp_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    wrp.id,
                    wrp.provider_id,
                    wrp.trade_name,
                    wrp.is_psb,
                    wrp.registry_uri,
                    wrp.supervisory_authority_id,

                    sa.name,
                    sa.country,
                    sae.email,
                    sap.phone,
                    saf.formURI

                FROM wallet_relying_party wrp

                LEFT JOIN supervisory_authority sa
                    ON sa.id = wrp.supervisory_authority_id

                LEFT JOIN supervisory_authority_email sae
                    ON sae.authority_id = sa.id

                LEFT JOIN supervisory_authority_phone sap
                    ON sap.authority_id = sa.id
                
                LEFT JOIN supervisory_authority_formuri saf
                    ON saf.authority_id = sa.id

                WHERE wrp.id = %s;
                """
            
            cursor.execute(query, (wrp_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                wrp_id, provider_id, trade_name,
                is_psb, registry_uri, sa_id,
                sa_name, sa_country,
                sa_email, sa_phone, sa_form
            ) in rows:

                if wrp_id not in result:
                    result[wrp_id] = {
                        "wrp_id": wrp_id,
                        "provider_id": provider_id,
                        "trade_name": trade_name,
                        "isPSB": bool(is_psb),
                        "registryURI": registry_uri,

                        "SupervisoryAuthority": None
                    }

                wrp = result[wrp_id]

                # Supervisory Authority
                if sa_name:
                    if wrp["SupervisoryAuthority"] is None:
                        wrp["SupervisoryAuthority"] = {
                            "name": sa_name,
                            "country": sa_country,
                            "email": [],
                            "phone": [],
                            "formURI": []
                        }

                    sa = wrp["SupervisoryAuthority"]

                    if sa_email and sa_email not in sa["email"]:
                        sa["email"].append(sa_email)

                    if sa_phone and sa_phone not in sa["phone"]:
                        sa["phone"].append(sa_phone)

                    if sa_form and sa_form not in sa["formURI"]:
                        sa["formURI"].append(sa_form)

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def get_wrps_intended_use(intended_use_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                    SELECT 
                        wrpi.wrp_service_id

                    FROM wrp_intended_use wrpi

                    WHERE wrpi.intended_use_id = %s;
                    """

            cursor.execute(query, (intended_use_id,))
            row = cursor.fetchall()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

### -provided attestation-insert
def insert_provided_attestation(format, type, user_id, cursor=None):
    """TS5 2.4.8 ProvidedAttestation: format and type (a URI, or the format's type such as vct or doctype)."""
    insert_query = "INSERT INTO provided_attestation (" \
    "format, " \
    "type, " \
    "user_id) " \
    "VALUES (%s, %s, %s)"
    params = (format, type, user_id)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Provided Attestation successfully added. New Provided Attestation  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Provided Attestation : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_provided_attestation_trusted_authority(provided_attestation_id, framework_type, value, is_lote, cursor=None):
    """TS11 4.3.3 TrustAuthority of a provided attestation (is_lote: None unless framework_type is etsi_tl)."""
    insert_query = "INSERT INTO provided_attestation_trusted_authority (" \
    "provided_attestation_id, " \
    "framework_type, " \
    "value, " \
    "is_lote) " \
    "VALUES (%s, %s, %s, %s)"
    params = (provided_attestation_id, framework_type, value, is_lote)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(insert_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Provided Attestation Trusted Authority successfully added. New ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error inserting Provided Attestation Trusted Authority : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -provided attestation-get
def get_provided_attestation(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT
                    pa.id,
                    pa.format,
                    pa.type,
                    pata.framework_type,
                    pata.value,
                    pata.is_lote
                FROM provided_attestation pa
                LEFT JOIN provided_attestation_trusted_authority pata
                    ON pata.provided_attestation_id = pa.id
                WHERE pa.user_id = %s
                ORDER BY pa.id, pata.id
            """

            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for pa_id, format_, type_, ta_framework_type, ta_value, ta_is_lote in rows:
                if pa_id not in result:
                    result[pa_id] = {
                        "provided_attestation_id": pa_id,
                        "format": format_,
                        "type": type_,
                        "trustedAuthorities": []
                    }

                if ta_framework_type:
                    result[pa_id]["trustedAuthorities"].append(trust_authority(ta_framework_type, ta_value, ta_is_lote))

            return list(result.values())

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_provided_attestation(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    pa.user_id
                FROM provided_attestation pa
                WHERE pa.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

## -multilanguage string-insert
def insert_multilanguage_string(lang, content, user_id, cursor=None):
    insert_query = "INSERT INTO multilanguage_string (" \
    "lang, " \
    "content, " \
    "user_id) " \
    "VALUES (%s, %s, %s)"
    params = (lang, content, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Multilanguage String successfully added. New Multilanguage String  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Multilanguage String : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -intended use-insert
def insert_intended_use(intended_use_identifier, created_at, revoked_at, user_id, cursor=None):
    insert_query = "INSERT INTO intended_use (" \
    "intended_use_identifier, " \
    "created_at, " \
    "revoked_at, " \
    "user_id) " \
    "VALUES (%s, %s, %s, %s)"
    params = (intended_use_identifier, created_at, revoked_at, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Intended Use successfully added. New Intended Use  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Intended Use : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
            
def insert_intended_use_purpose(intended_use_id, mls_id, cursor=None):
    insert_query = "INSERT INTO intended_use_purpose (" \
    "intended_use_id, " \
    "mls_id) " \
    "VALUES (%s, %s)"
    params = (intended_use_id, mls_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Intended Use Purpose successfully added. New Intended Use Purpose  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Intended Use Purpose : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
            
def insert_intended_use_policy(intended_use_id, policy_id, cursor=None):
    insert_query = "INSERT INTO intended_use_policy (" \
    "intended_use_id, " \
    "policy_id) " \
    "VALUES (%s, %s)"
    params = (intended_use_id, policy_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Intended Use - Policy successfully added. New Intended Use - Policy  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Intended Use - Policy : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
            
def insert_intended_use_credential(intended_use_id, credential_id, cursor=None):
    insert_query = "INSERT INTO intended_use_credential (" \
    "intended_use_id, " \
    "credential_id) " \
    "VALUES (%s, %s)"
    params = (intended_use_id, credential_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Intended Use - Credential successfully added. New Intended Use - Credential  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Intended Use - Credential : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def delete_intended_use_credential(intended_use_id, credential_ids):
    if not credential_ids:
        return 0

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            placeholders = ','.join(['%s'] * len(credential_ids))

            delete_query = "DELETE FROM intended_use_credential " \
                "WHERE intended_use_id = %s " \
                f"AND credential_id IN ({placeholders})"

            params = [intended_use_id] + credential_ids

            cursor.execute(delete_query, params)

            connection.commit()

            deleted_count = cursor.rowcount

            extra = {'code'}
            logger.info(f"Intended Use - Credential associations removed successfully. Rows affected: {deleted_count}")

            return deleted_count

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error deleting Intended Use - Credential associations: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()
            
def delete_intended_use_policy(intended_use_id, policy_ids):
    if not policy_ids:
        return 0

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            placeholders = ','.join(['%s'] * len(policy_ids))

            delete_query = "DELETE FROM intended_use_policy " \
                "WHERE intended_use_id = %s " \
                f"AND policy_id IN ({placeholders})"

            params = [intended_use_id] + policy_ids

            cursor.execute(delete_query, params)

            connection.commit()

            deleted_count = cursor.rowcount

            extra = {'code'}
            logger.info(f"Intended Use - Policy associations removed successfully. Rows affected: {deleted_count}")

            return deleted_count

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error deleting Intended Use - Policy associations: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()

## -intended use-get
def get_intended_use(user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    iu.id,
                    iu.intended_use_identifier,
                    iu.created_at,
                    iu.revoked_at,

                    mls.lang,
                    mls.content,

                    pol.id,
                    pol.policy_uri,
                    pol.type,

                    c.id,
                    c.format,
                    c.meta,

                    cl.path,
                    
                    wrpiu.wrp_service_id

                FROM intended_use iu

                LEFT JOIN intended_use_purpose iup
                    ON iup.intended_use_id = iu.id

                LEFT JOIN multilanguage_string mls
                    ON mls.id = iup.mls_id

                LEFT JOIN intended_use_policy iupol
                    ON iupol.intended_use_id = iu.id

                LEFT JOIN policy pol
                    ON pol.id = iupol.policy_id
                    
                LEFT JOIN intended_use_credential iuc
                    ON iuc.intended_use_id = iu.id

                LEFT JOIN credential c
                    ON c.id = iuc.credential_id 

                LEFT JOIN claim cl
                    ON cl.credential_id = c.id
                    
                LEFT JOIN wrp_intended_use wrpiu
                    ON wrpiu.intended_use_id = iu.id

                WHERE iu.user_id = %s;
            """
            
            cursor.execute(query, (user_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                iu_id, identifier, created_at, revoked_at,
                lang, content,
                pol_id, policy_uri, policy_type,
                cred_id, cred_format, cred_meta,
                claim_path,
                wrpiu_wrp_service_id
            ) in rows:

                # Intended Use base
                if iu_id not in result:
                    result[iu_id] = {
                        "intended_use_id": iu_id,
                        "intendedUseIdentifier": identifier,
                        "createdAt": str(created_at),
                        "revokedAt": str(revoked_at) if revoked_at else None,
                        "purpose": [],
                        "privacyPolicy": [],
                        "credentials": {},
                        "_purpose_seen": set(),
                        "_policy_seen": set(),
                        "wrp_service_id": wrpiu_wrp_service_id
                    }

                iu = result[iu_id]

                # PURPOSE
                if lang and content:
                    key = (lang, content)
                    if key not in iu["_purpose_seen"]:
                        iu["purpose"].append({
                            "lang": lang,
                            "content": content
                        })
                        iu["_purpose_seen"].add(key)

                # POLICY
                if policy_uri:
                    key = (policy_uri, policy_type)
                    if key not in iu["_policy_seen"]:
                        iu["privacyPolicy"].append({
                            "policy_id": pol_id,
                            "policyURI": policy_uri,
                            "type": policy_type
                        })
                        iu["_policy_seen"].add(key)

                # CREDENTIALS
                if cred_id:
                    if cred_id not in iu["credentials"]:
                        iu["credentials"][cred_id] = {
                            "credential_id": cred_id,
                            "format": cred_format,
                            "meta": cred_meta,
                            "claims": [],
                            "_claims_seen": set()
                        }

                    cred = iu["credentials"][cred_id]

                    # CLAIMS
                    if claim_path and claim_path not in cred["_claims_seen"]:
                        cred["claims"].append({
                            "path": claim_path
                        })
                        cred["_claims_seen"].add(claim_path)

            # CLEAN FINAL
            final_result = []

            for iu in result.values():

                # limpar sets internos
                del iu["_purpose_seen"]
                del iu["_policy_seen"]

                # credentials -> lista + limpar sets internos
                creds = []
                for cred in iu["credentials"].values():
                    del cred["_claims_seen"]
                    creds.append(cred)

                iu["credentials"] = creds

                final_result.append(iu)

            return final_result

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        raise_on_public_read(e)
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def get_intended_use_credential(intended_use_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    iuc.credential_id

                FROM intended_use_credential iuc

                WHERE iuc.intended_use_id = %s;
            """
            
            cursor.execute(query, (intended_use_id,))
            row = cursor.fetchall()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def get_intended_use_policy(intended_use_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """ 
                SELECT 
                    iup.policy_id
                    
                FROM intended_use_policy iup

                WHERE iup.intended_use_id = %s
            """

            cursor.execute(query, (intended_use_id,))
            row = cursor.fetchall()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_intendedUse(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    iu.user_id

                FROM intended_use iu

                WHERE iu.id = %s;
            """
            
            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()
    
def check_wrp_intendedUse(iu_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    wiu.wrp_service_id

                FROM wrp_intended_use wiu

                WHERE wiu.intended_use_id = %s;
            """
            
            cursor.execute(query, (iu_id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_wrp_wrpService(wrpService):
    """Returns (wallet_relying_party_id,) if the service is attached to a Wallet Relying Party, [] otherwise.

    A detached service (wallet_relying_party_id IS NULL, see delete_wrp_wrp_service) returns [] so it can be re-attached.
    """
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT
                    wrps.wallet_relying_party_id

                FROM wallet_relying_party_service wrps

                WHERE wrps.id = %s;
            """

            cursor.execute(query, (wrpService,))
            row = cursor.fetchone()
            if row and row[0] is not None:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def update_wrp_wrpService(wrp_id, wrp_service_id, cursor=None):
    update_query = "UPDATE wallet_relying_party_service " \
        "SET wallet_relying_party_id = %s " \
        "WHERE id = %s"
    params = (wrp_id, wrp_service_id,)

    if cursor is not None:
        cursor.execute(update_query, params)
        return cursor.rowcount

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            cursor.execute(update_query, params)

            connection.commit()

            extra = {'code'}
            logger.info(f"Wallet Relying Party Service {wrp_service_id} associated with Wallet Relying Party {wrp_id}")
            return cursor.rowcount

    except pymysql.MySQLError as e:
        extra = {'code'}
        logger.error(f"Error associating Wallet Relying Party Service with Wallet Relying Party : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

def update_wrp_wrpServices_atomic(wrp_id, wrp_service_ids):
    """Associates several services with a Wallet Relying Party in a single transaction."""
    with transaction() as cursor:
        for wrp_service_id in wrp_service_ids:
            update_wrp_wrpService(wrp_id, wrp_service_id, cursor=cursor)

    logger.info(f"Wallet Relying Party Services {wrp_service_ids} associated with Wallet Relying Party {wrp_id}")
    return len(wrp_service_ids)

def get_wrp_wrpService(wrp_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    wrps.id

                FROM wallet_relying_party_service wrps

                WHERE wrps.wallet_relying_party_id = %s;
            """
            
            cursor.execute(query, (wrp_id,))
            row = cursor.fetchall()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def delete_wrp_wrp_service(wrp_id, wrp_service_ids):
    if not wrp_service_ids:
        return 0

    connection = None
    cursor = None

    try:
        connection = conn()

        if connection:
            cursor = connection.cursor()

            # Create the required placeholders for the IN clause
            placeholders = ", ".join(["%s"] * len(wrp_service_ids))

            update_query = f"""
                UPDATE wallet_relying_party_service
                SET wallet_relying_party_id = NULL
                WHERE id IN ({placeholders})
                  AND wallet_relying_party_id = %s
            """

            params = tuple(wrp_service_ids) + (wrp_id,)

            cursor.execute(update_query, params)
            connection.commit()

            update_count = cursor.rowcount

            logger.info(
                f"WRP Service associations removed successfully. "
                f"Rows affected: {update_count}"
            )

            return update_count

    except pymysql.MySQLError as e:
        if connection:
            connection.rollback()

        logger.error(f"Error: {e}")

        return 0

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()

def get_wrp_intendedUse(wrp_service_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    wiu.intended_use_id

                FROM wrp_intended_use wiu

                WHERE wiu.wrp_service_id = %s;
            """
            
            cursor.execute(query, (wrp_service_id,))
            row = cursor.fetchall()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def check_wrp_uses_intermediary(wrp_service_id, identifier, service_identifier, registry_uri):
    """Returns the row if the service already uses this intermediary (TS5 2.4.14 ServiceReference), [] otherwise."""
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT
                    wui.id

                FROM wrp_uses_intermediary wui

                WHERE wui.wrp_service_id = %s
                  AND wui.identifier = %s
                  AND wui.service_identifier = %s
                  AND wui.registry_uri = %s;
            """

            cursor.execute(query, (wrp_service_id, identifier, service_identifier, registry_uri))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

def get_intended_use_id(intended_use_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    iu.id,
                    iu.intended_use_identifier,
                    iu.created_at,
                    iu.revoked_at,

                    mls.lang,
                    mls.content,

                    pol.id,
                    pol.policy_uri,
                    pol.type,

                    c.id,
                    c.format,
                    c.meta,

                    cl.id,
                    cl.path

                FROM intended_use iu

                LEFT JOIN intended_use_purpose iup
                    ON iup.intended_use_id = iu.id

                LEFT JOIN multilanguage_string mls
                    ON mls.id = iup.mls_id

                LEFT JOIN intended_use_policy iupol
                    ON iupol.intended_use_id = iu.id

                LEFT JOIN policy pol
                    ON pol.id = iupol.policy_id
                    
                LEFT JOIN intended_use_credential iuc
                    ON iuc.intended_use_id = iu.id

                LEFT JOIN credential c
                    ON c.id = iuc.credential_id 

                LEFT JOIN claim cl
                    ON cl.credential_id = c.id

                WHERE iu.id = %s;
            """
            
            cursor.execute(query, (intended_use_id,))
            rows = cursor.fetchall()

            result = {}

            for (
                iu_id, identifier, created_at, revoked_at,
                lang, content,
                pol_id, policy_uri, policy_type,
                cred_id, cred_format, cred_meta,
                claim_id, claim_path
            ) in rows:

                # Intended Use base
                if iu_id not in result:
                    result[iu_id] = {
                        "intended_use_id": iu_id,
                        "intendedUseIdentifier": identifier,
                        "createdAt": str(created_at),
                        "revokedAt": str(revoked_at) if revoked_at else None,
                        "purpose": [],
                        "privacyPolicy": [],
                        "credentials": {},
                        "_purpose_seen": set(),
                        "_policy_seen": set()
                    }

                iu = result[iu_id]

                # PURPOSE
                if lang and content:
                    key = (lang, content)
                    if key not in iu["_purpose_seen"]:
                        iu["purpose"].append({
                            "lang": lang,
                            "value": content
                        })
                        iu["_purpose_seen"].add(key)

                # POLICY
                if policy_uri:
                    key = (policy_uri, policy_type)
                    if key not in iu["_policy_seen"]:
                        iu["privacyPolicy"].append({
                            "policy_id": pol_id,
                            "policyURI": policy_uri,
                            "type": policy_type
                        })
                        iu["_policy_seen"].add(key)

                # CREDENTIALS (signed into the WRPRC: a legacy row is never signed, #51)
                if cred_id:
                    if cred_id not in iu["credentials"]:
                        meta, legacy = deserialize_stored_json(cred_meta, dict)
                        if legacy:
                            raise InvalidDataError(
                                f"Credential {cred_id}: meta is stored in a legacy format ({cred_meta!r}); "
                                f"it must be a JSON object. Update the credential before issuing a certificate."
                            )
                        iu["credentials"][cred_id] = {
                            "format": cred_format,
                            "meta": meta,
                            "claim": [],
                            "_claims_seen": set()
                        }

                    cred = iu["credentials"][cred_id]

                    # CLAIMS
                    if claim_id is not None and claim_path not in cred["_claims_seen"]:
                        path, legacy = deserialize_stored_json(claim_path, list)
                        if legacy:
                            raise InvalidDataError(
                                f"Credential {cred_id}, claim {claim_id}: path is stored in a legacy format "
                                f"({claim_path!r}); it must be a non-empty JSON array. "
                                f"Update the credential before issuing a certificate."
                            )
                        cred["claim"].append({
                            "path": path
                        })
                        cred["_claims_seen"].add(claim_path)

            # CLEAN FINAL
            final_result = []

            for iu in result.values():

                # limpar sets internos
                del iu["_purpose_seen"]
                del iu["_policy_seen"]

                # credentials -> lista + limpar sets internos
                creds = []
                for cred in iu["credentials"].values():
                    del cred["_claims_seen"]
                    creds.append(cred)

                iu["credentials"] = creds

                final_result.append(iu)

            return final_result

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

## -credential-insert
def insert_credential(format, meta, user_id, cursor=None):
    insert_query = "INSERT INTO credential (" \
    "format, " \
    "meta, " \
    "user_id) " \
    "VALUES (%s, %s, %s)"
    params = (format, meta, user_id,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Credential successfully added. New Credential  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Credential : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

## -credential-get
def get_credentials(user_id):
    connection = conn()
    if connection is None:
        raise DatabaseError("Could not connect to the database")
 
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT c.id, c.format, c.meta, cl.id, cl.path
                FROM credential c
                LEFT JOIN claim cl ON cl.credential_id = c.id
                WHERE c.user_id = %s
                ORDER BY c.id, cl.id
                """,
                (user_id,),
            )
            rows = cursor.fetchall()
 
        result = {}
        for cred_id, format, meta, claim_id, path in rows:
            if cred_id not in result:
                meta_value, legacy = deserialize_stored_json(meta, dict)
                result[cred_id] = {
                    "credential_id": cred_id,
                    "format": format,
                    "meta": meta_value,
                    "claims": [],
                }
                if legacy:
                    logger.warning(f"Credential {cred_id}: meta stored in a legacy format")
                    result[cred_id]["legacy"] = True
            if claim_id is not None:
                path_value, legacy = deserialize_stored_json(path, list)
                claim = {
                    "claim_id": claim_id,
                    "path": path_value,
                }
                if legacy:
                    logger.warning(f"Credential {cred_id}, claim {claim_id}: path stored in a legacy format")
                    claim["legacy"] = True
                    result[cred_id]["legacy"] = True
                result[cred_id]["claims"].append(claim)
 
        return list(result.values())
 
    except pymysql.MySQLError as e:
        logger.error(f"Error getting credentials for user {user_id}: {e}")
        raise DatabaseError(str(e)) from e
 
    finally:
        connection.close()

def check_credentials(id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            query = """
                SELECT 
                    c.user_id

                FROM credential c

                WHERE c.id = %s
            """

            cursor.execute(query, (id,))
            row = cursor.fetchone()
            if row:
                return row
            else:
                return []

    except pymysql.MySQLError as e:
        logger.error(f"Error: {e}")
        return []
    finally:
        if connection:
            cursor.close()
            connection.close()

## -claim-insert 
def insert_claim(credential_id, path, cursor=None):
    insert_query = "INSERT INTO claim (" \
    "credential_id, " \
    "path) " \
    "VALUES (%s, %s)"
    params = (credential_id, path,)

    if cursor is not None:
        cursor.execute(insert_query, params)
        return cursor.lastrowid

    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()
            
            cursor.execute(insert_query, params)
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Claim successfully added. New Claim  ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Claim : {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()

# --- Public read API (TS5 1.6.1 §3.1, OpenAPI ts5-openapi31-registrar-api.yml v1.6.1) -------------

# Set only by the public read API (strict_reads): the getters it reuses from /list_full_info then raise
# DatabaseError instead of logging and returning [], so that a failed read is a 500 and not a signed,
# incomplete 200. The management API keeps its behaviour (the flag is off).
_public_read = ContextVar("public_read", default=False)

def raise_on_public_read(e):
    """In the except of a getter used by the public read API: re-raise the error on that path."""
    if _public_read.get():
        raise _map_db_error(e) from e

@contextmanager
def strict_reads():
    token = _public_read.set(True)
    try:
        yield
    finally:
        _public_read.reset(token)


# Intended Use filters of GET /wrp and GET /wrp/check-intended-use: they must hold for the same Intended Use,
# and credentialFormat / credentialMeta / claimPath for the same Credential (and Claim).
INTENDED_USE_FILTERS = ("intendedUseIdentifier", "credentialFormat", "credentialMeta", "claimPath")
CREDENTIAL_FILTERS = ("credentialFormat", "credentialMeta", "claimPath")

@contextmanager
def read_cursor():
    """Cursor of the public read API. Database errors raise DatabaseError (HTTP 500) instead of being
    returned as an empty result, which the API would sign as "no match"."""
    connection = conn()
    if connection is None:
        raise DatabaseError("Could not connect to the database")
    cursor = connection.cursor()
    try:
        yield cursor
    except pymysql.MySQLError as e:
        logger.error(f"Public read error: {e}")
        raise _map_db_error(e) from e
    finally:
        cursor.close()
        connection.close()

def _like_contains(value):
    """LIKE pattern for a substring match: % _ and \\ of the value are literal."""
    return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"

def _identifier_sql(identifier):
    """Condition: the Wallet Relying Party (alias wrp) has the identifier.

    identifier = {"value": str, "semantic": [(type, country or None, value), ...]}, built by the routes:
    value is compared with Identifier.identifier as given (e.g. 123456789); each semantic candidate
    (e.g. VATPT-123456789, the ServiceReference identifier) with the identifier type, its value and, except
    for LEI (XG), the Legal Entity country.
    """
    conditions = ["i.identifier = %s"]
    params = [identifier["value"]]
    for identifier_type, country, value in identifier["semantic"]:
        if country is None:
            conditions.append("(i.type = %s AND i.identifier = %s)")
            params += [identifier_type, value]
        else:
            conditions.append("(i.type = %s AND i.identifier = %s AND le.country = %s)")
            params += [identifier_type, value, country]

    sql = f"""EXISTS (
                SELECT 1 FROM provider p
                JOIN legal_entity le ON le.id = p.legal_entity_id
                JOIN legal_entity_identifier lei ON lei.legal_entity_id = le.id
                JOIN identifier i ON i.id = lei.identifier_id
                WHERE p.id = wrp.provider_id AND ({" OR ".join(conditions)}))"""
    return sql, params

def _intended_use_sql(filters, privacy_policy=None):
    """Joins, conditions and params on an Intended Use (alias iu) for the Intended Use filters.

    credentialMeta: a "vct" value in meta.vct_values or the meta.doctype_value (exact).
    claimPath: a parsed claims path pointer, compared as JSON (#55); MariaDB 10.6 has no JSON_EQUALS, so both
    sides go through JSON_COMPACT and the value is serialized as the stored paths are (json.dumps).
    Stored values that are not JSON (legacy rows, #51) do not match.
    """
    joins, conditions, params = [], [], []

    if filters.get("intendedUseIdentifier") is not None:
        conditions.append("iu.intended_use_identifier = %s")
        params.append(filters["intendedUseIdentifier"])

    if any(filters.get(name) is not None for name in CREDENTIAL_FILTERS):
        joins += [
            "JOIN intended_use_credential iuc ON iuc.intended_use_id = iu.id",
            "JOIN credential c ON c.id = iuc.credential_id",
        ]

    if filters.get("credentialFormat") is not None:
        conditions.append("c.format = %s")
        params.append(filters["credentialFormat"])

    if filters.get("credentialMeta") is not None:
        conditions.append(
            "(JSON_CONTAINS(JSON_EXTRACT(c.meta, '$.vct_values'), JSON_QUOTE(%s))"
            " OR JSON_VALUE(c.meta, '$.doctype_value') = %s)"
        )
        params += [filters["credentialMeta"], filters["credentialMeta"]]

    if filters.get("claimPath") is not None:
        joins.append("JOIN claim cl ON cl.credential_id = c.id")
        conditions.append("JSON_COMPACT(cl.path) = JSON_COMPACT(%s)")
        params.append(serialize_json(filters["claimPath"]))

    if privacy_policy is not None:
        conditions.append("""EXISTS (
                SELECT 1 FROM intended_use_policy iup JOIN policy pol ON pol.id = iup.policy_id
                WHERE iup.intended_use_id = iu.id AND pol.policy_uri = %s)""")
        params.append(privacy_policy)

    return joins, conditions, params

def _public_wrp_conditions(filters):
    """Conditions of GET /wrp, split by layer (aliases wrp and s).

    Returns a dict:
      wrp:      [(sql, params)] on the Wallet Relying Party (identifier, legalName)
      service:  [(sql, params)] on one service s, which may also read wrp: the service filters, plus
                tradeName and policy as "matched by the WRP OR by this service"
      wrp_only: [(sql, params)] the WRP side of tradeName and policy
      service_filtered: True when a filter exists only at the service layer
    """
    wrp, service, wrp_only = [], [], []
    service_filtered = False

    if filters.get("identifier") is not None:
        wrp.append(_identifier_sql(filters["identifier"]))

    if filters.get("legalName") is not None:
        wrp.append(("""EXISTS (
                SELECT 1 FROM provider p
                JOIN legal_entity le ON le.id = p.legal_entity_id
                JOIN legal_person_name lpn ON lpn.legal_person_id = le.legal_person_id
                WHERE p.id = wrp.provider_id AND lpn.name LIKE %s)""", [_like_contains(filters["legalName"])]))

    # tradeName: WRP tradeName OR serviceTradeName (case-insensitive substring; utf8mb4_general_ci)
    if filters.get("tradeName") is not None:
        pattern = _like_contains(filters["tradeName"])
        wrp_only.append(("wrp.trade_name LIKE %s", [pattern]))
        service.append(("(wrp.trade_name LIKE %s OR s.service_trade_name LIKE %s)", [pattern, pattern]))

    # policy: Provider.policy OR WalletRelyingPartyService.issuerPolicies OR IntendedUse.privacyPolicy
    if filters.get("policy") is not None:
        uri = filters["policy"]
        provider_policy = """EXISTS (
                SELECT 1 FROM provider_policy pp JOIN policy pol ON pol.id = pp.policy_id
                WHERE pp.provider_id = wrp.provider_id AND pol.policy_uri = %s)"""
        wrp_only.append((provider_policy, [uri]))
        service.append((f"""({provider_policy}
                OR EXISTS (
                    SELECT 1 FROM wrp_service_policy wsp JOIN policy pol ON pol.id = wsp.policy_id
                    WHERE wsp.wrp_service_id = s.id AND pol.policy_uri = %s)
                OR EXISTS (
                    SELECT 1 FROM wrp_intended_use wiu
                    JOIN intended_use_policy iup ON iup.intended_use_id = wiu.intended_use_id
                    JOIN policy pol ON pol.id = iup.policy_id
                    WHERE wiu.wrp_service_id = s.id AND pol.policy_uri = %s))""", [uri, uri, uri]))

    pure = []

    if filters.get("serviceIdentifier") is not None:
        pure.append(("s.service_identifier = %s", [filters["serviceIdentifier"]]))

    if filters.get("isIntermediary") is not None:
        pure.append(("s.is_intermediary = %s", [1 if filters["isIntermediary"] else 0]))

    if filters.get("entitlement") is not None:
        uri = filters["entitlement"]
        pure.append(("""(EXISTS (SELECT 1 FROM wrp_entitlement e WHERE e.wrp_service_id = s.id AND e.entitlement = %s)
                OR EXISTS (SELECT 1 FROM wrp_sub_entitlement se WHERE se.wrp_service_id = s.id AND se.sub_entitlement = %s))""",
                     [uri, uri]))

    if filters.get("providedAttestation") is not None:
        pure.append(("""EXISTS (
                SELECT 1 FROM wrp_provided_attestation wpa
                JOIN provided_attestation pa ON pa.id = wpa.provided_attestation_id
                WHERE wpa.wrp_service_id = s.id AND pa.type = %s)""", [filters["providedAttestation"]]))

    if filters.get("usesIntermediary") is not None:
        pure.append(("""EXISTS (
                SELECT 1 FROM wrp_uses_intermediary wui
                WHERE wui.wrp_service_id = s.id AND wui.service_identifier = %s)""", [filters["usesIntermediary"]]))

    if any(filters.get(name) is not None for name in INTENDED_USE_FILTERS):
        joins, conditions, params = _intended_use_sql(filters)
        pure.append((f"""EXISTS (
                SELECT 1 FROM wrp_intended_use wiu
                JOIN intended_use iu ON iu.id = wiu.intended_use_id
                {" ".join(joins)}
                WHERE wiu.wrp_service_id = s.id AND {" AND ".join(conditions)})""", params))

    service_filtered = bool(pure)

    return {"wrp": wrp, "service": service + pure, "wrp_only": wrp_only, "service_filtered": service_filtered}

def _and(parts):
    """AND of [(sql, params)]: (sql, params)."""
    return " AND ".join(sql for sql, _ in parts), [p for _, params in parts for p in params]

def search_wrp_public(filters, limit, after=0):
    """GET /wrp: one page of matching Wallet Relying Parties (TS5 3.1.2), ordered by id.

    A Wallet Relying Party matches when its own filters match and, if there are service layer filters, one of
    its services matches all of them. It is returned with the services that match all the service layer
    filters (all of them without service layer filters); serviceIdentifier leaves only that service.

    tradeName and policy match the WRP or a service. Matched by the WRP, they do not isolate services: every
    service of the WRP is returned, also when the same value also matches only some of its services (the WRP
    match prevails). Matched only by services, only those services are returned. In SQL each of them is
    "(WRP match OR service match)" on every service. services is [] only for a WRP without any service.

    Returns (wrps, next_after): next_after is the id to continue after, None on the last page.
    """
    parts = _public_wrp_conditions(filters)

    with read_cursor() as cursor:
        query = "SELECT wrp.id FROM wallet_relying_party wrp WHERE wrp.id > %s"
        params = [after]

        if parts["wrp"]:
            sql, values = _and(parts["wrp"])
            query += " AND " + sql
            params += values

        if parts["service"]:
            sql, values = _and(parts["service"])
            exists = f"EXISTS (SELECT 1 FROM wallet_relying_party_service s WHERE s.wallet_relying_party_id = wrp.id AND {sql})"
            if parts["service_filtered"]:
                query += " AND " + exists
                params += values
            else:
                # Only tradeName / policy: matched by the WRP itself even if it has no service
                wrp_sql, wrp_values = _and(parts["wrp_only"])
                query += f" AND ({exists} OR ({wrp_sql}))"
                params += values + wrp_values

        query += " ORDER BY wrp.id LIMIT %s"
        params.append(limit + 1)

        cursor.execute(query, tuple(params))
        wrp_ids = [row[0] for row in cursor.fetchall()]

        next_after = None
        if len(wrp_ids) > limit:
            wrp_ids = wrp_ids[:limit]
            next_after = wrp_ids[-1]

        service_ids = {wrp_id: [] for wrp_id in wrp_ids}
        if wrp_ids:
            query = (
                "SELECT s.wallet_relying_party_id, s.id FROM wallet_relying_party_service s"
                " JOIN wallet_relying_party wrp ON wrp.id = s.wallet_relying_party_id"
                " WHERE s.wallet_relying_party_id IN (" + ", ".join(["%s"] * len(wrp_ids)) + ")"
            )
            params = list(wrp_ids)
            if parts["service"]:
                sql, values = _and(parts["service"])
                query += " AND " + sql
                params += values
            query += " ORDER BY s.id"

            cursor.execute(query, tuple(params))
            for wrp_id, service_id in cursor.fetchall():
                service_ids[wrp_id].append(service_id)

    return get_public_wrps(wrp_ids, service_ids), next_after

def get_public_wrp(identifier, service_identifier=None):
    """GET /wrp/{identifier} and /wrp/{identifier}/services/{serviceIdentifier}: the Wallet Relying Party
    (the lowest id when several have the identifier), with only that service if service_identifier is given.
    None when there is no match (404)."""
    filters = {"identifier": identifier}
    if service_identifier is not None:
        filters["serviceIdentifier"] = service_identifier

    wrps, _ = search_wrp_public(filters, limit=1)
    return wrps[0] if wrps else None

def wrp_identifier_exists(identifier):
    """A Wallet Relying Party has the identifier (raw or semantic, see _identifier_sql)."""
    sql, params = _identifier_sql(identifier)
    with read_cursor() as cursor:
        cursor.execute(f"SELECT 1 FROM wallet_relying_party wrp WHERE {sql} LIMIT 1", tuple(params))
        return cursor.fetchone() is not None

def check_intended_use(filters):
    """GET /wrp/check-intended-use: an Intended Use matches every given filter (on the same Intended Use and
    Credential) and its revokedAt does not show revocation at the time of the query (TS5 3.1.2).

    revoked_at is a date: revoked from that day on. Service status is not checked in this phase.
    """
    joins, conditions, params = _intended_use_sql(filters, privacy_policy=filters.get("policy"))

    query = [
        "SELECT 1 FROM intended_use iu",
        "JOIN wrp_intended_use wiu ON wiu.intended_use_id = iu.id",
        "JOIN wallet_relying_party_service s ON s.id = wiu.wrp_service_id",
        "JOIN wallet_relying_party wrp ON wrp.id = s.wallet_relying_party_id",
        *joins,
        "WHERE (iu.revoked_at IS NULL OR iu.revoked_at > CURDATE())",
    ]
    all_params = []

    if filters.get("identifier") is not None:
        sql, values = _identifier_sql(filters["identifier"])
        query.append("AND " + sql)
        all_params += values

    if filters.get("serviceIdentifier") is not None:
        query.append("AND s.service_identifier = %s")
        all_params.append(filters["serviceIdentifier"])

    for condition in conditions:
        query.append("AND " + condition)
    all_params += params

    query.append("LIMIT 1")

    with read_cursor() as cursor:
        cursor.execute("\n".join(query), tuple(all_params))
        return cursor.fetchone() is not None

def get_public_wrps(wrp_ids, service_ids):
    """TS5 WalletRelyingParty objects of wrp_ids, in that order, each with the services service_ids[wrp_id].

    Built from the getters of /list_full_info, called once per owner of the page.
    """
    if not wrp_ids:
        return []

    with read_cursor() as cursor:
        cursor.execute(
            "SELECT id, user_id FROM wallet_relying_party WHERE id IN (" + ", ".join(["%s"] * len(wrp_ids)) + ")",
            tuple(wrp_ids)
        )
        owners = dict(cursor.fetchall())

    records_by_owner = {}
    result = []

    for wrp_id in wrp_ids:
        user_id = owners.get(wrp_id)
        if user_id is None:
            continue
        if user_id not in records_by_owner:
            records_by_owner[user_id] = _owner_records(user_id)
        result.append(public_wrp(records_by_owner[user_id], wrp_id, service_ids.get(wrp_id, [])))

    return result

def _owner_records(user_id):
    """The records of one user, from the getters of /list_full_info, by id.

    Read with strict_reads: any database error raises DatabaseError (500). A getter that returns None could
    not connect to the database.
    """
    getters = {
        "legal_entities": (get_legal_entity, "legal_entity_id"),
        "legal_persons": (get_legal_person, "legal_person_id"),
        "providers": (get_provider, "provider_id"),
        "wrps": (get_wrp, "wrp_id"),
        "services": (get_wrp_service, "wrp_service_id"),
        "intended_uses": (get_intended_use, "intended_use_id"),
    }

    records = {}
    with strict_reads():
        for name, (getter, key) in getters.items():
            rows = getter(user_id)
            if rows is None:
                raise DatabaseError(f"{getter.__name__} could not connect to the database")
            records[name] = {row[key]: row for row in rows}
    return records

def _without_none(obj):
    """TS5 optional attributes are left out instead of being null."""
    return {key: value for key, value in obj.items() if value is not None}

def public_policy(policy):
    """TS2 Policy, without the internal id."""
    return {"policyURI": policy["policyURI"], "type": policy["type"]}

def public_wrp(records, wrp_id, service_ids):
    """TS5 2.1 WalletRelyingParty (with the Provider and LegalEntity attributes it inherits, TS5 2.2/2.3).

    Left out in the open API (justified deviations): postalAddress (TS5 3.1.1 excludes the physical address)
    and naturalPerson.dateOfBirth / placeOfBirth (personal data).
    """
    wrp = records["wrps"].get(wrp_id)
    if wrp is None:
        # The getters log and swallow database errors: a WRP found by the search must be there
        raise DatabaseError(f"Wallet Relying Party {wrp_id} could not be read")

    provider = records["providers"].get(wrp["provider_id"]) or {}
    legal_entity = records["legal_entities"].get(provider.get("legal_entity_id")) or {}
    legal_person = records["legal_persons"].get(legal_entity.get("legal_person_id"))
    natural_person = legal_entity.get("NaturalPerson")

    obj = {
        "country": legal_entity.get("country"),
        "email": legal_entity.get("email", []),
        "identifier": [{"identifier": i["identifier"], "type": i["type"]} for i in legal_entity.get("identifier", [])],
        "infoURI": legal_entity.get("infoURI", []),
        "legalPerson": {
            "legalName": legal_person["legal_names"],
            "establishedByLaw": [
                {"legislativeIdentifier": law["legislative_identifier"], "legalBasis": law["legal_basis"]}
                for law in legal_person["laws"]
            ],
        } if legal_person else None,
        "naturalPerson": _without_none({
            "familyName": natural_person.get("familyName"),
            "givenName": natural_person.get("givenName"),
        }) if natural_person else None,
        "phone": legal_entity.get("phone", []),
        "policy": [public_policy(p) for p in provider.get("policy", [])],
        "providerType": provider.get("provider_type"),
        "x5c": provider.get("x5c", []),
        "isPSB": wrp["isPSB"],
        "supervisoryAuthority": wrp.get("SupervisoryAuthority"),
        "tradeName": wrp["trade_name"],
        "registryURI": wrp["registryURI"],
        "createdAt": wrp["createdAt"],
        "revokedAt": wrp["revokedAt"],
        "services": [
            public_service(records["services"][service_id], records["intended_uses"])
            for service_id in service_ids
            if service_id in records["services"]
        ],
    }
    return _without_none(obj)

def public_service(service, intended_uses):
    """TS5 2.4.1 WalletRelyingPartyService. supportURI is the first one (the OpenAPI has a single URI)."""
    is_intermediary = service["wrp_service_isIntermediary"]
    obj = {
        "serviceTradeName": service["wrp_service_trade_name"],
        "serviceIdentifier": service["wrp_service_identifier"],
        "supportURI": service["supportURI"][0] if service["supportURI"] else None,
        "email": service["email"] or None,
        "phone": service["phone"] or None,
        "srvDescription": service["srvDescription"],
        "intendedUses": [
            public_intended_use(intended_uses[ref["id"]])
            for ref in service["intendedUses"]
            if ref["id"] in intended_uses
        ],
        "entitlements": service["entitlements"],
        "subEntitlements": service["subEntitlements"],
        "providesAttestations": [
            {"format": pa["format"], "type": pa["type"], "trustedAuthorities": pa["trustedAuthorities"]}
            for pa in service["provides_attestations"]
        ],
        "issuerPolicies": [public_policy(p) for p in service["issuerPolicies"]],
        "usesIntermediaries": service["usesIntermediaries"],
        "isIntermediary": is_intermediary,
        # Only present if isIntermediary equals TRUE (TS5 2.4.1)
        "servedWRPServices": service["servedWRPServices"] if is_intermediary else None,
        "status": service["status"],
        "createdAt": service["createdAt"],
        "suspendedAt": service["suspendedAt"],
        "revokedAt": service["revokedAt"],
    }
    return _without_none(obj)

def public_intended_use(intended_use):
    """TS5 2.4.2 IntendedUse. Credentials stored by old versions (#51) are returned as stored."""
    return _without_none({
        "purpose": intended_use["purpose"],
        "privacyPolicy": [public_policy(p) for p in intended_use["privacyPolicy"]],
        "intendedUseIdentifier": intended_use["intendedUseIdentifier"],
        "createdAt": intended_use["createdAt"],
        "revokedAt": intended_use["revokedAt"],
        "credentials": [
            {
                "format": credential["format"],
                "meta": deserialize_stored_json(credential["meta"], dict)[0],
                "claims": [{"path": deserialize_stored_json(claim["path"], list)[0]} for claim in credential["claims"]],
            }
            for credential in intended_use["credentials"]
        ],
    })

## -access_certificate-insert 
def insert_access_certificate(pkcs12_certificate, serial_number, subject, state, created_at, expires_at, wrp_id, user_id):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            insert_query = "INSERT INTO access_certificate (pkcs12_certificate, " \
                                                            "serial_number, " \
                                                            "subject, state, " \
                                                            "created_at, " \
                                                            "expires_at, " \
                                                            "wrp_id, " \
                                                            "user_id)" \
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
            
            cursor.execute(insert_query, (pkcs12_certificate, serial_number, subject, state, created_at, expires_at, wrp_id, user_id,))
            
            connection.commit()
            
            extra = {'code'} 
            logger.info(f"Access Certificate successfully added. New Access Certificate ID: {cursor.lastrowid}")
            return cursor.lastrowid

    except pymysql.MySQLError as e:
        extra = {'code'} 
        logger.error(f"Error inserting Access Certificate: {e}")
    finally:
        if connection:
            cursor.close()
            connection.close()
            
## -registration_certificate-insert
def insert_registration_certificate(
    jwt_certificate,
    cbor_certificate,
    state,
    created_at,
    expires_at,
    intended_use_id,
    user_id
):
    try:
        connection = conn()
        if connection:
            cursor = connection.cursor()

            insert_query = """
                INSERT INTO registration_certificate (
                    jwt_certificate,
                    cbor_certificate,
                    state,
                    created_at,
                    expires_at,
                    intended_use_id,
                    user_id
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """

            cursor.execute(
                insert_query,
                (
                    jwt_certificate,
                    cbor_certificate,
                    state,
                    created_at,
                    expires_at,
                    intended_use_id,
                    user_id,
                ),
            )

            connection.commit()

            logger.info(
                f"Registration Certificate successfully added. "
                f"New Registration Certificate ID: {cursor.lastrowid}"
            )

            return cursor.lastrowid

    except pymysql.MySQLError as e:
        logger.error(f"Error inserting Registration Certificate: {e}")

    finally:
        if connection:
            cursor.close()
            connection.close()

def insert_credentials_with_claims(credentials, user_id):
    credential_ids = []

    try:
        with transaction() as cursor:
            for credential in credentials:
                credential_id = insert_credential(credential["format"], credential["meta"], user_id, cursor=cursor)

                for path in credential["paths"]:
                    insert_claim(credential_id, path, cursor=cursor)

                credential_ids.append(credential_id)
    except DuplicateError as e:
        raise DuplicateCredentialError(str(e)) from e

    logger.info(f"Credentials successfully added. IDs: {credential_ids}")
    return credential_ids

def get_claim(user_id):
    connection = conn()
    if connection is None:
        raise DatabaseError("Could not connect to the database")

    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT cl.id, cl.credential_id, cl.path
                FROM claim cl
                JOIN credential c ON c.id = cl.credential_id
                WHERE c.user_id = %s
                ORDER BY cl.credential_id, cl.id
                """,
                (user_id,),
            )
            rows = cursor.fetchall()

        result = []
        for claim_id, credential_id, path in rows:
            path_value, legacy = deserialize_stored_json(path, list)
            claim = {
                "claim_id": claim_id,
                "credential_id": credential_id,
                "path": path_value,
            }
            if legacy:
                logger.warning(f"Credential {credential_id}, claim {claim_id}: path stored in a legacy format")
                claim["legacy"] = True
            result.append(claim)

        return result

    except pymysql.MySQLError as e:
        logger.error(f"Error getting claims for user {user_id}: {e}")
        raise DatabaseError(str(e)) from e

    finally:
        connection.close()
