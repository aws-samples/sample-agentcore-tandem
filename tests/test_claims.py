# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import base64
import json
import secrets

import jwt
import pytest

from tandem.tokens import claims


def _segment(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def test_claims_reads_the_payload_of_a_jwt():
    token = jwt.encode({"oid": "u1", "tid": "t1", "azp": "app"}, secrets.token_bytes(32), algorithm="HS256")
    assert claims(token) == {"oid": "u1", "tid": "t1", "azp": "app"}


@pytest.mark.parametrize("bad", ["", "abc", "a.b", "a.b.c", f"{_segment({'alg': 'none'})}.!!!.x"])
def test_claims_refuses_what_is_not_a_jwt(bad):
    with pytest.raises(jwt.DecodeError):
        claims(bad)


def test_claims_refuses_a_payload_that_is_not_an_object():
    token = f"{_segment({'alg': 'none', 'typ': 'JWT'})}.{_segment(['not', 'an', 'object'])}.sig"
    with pytest.raises(jwt.DecodeError):
        claims(token)
