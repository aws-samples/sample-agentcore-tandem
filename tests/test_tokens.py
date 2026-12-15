# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import pytest

from tandem import config, tokens
from tests.fakes import ALICE, BOB, TENANT, user_jwt

SETTINGS = config.load(env={"TANDEM_TABLE_NAME": "tandem-state", "TANDEM_TENANT_ID": TENANT,
                            "TANDEM_API_AUDIENCE": "api://c0c0a11e-0000-4000-8000-00000000a0a0",
                            "TANDEM_CALLBACK_URL": "https://api.test/prod/oauth/callback"})


class FakeIdentity:
    """boto3 bedrock-agentcore data plane, token vault calls only."""

    def __init__(self, vault: dict[str, str]):
        self.vault, self.calls = vault, []

    def get_workload_access_token_for_user_id(self, workloadName, userId):
        self.calls.append(("wat", workloadName, userId))
        return {"workloadAccessToken": f"wat-{userId}"}

    def get_resource_oauth2_token(self, **kwargs):
        self.calls.append(("token", kwargs))
        user = kwargs["workloadIdentityToken"].removeprefix("wat-")
        if user in self.vault:
            return {"accessToken": self.vault[user]}
        return {"authorizationUrl": "https://login.test/authorize?x=1", "sessionUri": "urn:session:abc"}


def test_no_token_gives_sign_in_url():
    client = FakeIdentity({})
    with pytest.raises(tokens.SignInRequired) as need:
        tokens.TandemTokens(client, SETTINGS).get(ALICE)
    assert need.value.url.startswith("https://") and need.value.session_uri == "urn:session:abc"
    request = client.calls[1][1]
    assert request["oauth2Flow"] == "USER_FEDERATION"
    # GUID form so Entra can refresh a token the app requests for itself (AADSTS90009 with api://)
    assert request["scopes"] == ["c0c0a11e-0000-4000-8000-00000000a0a0/access_as_user", "offline_access"]
    assert request["resourceOauth2ReturnUrl"] == "https://api.test/prod/oauth/callback"


def test_token_for_the_user_is_returned_and_another_users_token_is_refused():
    good = user_jwt(ALICE)
    assert tokens.TandemTokens(FakeIdentity({ALICE: good}), SETTINGS).get(ALICE) == good
    with pytest.raises(tokens.TokenMismatch):
        tokens.TandemTokens(FakeIdentity({ALICE: user_jwt(BOB)}), SETTINGS).get(ALICE)


def test_a_token_in_its_last_minutes_is_waited_out_and_fetched_again():  # live: "Ineffectual token" at the Gateway
    import time as _t
    from tandem import tokens as tk
    now = _t.time()
    old, new = user_jwt(ALICE, exp_in=40), user_jwt(ALICE, exp_in=3600)
    issued = iter([old, new])

    class Client:
        def get_workload_access_token_for_user_id(self, **_):
            return {"workloadAccessToken": "wat"}

        def get_resource_oauth2_token(self, **_):
            return {"accessToken": next(issued)}

    slept = []
    got = tk.TandemTokens(Client(), SETTINGS, sleep=slept.append, clock=lambda: now).get(ALICE)
    assert got == new and len(slept) == 1 and 40 <= slept[0] <= 50
    fresh = tk.TandemTokens(type("C", (Client,), {"get_resource_oauth2_token": lambda self, **_: {"accessToken": new}})(),
                          SETTINGS, sleep=slept.append, clock=lambda: now)
    assert fresh.get(ALICE) == new and len(slept) == 1  # a token with time left is used at once
