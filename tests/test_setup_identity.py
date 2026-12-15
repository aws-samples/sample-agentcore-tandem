# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""scripts/setup_identity.py: the Microsoft and Atlassian credential providers come from environment
variables only, fail fast when one is missing, and no secret is printed (component happy path).
The values below are test placeholders, not credentials."""
import boto3
import pytest

from scripts import setup_identity as setup

ENV = {"TANDEM_MS_CLIENT_ID": "ms-client-id-test", "TANDEM_MS_CLIENT_SECRET": "ms-secret-test-value",  # nosec B105
       "TANDEM_TENANT_ID": "99999999-0000-0000-0000-000000000000",
       "TANDEM_ATLASSIAN_CLIENT_ID": "atl-client-id-test", "TANDEM_ATLASSIAN_CLIENT_SECRET": "atl-secret-test-value"}  # nosec B105


@pytest.fixture
def env(monkeypatch):
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("TANDEM_MICROSOFT_PROVIDER", raising=False)
    monkeypatch.delenv("TANDEM_ATLASSIAN_PROVIDER", raising=False)
    return monkeypatch


def test_providers_are_built_from_environment_variables(env):
    (ms_name, ms_vendor, ms), (atl_name, atl_vendor, atl) = setup.providers()
    assert (ms_name, ms_vendor) == ("tandem-microsoft", "MicrosoftOauth2")
    assert ms == {"microsoftOauth2ProviderConfig": {"clientId": ENV["TANDEM_MS_CLIENT_ID"],
                                                    "clientSecret": ENV["TANDEM_MS_CLIENT_SECRET"],
                                                    "tenantId": ENV["TANDEM_TENANT_ID"]}}
    assert (atl_name, atl_vendor) == ("tandem-atlassian", "AtlassianOauth2")
    assert atl == {"atlassianOauth2ProviderConfig": {"clientId": ENV["TANDEM_ATLASSIAN_CLIENT_ID"],
                                                     "clientSecret": ENV["TANDEM_ATLASSIAN_CLIENT_SECRET"]}}
    env.setenv("TANDEM_MICROSOFT_PROVIDER", "tandem-ms-2")
    assert setup.providers()[0][0] == "tandem-ms-2"


@pytest.mark.parametrize("missing", sorted(set(ENV) - {"TANDEM_ATLASSIAN_CLIENT_ID"}))
def test_a_missing_variable_fails_fast(env, missing):
    env.delenv(missing)
    with pytest.raises(SystemExit, match=missing):
        setup.providers()


def test_without_an_atlassian_client_id_only_microsoft_is_set_up(env):
    env.delenv("TANDEM_ATLASSIAN_CLIENT_ID")
    env.delenv("TANDEM_ATLASSIAN_CLIENT_SECRET")
    assert [vendor for _, vendor, _ in setup.providers()] == ["MicrosoftOauth2"]


class NotFound(Exception):
    pass


class FakeIdentityControl:
    """bedrock-agentcore-control provider calls; the Microsoft provider exists already."""

    class exceptions:
        ResourceNotFoundException = NotFound

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    def get_oauth2_credential_provider(self, name):
        if name != "tandem-microsoft":
            raise NotFound(name)
        return {"name": name}

    def create_oauth2_credential_provider(self, **request):
        self.calls.append(("create", request))
        return {"callbackUrl": f"https://bedrock-agentcore.us-east-1.amazonaws.com/identities/oauth2/callback/{request['name']}"}

    def update_oauth2_credential_provider(self, **request):
        self.calls.append(("update", request))
        return {"callbackUrl": f"https://bedrock-agentcore.us-east-1.amazonaws.com/identities/oauth2/callback/{request['name']}"}


def test_main_updates_the_existing_provider_creates_the_other_and_prints_no_secret(env, monkeypatch, capsys):
    control = FakeIdentityControl()
    monkeypatch.setattr(boto3, "client", lambda name, region_name=None: control if (
        name, region_name) == ("bedrock-agentcore-control", "us-east-1") else pytest.fail(name))
    setup.main()
    assert [(verb, req["name"], req["credentialProviderVendor"]) for verb, req in control.calls] == [
        ("update", "tandem-microsoft", "MicrosoftOauth2"), ("create", "tandem-atlassian", "AtlassianOauth2")]
    out = capsys.readouterr().out
    assert "callback/tandem-microsoft" in out and "callback/tandem-atlassian" in out
    assert ENV["TANDEM_MS_CLIENT_SECRET"] not in out and ENV["TANDEM_ATLASSIAN_CLIENT_SECRET"] not in out
