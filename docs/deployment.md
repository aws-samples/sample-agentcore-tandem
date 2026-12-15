# Deployment guide

This guide deploys Tandem into your own AWS account and Microsoft 365 tenant: one AWS CDK stack, `Tandem`, in
us-east-1. Run every command from the repository root unless a step says otherwise. Check the
[prerequisites](../README.md#prerequisites) first.

Use credentials for the target account in every terminal:

```bash
export AWS_PROFILE=<profile> AWS_REGION=us-east-1
```

## 1. Check the code

```bash
uv sync --frozen              # installs exactly the versions in uv.lock
uv run pytest tests -q        # no AWS needed; every test must pass
```

## 2. Microsoft Entra ID

### 2.1 Tandem API app registration

This app is what users sign in to. AgentCore Identity uses it for the on-behalf-of exchange to Microsoft Graph.

1. Entra admin center > App registrations > **New registration**: name **Tandem API**, single tenant. Note the
   **Application (client) ID**.
2. **Expose an API**: set the Application ID URI to `api://<Tandem API app id>`, and add the scope `access_as_user`
   (admins and users can consent).
3. **Manifest**: set `requestedAccessTokenVersion` (`accessTokenAcceptedVersion` in the old editor) to `2`.
4. **API permissions** > Microsoft Graph > **Delegated permissions** (never Application):
   `User.Read`, `User.ReadBasic.All`, `Mail.Read`, `Mail.ReadWrite`, `Mail.Send`, `MailboxSettings.Read`,
   `Calendars.Read`, `Calendars.ReadWrite`, `People.Read`, `Chat.Read`, `ChatMessage.Send`, `ChannelMessage.Send`,
   `Team.ReadBasic.All`, `Channel.ReadBasic.All`, `Files.Read.All`, `Files.ReadWrite`, `openid`, `profile`,
   `offline_access`. Then **Grant admin consent** and check that every row shows "Granted". The consent covers every
   user in the tenant, so no one sees a prompt. To limit who can sign in, open Enterprise applications > **Tandem API** >
   Properties, set **Assignment required** to Yes, and assign the users or groups that should use Tandem (see
   [SECURITY.md](../SECURITY.md), item 10).
5. **Certificates & secrets** > **New client secret**. Copy the **Value** (not the Secret ID). It goes into AgentCore
   Identity in step 4 and nowhere else.

### 2.2 Tandem Bot app registration

This app is the Teams bot's identity. The relay also uses it to confirm who completed a sign-in.

1. **New registration**: name **Tandem Bot**, single tenant. Note the **Application (client) ID**.
2. **New client secret**. Copy the **Value**; it goes into AWS Secrets Manager in step 6.
3. Its redirect URI is added in step 6, once the stack exists.

## 3. Settings

Edit `infra/cdk.json`. Every `REPLACE_...` value must be set. The deploy stops with the name of any setting that is
missing or still a placeholder.

| Setting | Value |
|---|---|
| `tenantId` | Your Entra tenant id (Entra admin center > Overview > Tenant ID) |
| `tandemApiAudience` | `api://<Tandem API app id>` |
| `botAppId`, `vpcBotAppId` | The Tandem Bot app id (both keys, same value) |
| `approverDomain` | Your company mail domain, for example `contoso.com`. Only addresses in this domain can be asked to approve a Jira ticket. |
| `vpcZones` | Two zone **names**, comma-separated, whose zone **ids** are `use1-az1`, `use1-az2`, `use1-az4` or `use1-az6` (`use1-az6` only on Runtime platform version V2). Names map to different ids in every account; list them with `aws ec2 describe-availability-zones --region us-east-1 --query 'AvailabilityZones[].[ZoneName,ZoneId]' --output table`. |
| `vpcCidr` | A /16 that doesn't overlap your networks (default `10.40.0.0/16`) |
| `dnsFirewallAction` | `BLOCK` (default): only allowlisted names resolve. `ALERT` logs instead of blocking; use it only while you look for a missing name (troubleshooting). |
| `sharepointTenant` | Required. The first part of your SharePoint address (`contoso` for `contoso.sharepoint.com`). The DNS Firewall allows only `contoso.sharepoint.com` and `contoso-my.sharepoint.com` (OneDrive uploads), never any other tenant's SharePoint. |
| `webSearch` | `on` (default) or `off`. Off removes the Web Search target, its Policy rules and the research tool. |
| `alarmEmail` | An operator address for failed-request alarms, or empty. AWS sends a confirmation link after the deploy. |
| `supportUrl` | A `https://` or `mailto:` link shown as **Get help** on failure cards, or empty |
| `modelId` | Default `us.anthropic.claude-haiku-5-5`. It must be a `us.` inference profile. |
| `policyMode` | Keep `ENFORCE`: a write without the user's approval is denied. `LOG_ONLY` only logs. |
| `runtimeIdleSeconds`, `logRetentionDays` | Agent session idle timeout (default 900) and log retention in days (30, 90, 180 or 365) |
| `jiraCloudId`, `jiraSiteUrl` | Empty unless you connect Jira (section 11) |

## 4. AgentCore Identity (before the stack)

```bash
export TANDEM_TENANT_ID=<tenant id> TANDEM_MS_CLIENT_ID=<Tandem API app id>
read -rs TANDEM_MS_CLIENT_SECRET && export TANDEM_MS_CLIENT_SECRET     # paste the Tandem API secret Value
uv run python scripts/setup_identity.py
unset TANDEM_MS_CLIENT_SECRET
```

It creates the OAuth2 credential provider `tandem-microsoft` and prints its **callback URL**. Add that URL to the
**Tandem API** app as a **Web** redirect URI (Authentication > Add a platform > Web).

## 5. Deploy the stack

```bash
cd infra
cdk bootstrap aws://<account id>/us-east-1        # once per account and Region
cdk deploy Tandem --outputs-file ../cdk-outputs.json
cd ..
```

It takes about 15 minutes. The outputs are in `cdk-outputs.json` and the CloudFormation console. The ones you need
next are `MessagingEndpoint`, `CallbackUrl`, `WebUrl`, `BotSecretArn` and `PolicyEngineId`.

## 6. Connect Microsoft to the stack

1. **Store the bot secret in Secrets Manager.** Type or paste it at the prompt, so it never lands in a file or your
   shell history:
   ```bash
   read -rs BOT_SECRET && aws secretsmanager put-secret-value --secret-id <BotSecretArn> \
     --secret-string "$BOT_SECRET" && unset BOT_SECRET
   ```
2. **Tandem Bot** app > Authentication > add a **Web** redirect URI = `CallbackUrl`.
3. **Tandem API** app > Authentication > add a **Single-page application** redirect URI = `WebUrl`.
4. **Azure Bot.** In the Azure portal, go to Create a resource > **Azure Bot**:
   - pricing tier **F0**, type of app **Single Tenant**, creation type **Use existing app registration**;
   - app id: the Tandem Bot app id; app tenant id: your tenant.

   Then open the bot. Under Configuration, set the messaging endpoint to `MessagingEndpoint`. Under Channels,
   choose **Microsoft Teams** and **Apply**. With the Azure CLI:
   ```bash
   az bot create -g <resource group> -n <bot name> --app-type SingleTenant --appid <Tandem Bot app id> \
     --tenant-id <tenant id> --endpoint <MessagingEndpoint> --sku F0
   az bot msteams create -g <resource group> -n <bot name>
   ```

## 7. Gateway targets and Policy rules

```bash
TANDEM_TENANT_ID=<tenant id> uv run python scripts/setup_agentcore.py --dry-run    # what it will do
TANDEM_TENANT_ID=<tenant id> uv run python scripts/setup_agentcore.py
```

The script creates or updates the Microsoft Graph Gateway targets from `gateway/openapi/`, then the Cedar rules from
`policy/`. It then waits until every rule is `ACTIVE`: 16 rules without Jira. If the AgentCore Policy analyzer
rejects a rule, the script stops and prints the analyzer's reason. Until this step has run, the policy engine has no
permit rules, so every tool call is denied.

Run it again after any change to an OpenAPI spec or a Cedar file. It creates and updates rules but doesn't delete
them. If you remove a file, delete its rule with `aws bedrock-agentcore-control delete-policy`.

## 8. Teams app

```bash
TANDEM_BOT_APP_ID=<Tandem Bot app id> TANDEM_COMPANY_DOMAIN=<company domain> uv run python scripts/make_teams_app.py
```

In Teams, go to Apps > Manage your apps > Upload an app > **Upload a custom app**, and choose
`teams/tandem-teams-app.zip`. To publish it for everyone, use the Teams admin center instead. You can edit the names
and texts in `teams/manifest.json` first.

## 9. Check it

| # | Check | Expected |
|---|---|---|
| 9.1 | `curl -s -o /dev/null -w '%{http_code}' -X POST <MessagingEndpoint> -d '{}'`, and the same for `<WebUrl>/chat` | `401` for both |
| 9.2 | In Teams, say `hi` to Tandem, and sign in when the card asks (once) | The start card, then an answer |
| 9.3 | `TANDEM_USER_OID=<your object id> uv run python scripts/smoke.py` (object id: `az ad user show --id <you@domain> --query id -o tsv`) | All PASS |
| 9.4 | Open `WebUrl`, sign in, ask a question, refresh the page | The answer, then "Earlier in this chat" after the refresh |
| 9.5 | Use Tandem for a few minutes (Teams, web chat, a draft, a file), then read the DNS Firewall query log group (its name starts with `Tandem-DnsQueryLogs`) | No `BLOCK` lines for a name Tandem needs. If one is blocked, see [troubleshooting](troubleshooting.md). |
| 9.6 | If `alarmEmail` is set, confirm the subscription email | "Subscription confirmed" |

## 10. Run and change

| Task | How |
|---|---|
| Deploy a code change | `uv run pytest tests -q`, then `cd infra && cdk diff Tandem` (read it), then `cdk deploy Tandem`. Then run `TANDEM_USER_OID=<id> uv run python scripts/stop_sessions.py` so warm agent sessions start on the new code. |
| Change a Policy rule or an OpenAPI spec | Edit `policy/*.cedar` or `gateway/openapi/*.yaml`, run the tests, then rerun step 7 |
| Admin switches | `uv run python scripts/admin.py show`. `uv run python scripts/admin.py set --no-auto post_teams --disabled file_write` makes Teams posts always ask and turns file saving off for everyone. `admin.py set` with no options clears both. Categories: `save_draft`, `create_invite`, `post_teams`, `jira_ticket`, `file_write`, `organize_email`. |
| Rotate a client secret | Tandem API: rerun step 4. Tandem Bot: rerun step 6.1. |
| Add a capability | [adding-a-tool.md](adding-a-tool.md) |
| Logs | Relay `/aws/lambda/tandem-relay`, jobs `/aws/lambda/tandem-jobs`, agent `/aws/bedrock-agentcore/runtimes/<runtime id>-DEFAULT`, the DNS query logs, and the `tandem-usage` CloudWatch dashboard. Audit lines carry `action`, `result` and `trace_id`, never message text. |
| Remove everything | [Clean up](../README.md#clean-up) |

## 11. Jira (optional)

The Jira tools are built and unit tested. Without Jira, Tandem shows a ticket preview card and says no ticket is
created. To connect Jira Cloud:

1. Create an Atlassian OAuth 2.0 (3LO) app with the scopes `read:jira-work`, `write:jira-work`, `read:jira-user`
   and `offline_access`.
2. Run `setup_identity.py` with `TANDEM_ATLASSIAN_CLIENT_ID` and `TANDEM_ATLASSIAN_CLIENT_SECRET` set, and add the
   printed callback URL to the Atlassian app.
3. Set `jiraCloudId` and `jiraSiteUrl` in `infra/cdk.json`, then deploy.
4. Run `setup_agentcore.py` with `TANDEM_JIRA_CLOUD_ID` set. It adds the Jira target and the Jira rules.

Each user connects Jira once, from a card. If something fails, see [troubleshooting.md](troubleshooting.md).

**Approvals.** When a user asks a colleague to approve a ticket move, Tandem emails the colleague a link to the web
chat page (`WebUrl`). The colleague signs in with their work account and clicks Approve or Reject. The relay shows the
request only to the approver named in the relay-signed approval request, signs their decision with its KMS key, and
the ticket moves once. Replies to the email are not read. The approver uses the same `WebUrl` redirect URI as the web
chat, so no extra app registration step is needed.
