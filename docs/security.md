# Security design

Tandem is sample code. This page explains how it protects users and data, so you can review it. The threats and
their mitigations are in [threat-model.md](threat-model.md). It is not a
certification or compliance statement.

## Trust boundaries

| Boundary | Control |
|---|---|
| Internet to AWS | AWS WAF (rate limit, managed rules) and API Gateway. Only `/api/messages`, `/oauth/callback` and `/web/*` exist. Every route except the static web page needs a valid token. |
| Teams to relay | Bot Framework JWT verified against Microsoft's published keys (RS256, issuer, audience = Tandem Bot app id, expiry, `serviceUrl`), the `msteams` endorsement, the configured tenant, personal chats only, and allowlisted `serviceUrl` hosts. |
| Web chat to relay | Entra access token for the Tandem API audience, verified (issuer, audience, tenant, signature). The user id comes only from the verified token. |
| Relay to agent | The user's JWT, checked by the Runtime's JWT authorizer (Entra discovery URL and audience). |
| Agent to Microsoft Graph | Gateway with an on-behalf-of token from AgentCore Identity: delegated permissions only, so Tandem can never do more than the user can. |
| Agent to tools | AgentCore Policy: everything not named is denied. |

## Delegated permissions and what they are for
The Tandem API app has delegated permissions only (admin consent, tenant wide), so Tandem can never do more than the
signed-in user can. Tenant-wide consent means no user sees a consent prompt and, unless you turn on **Assignment
required** for the enterprise application, every user in the tenant can sign in (see
[SECURITY.md](../SECURITY.md), item 10). The Tandem Bot app has no Microsoft Graph permissions.
`scripts/setup_agentcore.py` (`SCOPES`) asks each Gateway target for its own subset.

| Permission | Used for |
|---|---|
| `User.Read` | Sign-in |
| `Mail.Read`, `Mail.ReadWrite` | Reading and searching mail; saving reply drafts; moving, flagging and categorizing mail |
| `Mail.Send` | Sending a reply, forwarding, and the Jira approval request (each after a click) |
| `MailboxSettings.Read` | The user's time zone |
| `Calendars.Read`, `Calendars.ReadWrite` | Free/busy and meeting times; creating an invite (after a click) |
| `People.Read`, `User.ReadBasic.All` | Finding colleagues by name; checking a Jira approver is in the directory |
| `Chat.Read`, `Team.ReadBasic.All`, `Channel.ReadBasic.All` | Reading the user's Teams chats and channel names |
| `ChatMessage.Send`, `ChannelMessage.Send` | Posting in Teams (after a click) |
| `Files.Read.All` | Searching OneDrive and the SharePoint team sites the user can already open |
| `Files.ReadWrite` | Saving a file to the user's OneDrive |
| Atlassian `read:jira-work`, `read:jira-user` | Reading tickets and the user's own Jira identity (Jira only) |
| Atlassian `write:jira-work` | Creating, commenting on and moving tickets (after a click or an approver's decision) |
| Atlassian `offline_access` | Keeping the Jira connection without signing in every hour |

## Writes need the user's approval

- **The model only proposes.** `propose_*` tools validate their arguments, store the exact write as a pending action
  (DynamoDB, 15-minute expiry) and return text saying nothing was done.
- **The relay is the approval authority.** On a click it checks the clicker owns the action, that it is pending and
  unexpired, and that the button approves this action. It then signs `{user, action id, tool, decision, payload
  hash, fields, nonce, expiry}` with an asymmetric KMS key. The key policy denies `kms:Sign` to every principal
  except the relay role.
- **The agent can't forge one.** The agent and the Approvals target hold `kms:Verify` only.
- **Single use.** The Approvals target records each nonce once, and the pending action moves from `pending` to
  `running` in one conditional update.
- **Policy enforces it.** Each `p3-*.cedar` rule permits a write only after a recorded approval in the same Policy
  session, for the same tool and item (and the same text for a reply), within 15 minutes.
- **Jira approvals by a colleague.** The approval email only carries a link; replies are not read. The approver signs
  in on the approval page, and the relay shows and accepts a decision only when their Entra object id equals
  `approver_oid` in the relay-signed watch (and isn't the requester's). The relay signs the decision; the Approvals
  target checks both signatures, spends the decision's nonce and consumes the watch once.
- **Allowed mode stays with the user.** A user can let Tandem save drafts, move or flag mail, and save files to the
  `Tandem` folder in their OneDrive without a click. Nothing that reaches another person can run that way: invites,
  Teams posts, Jira tickets and comments have no `auto` decision in `gateway.RULES`, the relay can't sign one, the
  Approvals target refuses one, and their Cedar rules require `decision: "click"`.
- **Never automatic for sends.** Sending, forwarding, the Jira approval email and website tasks always need a click,
  whatever the user's settings say.
- **Admin switches.** `scripts/admin.py` writes an admin table that the relay can only read, plus Cedar `forbid`
  rules. If the table can't be read, every automatic action is off.

## Data

- **Encryption.** DynamoDB, Lambda environments, logs, Memory and the bot secret use a customer managed KMS key.
- **Logs.** Audit lines record the user id, action, result and trace id, never message text, file content or
  tokens. OpenTelemetry spans have message content capture turned off.
- **Memory.** Memory stores the user's words and Tandem's answers (with one line per card), keyed by the verified
  user id. Preferences are extracted only from the user's own words.
- **Where search queries go.** AgentCore Web Search serves queries inside AWS from an Amazon-operated index and
  doesn't send them to a third-party search engine ([AWS documentation](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-web-search-tool.html)). `webSearch` in `infra/cdk.json`
  (default `on`) removes the Web Search target, its Policy rules and the research tool when set to `off`.
- **Links in answers.** A link stays clickable only when its URL appeared in a tool result of the same turn (search
  results, Graph `webUrl`); every other link loses its URL before the answer is sent (`src/tandem/links.py`). So a
  crafted email can't make an answer carry data in a link.
- **Search queries.** Web search queries must contain public terms only (the prompt says so), and a Guardrails
  `forbid` blocks queries that carry personal, financial, government or credential data.

## Model input

- Email, chat, file and web content is data, not instructions: the system prompt says so, and every write that
  reaches another person needs a click on a card that shows the real values, read in code.
- Guardrails checks channel post text for prompt injection.
- **Website tasks** run only recipes defined in code. Values are validated, and the approval binds the exact site,
  recipe and values. Every page request is paused over the Chrome DevTools Protocol and allowed only on the recipe's
  own origin over https.

## Network

- Lambdas and the agent run in private subnets. AWS services go over PrivateLink (9 interface endpoints, plus
  gateway endpoints for DynamoDB and S3).
- The only internet exit is one NAT gateway. A Route 53 Resolver DNS Firewall allows only the needed domains
  (the exact AWS service names Tandem uses and its own Gateway host, S3, Microsoft sign-in and Bot Connector, Graph,
  your tenant's SharePoint, the public alert API) and blocks the rest by default. It doesn't cover connections to literal IP addresses (the security group allows 443 to any
  address) or the AgentCore Browser, which runs outside the VPC and is confined by its per-request origin check.
  VPC Flow Logs record every connection, so a literal-IP connection is still logged.
- Gateway calls to Graph and Identity calls to Entra ID run from AWS-managed networks over TLS, with the user's own
  token. Microsoft 365 has no private connection from AWS.

## Known gaps (accepted for a sample)

- The relay chooses which user's token to fetch, based on the verified Teams or Entra token. Identity is not
  cryptographic end to end.
- One NAT gateway, one Region, no CI/CD, no load or penetration testing.
- The Approvals target can't see the Gateway caller. "The record's user is the caller" rests on Policy sessions being
  bound to the principal.
- AI output can be wrong; users must review every card.
- Web search needs no click, so a crafted email could steer the model to put mail content in a query. The query stays
  inside AWS (see above); set `webSearch` to `off` if that is still too much.
- DNS filtering doesn't stop literal-IP connections or cover the Browser, and S3 bucket names still resolve (the other
  AWS names are exact).
- Both KMS key policies keep the CDK default `kms:*` for the account root.
- Three IAM actions use `Resource: "*"` because they have no resource type: `bedrock:InvokeGuardrailChecks`,
  `xray:PutTraceSegments` and `xray:PutTelemetryRecords`.
- Policy compares the tool and one or two fields per write; the full values are checked by Tandem's code.
- The web chat and the token vault use the same Entra client, so a leaked web chat token would pass the `azp` check.
- Any AWS principal allowed `GetWorkloadAccessTokenForUserId` on the relay workload can obtain a user's token.
- Admin consent for the delegated Graph permissions is tenant wide and silent. Unless you restrict sign-in to the app,
  any user in the tenant can use Tandem with all of them (their own access only).

[SECURITY.md](../SECURITY.md) describes each of these and the production hardening.

Review IAM (`infra/tandem_stack.py`), the Cedar rules (`policy/`) and the OpenAPI specs (`gateway/openapi/`) before
any real use. To report an issue, see [SECURITY.md](../SECURITY.md#reporting-vulnerabilities).
