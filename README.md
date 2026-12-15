# Tandem: a Microsoft 365 assistant on Amazon Bedrock AgentCore

Tandem is a personal productivity agent that employees use from **Microsoft Teams** or a **web chat**. It reads and
writes Microsoft 365 **as the signed-in user**: it drafts and forwards email, finds meeting times and sends invites,
searches mail, files and Teams chats, creates Word, Excel and PowerPoint files, and posts in Teams. It also researches
the web, fills a form on an approved website in a cloud browser, and watches a public policy document for changes.

Nothing Tandem writes reaches another person without the user's click on a card that shows the exact values. Users
can let it save drafts, sort their mail and save files to a Tandem folder in their own OneDrive without asking.
**Amazon Bedrock AgentCore Policy** enforces the approvals: each write is permitted once, only after a relay-signed
approval for the same tool and item, and Tandem's code checks the full approved values before it writes.

> **Sample code.** This project is for demonstration and learning. It is not production ready: review it with your
> security, privacy and compliance teams. Use a Microsoft 365 test tenant with synthetic data only: no real employee
> or customer content, no protected health information (PHI), and no medical decisions. See [Security](#security)
> and [Limitations](#limitations).

## Contents

- [What it does](#what-it-does)
- [Architecture](#architecture)
- [How approvals work](#how-approvals-work)
- [Prerequisites](#prerequisites)
- [Deploy](#deploy)
- [Try it](#try-it)
- [Clean up](#clean-up)
- [Cost](#cost)
- [Security](#security)
- [Limitations](#limitations)
- [Project layout](#project-layout)

## What it does

| Area | What the user can ask | What needs a click |
|---|---|---|
| Email | Summarise threads, draft a reply, forward, flag, categorise or move a message | Saving a draft, sending, forwarding, flagging or moving |
| Calendar | Find a time for named people (free/busy, the user's time zone), prepare an invite | Creating the event |
| Files | Search OneDrive and SharePoint team sites; create Word, Excel and PowerPoint files (AgentCore Code Interpreter) | Saving the file to OneDrive |
| Teams | Read chats and channels, find a chat with a person, prepare a post | Posting |
| Research | Web search with sources; multi-search research with a fixed search budget (AgentCore Web Search) | No (read only) |
| Website task | Fill and submit a form on one approved website in **AgentCore Browser** (example: the httpbin.org test form) | Submitting |
| Alerts | "Watch LCD L34425": an hourly check of a public data source (example: the US CMS Medicare Coverage Database), with a notice in Teams or the web chat when the document changes | No (the rule is the user's own) |
| Control | Cancel open approvals ("cancel"); let Tandem save drafts, sort mail and save files to a Tandem folder in OneDrive without asking; reopen an earlier web chat | Settings change only from the Settings card |
| Admin | Switch whole action types off, or force "ask first", for everyone (`scripts/admin.py`) | Applies to the next action, no deploy |
| Jira (optional) | Create and track tickets; ask a colleague to approve a ticket move through a link they open with their work account | Creating or changing a ticket, sending the approval request |

Anything that reaches another person always asks, whatever the user's settings say: sending or forwarding email,
meeting invites (Microsoft Graph emails every attendee), Teams posts, Jira tickets and comments, and approval
requests. Only actions that stay in the user's own mailbox or OneDrive can run without a click.

## Architecture

![Tandem architecture](docs/architecture.png)

The editable source is [`docs/architecture.drawio`](docs/architecture.drawio).

1. Employees use Tandem in **Microsoft Teams** (through an **Azure Bot**) or in the **web chat**, and sign in once
   with their Entra ID work account.
2. **AWS WAF** and **Amazon API Gateway** front Teams, the web chat and the Jira approval page. The AgentCore Runtime
   and Gateway endpoints are AWS endpoints that accept only a valid user token issued to the Tandem API app.
3. The relay function on **AWS Lambda** (private subnet) checks every request: the Bot Framework token for Teams, or
   the Entra token for the web chat. It fetches the user's own token from **AgentCore Identity** and invokes the agent on
   **AgentCore Runtime** over **AWS PrivateLink**.
4. The agent (**Strands Agents**) uses **Claude on Amazon Bedrock**, the conversation and the user's preferences in
   **AgentCore Memory**, **Code Interpreter** for Office files and **Browser** for website tasks.
5. Every Microsoft 365, Jira and web search call goes through **AgentCore Gateway** (Code Interpreter and Browser
   are called directly, and file bytes go straight to the OneDrive upload URL). **AgentCore Policy** checks it: named reads are allowed, each
   write is allowed once after the user's signed approval, and **Amazon Bedrock Guardrails** keeps personal data out
   of web searches.
6. The Gateway gets an on-behalf-of token from AgentCore Identity and calls **Microsoft Graph as the user**. The
   model never sees a token.
7. State lives in **Amazon DynamoDB**, the bot secret in **AWS Secrets Manager**, all encrypted with a customer
   managed **AWS KMS** key. **Amazon EventBridge Scheduler** runs the hourly alert check.
8. Tandem's own outbound calls (Teams replies, sign-in checks, the public alert source) leave through one **NAT
   gateway** with an **Amazon Route 53 Resolver DNS Firewall** allowlist. **Amazon CloudWatch** holds logs, an alarm and a
   usage dashboard.

More detail: [docs/architecture.md](docs/architecture.md).

## How approvals work

1. The model calls a `propose_*` tool. Code stores the exact write as a pending action and shows a card. Nothing is
   written.
2. The user clicks. The relay checks that the clicker owns the action, that it is still pending and unexpired, and
   that the button approves it. It then signs the approval with a KMS key only the relay role can use.
3. The agent records the approval through the `Approvals___record_approval` Gateway tool (a Lambda target that
   verifies the signature and spends a single-use nonce), then makes the one write in the same Policy session.
4. Cedar rules in AgentCore Policy permit that write only if a matching approval was recorded in the same session,
   for the same tool and item, within 15 minutes. A write the model tries on its own is denied.

Details and the threat model: [docs/security.md](docs/security.md).

## Prerequisites

### AWS

| Need | Detail |
|---|---|
| Account | A non-production AWS account and an IAM principal that can create IAM roles, AWS KMS keys, AWS Lambda functions, Amazon API Gateway, AWS WAF, Amazon VPC, Amazon Route 53 Resolver, Amazon DynamoDB, Amazon EventBridge Scheduler, Amazon SQS, Amazon SNS, AWS Secrets Manager and Amazon Bedrock AgentCore resources in **us-east-1**. Check that no service control policy blocks them. |
| Model access | Amazon Bedrock access to **Anthropic Claude Haiku 5.5** through the `us.` cross-Region inference profile (us-east-1, us-east-2, us-west-2). The first use of an Anthropic model asks for a short use-case form in the Bedrock console. |
| Quotas | One free Elastic IP in us-east-1 (for the NAT gateway) and room for one more VPC. |
| Availability Zones | AgentCore Runtime in VPC mode supports the zone ids `use1-az1`, `use1-az2`, `use1-az4` and `use1-az6` (`use1-az6` only on Runtime platform version V2, see the [AgentCore VPC guide](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agentcore-vpc.html)). You pick two zone **names** that map to these ids in your account (see the deployment guide). |

### Microsoft 365, Entra ID and Azure

| Need | Detail |
|---|---|
| Tenant | A Microsoft 365 test tenant with Exchange Online, Teams and SharePoint, and test users with licences. |
| Entra ID | Rights to register applications and grant **admin consent** for delegated Microsoft Graph permissions (Application Administrator or Global Administrator). |
| Azure | An Azure subscription for the **Azure Bot** resource (the free F0 tier is enough). |
| Teams | Permission to upload a custom app. If "Upload a custom app" is missing, allow it in the Teams admin center under Teams apps > Setup policies > Upload custom apps. |

### Tools on your machine

- Python 3.13 and [uv](https://docs.astral.sh/uv/) 0.12.0 (the tested version; the Docker fallback bundling installs `uv==0.12.0`)
- Node.js 22 or later and the AWS CDK CLI (`npm install -g aws-cdk@2.1143.0`, the tested version)
- AWS CLI v2
- Azure CLI (optional, for the Azure Bot)
- No Docker: the CDK app packages the Lambdas and the agent with uv.

Check the code first, no AWS needed: `uv sync --frozen && uv run pytest tests -q`. Always install from the committed
`uv.lock` (`--frozen`): it pins every dependency with hashes, and the deploy bundles only those hash-checked versions.

## Deploy

Allow about two hours for a first deployment. The full guide, with every setting and portal step, is
[docs/deployment.md](docs/deployment.md). In short:

1. **Register two Entra apps.**
   - **Tandem API**: exposes the scope `access_as_user`, has delegated Microsoft Graph permissions (with admin
     consent) and a client secret.
   - **Tandem Bot**: single tenant, with a client secret.
2. **Fill in `infra/cdk.json`.** Every `REPLACE_...` value: the tenant id, `api://<Tandem API app id>`, the Tandem Bot
   app id and your mail domain. The deploy stops and names any placeholder still left.
3. **Create the AgentCore Identity provider:**
   ```bash
   export AWS_PROFILE=<profile> AWS_REGION=us-east-1
   export TANDEM_TENANT_ID=<tenant id> TANDEM_MS_CLIENT_ID=<Tandem API app id>
   read -rs TANDEM_MS_CLIENT_SECRET && export TANDEM_MS_CLIENT_SECRET   # paste the secret value
   uv run python scripts/setup_identity.py && unset TANDEM_MS_CLIENT_SECRET
   ```
   Add the callback URL it prints to the Tandem API app as a **Web** redirect URI.
4. **Deploy the stack** (about 15 minutes):
   ```bash
   cd infra && cdk bootstrap aws://<account id>/us-east-1 && cdk deploy Tandem --outputs-file ../cdk-outputs.json && cd ..
   ```
5. **Connect Microsoft to the stack.** Put the Tandem Bot secret into Secrets Manager (`BotSecretArn`). Add the
   redirect URIs: `CallbackUrl` as **Web** on Tandem Bot, and `WebUrl` as **Single-page application** on Tandem API.
   Create the Azure Bot with the messaging endpoint `MessagingEndpoint`, and turn on its Teams channel.
6. **Create the Gateway targets and Policy rules:**
   ```bash
   TANDEM_TENANT_ID=<tenant id> uv run python scripts/setup_agentcore.py
   ```
   It waits until every rule is `ACTIVE` (16 without Jira) and stops with the reason if one is rejected. Until it has
   run, every tool call is denied.
7. **Build and upload the Teams app:**
   ```bash
   TANDEM_BOT_APP_ID=<Tandem Bot app id> TANDEM_COMPANY_DOMAIN=<your domain> uv run python scripts/make_teams_app.py
   ```
   In Teams: Apps > Manage your apps > Upload an app > Upload a custom app > `teams/tandem-teams-app.zip`.
8. **Check it.** Say `hi` to Tandem in Teams and sign in when the card asks (once). Open `WebUrl` for the web chat.
   Then run `TANDEM_USER_OID=<your Entra object id> uv run python scripts/smoke.py`.

## Try it

- "What needs my attention today? Check my email, calendar and Teams chats."
- "Draft a reply to the latest email from Sarah: thanks, I'll send the deck by Monday." Then click **Save as draft**.
- "Find 45 minutes next week for me, Raj and Sarah." Then pick a time and click **Approve**.
- "Find the Q4 planning spreadsheet in SharePoint."
- "What did Raj say to me in Teams?" then "Reply to Raj: 14:45 works."
- "Research what changed recently in Medicare coverage for MRI of the head and neck."
- "Fill in the httpbin test pizza order form: name Test User, size small, toppings cheese."
- "Watch LCD L34425 for changes." then "my alerts".
- `cancel` while an approval card is open; `menu` and then **Settings**.

## Clean up

```bash
cd infra && cdk destroy Tandem
```

The DynamoDB tables and the two KMS keys are kept on purpose (`RemovalPolicy.RETAIN`). Delete the tables and schedule
the keys for deletion yourself. Also delete:
- the AgentCore credential provider `tandem-microsoft`, and the Policy rules named `tandem_*` if `cdk destroy` reports
  that the policy engine is not empty;
- the Azure Bot, both Entra app registrations, and the Teams app.

## Cost

Rough figures at us-east-1 list prices; check the [AWS Pricing Calculator](https://calculator.aws/) for yours.

- **Fixed, while deployed: about USD 170 a month.** Most of it is the 9 VPC interface endpoints in two Availability
  Zones (about USD 130) and the NAT gateway (about USD 33). WAF, KMS, Secrets Manager, CloudWatch and an idle
  AgentCore Runtime add a few dollars.
- **Per request:** Claude Haiku 5.5 tokens, AgentCore Runtime, Gateway, Policy, Memory and Web Search usage, and
  Lambda. Prompt caching is on, so the repeated system prompt and tool list are billed at the cached rate.
- **Microsoft:** the Azure Bot F0 tier is free; Microsoft 365 licences are yours.

Remove the stack when you are not using it.

## Security

- **The user's own permissions only.** Graph calls use delegated, on-behalf-of tokens. The Tandem API app has no
  Graph application permissions.
- **Approval before anything reaches another person.** The approval is relay-signed (KMS) and single use, and
  AgentCore Policy enforces it. Only drafts, mail moves and flags, and files in the Tandem folder can run without a
  click, if the user allows it. A Jira approver decides on the approval page after signing in. Admin switches add
  Cedar `forbid` rules.
- **Fail closed.** With no Policy rules, every tool call is denied. If the admin settings can't be read, every
  automatic action is off. A rule the Policy analyzer rejects stops the setup script.
- **Network.** Lambdas and the agent run in private subnets, AWS services go over PrivateLink, and the only exit is
  one NAT gateway with a DNS Firewall allowlist. Gateway calls to Microsoft Graph and Identity calls to Entra leave
  from AWS-managed networks over TLS.
- **Data.** A customer managed KMS key encrypts DynamoDB, Secrets Manager, AgentCore Memory and Gateway, Amazon SQS,
  Amazon SNS, Lambda environments and every log group. Traces carry no message content, and audit logs carry ids and
  outcomes, never message text.
- **Model input.** Email, chat and file content is treated as data, not instructions. Guardrails screens web search
  queries and some post text. Web search queries stay inside AWS (Amazon-operated index), and `webSearch: off` turns
  web search off. A link in an answer stays clickable only when a tool returned it.

Read [SECURITY.md](SECURITY.md) before you deploy: it lists the accepted risks (web search and prompt injection, what
DNS filtering doesn't cover, KMS root permissions, partial Policy binding) and the hardening to do before any real use. Also review IAM, the
Cedar rules (`policy/`), the OpenAPI specs (`gateway/openapi/`), the [security design](docs/security.md) and the
[threat model](docs/threat-model.md) with your
security team. To report a security issue, follow [SECURITY.md](SECURITY.md#reporting-vulnerabilities).

## Limitations

- One environment, one NAT gateway (a single Availability Zone dependency), and no CI/CD pipeline.
- us-east-1 only (AgentCore Runtime VPC mode and the `us.` model profile).
- The relay decides which user's token to fetch, based on the verified Teams or Entra token. Identity is not
  cryptographic end to end.
- Tandem uses a large language model, and its answers and drafts can be wrong. Users must review every card.
- The website task has one example recipe and no hand-back for sign-in or payment.
- The alert example watches one public data source. Microsoft Search indexes new SharePoint files after a few minutes.
- AgentCore and Microsoft Graph behaviour change over time: check current documentation.

## Project layout

| Path | What it is |
|---|---|
| `infra/` | AWS CDK app (`app.py`), the stack (`tandem_stack.py`), and settings in `cdk.json` |
| `src/tandem/` | The agent on AgentCore Runtime: prompt, tools, approvals path, Memory, cards, state, alerts, browser recipes |
| `bot/` | Relay Lambda (Teams and web chat entry, sign-in, approvals) and the web chat page |
| `lambdas/` | The Approvals Gateway target and the scheduled job (hourly alerts) |
| `gateway/openapi/` | Curated Microsoft Graph and Jira OpenAPI specs: the Gateway targets |
| `policy/` | AgentCore Policy rules (Cedar) |
| `scripts/` | Identity, Gateway and Policy setup, Teams app package, admin switches, smoke test |
| `teams/` | Teams app manifest and icons |
| `tests/` | Unit, infrastructure and web tests (no AWS needed) |
| `docs/` | Deployment guide, architecture, security design, adding a tool, troubleshooting |

To add a capability, see [docs/adding-a-tool.md](docs/adding-a-tool.md).

## Related

- [aws-samples/sample-agentcore-ms-teams](https://github.com/aws-samples/sample-agentcore-ms-teams): focused demos of
  AgentCore agents in Microsoft Teams (conversational, on-behalf-of, notifications, meetings).
- [Amazon Bedrock AgentCore documentation](https://docs.aws.amazon.com/bedrock-agentcore/)
- [Strands Agents](https://strandsagents.com/)

## Third-party software

The web chat includes the Microsoft Authentication Library for JavaScript (`msal-browser`) and the Adaptive Cards
renderer (`adaptivecards`), both under the MIT License. Their licences and sources are in `bot/web/static/`.

## Security issue notifications

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
