# Architecture

![Tandem architecture](architecture.png)

## Components

| Component | Service | Role |
|---|---|---|
| Teams channel | Azure Bot (F0), Teams app | Delivers Teams messages to `POST /api/messages`; Tandem replies through the Bot Connector |
| Web chat | Static page served by the relay, MSAL.js | Signs the user in to the Tandem API app (Entra ID) and calls `/web/*` with the user's token |
| Entry | AWS WAF, Amazon API Gateway (REST) | The only public surface: rate limit and managed rules, then the relay |
| Relay | AWS Lambda (private subnet) | Verifies the Bot Framework or Entra token, fetches the user's own token from AgentCore Identity, starts an async job, invokes the agent, signs approvals with KMS, holds the web chat and alert inbox |
| Agent | AgentCore Runtime (VPC mode), Strands Agents, Claude Haiku 5.5 | Answers, proposes writes as cards, runs the approved-write path (no model) |
| Tools | AgentCore Gateway (MCP) | Curated Microsoft Graph OpenAPI targets (mail, calendar, files, people, search, Teams), Web Search, and the Approvals Lambda target |
| Rules | AgentCore Policy (Cedar) | Named reads only; each write once, after a recorded approval; admin forbids; Guardrails checks |
| Identity | AgentCore Identity | The user's Tandem API token (token vault) and the on-behalf-of exchange to Graph |
| Memory | AgentCore Memory | Conversation history per user and chat, and preferences extracted from the user's own words |
| Office files | AgentCore Code Interpreter | Runs the model's python-docx, openpyxl and python-pptx code in a sandbox |
| Website tasks | AgentCore Browser | Fills approved forms over the Chrome DevTools Protocol, locked to one site |
| Scheduled job | Amazon EventBridge Scheduler, AWS Lambda | Hourly: the document alert check (public data, no user token). Jira approvals need no schedule: the approver decides on the approval page. |
| State | Amazon DynamoDB (two tables) | Settings, pending approvals, nonces, watches, alert rules and notices, web chat results; a separate admin table the relay can only read |
| Keys and secrets | AWS KMS (data key, asymmetric signing key), AWS Secrets Manager | Encryption of DynamoDB, Secrets Manager, Memory, Gateway, SQS, SNS, Lambda environments and every log group; approval signatures; the bot client secret |
| Network | Amazon VPC, AWS PrivateLink (9 interface endpoints), NAT gateway, Route 53 Resolver DNS Firewall | Private subnets; AWS services privately; one internet exit with a domain allowlist |
| Operations | Amazon CloudWatch, Amazon SQS, Amazon SNS | Logs, metrics (Embedded Metric Format), the `tandem-usage` dashboard, a failed-request queue and alarm |

## A request, end to end

1. The user writes in Teams. The Azure Bot posts the activity to API Gateway. The relay verifies the Bot Framework
   JWT (issuer, audience, expiry, signing key endorsements for `msteams`), the tenant, and that the chat is
   personal. It returns 200 within the Bot Framework deadline and continues asynchronously.
2. The relay asks AgentCore Identity for the user's Tandem API token. If there is none, it shows a sign-in card. The
   callback checks, with an Entra OpenID Connect sign-in on the Tandem Bot app, that the browser user is the Teams
   user, before the token is bound to them.
3. The relay invokes AgentCore Runtime with the user's JWT. The Runtime's JWT authorizer accepts only Entra tokens for
   the Tandem API audience.
4. The agent loads recent history and preferences from Memory and calls the model with the read tools, its own
   `propose_*` tools and helper tools (`find_people`, `find_teams_chat`, `deep_research` and others).
5. Each read goes through Gateway with a fresh Policy session id. Policy permits the named reads, and Gateway
   exchanges the user's token for a Graph token (on-behalf-of) and calls Graph.
6. A write becomes a pending action plus a card. Nothing is written yet.
7. The user clicks. The relay checks owner, status, expiry and button, and signs an approval record. The agent's
   decide path, which uses no model, verifies it and records it through `Approvals___record_approval`. It then makes
   the one write in the same Policy session. Policy's temporal rule permits it once.
8. The result goes back as a card. History is stored in Memory: the user's words and Tandem's answer, never tool
   results.

## Design choices

- **The model never holds a token.** Gateway carries the user's identity to Graph. The model sees tool results only.
- **Code decides what the model doesn't need to.** Meeting times are computed in code, and cards show the real
  subject, sender and chat names, read in code. Alert rules and cancel commands are parsed in code, and settings
  change only from card clicks.
- **Model-facing tool inputs.** Claude on Bedrock accepts tool input names matching `^[a-zA-Z0-9_.-]{1,64}$`.
  Graph operations with `$top`, `$search` or `$expand` are marked code-only and wrapped by small agent tools.
- **One Graph search type per call.** Microsoft Search v1.0 rejects mixed entity types and multiple requests, so the
  search spec allows exactly one of each.
- **Fresh Policy sessions.** Each request and each approval gets its own session id. A policy update ends open
  sessions, so long-lived sessions would fail after any rule change.
