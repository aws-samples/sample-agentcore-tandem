# Security Policy

## Disclaimer

Tandem is **sample code** for demonstration and learning. It is not production ready, and it is not a certification
or compliance statement. It gets delegated access to a user's mail, calendar, Teams chats and files. Deploy it only
in a non-production AWS account, with a Microsoft 365 **test tenant** and **synthetic data only**: no real employee or
customer content, no protected health information (PHI), and no medical decisions. Review the code with your
security, privacy and compliance teams before any real use.

## Reporting Vulnerabilities

Do not open a public issue for a security problem. Report it as described at
[AWS Vulnerability Reporting](https://aws.amazon.com/security/vulnerability-reporting/), or by email to
[aws-security@amazon.com](mailto:aws-security@amazon.com). See also
[CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications).

## AWS Services Used

Amazon Bedrock (Claude, Guardrails), Amazon Bedrock AgentCore (Runtime, Gateway, Policy, Identity, Memory, Code
Interpreter, Browser, Web Search), Amazon API Gateway, AWS WAF, AWS Lambda, Amazon DynamoDB, AWS Secrets Manager,
AWS KMS, Amazon EventBridge Scheduler, Amazon SQS, Amazon SNS, Amazon VPC with AWS PrivateLink and a NAT gateway,
Amazon Route 53 Resolver DNS Firewall, AWS X-Ray, Amazon CloudWatch and AWS IAM. The stack is deployed with AWS CDK.

## Prerequisites and Permissions

- **AWS:** a non-production account, and an IAM principal that can create IAM roles, KMS keys, Lambda functions, API
  Gateway, WAF, VPC, Route 53 Resolver, DynamoDB, EventBridge Scheduler, SQS, SNS, Secrets Manager and AgentCore
  resources in `us-east-1`. Use a dedicated deployment role, not an administrator role you use for other work.
- **Microsoft:** an Entra ID tenant where you can grant **admin consent** for delegated Microsoft Graph permissions,
  an Azure Bot resource, and permission to upload a custom Teams app. The consent applies to every user in the tenant
  (see item 10 under Known Security Considerations).
- Tandem uses **delegated, on-behalf-of** Graph permissions only. It has no Graph application permissions and can
  never do more than the signed-in user can.
- Keep client secrets in AWS Secrets Manager or the AgentCore credential provider. Never commit them.

The design is described in [docs/security.md](docs/security.md): trust boundaries, signed single-use approvals,
the delegated permissions and what each is for, encryption, logging and network controls. The threats and their
mitigations are in [docs/threat-model.md](docs/threat-model.md).

## Known Security Considerations

These are accepted for a sample. Read them before you connect a real mailbox.

1. **Web search runs without a click (low).** A crafted email, chat message or file could steer the model to put
   mailbox text into a search query, and no card is shown. AgentCore Web Search serves queries inside AWS from an
   Amazon-operated index; they aren't sent to a third-party search engine
   ([AWS documentation](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-web-search-tool.html)). So the text stays with AWS, which already processes it for the model, and no
   attacker can read the query. The prompt rules and the Guardrails-backed Cedar `forbid` keep personal, financial and
   credential data out of queries. Set `webSearch` to `off` in `infra/cdk.json` to remove web search entirely.
   The channel an attacker could read is a link in an answer: Tandem keeps a link only when its URL came from a tool
   result in the same turn, and removes every other link (`src/tandem/links.py`).
2. **DNS filtering has limits (low).** The Route 53 Resolver DNS Firewall blocks every name outside the allowlist by
   default (`dnsFirewallAction: BLOCK`), and SharePoint is limited to your tenant's two names (`sharepointTenant`,
   required). What it doesn't cover:
   - A connection to a literal IP address. The workload security group allows port 443 to any address, because
     Microsoft 365 has no fixed IP list to allow. No Tandem code path takes a destination from the model, and VPC
     Flow Logs (encrypted with the data key) record every connection, so such a connection is visible.
   - The AgentCore Browser, which runs outside the VPC in `PUBLIC` network mode. Its limit is the per-request origin
     check in `src/tandem/browser.py`: every page request is paused and allowed only on the recipe's own https origin.
   - S3 bucket names. The allowlist names each AWS service Tandem uses (the VPC endpoint services, DynamoDB, and the
     Gateway's own host), so other AWS endpoints such as `execute-api`, SQS, SNS or another account's Gateway don't
     resolve. S3 keeps two wildcards (`*.s3.amazonaws.com` and `*.s3.<region>.amazonaws.com`), because the two S3
     buckets that AgentCore Runtime uses have names that differ per account and deployment. A bucket in any account
     therefore still resolves, and with port 443 open it could receive data from a compromised dependency.
3. **KMS key policies keep the CDK default `kms:*` for the account root (medium).** This applies to both keys. The
   signing key adds a `Deny kms:Sign` to every principal except the relay role, so approvals stay safe. The data key
   relies on account IAM alone: in a shared account, a role with broad KMS permissions can decrypt Tandem's stored
   conversation state and pending actions, or change the key policy.
4. **Three IAM actions use `Resource: "*"`.** `bedrock:InvokeGuardrailChecks` (takes inline checks and names no
   guardrail resource), and `xray:PutTraceSegments` and `xray:PutTelemetryRecords` (X-Ray has no resource-level
   scope). `cloudwatch:PutMetricData` also uses `"*"` but is limited to the `bedrock-agentcore` namespace.
5. **Identity is not cryptographic end to end.** The relay chooses which user's token to fetch, based on the
   verified Teams or Entra token.
6. **The Approvals target cannot see the Gateway caller.** "The record's user is the caller" rests on Policy
   sessions being bound to the principal.
7. **Policy binds part of each write (low).** Each Cedar rule compares the tool and one or two fields with the
   recorded approval (for example the subject of an invite, not its attendees). Tandem's own code makes every write
   from the stored payload after checking its hash, and the model can't call write tools at all (tool filter in code,
   Cedar default deny). So the gap matters only if the agent's code itself were compromised, and then only inside one
   write a person approved for the same tool and item, once, within its time limit.
8. **A leaked web chat token works at the Gateway (low).** The web chat signs in as the Tandem API app, the same
   client as the token vault, so the `azp` check can't tell them apart. With WAF request sampling off, no known path
   leaks one. A separate web-chat app registration would separate them.
9. **Insider access through the token vault (medium).** Any AWS principal allowed `GetWorkloadAccessTokenForUserId`
   on the relay workload can obtain a signed-in user's Tandem API token, which is how `scripts/smoke.py` works. In
   the stack only the relay role has it. Keep it that way, run the smoke test in test accounts only, and alert in
   CloudTrail when any other principal calls it.
10. **Admin consent is tenant wide (medium).** The deployment guide has an administrator grant consent, for the whole
    tenant, to the 19 delegated Microsoft Graph permissions of the Tandem API app (listed in
    [docs/security.md](docs/security.md)). So no user sees a consent prompt, and unless you restrict it, Entra lets
    every user in the tenant sign in to the app. The permissions are delegated only: Tandem never does more than the
    signed-in user can, it has no application permissions, and the Tandem Bot app has none for Microsoft Graph. But
    reading needs no click, so any user who signs in, including one whose account or session an attacker controls,
    lets Tandem read that user's mail, calendar, Teams chats and files. Actions that reach other people still need a
    click from whoever holds that session. In a test tenant with test users this is acceptable. Restrict it before any
    wider use (see Production Hardening Recommendations).
11. **Availability and testing.** One NAT gateway, one Region, no CI/CD, and no load or penetration testing.
12. **AI output can be wrong.** Users must review every card before approving.

## Production Hardening Recommendations

- **Web search:** if queries must not carry workplace text at all, set `webSearch` to `off`, or run research in a
  separate agent that has no Graph read tools and sees only what the user typed. Log hashed queries with the trace
  id.
- **Egress:** keep `dnsFirewallAction` at `BLOCK` and add a CloudWatch alarm on blocked queries. Add an S3
  gateway endpoint policy that limits the VPC to the buckets it needs (for example with an `aws:ResourceAccount`
  condition, once you know which accounts own the AgentCore buckets in your Region), because the S3 names stay
  wildcarded; the other AWS names are already exact. To cover literal IP addresses, filter egress by TLS server name with AWS Network
  Firewall. Run the AgentCore Browser in VPC mode so its traffic passes the same allowlist.
- **KMS:** scope key administration to the deployment role (`admins=[...]`) instead of the account root, and limit
  `kms:Decrypt` to the Tandem roles and the services that use the key (`kms:ViaService`).
- **Token vault:** alert on `GetWorkloadAccessTokenForUserId` calls by any principal other than the relay role, and
  register the web chat as its own Entra app so its tokens aren't accepted by the Runtime and Gateway.
- **Policy binding:** have a write target run the relay-signed payload itself, so Policy no longer relies on the
  agent's code for the fields it doesn't compare.
- **Consent and sign-in:** turn on **Assignment required** for the Tandem API enterprise application (Entra admin
  center, Enterprise applications, Tandem API, Properties) and assign only the users or groups that should use Tandem.
  Apply a Conditional Access policy to the app (multi-factor authentication, compliant device, sign-in risk). Grant
  admin consent only for the permissions you use: drop the Teams permissions (`Chat.Read`, `ChatMessage.Send`,
  `ChannelMessage.Send`) or the file permissions if you don't need those features. Review the app's sign-in logs, and
  alert on changes to its consent and redirect URIs in the Entra audit log.
- **Accounts:** deploy in a dedicated account with its own service control policies and CloudTrail.
- **Review before use:** IAM (`infra/tandem_stack.py`), the Cedar rules (`policy/`) and the OpenAPI specs
  (`gateway/openapi/`). Re-review after any change to IAM, encryption, services, Gateway tools or Cedar rules.
- **Operations:** add CI/CD, multi-AZ egress, load testing and penetration testing.
- **Logs:** `scripts/smoke.py` prints only statuses and counts. With `--verbose` it also prints part of the agent's
  answer, which can contain your mail, so keep that output out of shared terminals and CI logs.

## Resource Cleanup

```bash
cd infra && cdk destroy Tandem
```

The DynamoDB tables and the two KMS keys are kept on purpose (`RemovalPolicy.RETAIN`). Delete the tables and schedule
the keys for deletion yourself. Also delete the AgentCore credential provider `tandem-microsoft`, any Policy rules
named `tandem_*` that remain, the Azure Bot, both Entra app registrations, and the Teams app. Details are in the
[README](README.md#clean-up).

## Dependencies

- **Python runtime packages** are pinned with hashes in `uv.lock`, and the Lambda and agent bundles are installed
  with `--require-hashes`. The CDK app also runs from `uv.lock` (`uv run --frozen`).
- **AWS CDK CLI** and **uv** are pinned in the README to the tested versions. The Docker fallback bundling installs
  `uv==0.12.0`.
- **Web chat libraries** (`msal-browser`, `adaptivecards`) are vendored in `bot/web/static/` under the MIT license,
  with their licenses and recorded hashes in `SOURCES.md`.
- Update packages with `uv lock --upgrade`, then run `uv run pytest tests -q` and check for advisories before you
  deploy.
