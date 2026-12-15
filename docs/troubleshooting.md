# Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Deploy stops with "Tandem settings: ..." | The named setting in `infra/cdk.json` is missing or still a `REPLACE_...` placeholder. |
| Deploy fails creating the Runtime, or a subnet error | `vpcZones` are not in a supported zone id (`use1-az1`, `az2`, `az4`, `az6`). See the deployment guide, section 3. |
| Deploy fails: Elastic IP or VPC limit | Free an Elastic IP or a VPC, or raise the quota. |
| `cdk deploy` asks to bootstrap, or a CDK version error | Run `cdk bootstrap`. Install the tested CLI with `npm install -g aws-cdk@2.1143.0`. A newer `aws-cdk-lib` in `uv.lock` may need a newer CLI. |
| `setup_agentcore.py` stops: "some policies were rejected" | The AgentCore Policy analyzer rejected a rule; the reason is printed. A broad permit that is intended needs the first line `// validation: IGNORE_ALL_FINDINGS (<reason>)`. |
| Every tool call is denied | `setup_agentcore.py` hasn't run, or a rule isn't `ACTIVE`. Check with `aws bedrock-agentcore-control list-policies --policy-engine-id <PolicyEngineId> --query 'policies[].[name,status]'`. |
| "Policy with the same name already exists" | Policy names are unique per account. Another copy uses the prefix `tandem_`; deploy with a `suffix` (see `TandemStack`). |
| Teams says nothing, or "Bot not found" | The Azure Bot endpoint isn't `MessagingEndpoint`, the Teams channel is off, or the app id in the Teams app isn't the Tandem Bot app id. |
| "Upload a custom app" is missing in Teams | The tenant blocks custom apps: Teams admin center > Teams apps > Setup policies > Upload custom apps. |
| Reply fails with Entra error 7000215 | The stored bot secret is the Secret ID; store the secret Value. |
| A sign-in card every hour | The Tandem API token version isn't 2, or `offline_access` isn't consented. |
| "insufficient_scope", or a Graph 403 on the first call | A delegated permission is missing or not admin-consented (deployment guide, 2.1 step 4). |
| Web chat sign-in fails with a redirect error | `WebUrl` isn't a **Single-page application** redirect URI on the Tandem API app. |
| Invites to colleagues bounce, or "find a time" sees no free/busy | The colleagues have no Exchange Online mailbox (no licence). |
| A new SharePoint file isn't found | Microsoft Search indexes new files after a few minutes. |
| Tandem can't find a Teams chat with someone | The person must be in a chat with the user; `find_teams_chat` reads the members of the user's chats. |
| The model says "I couldn't prepare that card" | The model claimed a card it didn't make, and the code replaced the claim. Ask again, or use the card buttons (for example, pick a time slot on the card). |
| Tandem has no permission right after a change | Warm agent sessions still run the old code: run `scripts/stop_sessions.py`, or wait for the idle timeout. |
| Something stops working and the DNS query log shows `BLOCK` | A needed name is missing from the allowlist: `ALLOWED_DOMAINS` or `aws_domains()` in `infra/tandem_stack.py` (AWS service names are built from the Region). Add it and deploy. To see the names that were blocked, run `filter firewall_rule_action = "BLOCK" | stats count(*) as n by query_name | sort n desc` in CloudWatch Logs Insights on the `Tandem-DnsQueryLogs` group. `dnsFirewallAction: ALERT` logs instead of blocking while you look. |
| Memory errors in the agent log | The agent role needs `kms:DescribeKey` on the data key (the stack grants it; check for a policy override). |
| A failed first deploy leaves the tables and KMS keys | They're retained on purpose. Delete the empty tables, schedule the keys for deletion, and deploy again. |
