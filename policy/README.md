# AgentCore Policy rules

One rule per file. `scripts/setup_agentcore.py` creates or updates each one in the Tandem policy engine after the
Gateway targets exist. It fills in `{{GATEWAY_ARN}}` and `{{TENANT_ID}}`, then waits until every rule is `ACTIVE`. The
engine mode is the CDK setting `policyMode`: `ENFORCE` by default, `LOG_ONLY` to only log.

Field names (`messageId`, `comment`, `subject`, `chatId`, `path` and others) are the tool input names Gateway
derives from the OpenAPI specs in `gateway/openapi/`. A file whose first line is
`// validation: IGNORE_ALL_FINDINGS (<reason>)` is created without the Policy analyzer's over-permissive and
over-restrictive findings. Every other rule must pass the analyzer. `tests/test_policy_files.py` is a static check.

| File | Rule |
|---|---|
| `p0-tenant.cedar` | Only users from the configured tenant. |
| `p1-reads.cedar` | The read tools; everything not named is denied by default. |
| `p1-web-search.cedar` | The AgentCore Web Search connector. |
| `p2-record-approval.cedar` | `Approvals___record_approval` is permitted, so its response is recorded for the temporal rules. |
| `p3-*.cedar` | One per write tool: permitted once, within 15 minutes after a recorded approval for the same tool and item in the same session. A tool with one decision names it (`send` for a reply or forward, with the same text). Tools that accept `click` or `auto` match on `output.tool`. Temporal predicates compare equal fields only, so the Approvals target refuses any decision the tool's rule in `src/tandem/gateway.py` doesn't list. |
| `p5-guardrails*.cedar` | Extra deny on ticket and channel post text that Guardrails scores as prompt injection. |
| `p5-web-search-sensitive.cedar` | Deny web search queries that carry personal, financial, government or credential data. |
| `p6-*.cedar` | Jira approvals: a relay-signed watch and the approver's relay-signed decision (made on the approval page after they sign in) permit one transition of its ticket and one comment. |

Without Jira, setup skips the Jira target and its rules, leaving 16 rules. Fifteen rules use temporal conditions
(the quota is 20 per engine). Admin switches (`scripts/admin.py`) add `tandem_admin_forbid_<category>` rules.
