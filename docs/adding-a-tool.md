# Adding a capability

Tandem has no Graph client code. A capability is configuration plus, for a write, one small agent tool:

| Piece | Where | What it does |
|---|---|---|
| OpenAPI operation | `gateway/openapi/<target>.yaml` | AgentCore Gateway turns it into the MCP tool `<Target>___<operationId>` and calls it as the user (on-behalf-of for Graph). |
| Policy permit | `policy/*.cedar` | Reads: one line in `p1-reads.cedar`. Writes: one temporal permit that requires a recorded approval. Everything not named is denied. |
| `propose_*` function | `src/tandem/propose.py` | The model calls it. It stores the exact write arguments as a pending action and shows a card. It never writes. |
| Card template | `src/tandem/cards.py` | What the user sees and approves. Every button carries `tandem_action` and `action_id`. |

The rest doesn't change. The relay signs approvals. The decide path records the approval through
`Approvals___record_approval`, then makes the one write. Policy refuses any write without that approval in the same
session.

## Worked example: Microsoft To Do tasks

The user asks "add a task to my Work list: send the QBR deck by Friday". Tandem lists the user's To Do lists (a
read), then proposes the task on a card. The task is created only after **Approve**.

### 1. Add the read operation

Create `gateway/openapi/graph-todo.yaml`. Its `info.title` becomes the target name:

```yaml
openapi: 3.0.3
info:
  title: GraphTodo
  version: "1.0"
  description: Microsoft To Do lists and tasks of the signed-in user.
servers:
  - url: https://graph.microsoft.com/v1.0
paths:
  /me/todo/lists:
    get:
      operationId: listTaskLists
      summary: The user's To Do lists (read).
      responses:
        "200": {description: Task lists}
  /me/todo/lists/{todoTaskListId}/tasks:
    post:
      operationId: createTask
      summary: Create a task in one of the user's lists (write, needs the user's approval).
      parameters:
        - {name: todoTaskListId, in: path, required: true, schema: {type: string}}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [title]
              properties:
                title: {type: string, maxLength: 255}
                dueDateTime: {type: object, properties: {dateTime: {type: string}, timeZone: {type: string}}}
      responses:
        "201": {description: Task created}
```

Then:

- Add the target to `CATALOGUE` in `src/tandem/gateway.py`: `"GraphTodo": {"listTaskLists": "R", "createTask": "W"}`.
  Reads (`R`) reach the model's tool list automatically. Writes (`W`) never do.
  Claude on Bedrock accepts only tool input names that match `^[a-zA-Z0-9_.-]{1,64}$`. An operation with a
  Graph-style `$top`, `$search` or `$expand` parameter is therefore marked `"C"` (code only, hidden from the model),
  and the model reaches it through a small agent tool, as `find_people` does. `tests/test_openapi.py` fails on a
  model-facing `$` name.
- Add the target to `CATALOGUE_SPEC` in `tests/test_openapi.py`. That list is written out on purpose: a spec change
  has to be made in both places, and reviewed.
- Add the delegated scope to `SCOPES` in `scripts/setup_agentcore.py` (`"GraphTodo": ["Tasks.ReadWrite"]`). Also add
  it to the Tandem API app registration and grant admin consent. Never use a Graph application permission.

### 2. Permit it

Add the read to the list in `policy/p1-reads.cedar`:

```
    AgentCore::Action::"GraphTodo___listTaskLists",
```

For the write, add a new file `p3-create-task.cedar` in `policy/`, copied from `policy/p3-create-event.cedar`. Replace the tool name
in both places, and compare the approval's `itemId` with the task title:

```
// P3 Create a To Do task only after an approval (click or Allowed) for the same title, once.
permit (
  principal,
  action == AgentCore::Action::"GraphTodo___createTask",
  resource == AgentCore::Gateway::"{{GATEWAY_ARN}}"
)
when temporal {
  formerly within 15m AgentCore::Action::"Approvals___record_approval"::response {
    eventResource: resource,
    output.approved: true,
    output.tool: "GraphTodo___createTask",
    output.itemId: context.input.title
  }
  && !AgentCore::Action::"GraphTodo___createTask"::response { eventResource: resource }
     since within 15m AgentCore::Action::"Approvals___record_approval"::response { eventResource: resource }
};
```

Also, in `src/tandem/gateway.py`, add the write's rule to `WRITE_RULES`:
`"GraphTodo___createTask": {"decisions": ("click",), "item": "title"}`. The decisions are the ones it accepts:
`click`, plus `auto` only if users may let it run without asking. Never use `auto` for sending. `item` is the input
field Policy compares with the approval.

`tests/test_policy_files.py` checks that the P1 list equals the read tools in `CATALOGUE`, and that every write has
its permit requiring the right decision. It fails until both files are right. An engine allows 20 temporal rules,
and Tandem uses 15.

### 3. Add the `propose_*` function

In `src/tandem/propose.py`:

```python
@tool
def propose_task(list_id: str, title: str, due: str = "") -> str:
    """Show a To Do task on a card. It is created only after the user approves.

    Args:
        list_id: Id of the To Do list (from listTaskLists).
        title: The task title.
        due: Optional due date, YYYY-MM-DD.
    """
    title = title.strip()[:255]
    if not title:
        raise ValueError("title is required")
    if due and not re.match(r"^\d{4}-\d{2}-\d{2}$", due):
        raise ValueError("due must be YYYY-MM-DD")
    payload = {"todoTaskListId": list_id[:300], "title": title}
    if due:
        payload["dueDateTime"] = {"dateTime": f"{due}T17:00:00", "timeZone": current().time_zone}
    return _store("task", "GraphTodo___createTask", payload, cards.task_card, {"title": title, "due": due})
```

Add `propose_task` to `TOOLS` at the end of the file. Every `propose_*` function follows these rules:

- Validate every argument the model passes (formats and lengths): treat it as untrusted input.
- Put the exact write arguments in the payload, named as the OpenAPI operation names them. The relay signs the
  payload hash, and Policy compares the approval's `itemId` with the field named in `WRITE_RULES`.
- Return what `_store` returns (`NOTHING_DONE`), so the model never says the write happened.
- Never log message bodies, file content or tokens. `tandem.audit` drops them.

Then:
- In `src/tandem/decide.py`, add the result texts for the tool to `DONE`, `CHECK_IN` and `WHAT`.
- To let users allow it without asking, add the pending action to `SETTING` in `gateway.py`, the setting to
  `ALLOWED_ACTIONS` in `src/tandem/config.py`, and a label to `cards.ACTION_LABELS`. Otherwise it always asks.

### 4. Add the card template

In `src/tandem/cards.py`:

```python
def task_card(action_id: str, view: dict) -> dict:
    return approval_card("Add a To Do task", [("Task", view["title"]), ("Due", view["due"])], action_id)
```

`approval_card` adds the Approve, Reject and Cancel buttons, each carrying `tandem_action` and `action_id`.

### 5. Test and deploy

Add a row to `CALLS` in `tests/test_propose.py`:

```python
    (propose.propose_task, {"list_id": "l1", "title": "Send the QBR deck", "due": "2026-12-04"}, "task"),
```

The existing test then checks that proposing writes nothing through Gateway, and that the card carries the action
id. Run `uv run pytest tests -q`, deploy (`cdk deploy Tandem`), and rerun `scripts/setup_agentcore.py`. It creates
the new target and both rules, and waits until they are `ACTIVE`.
