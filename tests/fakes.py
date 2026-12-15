# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""In-memory fakes so tests never touch the network or AWS."""
from __future__ import annotations
import copy
import json
import re
import time
import uuid

import jwt
from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

ALICE = "00000000-0000-0000-0000-00000000a11c"
BOB = "00000000-0000-0000-0000-000000000b0b"
TENANT = "99999999-0000-0000-0000-000000000000"
AUDIENCE = "api://c0c0a11e-0000-4000-8000-00000000a0a0"
_TOKEN_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _client_error(code: str, op: str = "Op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class FakeTable:
    """The subset of the boto3 DynamoDB Table API that tandem.state uses.
    ponytail: expressions are parsed with small regexes that only cover the shapes tandem.state
    writes (SET and REMOVE lists, AND-joined comparisons, attribute_(not_)exists, begins_with).
    Sparse indexes: `indexes` maps an index name to its partition key attribute.
    """

    # A few DynamoDB reserved words Tandem attributes use; live DynamoDB rejects them unaliased in an expression.
    RESERVED = {"url", "version", "status", "name", "data", "value", "comment", "ttl", "timestamp", "date", "user",
                "count", "size", "time"}

    def _reserved(self, *expressions):
        for expression in filter(None, expressions):
            for word in re.findall(r"(?<![#:\w])([A-Za-z_]\w*)", expression):
                if word.lower() in self.RESERVED:
                    raise _client_error("ValidationException", "UpdateItem")

    def __init__(self, indexes: dict[str, str] | None = None):
        self.items: dict[tuple[str, str], dict] = {}
        self.indexes = indexes or {"active-watches": "watch_index"}

    def _key(self, key):
        return (key["pk"], key["sk"])

    @staticmethod
    def _resolve(token, names, values):
        token = token.strip()
        if token.startswith(":"):
            return values[token]
        return names.get(token, token)

    def _check(self, item, condition, names, values):
        if not condition:
            return
        for clause in condition.split(" AND "):
            clause = clause.strip()
            m = re.fullmatch(r"attribute_(not_)?exists\((\S+)\)", clause)
            if m:
                present = item is not None and self._resolve(m.group(2), names, values) in item
                if present == bool(m.group(1)):
                    raise _client_error("ConditionalCheckFailedException", "UpdateItem")
                continue
            lhs, op, rhs = re.fullmatch(r"(\S+)\s*(=|>|<)\s*(\S+)", clause).groups()
            if item is None:
                raise _client_error("ConditionalCheckFailedException", "UpdateItem")
            left, right = item.get(self._resolve(lhs, names, values)), self._resolve(rhs, names, values)
            ok = {"=": lambda: left == right, ">": lambda: left is not None and left > right,
                  "<": lambda: left is not None and left < right}[op]()
            if not ok:
                raise _client_error("ConditionalCheckFailedException", "UpdateItem")

    def get_item(self, Key, **_):
        item = self.items.get(self._key(Key))
        return {"Item": copy.deepcopy(item)} if item else {}

    def put_item(self, Item, ConditionExpression=None, ExpressionAttributeNames=None, ExpressionAttributeValues=None):
        existing = self.items.get(self._key(Item))
        self._check(existing, ConditionExpression, ExpressionAttributeNames or {}, ExpressionAttributeValues or {})
        self.items[self._key(Item)] = copy.deepcopy(Item)
        return {}

    def update_item(self, Key, UpdateExpression, ConditionExpression=None, ExpressionAttributeNames=None,
                    ExpressionAttributeValues=None, ReturnValues=None):
        names, values = ExpressionAttributeNames or {}, ExpressionAttributeValues or {}
        self._reserved(UpdateExpression, ConditionExpression)
        item = self.items.get(self._key(Key))
        self._check(item, ConditionExpression, names, values)
        item = copy.deepcopy(item) if item is not None else dict(Key)
        set_part, _, remove_part = UpdateExpression.partition(" REMOVE ")
        for assignment in filter(None, set_part.removeprefix("SET ").split(",")):
            lhs, rhs = (part.strip() for part in assignment.split("="))
            item[self._resolve(lhs, names, values)] = copy.deepcopy(self._resolve(rhs, names, values))
        for attr in filter(None, remove_part.split(",")):
            item.pop(self._resolve(attr, names, values), None)
        self.items[self._key(Key)] = item
        return {"Attributes": copy.deepcopy(item)} if ReturnValues == "ALL_NEW" else {}

    def delete_item(self, Key, **_):
        self.items.pop(self._key(Key), None)
        return {}

    def query(self, KeyConditionExpression, ExpressionAttributeValues, IndexName=None, **_):
        pk = ExpressionAttributeValues[":pk"]
        prefix = ExpressionAttributeValues.get(":prefix", "")
        if IndexName:
            attr = self.indexes[IndexName]
            rows = [v for v in self.items.values() if v.get(attr) == pk]
        else:
            rows = [v for (p, s), v in sorted(self.items.items()) if p == pk and s.startswith(prefix)]
        return {"Items": copy.deepcopy(rows)}


class Clock:
    def __init__(self, now: float = 1_800_000_000):
        self.now = now

    def __call__(self) -> float:
        return self.now


class FakeKms:
    """KMS asymmetric Sign and Verify over an RSA key made in the test (RSASSA_PSS_SHA_256, DIGEST).
    `can_sign=False` stands in for a role that holds kms:Verify only."""

    def __init__(self, key=None, can_sign: bool = True):
        self.key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.can_sign = can_sign
        self.sign_calls = 0

    _PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        if not self.can_sign:
            raise _client_error("AccessDeniedException", "Sign")
        assert MessageType == "DIGEST" and SigningAlgorithm == "RSASSA_PSS_SHA_256"
        self.sign_calls += 1
        return {"KeyId": KeyId, "Signature": self.key.sign(Message, self._PSS, Prehashed(hashes.SHA256()))}

    def verify(self, KeyId, Message, MessageType, Signature, SigningAlgorithm):
        try:
            self.key.public_key().verify(Signature, Message, self._PSS, Prehashed(hashes.SHA256()))
        except InvalidSignature:
            raise _client_error("KMSInvalidSignatureException", "Verify") from None
        return {"KeyId": KeyId, "SignatureValid": True}


def user_jwt(oid: str = ALICE, tid: str = TENANT, aud: str = AUDIENCE, exp_in: int = 3600) -> str:
    """An Entra-shaped access token for the Tandem API (signed with a throwaway key)."""
    claims = {"oid": oid, "tid": tid, "aud": aud, "sub": f"sub-{oid}", "exp": int(time.time()) + exp_in,
              "iss": f"https://login.microsoftonline.com/{tid}/v2.0"}
    return jwt.encode(claims, _TOKEN_KEY, algorithm="RS256")


def mcp_result(structured: dict | None = None, text: str = "", error: bool = False) -> dict:
    """The shape of a Strands MCPToolResult."""
    result = {"toolUseId": "t", "status": "error" if error else "success",
              "content": [{"text": text or json.dumps(structured or {})}]}
    if structured is not None:
        result["structuredContent"] = structured
    return result


class FakeGateway:
    """AgentCore Gateway with Policy, in memory. Records every call with the headers of its client.
    Policy is emulated the way the stack's rules work: reads and record_approval are permitted;
    a write is permitted once, only after a successful record_approval in the same policy session
    whose output names the same tool decision and item. `responses` maps tool name to a result
    dict or a callable(args) returning one."""

    def __init__(self, responses: dict | None = None, policy=None):
        from tandem import gateway
        self.gateway = gateway
        self.responses = dict(responses or {})
        self.calls: list[dict] = []
        self.policy = policy or self._policy
        self.used: set[tuple[str, str]] = set()

    def client(self, headers: dict) -> "FakeMcpClient":
        return FakeMcpClient(self, headers)

    def _policy(self, name: str, args: dict, session: str) -> bool:
        if name not in self.gateway.WRITE_TOOLS:
            return True
        for call in reversed(self.calls):
            if call["session"] != session or call["name"] != self.gateway.APPROVAL_TOOL or not call["ok"]:
                continue
            out = call["output"]
            rule = self.gateway.WRITE_RULES[name]
            expected = self.gateway.approval_fields(name, args)
            if out.get("decision") == "watch":  # P6: a watch covers its ticket's transition and one comment
                tool_ok = name in (self.gateway.TRANSITION, self.gateway.COMMENT)
                expected = {"itemId": expected["itemId"], **({"transitionId": expected["transitionId"]}
                                                              if name == self.gateway.TRANSITION else {})}
            else:
                tool_ok = out.get("tool") == name
            if out.get("approved") and tool_ok and out.get("decision") in rule["decisions"] \
                    and all(out.get(k) == v for k, v in expected.items()) and (session, name) not in self.used:
                self.used.add((session, name))
                return True
        return False

    def handle(self, headers: dict, name: str, args: dict) -> dict:
        session = headers.get("x-amzn-bedrock-agentcore-policy-session-id", "")
        call = {"name": name, "args": copy.deepcopy(args), "headers": dict(headers), "session": session,
                "ok": False, "output": {}}
        if not self.policy(name, args, session):
            self.calls.append(call)
            return mcp_result(text=f"Tool call to {name} was denied by policy", error=True)
        response = self.responses.get(name, mcp_result({}))
        response = response(args) if callable(response) else response
        call["ok"] = response.get("status") == "success"
        call["output"] = response.get("structuredContent", {})
        self.calls.append(call)
        return copy.deepcopy(response)

    def names(self) -> list[str]:
        return [c["name"] for c in self.calls]


def approvals_target(store, verifier):
    """The real Approvals Lambda logic, wired as the Gateway's record_approval tool."""
    from lambdas.approvals.handler import record_approval

    def respond(args):
        out = record_approval(args, store, verifier)
        return mcp_result(out)
    return respond


def relay_sign(signer, pending: dict, tool: str, decision: str, user: str | None = None) -> dict:
    """Sign an approval for a pending action the way the relay does."""
    from tandem import gateway, signing
    args = {k: v for k, v in pending["payload"].items() if not k.startswith("_")}
    record = signing.approval(user or pending["user_id"], pending["action_id"], tool, decision,
                              pending["payload_hash"], gateway.approval_fields(tool, args))
    return signer.sign(record)


class FakeMcpClient:
    """Stands in for strands MCPClient: same call_tool_sync signature, plus context manager use."""

    def __init__(self, server: FakeGateway, headers: dict):
        self.server, self.headers = server, headers

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def call_tool_sync(self, tool_use_id, name, arguments=None, **_):
        return self.server.handle(self.headers, name, arguments or {})


class FakeTokens:
    """The relay's AgentCore Identity token fetch: a token per user, else a sign-in URL."""

    def __init__(self, tokens: dict[str, str] | None = None):
        self.tokens = dict(tokens or {})
        self.completed: list[tuple[str, str]] = []

    def get(self, user_id: str) -> str:
        from tandem.tokens import SignInRequired
        if user_id not in self.tokens:
            raise SignInRequired(f"https://signin.test/authorize?u={user_id}", f"urn:session:{uuid.uuid4().hex}")
        return self.tokens[user_id]

    def complete(self, session_uri: str, user_id: str) -> None:
        self.completed.append((session_uri, user_id))


class FakeConnector:
    def __init__(self):
        self.posts: list[tuple[str, str, dict]] = []

    def post(self, service_url, conversation_id, activity):
        self.posts.append((service_url, conversation_id, activity))


class FakeFiles:
    """Code Interpreter sandbox reads for the decide path: returns bytes, never calls AWS."""

    def __init__(self, data: bytes = b"PK\x03\x04 fake xlsx"):
        self.data = data
        self.reads: list[tuple[str, str]] = []

    def read(self, session_id: str, path: str) -> bytes:
        self.reads.append((session_id, path))
        return self.data


class FakeMemory:
    """AgentCore Memory data plane (create_event, list_events, retrieve_memory_records) in memory.
    list_events returns pages newest first, as the order isn't guaranteed: tandem.memory sorts them itself."""

    def __init__(self, records: dict[str, list[dict]] | None = None, page: int = 3):
        self.events: list[dict] = []
        self.records = records or {}  # namespace -> [{"content": {"text": ...}, "score": ...}]
        self.page = page
        self.fail = False

    def create_event(self, **params):
        if self.fail:
            raise RuntimeError("Memory unavailable")
        self.events.append(params)
        return {"event": {"eventId": f"e{len(self.events)}"}}

    def list_events(self, memoryId, actorId, sessionId, includePayloads=True, maxResults=100, nextToken=None):
        if self.fail:
            raise RuntimeError("Memory unavailable")
        mine = [e for e in reversed(self.events) if (e["memoryId"], e["actorId"], e["sessionId"]) ==
                (memoryId, actorId, sessionId)]
        start = int(nextToken or 0)
        size = min(self.page, maxResults)
        out = {"events": mine[start:start + size]}
        if start + size < len(mine):
            out["nextToken"] = str(start + size)
        return out

    def retrieve_memory_records(self, memoryId, namespace, searchCriteria):
        return {"memoryRecordSummaries": self.records.get(namespace, [])[:searchCriteria["topK"]]}
