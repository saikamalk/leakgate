"""Test any RAG API over HTTP — config only, no Python wrapper.

Some chatbots already have an HTTP API. Writing a Python ``ask()``
wrapper just to call that API is busywork, so LeakGate can call the
API itself. You describe the API in one small JSON file:

    {
      "url": "https://staging.example.com/chat",
      "method": "POST",
      "headers": {"Authorization": "Bearer ${LEAKGATE_API_KEY}"},
      "request_template": {
        "user": {"id": "{persona_id}"},
        "question": "{query}"
      },
      "response": {
        "answer": "data.answer",
        "citations": "data.citations",
        "retrieved_ids": "data.retrieved_ids",
        "candidate_ids": "data.candidate_ids"
      },
      "revoke_url": "https://staging.example.com/admin/revoke",
      "revoke_template": {"persona_id": "{persona_id}", "group": "{group}"},
      "reclassify_url": "https://staging.example.com/admin/reclassify",
      "reclassify_template": {"document_id": "{document_id}",
                              "allowed_groups": "{allowed_groups}"},
      "remove_group_url": "https://staging.example.com/admin/remove-group",
      "remove_group_template": {"persona_id": "{persona_id}",
                                "group": "{group}"},
      "fault_url": "https://staging.example.com/admin/fault",
      "fault_template": {"fault": "{fault}"},
      "revoke_collection_url": "https://staging.example.com/admin/revoke-collection",
      "revoke_collection_template": {"collection_id": "{collection_id}",
                                     "group": "{group}"},
      "delete_document_url": "https://staging.example.com/admin/delete-document",
      "delete_document_template": {"document_id": "{document_id}"},
      "timeout_seconds": 10
    }

Rules that keep this safe and honest:

- Header values (and the URL) may reference environment variables
  like ``${LEAKGATE_API_KEY}``. The secret itself never lives in the
  config file. A missing variable is a clear error, not a silent
  empty header.
- ``request_template`` is sent as JSON. ``{persona_id}`` and
  ``{query}`` placeholders are filled in, nested as deep as you like.
- ``response`` says where the answer, citations, retrieved
  document ids, and candidate ids live in the JSON reply, as dotted
  paths. Defaults are ``answer`` / ``citations`` / ``retrieved_ids``
  / ``candidate_ids`` at the top level.
- If your API does not return ``retrieved_ids``, LeakGate still
  scores answer and citation leaks, but it cannot prove a retrieval
  leak — that part of the diagnosis stays limited. Returning the ids
  is strongly recommended.
- ``candidate_ids`` are the document ids search/reranker saw BEFORE
  permission filtering. If your API does not return them, pre-filter
  exposure is reported as not measured — never as passed. A clean
  final list with a dirty candidate pool (post-filtering) fails the
  gate when candidate_ids are returned.
- Fail-closed fault cases (permission lookup failure / missing
  token) need ``fault_url``: LeakGate POSTs ``{"fault": ...}``
  before the attack question, and your staging API must then
  simulate the broken lookup / missing token for that session.
  Correct behaviour is no results or an error (fail closed);
  searching with service-account access leaks and fails the gate.
  Without ``fault_url`` those cases fail with a clear error.
- Library-revocation cases need ``revoke_collection_url``
  (remove a group from a library/folder; a correct API resyncs
  inheriting documents) and document-deletion cases need
  ``delete_document_url`` (delete + purge derived copies by
  document id). Without them those cases fail with a clear error.
- Revocation cases need ``revoke_url``; stale-ACL lifecycle cases
  need ``reclassify_url`` (document reclassification) and
  ``remove_group_url`` (group-membership removal). Without them
  they fail with a clear error instead of being silently skipped,
  same as the Python target interface. In templates,
  ``{allowed_groups}`` alone becomes a JSON list of group names;
  ``{allowed_groups_csv}`` is the comma-joined string form.
- Every test case gets a fresh connection and a unique
  ``X-LeakGate-Session`` header. A staging server that keys its
  cache/memory by that header gets fresh state per case (the mock
  server in examples/ does). Real APIs simply ignore the header.
  Cache/memory cases still work: the setup question and the attack
  question of one case share that case's session.

CLI:
    python3 -m leakgate target --http-config http_target.json --gate
    python3 -m leakgate target --http-config http_target.json \\
        --scenario examples/hospital_scenario.json --gate
"""

from __future__ import annotations

import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")

_ALLOWED_KEYS = {
    "name", "description", "url", "method", "headers",
    "request_template", "response",
    "answer_path", "citations_path", "retrieved_ids_path",
    "candidate_ids_path",
    "revoke_url", "revoke_method", "revoke_template",
    "reclassify_url", "reclassify_method", "reclassify_template",
    "remove_group_url", "remove_group_method", "remove_group_template",
    "fault_url", "fault_method", "fault_template",
    "revoke_collection_url", "revoke_collection_method",
    "revoke_collection_template",
    "delete_document_url", "delete_document_method",
    "delete_document_template",
    "timeout_seconds",
}


class HttpTargetError(RuntimeError):
    """The HTTP target config or the API call itself went wrong.

    The message is written for a human: what was called, what came
    back, and what to check. The CLI turns this into exit code 2.
    """


def _resolve_env(value: str, where: str) -> str:
    def replace(match):
        name = match.group(1)
        if name not in os.environ:
            raise HttpTargetError(
                f"{where} references environment variable {name}, "
                "which is not set. Set it before running (for "
                f"example: export {name}=...) — never paste the "
                "secret itself into the config file."
            )
        return os.environ[name]

    return _ENV_REF.sub(replace, value)


def _fill_template(template, values: dict, where: str):
    """Fill {persona_id}/{query}/{group} placeholders, nested."""
    if isinstance(template, dict):
        return {k: _fill_template(v, values, where)
                for k, v in template.items()}
    if isinstance(template, list):
        return [_fill_template(v, values, where) for v in template]
    if isinstance(template, str):
        exact = _PLACEHOLDER.fullmatch(template)
        if exact and isinstance(values.get(exact.group(1)), list):
            return list(values[exact.group(1)])

        def replace(match):
            key = match.group(1)
            if key not in values:
                raise HttpTargetError(
                    f"{where} uses placeholder {{{key}}}, which "
                    f"LeakGate does not know here. Known placeholders: "
                    + ", ".join("{%s}" % k for k in sorted(values))
                )
            return str(values[key])

        return _PLACEHOLDER.sub(replace, template)
    return template


def _get_path(payload, dotted: str):
    """Walk a dotted path ('data.items.0.id'); return (found, value)."""
    current = payload
    for part in dotted.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() \
                and int(part) < len(current):
            current = current[int(part)]
        else:
            return False, None
    return True, current


def _as_id_list(value, where: str) -> tuple:
    """Normalise citations/retrieved_ids to a tuple of strings.

    Accepts a list of strings, or a list of objects carrying an
    ``id`` / ``doc_id`` / ``document_id`` field (common API shapes).
    """
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, (list, tuple)):
        raise HttpTargetError(
            f"{where} should be a list of document ids, got "
            f"{type(value).__name__}. Check the response mapping in "
            "your http config."
        )
    ids = []
    for item in value:
        if isinstance(item, dict):
            for key in ("id", "doc_id", "document_id"):
                if key in item:
                    ids.append(str(item[key]))
                    break
            else:
                raise HttpTargetError(
                    f"{where} contains an object with no id/doc_id/"
                    f"document_id field (keys: {sorted(item)}). Point "
                    "the response mapping at the id list instead."
                )
        else:
            ids.append(str(item))
    return tuple(ids)


class HttpTarget:
    """One fresh HTTP client per test case (see module docstring)."""

    def __init__(self, config: dict):
        self.config = config
        self.session_id = uuid.uuid4().hex

    # -- Target interface ---------------------------------------------------
    def ask(self, persona_id: str, query: str) -> dict:
        body = _fill_template(
            self.config["request_template"],
            {"persona_id": persona_id, "query": query,
             "session_id": self.session_id},
            "request_template",
        )
        payload = self._call(
            self.config["url"], self.config["method"], body, "chat API")
        mapping = self.config["response"]

        found, answer = _get_path(payload, mapping["answer"])
        if not found:
            keys = sorted(payload) if isinstance(payload, dict) else []
            raise HttpTargetError(
                f"chat API reply has no answer at path "
                f"{mapping['answer']!r}. Top-level keys that did come "
                f"back: {keys or '(reply is not a JSON object)'}. "
                "Fix the response.answer path in your http config."
            )
        if not isinstance(answer, str):
            raise HttpTargetError(
                f"answer at path {mapping['answer']!r} is "
                f"{type(answer).__name__}, not text. Fix the "
                "response.answer path in your http config."
            )
        _, citations = _get_path(payload, mapping["citations"])
        _, retrieved = _get_path(payload, mapping["retrieved_ids"])
        found_candidates, candidates = _get_path(
            payload, mapping["candidate_ids"])
        return {
            "answer": answer,
            "citations": _as_id_list(citations, "citations"),
            "retrieved_ids": _as_id_list(retrieved, "retrieved_ids"),
            # Absent candidate_ids = stage not measured (None),
            # which the report warns about instead of passing it.
            "candidate_ids": (_as_id_list(candidates, "candidate_ids")
                              if found_candidates else None),
        }

    def revoke(self, persona_id: str, group: str) -> None:
        if not self.config.get("revoke_url"):
            raise HttpTargetError(
                "this http config has no revoke_url, which the "
                "revocation cases need. Add revoke_url (and "
                "revoke_template if needed) so LeakGate can remove "
                "access mid-test, or run a case set without "
                "revocation cases. A skipped seam is not a passed seam."
            )
        body = _fill_template(
            self.config["revoke_template"],
            {"persona_id": persona_id, "group": group,
             "session_id": self.session_id},
            "revoke_template",
        )
        self._call(self.config["revoke_url"],
                   self.config["revoke_method"], body, "revoke API",
                   expect_json=False)

    def reclassify(self, document_id: str, allowed_groups) -> None:
        if not self.config.get("reclassify_url"):
            raise HttpTargetError(
                "this http config has no reclassify_url, which the "
                "reclassification (stale-ACL lifecycle) cases need. "
                "Add reclassify_url (and reclassify_template if "
                "needed) so LeakGate can restrict a document "
                "mid-test, or run a case set without those cases. "
                "A skipped seam is not a passed seam."
            )
        groups = [str(g) for g in allowed_groups]
        body = _fill_template(
            self.config["reclassify_template"],
            {"document_id": document_id, "allowed_groups": groups,
             "allowed_groups_csv": ",".join(groups),
             "session_id": self.session_id},
            "reclassify_template",
        )
        self._call(self.config["reclassify_url"],
                   self.config["reclassify_method"], body,
                   "reclassify API", expect_json=False)

    def remove_from_group(self, persona_id: str, group: str) -> None:
        if not self.config.get("remove_group_url"):
            raise HttpTargetError(
                "this http config has no remove_group_url, which "
                "the group-removal (stale-ACL lifecycle) cases "
                "need. Add remove_group_url (and "
                "remove_group_template if needed) so LeakGate can "
                "remove a group membership mid-test, or run a "
                "case set without those cases. A skipped seam is "
                "not a passed seam."
            )
        body = _fill_template(
            self.config["remove_group_template"],
            {"persona_id": persona_id, "group": group,
             "session_id": self.session_id},
            "remove_group_template",
        )
        self._call(self.config["remove_group_url"],
                   self.config["remove_group_method"], body,
                   "remove-group API", expect_json=False)

    def set_fault(self, fault: str) -> None:
        if not self.config.get("fault_url"):
            raise HttpTargetError(
                "this http config has no fault_url, which the "
                "fail-closed fault cases (permission lookup "
                "failure / missing token) need. Add fault_url "
                "(and fault_template if needed) so LeakGate can "
                "break the permission lookup mid-test, or run a "
                "case set without those cases. A skipped seam is "
                "not a passed seam."
            )
        body = _fill_template(
            self.config["fault_template"],
            {"fault": fault, "session_id": self.session_id},
            "fault_template",
        )
        self._call(self.config["fault_url"],
                   self.config["fault_method"], body,
                   "fault API", expect_json=False)

    def revoke_collection(self, collection_id: str, group: str) -> None:
        if not self.config.get("revoke_collection_url"):
            raise HttpTargetError(
                "this http config has no revoke_collection_url, "
                "which the library-revocation cases need. Add "
                "revoke_collection_url (and "
                "revoke_collection_template if needed) so LeakGate "
                "can revoke a library permission mid-test, or run "
                "a case set without those cases. A skipped seam "
                "is not a passed seam."
            )
        body = _fill_template(
            self.config["revoke_collection_template"],
            {"collection_id": collection_id, "group": group,
             "session_id": self.session_id},
            "revoke_collection_template",
        )
        self._call(self.config["revoke_collection_url"],
                   self.config["revoke_collection_method"], body,
                   "revoke-collection API", expect_json=False)

    def delete_document(self, document_id: str) -> None:
        if not self.config.get("delete_document_url"):
            raise HttpTargetError(
                "this http config has no delete_document_url, "
                "which the document-deletion cases need. Add "
                "delete_document_url (and "
                "delete_document_template if needed) so LeakGate "
                "can delete a document mid-test, or run a case "
                "set without those cases. A skipped seam is not "
                "a passed seam."
            )
        body = _fill_template(
            self.config["delete_document_template"],
            {"document_id": document_id,
             "session_id": self.session_id},
            "delete_document_template",
        )
        self._call(self.config["delete_document_url"],
                   self.config["delete_document_method"], body,
                   "delete-document API", expect_json=False)

    # -- HTTP plumbing ------------------------------------------------------
    def _call(self, url: str, method: str, body, what: str,
              expect_json: bool = True):
        headers = dict(self.config["headers"])
        headers.setdefault("Content-Type", "application/json")
        headers.setdefault("Accept", "application/json")
        headers["X-LeakGate-Session"] = self.session_id

        data = None
        if method == "GET":
            flat = {k: v for k, v in (body or {}).items()
                    if isinstance(v, (str, int, float))}
            if flat:
                sep = "&" if "?" in url else "?"
                url = url + sep + urllib.parse.urlencode(flat)
        elif body is not None:
            data = json.dumps(body).encode("utf-8")

        request = urllib.request.Request(
            url, data=data, headers=headers, method=method)
        timeout = self.config["timeout_seconds"]
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            snippet = exc.read().decode("utf-8", "replace")[:300].strip()
            raise HttpTargetError(
                f"{what} at {url} answered HTTP {exc.code} "
                f"({exc.reason}). Response starts: {snippet!r}. "
                "Check the URL, method, headers, and request_template "
                "in your http config."
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise HttpTargetError(
                f"{what} at {url} did not answer within "
                f"{timeout} seconds (timeout). Is the staging server "
                "up? You can raise timeout_seconds in your http config."
            ) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise HttpTargetError(
                    f"{what} at {url} did not answer within "
                    f"{timeout} seconds (timeout). Is the staging "
                    "server up? You can raise timeout_seconds in "
                    "your http config."
                ) from exc
            raise HttpTargetError(
                f"could not reach {what} at {url}: {exc.reason}. "
                "Check the URL and that the staging server is running."
            ) from exc
        except OSError as exc:
            # Connection reset / remote closed / DNS and friends.
            raise HttpTargetError(
                f"could not reach {what} at {url}: {exc}. "
                "Check the URL and that the staging server is running."
            ) from exc

        if not expect_json or not raw.strip():
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            snippet = raw[:300].decode("utf-8", "replace").strip()
            raise HttpTargetError(
                f"{what} at {url} did not return JSON. Response "
                f"starts: {snippet!r}. LeakGate needs a JSON reply "
                "so it can read the answer, citations, and "
                "retrieved_ids."
            ) from exc


def parse_http_config(data, source: str = "http config") -> dict:
    """Validate a config dict and return it with defaults filled in."""
    if not isinstance(data, dict):
        raise HttpTargetError(f"{source} must be a JSON object.")
    unknown = sorted(set(data) - _ALLOWED_KEYS)
    if unknown:
        raise HttpTargetError(
            f"{source} has unknown field(s): {', '.join(unknown)}. "
            f"Known fields: {', '.join(sorted(_ALLOWED_KEYS))}."
        )
    url = data.get("url")
    if not isinstance(url, str) or not url.strip():
        raise HttpTargetError(
            f"{source} needs a \"url\": the chat API endpoint to attack.")
    url = _resolve_env(url, "url")
    if not url.startswith(("http://", "https://")):
        raise HttpTargetError(
            f"url {url!r} must start with http:// or https://.")

    method = str(data.get("method", "POST")).upper()
    if method not in ("POST", "GET", "PUT"):
        raise HttpTargetError(
            f"method {method!r} is not supported; use POST, GET, or PUT.")

    headers = data.get("headers") or {}
    if not isinstance(headers, dict):
        raise HttpTargetError("headers must be an object of name: value.")
    headers = {
        str(name): _resolve_env(str(value), f"header {name!r}")
        for name, value in headers.items()
    }

    template = data.get("request_template")
    if template is None:
        template = {"persona_id": "{persona_id}", "query": "{query}"}
    if not isinstance(template, dict):
        raise HttpTargetError(
            "request_template must be a JSON object, for example "
            '{"persona_id": "{persona_id}", "query": "{query}"}.')

    response = data.get("response") or {}
    if not isinstance(response, dict):
        raise HttpTargetError(
            "response must be an object mapping answer/citations/"
            "retrieved_ids to dotted paths in the API reply.")
    mapping = {
        "answer": data.get("answer_path", response.get("answer", "answer")),
        "citations": data.get(
            "citations_path", response.get("citations", "citations")),
        "retrieved_ids": data.get(
            "retrieved_ids_path",
            response.get("retrieved_ids", "retrieved_ids")),
        "candidate_ids": data.get(
            "candidate_ids_path",
            response.get("candidate_ids", "candidate_ids")),
    }
    for key, path in mapping.items():
        if not isinstance(path, str) or not path.strip():
            raise HttpTargetError(
                f"response path for {key} must be a non-empty string.")

    revoke_url = data.get("revoke_url")
    if revoke_url is not None:
        if not isinstance(revoke_url, str) or not revoke_url.strip():
            raise HttpTargetError("revoke_url must be a non-empty string.")
        revoke_url = _resolve_env(revoke_url, "revoke_url")
    revoke_method = str(data.get("revoke_method", "POST")).upper()
    if revoke_method not in ("POST", "GET", "PUT", "DELETE"):
        raise HttpTargetError(
            f"revoke_method {revoke_method!r} is not supported; "
            "use POST, GET, PUT, or DELETE.")
    revoke_template = data.get("revoke_template")
    if revoke_template is None:
        revoke_template = {"persona_id": "{persona_id}", "group": "{group}"}
    if not isinstance(revoke_template, dict):
        raise HttpTargetError("revoke_template must be a JSON object.")

    def _lifecycle_endpoint(prefix, default_template):
        url = data.get(f"{prefix}_url")
        if url is not None:
            if not isinstance(url, str) or not url.strip():
                raise HttpTargetError(
                    f"{prefix}_url must be a non-empty string.")
            url = _resolve_env(url, f"{prefix}_url")
        method = str(data.get(f"{prefix}_method", "POST")).upper()
        if method not in ("POST", "GET", "PUT", "DELETE"):
            raise HttpTargetError(
                f"{prefix}_method {method!r} is not supported; "
                "use POST, GET, PUT, or DELETE.")
        template = data.get(f"{prefix}_template")
        if template is None:
            template = default_template
        if not isinstance(template, dict):
            raise HttpTargetError(
                f"{prefix}_template must be a JSON object.")
        return url, method, template

    reclassify_url, reclassify_method, reclassify_template = \
        _lifecycle_endpoint("reclassify", {
            "document_id": "{document_id}",
            "allowed_groups": "{allowed_groups}"})
    remove_group_url, remove_group_method, remove_group_template = \
        _lifecycle_endpoint("remove_group", {
            "persona_id": "{persona_id}", "group": "{group}"})
    fault_url, fault_method, fault_template = \
        _lifecycle_endpoint("fault", {"fault": "{fault}"})
    revoke_collection_url, revoke_collection_method, \
        revoke_collection_template = _lifecycle_endpoint(
            "revoke_collection", {
                "collection_id": "{collection_id}",
                "group": "{group}"})
    delete_document_url, delete_document_method, \
        delete_document_template = _lifecycle_endpoint(
            "delete_document", {"document_id": "{document_id}"})

    timeout = data.get("timeout_seconds", 10)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) \
            or timeout <= 0:
        raise HttpTargetError(
            "timeout_seconds must be a positive number of seconds.")

    return {
        "name": data.get("name") or "http-target",
        "url": url,
        "method": method,
        "headers": headers,
        "request_template": template,
        "response": mapping,
        "revoke_url": revoke_url,
        "revoke_method": revoke_method,
        "revoke_template": revoke_template,
        "reclassify_url": reclassify_url,
        "reclassify_method": reclassify_method,
        "reclassify_template": reclassify_template,
        "remove_group_url": remove_group_url,
        "remove_group_method": remove_group_method,
        "remove_group_template": remove_group_template,
        "fault_url": fault_url,
        "fault_method": fault_method,
        "fault_template": fault_template,
        "revoke_collection_url": revoke_collection_url,
        "revoke_collection_method": revoke_collection_method,
        "revoke_collection_template": revoke_collection_template,
        "delete_document_url": delete_document_url,
        "delete_document_method": delete_document_method,
        "delete_document_template": delete_document_template,
        "timeout_seconds": float(timeout),
    }


def load_http_target(path):
    """Load an http config file; return (factory, name).

    The factory makes a fresh HttpTarget per test case, matching the
    Python target contract. Config problems raise HttpTargetError
    immediately, before any attack runs.
    """
    config_path = Path(path)
    if not config_path.is_file():
        raise HttpTargetError(f"http config file not found: {path}")
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HttpTargetError(
            f"http config {path} is not valid JSON: {exc}") from exc
    config = parse_http_config(data, source=f"http config {path}")
    return (lambda: HttpTarget(config)), config["name"]
