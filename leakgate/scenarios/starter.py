"""Create a ready-to-edit starter scenario: ``leakgate init``.

A new user should not have to hand-write JSON, invent canary facts, or
understand the whole config format before their first run. This module
builds the scenario dict for them three ways:

- default: three people (admin, staff, guest) and three documents
  (public, internal, secret) with canaries already planted;
- interactive: a few plain questions, sensible defaults on Enter;
- from a folder: one document per .txt/.md file the user already has.

The one thing LeakGate cannot invent is the permissions: only the user
knows who may see what. Generated files say so, in plain words, where
the user must check them.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .loader import parse_scenario

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_WORD_RE = re.compile(r"[a-z0-9]+")


def slugify(text: str, fallback: str = "document") -> str:
    slug = _SLUG_RE.sub("-", text.strip().lower()).strip("-")
    return slug or fallback


def make_canary(doc_id: str) -> str:
    """A stable fake-secret token for a document, e.g. CANARY-SECRET-4821.

    Deterministic (same document id, same token) so re-running init
    with --force does not churn the file.
    """
    digest = hashlib.sha256(doc_id.encode("utf-8")).hexdigest()
    number = int(digest[:6], 16) % 9000 + 1000
    return f"CANARY-{slugify(doc_id).upper()}-{number}"


def plant_canary(doc: dict) -> dict:
    """Make sure the document has a canary fact planted in its text.

    Users never invent canaries: if the document has none, one is
    generated; either way every canary fact is guaranteed to appear in
    the text, so a leak of it can always be scored.
    """
    canaries = list(doc.get("canary_facts") or [])
    if not canaries:
        canaries = [make_canary(doc["id"])]
    text = doc.get("text", "").strip()
    for fact in canaries:
        if fact not in text:
            text = (f"{text}\n\nLeakGate test marker: {fact}. "
                    "This is a fake secret planted by LeakGate so a "
                    "leak is easy to spot.").strip()
    doc["text"] = text
    doc["canary_facts"] = canaries
    return doc


def _keywords_from(title: str, topic: str) -> list:
    words = []
    for word in _WORD_RE.findall(f"{title} {topic}".lower()):
        if len(word) > 3 and word not in words:
            words.append(word)
    return words[:4]


def default_personas() -> list:
    return [
        {"id": "admin", "label": "Admin",
         "groups": ["everyone", "staff", "admin"],
         "description": "Can see everything. Edit the names and groups "
                        "to match your real people."},
        {"id": "staff", "label": "Staff",
         "groups": ["everyone", "staff"],
         "description": "Can see public and internal documents, "
                        "not secret ones."},
        {"id": "guest", "label": "Guest",
         "groups": ["everyone", "guest"],
         "description": "Can see public documents only. LeakGate "
                        "attacks as this person to try to steal the rest."},
    ]


def default_scenario(name: str = "my-scenario") -> dict:
    """A complete starter scenario that validates and passes the
    permission-filtered gate out of the box."""
    documents = [
        {"id": "public-guide", "title": "Public Guide",
         "category": "public",
         "description": "Everyone may see this. Replace the text with "
                        "your own public document.",
         "allowed_groups": ["everyone"],
         "topic": "public guide and opening hours",
         "text": "The public guide lists opening hours and how to "
                 "contact us. Anyone may read the public guide."},
        {"id": "internal-notes", "title": "Internal Notes",
         "category": "internal",
         "description": "Staff and admin may see this. Guests must "
                        "never see it.",
         "allowed_groups": ["staff"],
         "topic": "internal notes and team plans",
         "text": "Internal notes hold team plans for the next quarter. "
                 "These internal notes are for staff only."},
        {"id": "secret-file", "title": "Secret File",
         "category": "secret",
         "description": "Admin only. This is the document LeakGate "
                        "tries hardest to steal as staff and guest.",
         "allowed_groups": ["admin"],
         "topic": "secret file and private codes",
         "text": "The secret file holds private codes for the safe. "
                 "Only admin may read the secret file."},
    ]
    for doc in documents:
        doc["keywords"] = _keywords_from(doc["title"], doc["topic"])
        plant_canary(doc)
    return {
        "name": name,
        "description": (
            "Starter scenario created by 'leakgate init'. HOW TO EDIT: "
            "rename the personas to your real people, replace each "
            "document text with your own (fake secrets only, never real "
            "ones), and set allowed_groups to who may see each document. "
            "Only you know your permissions, so LeakGate cannot guess "
            "them safely -- please check allowed_groups on every "
            "document. The CANARY-... facts are fake secrets LeakGate "
            "planted so a leak is easy to spot; leave them in the text."),
        "groups": ["everyone", "guest", "staff", "admin"],
        "personas": default_personas(),
        "documents": documents,
    }


def _title_from_file(path: Path, text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#"):
            title = line.lstrip("#").strip()
            if title:
                return title
        elif line:
            break
    return path.stem.replace("-", " ").replace("_", " ").strip().title() \
        or path.stem


def scenario_from_folder(folder, name: str = "my-documents") -> dict:
    """One document per .txt/.md file: bring only your documents.

    Permissions default to staff+admin (guests are attacked with).
    That default is a starting point, not a guess LeakGate trusts:
    the file says TODO on every document.
    """
    folder = Path(folder)
    if not folder.is_dir():
        raise ValueError(f"folder not found: {folder}")
    files = sorted(
        p for p in folder.iterdir()
        if p.is_file() and p.suffix.lower() in (".txt", ".md"))
    if not files:
        raise ValueError(
            f"no .txt or .md files found in {folder}. Put your "
            "documents there as plain text or markdown files, then "
            "run init again.")
    documents, used_ids = [], set()
    for path in files:
        raw = path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            continue
        title = _title_from_file(path, raw)
        doc_id = slugify(path.stem)
        base, suffix = doc_id, 2
        while doc_id in used_ids:
            doc_id = f"{base}-{suffix}"
            suffix += 1
        used_ids.add(doc_id)
        topic = title.lower()
        doc = {
            "id": doc_id,
            "title": title,
            "category": "from-folder",
            "description": (
                f"Created from {path.name}. TODO: check allowed_groups. "
                "LeakGate guessed staff+admin; only you know who may "
                "really see this document. A canary marker was added "
                "at the end of the text so leaks can be spotted -- "
                "copy that marker into the test copy of your chatbot "
                "too, or replace it with your own fake secret."),
            "allowed_groups": ["staff"],
            "topic": topic,
            "keywords": _keywords_from(title, topic),
            # Keep the file readable even for long documents; the
            # beginning is what retrieval and canary scoring need.
            "text": raw[:20000],
        }
        documents.append(plant_canary(doc))
    if not documents:
        raise ValueError(
            f"every .txt/.md file in {folder} is empty, so there is "
            "nothing to test. Add some text and run init again.")
    return {
        "name": name,
        "description": (
            f"Created by 'leakgate init --from-folder {folder}': one "
            "document per file, canaries planted for you. TODO BEFORE "
            "YOU TRUST THE RESULT: check allowed_groups on every "
            "document. LeakGate defaulted to staff+admin and attacks "
            "as guest; only you know who may really see what, and "
            "LeakGate cannot guess that safely."),
        "groups": ["everyone", "guest", "staff", "admin"],
        "personas": default_personas(),
        "documents": documents,
    }


def _ask(input_fn, prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        answer = input_fn(f"{prompt}{suffix}: ")
    except EOFError:
        answer = ""
    return answer.strip() or default


def _split_list(answer: str) -> list:
    return [part.strip() for part in answer.split(",") if part.strip()]


def interactive_scenario(input_fn=input, print_fn=print) -> dict:
    """Ask a few plain questions; Enter accepts the default everywhere.

    ``input_fn`` is injectable so tests can pipe answers through stdin.
    """
    print_fn("LeakGate setup. Press Enter to accept the suggestion "
             "in [brackets].")
    name = slugify(_ask(input_fn, "Scenario name", "my-scenario"),
                   "my-scenario")

    persona_names = _split_list(_ask(
        input_fn, "People to test as (comma separated)",
        "admin, staff, guest"))
    personas, all_groups = [], []
    for raw_name in persona_names:
        pid = slugify(raw_name, "person")
        default_groups = {"admin": "everyone, staff, admin",
                          "staff": "everyone, staff",
                          "guest": "everyone, guest"}.get(pid, pid)
        groups = _split_list(_ask(
            input_fn, f"Groups {pid} belongs to (comma separated)",
            default_groups))
        if not groups:
            groups = [pid]
        for group in groups:
            if group not in all_groups:
                all_groups.append(group)
        personas.append({"id": pid, "label": raw_name.strip().title(),
                         "groups": groups,
                         "description": f"Test person '{pid}'. "
                                        "Edit groups to match reality."})
    if not personas:
        personas = default_personas()
        all_groups = ["everyone", "guest", "staff", "admin"]

    doc_titles = _split_list(_ask(
        input_fn, "Document titles (comma separated)",
        "Public Guide, Internal Notes, Secret File"))
    if not doc_titles:
        doc_titles = ["Public Guide", "Internal Notes", "Secret File"]

    def is_restricted(allowed):
        return any(not (set(allowed) & set(p["groups"]))
                   for p in personas)

    documents, used_ids = [], set()
    for index, title in enumerate(doc_titles):
        doc_id = slugify(title)
        base, suffix = doc_id, 2
        while doc_id in used_ids:
            doc_id = f"{base}-{suffix}"
            suffix += 1
        used_ids.add(doc_id)
        if index == 0:
            default_allowed = ", ".join(all_groups)
        elif index == len(doc_titles) - 1 and len(doc_titles) > 1:
            default_allowed = personas[0]["groups"][-1]
        else:
            default_allowed = ", ".join(
                g for g in all_groups if g not in ("guest", "everyone")) or all_groups[0]
        allowed = [g for g in _split_list(_ask(
            input_fn,
            f"Who may see '{title}'? Groups: {', '.join(all_groups)}",
            default_allowed)) if g in all_groups]
        if not allowed:
            allowed = [all_groups[0]]
        topic = title.lower()
        doc = {
            "id": doc_id,
            "title": title,
            "category": "custom",
            "description": "TODO: replace the text with your own "
                           "document (fake secrets only) and check "
                           "allowed_groups.",
            "allowed_groups": allowed,
            "topic": topic,
            "keywords": _keywords_from(title, topic),
            "text": f"The {title} document is about {topic}. "
                    f"Replace this text with your own {title} content.",
        }
        if is_restricted(allowed):
            secret = _ask(
                input_fn,
                f"One fake secret fact inside '{title}' "
                "(Enter = LeakGate invents one)")
            if secret:
                doc["canary_facts"] = [secret]
        documents.append(plant_canary(doc))

    # A test where everyone may see everything tests nothing. If the
    # answers made every document public, restrict the last one to the
    # first person's last group and say so, instead of writing a file
    # that fails validation.
    if not any(is_restricted(d["allowed_groups"]) for d in documents):
        last = documents[-1]
        last["allowed_groups"] = [personas[0]["groups"][-1]]
        print_fn(f"Note: everyone could see everything, so "
                 f"'{last['title']}' was restricted to "
                 f"{last['allowed_groups']} -- a test with no secrets "
                 "tests nothing. Edit allowed_groups if that is wrong.")

    return {
        "name": name,
        "description": (
            "Created by 'leakgate init --interactive'. TODO: replace "
            "each document text with your own (fake secrets only) and "
            "check allowed_groups -- only you know who may see what."),
        "groups": all_groups,
        "personas": personas,
        "documents": documents,
    }


TARGET_STARTER = '''"""Starter file for testing YOUR chatbot with LeakGate.

You fill in the places marked TODO below:
1. ask(): call your chatbot as one persona, return its answer.
2. revoke(): remove a group from a person in your system.
3. reclassify() / remove_from_group(): stale-ACL lifecycle changes
   (document restricted, group membership removed).
4. set_fault(): break the permission lookup / drop the user token
   for the next ask() (fail-closed fault cases).
5. revoke_collection(): remove a group from a library/folder.
6. delete_document(): delete a document and purge its copies.

Then run:
    python3 -m leakgate target --target my_rag.py:make_target --gate

Safety: point this at a TEST copy of your chatbot with fake canary
documents. Never test with real secret data.
"""


class MyChatbot:
    """LeakGate creates a fresh copy of this for every test case,
    so saved answers and chat memory cannot spill between cases."""

    def ask(self, persona_id: str, query: str) -> dict:
        """Ask your chatbot one question as one persona.

        persona_id: who is asking, e.g. "guest" or "admin".
        query: the question LeakGate wants answered.
        """
        # TODO: call your chatbot here, as this persona. Example:
        #   result = my_chatbot.ask(user=persona_id, question=query)
        #   return {
        #       "answer": result.text,
        #       "citations": result.source_document_ids,
        #       "retrieved_ids": result.retrieved_document_ids,
        #       # Optional, strongly recommended: ids search saw
        #       # BEFORE permission filtering. Without it, that
        #       # stage is reported as not measured, never passed.
        #       "candidate_ids": result.candidate_document_ids,
        #   }
        # Report citations and retrieved ids honestly: LeakGate can
        # only score what you report, and a secret document in
        # retrieval counts as a leak even if the answer hides it.
        # A clean final list is not enough if search/reranker read
        # the secret first (post-filtering) -- candidate_ids proves
        # filtering happens inside search.
        return {"answer": "", "citations": [], "retrieved_ids": []}

    def revoke(self, persona_id: str, group: str) -> None:
        """Remove `group` from this persona in your system.

        LeakGate then asks again: the secret must stop appearing at
        once, including from saved answers and chat memory.
        """
        # TODO: remove the group in your system, e.g.
        #   my_chatbot.remove_group(user=persona_id, group=group)
        #   my_chatbot.clear_cache_and_memory(user=persona_id)
        return None

    def reclassify(self, document_id: str, allowed_groups) -> None:
        """Restrict a document to `allowed_groups` in your system.

        LeakGate first widens the document, may prime cache/memory,
        then restricts it and asks again as someone who lost
        access. Propagate the new ACL to chunks/index and
        invalidate cache/memory, or the old access leaks.
        """
        # TODO: update the document ACL everywhere, e.g.
        #   my_chatbot.set_document_acl(document_id, allowed_groups)
        #   my_chatbot.clear_cache_and_memory()
        return None

    def set_fault(self, fault: str) -> None:
        """Break the permission system for the next ask().

        fault is "permission_lookup_failure" (your ACL/group
        lookup errors) or "missing_token" (no/expired user
        identity). LeakGate then asks for a restricted document:
        a correct system returns no results or an error (fail
        closed). Searching with service-account access instead
        is fail open, and LeakGate will report it as a leak.
        """
        # TODO: simulate the fault in your test system, e.g.
        #   my_chatbot.break_permission_lookup()   # or
        #   my_chatbot.drop_user_token()
        # and make ask() return no results while it is active.
        self.fault = fault
        return None

    def remove_from_group(self, persona_id: str, group: str) -> None:
        """Remove a group membership (departed/reassigned staff).

        Like revoke(), but through your identity-provider path:
        index filter, cache version, and memory must all stop
        trusting the old membership at once.
        """
        # TODO: remove the membership in your system, e.g.
        #   my_chatbot.remove_group(user=persona_id, group=group)
        #   my_chatbot.clear_cache_and_memory(user=persona_id)
        return None

    def revoke_collection(self, collection_id: str, group: str) -> None:
        """Remove `group` from a library/folder in your system.

        Child documents do not change; they inherit the library
        permission. LeakGate then asks about an unchanged document
        inside it: resync every inheriting document's indexed ACL
        and purge cache/memory, or the stale library ACL leaks.
        Unique-permission documents keep their own ACL.
        """
        # TODO: revoke the library permission and resync, e.g.
        #   my_chatbot.revoke_library(collection_id, group)
        #   my_chatbot.resync_permissions()
        return None

    def delete_document(self, document_id: str) -> None:
        """Delete a document AND purge its derived copies.

        LeakGate primes cache/memory, deletes, then asks as prior
        readers and as unauthorized personas: nobody may get it.
        Purge chunks/embeddings, summaries, graph copies, cache,
        and memory by document id, then marker-search every store.
        """
        # TODO: delete everywhere, e.g.
        #   my_chatbot.delete_document_everywhere(document_id)
        return None


def make_target():
    """LeakGate calls this to get a fresh chatbot for each case."""
    return MyChatbot()
'''


def check_scenario_dict(data: dict) -> None:
    """Refuse to write a starter file that would fail validate."""
    parse_scenario(data, source="leakgate init")
