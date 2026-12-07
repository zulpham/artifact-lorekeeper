"""Feature vocabulary for artifact-lorekeeper (pk-000414 D9/D10).

Three layers:

1. The shipped canonical vocabulary (``vocabulary-core.json`` beside
   this module): a small, independently versioned list of broad
   capabilities with approved aliases. It is the interoperability
   target independently created libraries classify against.
2. Per-library extensions: an optional ``vocabulary.json`` in the
   library home of the shape ``{"extensions": [{"id": "<name>@<n>",
   "capabilities": [{"name": ..., "parent": <canonical or null>,
   "aliases": [...]}]}]}``. Extensions may ADD capabilities and
   aliases; a capability name colliding with a canonical name or with
   another extension's name is a validation error, never a silent
   redefinition. Stage-1 note: the published policy contract fixes the
   exact field set of ``policy.json``, so an extension file is not yet
   bound by a policy checksum; ``doctor`` reports its presence as an
   unbound extension so the gap is visible, not hidden.
3. Free-form patterns live on the features themselves, never here.

Alias resolution (D10) is deterministic and lives in this module:
Unicode NFKC normalization, case folding, whitespace collapsing, then
exact canonical-name match, then exact approved-alias match. An alias
claimed by more than one capability resolves to ``ambiguous`` with
ALL candidates returned -- the resolver never chooses silently.
Semantic expansion is the agent's job, made visible through the
search query plan; nothing here persists an alias the agent invented.
"""

import json
import os
import re
import unicodedata

CORE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "vocabulary-core.json")
EXTENSION_NAME = "vocabulary.json"
_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)


def normalize(text):
    """NFKC + casefold + whitespace collapse (D10)."""
    if text is None:
        return ""
    folded = unicodedata.normalize("NFKC", str(text)).casefold()
    return " ".join(folded.split())


def tokenize(text):
    """Deterministic token stream over the normalized text."""
    return _TOKEN_RE.findall(normalize(text))


def load_core():
    with open(CORE_PATH, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {"vocabulary": data["vocabulary"],
            "version": data["version"],
            "capabilities": {
                name: {"aliases": list(spec), "source": "core"}
                for name, spec in data["capabilities"].items()}}


class VocabularyError(ValueError):
    """An extension file is malformed or collides with the core."""


def load_library_vocabulary(lib):
    """Core vocabulary plus any per-library extensions.

    Returns (Vocabulary, extension_ids). Raises VocabularyError on a
    malformed or colliding extension file: search semantics must fail
    closed rather than resolve against a half-read vocabulary.
    """
    core = load_core()
    capabilities = {name: dict(spec)
                    for name, spec in core["capabilities"].items()}
    extension_ids = []
    path = os.path.join(lib.home, EXTENSION_NAME)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            raise VocabularyError(f"extension vocabulary unreadable: {exc}")
        for ext in data.get("extensions", []):
            ext_id = ext.get("id")
            if not ext_id:
                raise VocabularyError("extension without an id")
            extension_ids.append(ext_id)
            for cap in ext.get("capabilities", []):
                name = normalize(cap.get("name"))
                if not name:
                    raise VocabularyError(
                        f"extension {ext_id}: capability without a name")
                if name in capabilities:
                    raise VocabularyError(
                        f"extension {ext_id}: capability {name!r} "
                        "collides with an existing capability")
                capabilities[name] = {
                    "aliases": list(cap.get("aliases", [])),
                    "source": ext_id,
                    "parent": cap.get("parent"),
                }
        # Note: an extension entry naming an EXISTING capability is
        # rejected by the collision rule above, deliberately -- adding
        # aliases to a shipped core capability requires a new core
        # vocabulary version, not a local file (D9 layer rules).
    vocab = Vocabulary(capabilities,
                       [f"{core['vocabulary']}@{core['version']}"]
                       + extension_ids)
    return vocab, extension_ids


class Vocabulary:
    """Deterministic alias resolution over a capability map."""

    def __init__(self, capabilities, versions):
        self.capabilities = capabilities
        self.versions = versions
        self._alias_map = {}
        for name, spec in capabilities.items():
            for alias in spec.get("aliases", []):
                self._alias_map.setdefault(normalize(alias), set()).add(name)

    def resolve(self, term):
        """Resolve one term to a canonical capability.

        Returns {"status": "resolved" | "ambiguous" | "unresolved",
        "canonical": name | None, "basis": "canonical" | "core_alias"
        | "library_alias" | None, "candidates": [...]}.
        """
        norm = normalize(term)
        if not norm:
            return {"status": "unresolved", "canonical": None,
                    "basis": None, "candidates": []}
        if norm in self.capabilities:
            return {"status": "resolved", "canonical": norm,
                    "basis": "canonical", "candidates": [norm]}
        hits = self._alias_map.get(norm)
        if not hits:
            return {"status": "unresolved", "canonical": None,
                    "basis": None, "candidates": []}
        candidates = sorted(hits)
        if len(candidates) > 1:
            return {"status": "ambiguous", "canonical": None,
                    "basis": None, "candidates": candidates}
        canonical = candidates[0]
        source = self.capabilities[canonical].get("source", "core")
        return {"status": "resolved", "canonical": canonical,
                "basis": "core_alias" if source == "core"
                         else "library_alias",
                "candidates": candidates}

    def resolve_query(self, text):
        """Resolve a free-text query into canonical capabilities.

        Tries the whole normalized phrase first, then each token.
        Returns (canonicals, resolutions, ambiguous) where ambiguous
        maps term -> candidates for every ambiguous term seen.
        """
        canonicals, resolutions, ambiguous = [], [], {}
        terms = ([text] if text else []) + tokenize(text or "")
        seen = set()
        for term in terms:
            norm = normalize(term)
            if not norm or norm in seen:
                continue
            seen.add(norm)
            res = self.resolve(term)
            resolutions.append({"term": term, **res})
            if res["status"] == "resolved":
                if res["canonical"] not in canonicals:
                    canonicals.append(res["canonical"])
            elif res["status"] == "ambiguous":
                ambiguous[term] = res["candidates"]
        return canonicals, resolutions, ambiguous

    def capability_tokens(self, capability):
        """Normalized tokens naming a capability: its name's tokens
        plus its aliases' tokens (deterministic pattern matching)."""
        tokens = set(tokenize(capability))
        spec = self.capabilities.get(capability) or {}
        for alias in spec.get("aliases", []):
            tokens.update(tokenize(alias))
        return tokens
