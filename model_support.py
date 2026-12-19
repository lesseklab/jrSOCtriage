#!/usr/bin/env python3
"""
jrSOCtriage - Model support list and thinking / reasoning control (v1.2)

ONE list of the models this release knows, and the ONE function that decides
what thinking / reasoning setting an endpoint sends. llm_caller enforces it
on every call; the web interface imports the same file for the live check
while typing. Kevin decided 2026-12-16:
  - "the allow list also needs to live in llm caller because the interface
    can make a mistake but llm caller shouldn't." -> llm_caller imports this
    module and is the enforcement point.
  - The interface venv lacks the pipeline's dependencies (requests), so this
    module is STANDARD LIBRARY ONLY - never import requests, http_session or
    any pipeline module here. The interface imports it directly; only the
    endpoint test button shells out.

Per-endpoint config keys (all optional):
  "thinking":  "disabled"       Off
               "adaptive"       On - the provider's own default
               "between_tools"  Anthropic only - Sonnet 5.5's lowest setting
  "effort":    "low" | "medium" | "high" | "xhigh" | "max"
               Anthropic Claude 5.x only. Expert setting, config.json only
               (no interface control), documented in config_instructions.
  "new_model": true
               The operator found a model that isn't on this list and
               researched it. The list is not consulted: thinking is sent as
               configured, and any provider error is reported. Kevin:
               "New model checkbox means you have found a new model and
               researched it's capabilities. Your repsonsible for getting the
               model name correct and for understanding it's possible
               thinking setting."

Endpoint types:
  anthropic, openai  -> checked against the list below unless new_model.
  llamacpp, ollama   -> always "New model": no list, no checkbox (Kevin
                        2026-12-16: "All models are new mode. we don't have
                        the inference hardware to thest alll the models").
                        Off is model dependent.
  gemini             -> no thinking control (Kevin 2026-12-16: "Leave the
                        checkbox off if it's never supported on any gemini" -
                        Google's guide lists no true Off for any current
                        Gemini model). Nothing is sent.

Default when the endpoint has no "thinking" key: Off for the models marked
default_off (Claude Haiku 5.5, Kevin 2026-12-15; GPT-6 Luna, Kevin
2026-12-16, quality-checked before 1.2.0 ships), otherwise nothing is sent
and the provider's default applies. With new_model, no key means nothing is
sent.

Not on the list and new_model not set: "Model default" works (nothing is
sent); Off is not sent, and the start-up log says to tick "New model".

FREE-THREADING / SERIALIZATION: the tables are built once at import and only
read afterwards. Every function is pure: no shared state, no lock, no
logging, no I/O. Safe on the per-call path on both builds.
"""

import re

# ---------------------------------------------------------------------------
# The list. Sources: provider documentation read 2026-12-15/16, plus live
# tests on Kevin's lab where marked. Update with each release; between
# releases, operators use "new_model".
#
# state:
#   can_toggle  - thinking can be turned off; "off" is what Off sends
#   always_on   - the model always reasons; Off is not available
#   no_thinking - the model does not reason; nothing to turn on or off
# default_off:  jrSOCtriage sends Off when the endpoint has no "thinking" key
# off_max_effort: Off is only accepted at this effort or below (Anthropic)
# tested:       run for triage on Kevin's lab ("tested with jrSOCtriage")
# untested:     shown as untested in the interface (Kevin 2026-12-16:
#               Sonnet 5.5, "call it untested")
# ---------------------------------------------------------------------------

_ANTHROPIC = {
    "claude-haiku-5-5": {
        "label": "Claude Haiku 5.5", "state": "can_toggle",
        "off": {"type": "disabled"}, "off_max_effort": "high",
        "default_off": True, "tested": True,
        # live-tested: On 2026-12-13/14, Off 2026-12-15/16 (thinking_tokens 0)
    },
    "claude-sonnet-5-5": {
        "label": "Claude Sonnet 5.5", "state": "can_toggle",
        # "disabled" is rejected; between_tools is its lowest setting (no
        # up-front thinking; jrSOCtriage sends no tools). Not tested, and
        # won't be (Kevin 2026-12-16: not a triage model).
        "off": {"type": "between_tools"}, "off_max_effort": "high",
        "untested": True,
    },
    "claude-sonnet-5": {
        "label": "Claude Sonnet 5", "state": "can_toggle",
        "off": {"type": "disabled"},
    },
    "claude-opus-5": {
        "label": "Claude Opus 5", "state": "can_toggle",
        "off": {"type": "disabled"}, "off_max_effort": "high",
    },
    "claude-opus-5-5": {"label": "Claude Opus 5.5", "state": "always_on"},
    # Claude 4.x: thinking is off unless requested; nothing to send.
    "claude-haiku-4-5":  {"label": "Claude Haiku 4.5",  "state": "no_thinking"},
    "claude-sonnet-4-5": {"label": "Claude Sonnet 4.5", "state": "no_thinking"},
    "claude-sonnet-4-6": {"label": "Claude Sonnet 4.6", "state": "no_thinking"},
    "claude-opus-4-5":   {"label": "Claude Opus 4.5",   "state": "no_thinking"},
    "claude-opus-4-6":   {"label": "Claude Opus 4.6",   "state": "no_thinking"},
}

_OPENAI = {
    "gpt-6-luna": {
        "label": "GPT-6 Luna", "state": "can_toggle", "off": "none",
        "default_off": True, "tested": True,
        # curl test 2026-12-16 23:24: reasoning_effort "none" accepted,
        # reasoning_tokens 0. Quality check before 1.2.0 ships.
    },
    "gpt-6-sol": {"label": "GPT-6 Sol", "state": "can_toggle", "off": "none"},
    "gpt-6.1-sol":   {"label": "GPT-6.1 Sol",   "state": "always_on"},
    "gpt-6-astra":   {"label": "GPT-6 Astra",   "state": "always_on"},
    "gpt-6.2-astra": {"label": "GPT-6.2 Astra", "state": "always_on"},
    "gpt-6.2-sol":   {"label": "GPT-6.2 Sol",   "state": "always_on"},
    "gpt-6.3-astra": {"label": "GPT-6.3 Astra", "state": "always_on"},
    "gpt-4o":        {"label": "GPT-4o",        "state": "no_thinking"},
    "gpt-4o-mini":   {"label": "GPT-4o mini",   "state": "no_thinking", "tested": True},
    "gpt-4.1-mini":  {"label": "GPT-4.1 mini",  "state": "no_thinking", "tested": True},
}

_LISTS = {"anthropic": _ANTHROPIC, "openai": _OPENAI}

# Gemini: suggestions for the interface's Model field only. Gemini has no
# thinking control (no current model has a true Off), so these are not part
# of the thinking list above and change nothing that is sent. Source:
# Google's thinking guide (stored copy dated 2026-11-02, read 2026-12-16);
# none tested with jrSOCtriage.
_GEMINI_PICK = (
    ("gemini-4-argon", "Gemini 4 Argon"),
    ("gemini-3.8-flash", "Gemini 3.8 Flash"),
    ("gemini-3.6-flash", "Gemini 3.6 Flash"),
    ("gemini-3.5-flash-lite", "Gemini 3.5 Flash-Lite"),
    ("gemini-3.1-pro-preview", "Gemini 3.1 Pro (preview)"),
    ("gemini-3-flash-preview", "Gemini 3 Flash (preview)"),
    ("gemini-3-pro-preview", "Gemini 3 Pro (preview)"),
    ("gemini-2.5-pro", "Gemini 2.5 Pro"),
    ("gemini-2.5-flash", "Gemini 2.5 Flash"),
    ("gemini-2.5-flash-lite", "Gemini 2.5 Flash-Lite"),
)
_PROVIDER_NAMES = {"anthropic": "Anthropic", "openai": "OpenAI", "gemini": "Google Gemini",
                   "llamacpp": "llama.cpp", "ollama": "Ollama"}
_LOCAL_TYPES = ("llamacpp", "ollama")

THINKING_VALUES = ("adaptive", "disabled", "between_tools")
ANTHROPIC_EFFORTS = ("low", "medium", "high", "xhigh", "max")
# Effort applies to the Claude 5.x families. Unchanged from 1.2's first
# thinking control (2026-12-15): a name-prefix rule, kept as-is because
# effort is an expert setting and not part of the thinking list.
_ANTHROPIC_5X = ("claude-haiku-5", "claude-sonnet-5", "claude-opus-5",
                 "claude-fable-5", "claude-mythos-5")

# Pinned / dated model IDs: claude-haiku-4-5-20251001, gpt-4o-mini-2024-07-18
_DATED = re.compile(r"-(\d{8}|\d{4}-\d{2}-\d{2})$")


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------

def normalize_model(model):
    """Lower-case, trimmed, dated suffix removed."""
    m = str(model or "").strip().lower()
    return _DATED.sub("", m)


def normalize_type(ep_type):
    return str(ep_type or "ollama").strip().lower()


def lookup(ep_type, model):
    """The list entry for this exact model family on this provider, or None.
    Exact family match only: claude-opus-5 never matches claude-opus-5-5,
    gpt-6-sol never matches gpt-6.1-sol."""
    table = _LISTS.get(normalize_type(ep_type))
    if not table:
        return None
    return table.get(normalize_model(model))


def _other_provider(ep_type, model):
    """The provider whose list has this model, when it isn't ep_type."""
    m = normalize_model(model)
    t = normalize_type(ep_type)
    for prov, table in _LISTS.items():
        if prov != t and m in table:
            return prov
    return None


def _edit_distance(a, b):
    """Damerau-Levenshtein (optimal string alignment)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def suggestions(ep_type, model):
    """
    "Did you mean" - typo-sized differences only (Kevin decided 2026-12-16).
    Never suggests across version numbers: the digits must match exactly, so
    claude-haiku-6 is never pointed at claude-haiku-5-5 and gpt-6-sol never
    at gpt-6.1-sol. Separators (. _ space) count as "-".
    """
    table = _LISTS.get(normalize_type(ep_type)) or {}
    m = normalize_model(model)
    if not m or m in table:
        return []
    m_norm = re.sub(r"[._\s]+", "-", m)
    m_digits = re.sub(r"\D", "", m)
    out = []
    for fam in table:
        if re.sub(r"\D", "", fam) != m_digits:
            continue
        f_norm = re.sub(r"[._\s]+", "-", fam)
        if f_norm == m_norm or _edit_distance(f_norm, m_norm) <= 2:
            out.append(fam)
    return out


def known_models(ep_type):
    """The list for the interface's pick-or-type Model field."""
    if normalize_type(ep_type) == "gemini":
        return [{"id": fam, "label": label, "state": "no_control",
                 "hint": "thinking can't be turned off", "tested": False, "untested": False}
                for fam, label in _GEMINI_PICK]
    table = _LISTS.get(normalize_type(ep_type)) or {}
    hint = {"can_toggle": "thinking on/off", "always_on": "always reasons",
            "no_thinking": "no reasoning"}
    out = []
    for fam, e in table.items():
        out.append({
            "id": fam,
            "label": e["label"],
            "state": e["state"],
            "hint": hint[e["state"]],
            "tested": bool(e.get("tested")),
            "untested": bool(e.get("untested")),
        })
    return out


# ---------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------

def _effort_rank(effort):
    try:
        return ANTHROPIC_EFFORTS.index(effort)
    except ValueError:
        return -1


def _clean_thinking(value, notes):
    if value is None:
        return None
    v = str(value).strip().lower()
    if v not in THINKING_VALUES:
        notes.append(f"thinking {value!r} is not one of {', '.join(THINKING_VALUES)} - ignored")
        return None
    return v


def _clean_effort(ep_type, model, value, notes):
    """Anthropic effort, validated as before 1.2's list (prefix rule)."""
    if value is None:
        return None
    if ep_type != "anthropic":
        notes.append(f"effort {value!r} ignored: effort applies to Anthropic endpoints only")
        return None
    e = str(value).strip().lower()
    if e not in ANTHROPIC_EFFORTS:
        notes.append(f"effort {value!r} is not one of {', '.join(ANTHROPIC_EFFORTS)} - ignored")
        return None
    if not normalize_model(model).startswith(_ANTHROPIC_5X):
        notes.append(f"effort {e!r} ignored: {model} predates the effort setting")
        return None
    return e


def _example_off_model(ep_type):
    return {"anthropic": "claude-haiku-5-5", "openai": "gpt-6-luna"}.get(ep_type)


def _off_fields(ep_type, thinking_value):
    """Request fields for Off / between_tools / On when sent as configured."""
    if ep_type == "anthropic":
        return {"thinking": {"type": thinking_value}}
    if ep_type == "openai":
        if thinking_value in ("disabled", "between_tools"):
            return {"reasoning_effort": "none"}
        return {}
    if ep_type == "llamacpp":
        if thinking_value in ("disabled", "between_tools"):
            return {"chat_template_kwargs": {"enable_thinking": False}}
        return {}
    if ep_type == "ollama":
        if thinking_value in ("disabled", "between_tools"):
            return {"think": False}
        return {}
    return {}


def resolve(ep_type, model, endpoint_cfg=None):
    """
    What this endpoint sends, and why.

    Returns a dict:
      fields   request-body fields to add (may be empty), e.g.
               {"thinking": {"type": "disabled"}}, {"reasoning_effort": "none"},
               {"chat_template_kwargs": {"enable_thinking": False}},
               {"think": False}, {"output_config": {"effort": "high"}}
      sent     short description for the start-up log ("off", "on",
               "model default", "not applicable")
      state    can_toggle | always_on | no_thinking | unknown |
               wrong_provider | new_model | local | no_control
      notes    list of messages for the start-up log (config values that
               were not sent, and why)
    Pure: same input, same output; no I/O, no logging.
    """
    ep = endpoint_cfg or {}
    t = normalize_type(ep_type)
    notes = []
    want = _clean_thinking(ep.get("thinking"), notes)
    effort = _clean_effort(t, model, ep.get("effort"), notes)
    new_model = ep.get("new_model") is True
    fields = {}

    def done(state, sent):
        if effort is not None:
            fields["output_config"] = {"effort": effort}
        return {"fields": fields, "sent": sent, "state": state, "notes": notes}

    # Gemini: no thinking control at all.
    if t == "gemini":
        if want is not None:
            notes.append("Gemini has no thinking control in this release - "
                         f"thinking {want!r} ignored, the model's default applies")
        return done("no_control", "model default")

    # Local types and "New model": sent as configured, list not consulted.
    if t in _LOCAL_TYPES or new_model:
        state = "local" if t in _LOCAL_TYPES else "new_model"
        if t not in _LISTS and t not in _LOCAL_TYPES:
            return done(state, "model default")
        if want is None or (want == "adaptive" and t != "anthropic"):
            return done(state, "model default")
        if want == "between_tools" and t != "anthropic":
            notes.append(f"'between_tools' is an Anthropic setting - sent as Off on {t}")
        fields.update(_off_fields(t, want))
        return done(state, "on" if want == "adaptive" else "off")

    if t not in _LISTS:
        if want is not None:
            notes.append(f"thinking {want!r} ignored: unknown endpoint type {t!r}")
        return done("unknown", "model default")

    entry = lookup(t, model)
    if entry is None:
        other = _other_provider(t, model)
        if other:
            notes.append(f"{model} is an {_PROVIDER_NAMES[other]} model, but this endpoint's "
                         f"type is {_PROVIDER_NAMES[t]}. Check the Type or the Model.")
            return done("wrong_provider", "model default")
        if want in ("disabled", "between_tools"):
            msg = (f"{model} isn't on this release's list - thinking Off not sent, the "
                   f"model's default applies. To turn thinking off, tick \"New model\" and "
                   f"check the provider's documentation for what this model supports.")
            sug = suggestions(t, model)
            if sug:
                msg += f" Did you mean {sug[0]}?"
            notes.append(msg)
        return done("unknown", "model default")

    state = entry["state"]
    if state == "no_thinking":
        if want in ("disabled", "between_tools"):
            notes.append(f"{model} doesn't reason - there's nothing to turn off")
        return done(state, "not applicable")

    if state == "always_on":
        if want in ("disabled", "between_tools"):
            ex = _example_off_model(t)
            notes.append(f"{model} always reasons - thinking can't be turned off on this "
                         f"model; the model's default applies."
                         + (f" Choose a model that supports Off, such as {ex}." if ex else ""))
        if want == "adaptive" and t == "anthropic":
            # Explicit On, as 1.2's first thinking control sent it.
            fields["thinking"] = {"type": "adaptive"}
            return done(state, "on")
        return done(state, "model default")

    # can_toggle
    if want is None:
        want = "disabled" if entry.get("default_off") else None
    if want == "between_tools" and entry["off"] != {"type": "between_tools"}:
        notes.append(f"'between_tools' isn't {model}'s Off setting - sent as Off")
        want = "disabled"
    if want in ("disabled", "between_tools"):
        cap = entry.get("off_max_effort")
        if cap and effort is not None and _effort_rank(effort) > _effort_rank(cap):
            notes.append(f"Thinking Off isn't allowed at effort {effort} on {model}. "
                         f"Lower effort to {cap} or below - the model's default applies.")
            return done("bad_combination", "model default")
        off = entry["off"]
        if t == "anthropic":
            fields["thinking"] = dict(off)
        elif t == "openai":
            fields["reasoning_effort"] = off
        return done(state, "off")
    if want == "adaptive":
        if t == "anthropic":
            fields["thinking"] = {"type": "adaptive"}
        return done(state, "on")
    return done(state, "model default")


def thinking_support(ep_type, model, thinking=None, effort=None, new_model=False):
    """
    For the interface's live check. Returns:
      state     can_toggle | always_on | no_thinking | unknown |
                wrong_provider | new_model | local | no_control
      choices   dropdown values allowed for this model ("adaptive",
                "disabled", "between_tools"); [] means hide the control
      default   the value shown when the endpoint has no "thinking" key
      message   text under the dropdown, or None
      suggestions  typo-only "did you mean" list
      save_ok   False when the chosen value must block Save (Off on a model
                not on the list without "New model" - Kevin decided
                2026-12-16: "Only blocks save if no new checkbox and invalid
                setting.")
      tested / untested  list marks
    """
    t = normalize_type(ep_type)
    m = str(model or "").strip()
    ep = {"thinking": thinking, "effort": effort, "new_model": bool(new_model)}
    want = None if thinking is None else str(thinking).strip().lower()
    out = {"state": None, "choices": [], "default": "adaptive", "message": None,
           "suggestions": [], "save_ok": True, "tested": False, "untested": False}

    if t == "gemini":
        out.update(state="no_control",
                   message="Gemini models can't turn thinking off - no setting is sent.")
        return out
    if t in _LOCAL_TYPES or new_model:
        out["state"] = "local" if t in _LOCAL_TYPES else "new_model"
        out["choices"] = (["adaptive", "disabled", "between_tools"] if t == "anthropic"
                          else ["adaptive", "disabled"])
        out["message"] = ("Not checked by jrSOCtriage. You're responsible for the model name and "
                          "for knowing which thinking settings it supports - use Test endpoint "
                          "to confirm.")
        return out
    if t not in _LISTS:
        out["state"] = "unknown"
        return out
    if not m:
        out["state"] = "unknown"
        out["choices"] = ["adaptive"]
        return out

    entry = lookup(t, m)
    if entry is None:
        other = _other_provider(t, m)
        if other:
            out.update(state="wrong_provider", choices=["adaptive"],
                       message=f"{m} is an {_PROVIDER_NAMES[other]} model, but this endpoint's "
                               f"type is {_PROVIDER_NAMES[t]}. Check the Type or the Model.")
        else:
            out.update(state="unknown", choices=["adaptive"],
                       suggestions=suggestions(t, m),
                       message=(f"{m} isn't on this release's list. \"Model default\" works as "
                                f"is. To turn thinking off, tick \"New model\" and check the "
                                f"provider's documentation for what this model supports."))
        if want in ("disabled", "between_tools"):
            out["save_ok"] = False
        return out

    out["tested"] = bool(entry.get("tested"))
    out["untested"] = bool(entry.get("untested"))
    state = entry["state"]
    out["state"] = state
    if state == "no_thinking":
        out["message"] = f"{m} doesn't reason - there's nothing to turn on or off."
        return out
    if state == "always_on":
        ex = _example_off_model(t)
        out["choices"] = ["adaptive"]
        out["message"] = (f"{m} always reasons - thinking can't be turned off on this model."
                          + (f" Choose a model that supports Off, such as {ex}." if ex else ""))
        if want in ("disabled", "between_tools"):
            out["save_ok"] = False
        return out
    # can_toggle
    out["choices"] = ["adaptive", "disabled"]
    out["default"] = "disabled" if entry.get("default_off") else "adaptive"
    r = resolve(t, m, ep)
    if r["state"] == "bad_combination":
        out["state"] = "bad_combination"
        out["message"] = r["notes"][-1]
        out["save_ok"] = False
    return out
