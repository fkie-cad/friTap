"""capture_status / stop_capture ``hints``: folded from the child's ``hint`` records."""

import io
import json

import pytest

from friTap.agent_api.capture.status import (
    MAX_HINT_MESSAGE_CHARS,
    MAX_HINT_SUGGESTION_CHARS,
    MAX_HINT_SUGGESTIONS,
    MAX_HINTS,
    StatusTracker,
)
from friTap.agent_api.tools_capture import STATUS_RESULT
from friTap.discovery_hints import build_hint
from friTap.events import EventBus, HintEvent
from friTap.output.json_handler import JsonOutputHandler
from friTap.output.jsonl_stdout_handler import JsonlStdoutHandler

GEMINI = "com.google.android.apps.bard"


def _stream_records(*events) -> list:
    buffer = io.StringIO()
    handler = JsonlStdoutHandler(stream=buffer)
    bus = EventBus()
    handler.setup(bus)
    for event in events:
        bus.emit(event)
    return [json.loads(line) for line in buffer.getvalue().splitlines()]


def _hint_event(code="no_keys") -> HintEvent:
    hint = build_hint(code, GEMINI, "emulator-5556")
    return HintEvent(code=hint.code, message=hint.message, suggestions=hint.suggestions)


def test_tracker_collects_hint_from_real_stream():
    tracker = StatusTracker()
    for record in _stream_records(_hint_event("target_exited_early")):
        tracker.feed(record)
    hints = tracker.snapshot()["hints"]
    assert len(hints) == 1
    assert hints[0]["code"] == "target_exited_early"
    assert hints[0]["next_tool"] == "discover_processes"
    assert GEMINI in hints[0]["message"]
    assert any("--discover 30" in s for s in hints[0]["suggestions"])


def test_no_hints_key_without_hint():
    tracker = StatusTracker()
    tracker.feed({"type": "stream_start"})
    assert "hints" not in tracker.snapshot()


def test_unknown_code_has_no_next_tool():
    tracker = StatusTracker()
    tracker.feed({"type": "hint", "code": "other", "message": "m", "suggestions": []})
    assert tracker.snapshot()["hints"][0]["next_tool"] is None


def test_hint_text_is_capped():
    tracker = StatusTracker()
    for _ in range(MAX_HINTS + 3):
        tracker.feed({"type": "hint", "code": "no_keys", "message": "m" * 5000,
                      "suggestions": ["s" * 5000] * 20})
    hints = tracker.snapshot()["hints"]
    assert len(hints) == MAX_HINTS
    assert len(hints[0]["message"]) <= MAX_HINT_MESSAGE_CHARS + 3
    assert len(hints[0]["suggestions"]) == MAX_HINT_SUGGESTIONS
    assert all(len(s) <= MAX_HINT_SUGGESTION_CHARS + 3 for s in hints[0]["suggestions"])


def test_malformed_suggestions_ignored():
    tracker = StatusTracker()
    tracker.feed({"type": "hint", "code": "no_keys", "message": None, "suggestions": "x"})
    assert tracker.snapshot()["hints"][0]["suggestions"] == []


def test_status_schema_declares_hints():
    hints = STATUS_RESULT["properties"]["hints"]
    assert hints["type"] == "array"
    assert set(hints["items"]["properties"]) == {"code", "message", "suggestions", "next_tool"}


def test_snapshot_validates_against_schema():
    jsonschema = pytest.importorskip("jsonschema")
    tracker = StatusTracker()
    for record in _stream_records(_hint_event()):
        tracker.feed(record)
    jsonschema.validate(tracker.snapshot(), STATUS_RESULT)


def test_json_document_records_hints(tmp_path):
    path = tmp_path / "out.json"
    bus = EventBus()
    handler = JsonOutputHandler(str(path), session_info={"target_app": GEMINI})
    handler.setup(bus)
    bus.emit(_hint_event())
    handler.close()
    doc = json.loads(path.read_text())
    assert doc["hints"][0]["code"] == "no_keys"
    assert doc["hints"][0]["suggestions"]


def test_json_document_without_hint_has_no_key(tmp_path):
    path = tmp_path / "out.json"
    handler = JsonOutputHandler(str(path), session_info={})
    handler.setup(EventBus())
    handler.close()
    assert "hints" not in json.loads(path.read_text())


def test_auxiliary_json_session_ignores_hints(tmp_path):
    path = tmp_path / "out.json"
    bus = EventBus()
    handler = JsonOutputHandler(str(path), session_info={}, auxiliary=True)
    handler.setup(bus)
    bus.emit(_hint_event())
    handler.close()
    assert "hints" not in json.loads(path.read_text())
