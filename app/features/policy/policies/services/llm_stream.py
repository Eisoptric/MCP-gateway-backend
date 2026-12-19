"""Thought-vs-JSON stream splitter for policy model responses."""

from __future__ import annotations

_JSON_MARKER = "\nJSON\n"


class _ThoughtSplit:
    """Separate a live model stream into readable thinking and the final JSON."""

    def __init__(self) -> None:
        self.buffer = ""
        self.json_parts: list[str] = []
        self.in_json = False
        self.saw_reasoning = False

    def reasoning(self, text: str) -> str:
        self.saw_reasoning = True
        return text

    def content(self, text: str) -> str:
        if self.saw_reasoning or self.in_json:
            self.json_parts.append(text)
            return ""
        self.buffer += text
        cut = _json_cut(self.buffer)
        if cut is not None:
            emit = self.buffer[:cut].strip()
            self.json_parts.append(self.buffer[cut:])
            self.buffer = ""
            self.in_json = True
            return f"{emit}\n" if emit else ""
        hold = _marker_prefix(self.buffer)
        emit = self.buffer[:-hold] if hold else self.buffer
        self.buffer = self.buffer[-hold:] if hold else ""
        return emit

    def finish(self) -> str:
        if self.buffer and not self.in_json:
            cut = _json_cut(self.buffer)
            if cut is None:
                if self.json_parts or self.saw_reasoning:
                    self.json_parts.append(self.buffer)
                else:
                    return self.buffer
            else:
                self.json_parts.append(self.buffer[cut:])
        return "".join(self.json_parts) if self.json_parts else self.buffer


def _json_cut(text: str) -> int | None:
    fence = text.find("```")
    brace = text.find("{")
    marker = text.find(_JSON_MARKER)
    cuts = [item for item in (fence, brace, marker) if item >= 0]
    return min(cuts) if cuts else None


def _marker_prefix(text: str) -> int:
    for needle in (_JSON_MARKER, "```"):
        for size in range(len(needle) - 1, 0, -1):
            if text.endswith(needle[:size]):
                return size
    return 0
