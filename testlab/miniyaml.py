"""miniyaml.py - a small, standard-library loader for the YAML subset the AIA test-lab scenarios use.

Supported: block mappings and sequences (incl. "- key: value" items), plain / 'single' / "double" (JSON escapes)
scalars, flow sequences [a, b] and flow mappings {k: v} (nestable, may span lines), block scalars | |- > >-,
comments (# after whitespace, outside quotes). Not supported: anchors/aliases, tags, multi-document streams,
complex keys. Scalars resolve to None / bool / int / float / str like YAML 1.2 core.

Authoring rule for scenarios: put Windows paths and command lines in 'single quotes' (no escaping except '' for ').
If PyYAML happens to be installed, run_tests.py cross-checks that both loaders agree.
"""
import json
import re

_INT = re.compile(r"[-+]?(?:0|[1-9][0-9_]*)$")
_FLOAT = re.compile(r"[-+]?(?:[0-9][0-9_]*)?\.[0-9]+(?:[eE][-+]?[0-9]+)?$|[-+]?[0-9]+[eE][-+]?[0-9]+$")


class YamlError(ValueError):
    pass


def _strip_comment(s):
    """Remove a trailing comment that is outside quotes."""
    q = None
    i = 0
    while i < len(s):
        c = s[i]
        if q:
            if q == "'" and c == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    i += 2
                    continue
                q = None
            elif q == '"' and c == "\\":
                i += 2
                continue
            elif q == '"' and c == '"':
                q = None
        else:
            if c in "'\"" and (i == 0 or s[i - 1] in " \t[{,:-"):
                q = c
            elif c == "#" and (i == 0 or s[i - 1] in " \t"):
                return s[:i].rstrip()
        i += 1
    return s.rstrip()


def _scalar(tok):
    t = tok.strip()
    if t == "":
        return None
    if t[0] == '"':
        if not t.endswith('"') or len(t) < 2:
            raise YamlError("unterminated double-quoted scalar: %r" % t)
        return json.loads(t)
    if t[0] == "'":
        if not t.endswith("'") or len(t) < 2:
            raise YamlError("unterminated single-quoted scalar: %r" % t)
        return t[1:-1].replace("''", "'")
    if t in ("null", "~", "Null", "NULL"):
        return None
    if t in ("true", "True", "TRUE"):
        return True
    if t in ("false", "False", "FALSE"):
        return False
    if _INT.match(t):
        return int(t.replace("_", ""))
    if _FLOAT.match(t):
        return float(t.replace("_", ""))
    return t


class _Flow:
    def __init__(self, s):
        self.s, self.i = s, 0

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in " \t\r\n":
            self.i += 1

    def value(self, stop):
        self.ws()
        c = self.s[self.i] if self.i < len(self.s) else ""
        if c == "[":
            return self.seq()
        if c == "{":
            return self.map()
        if c in "'\"":
            return _scalar(self.quoted())
        start = self.i
        while self.i < len(self.s) and self.s[self.i] not in stop:
            self.i += 1
        return _scalar(self.s[start:self.i])

    def quoted(self):
        q = self.s[self.i]
        j = self.i + 1
        while j < len(self.s):
            if q == "'" and self.s[j] == "'":
                if j + 1 < len(self.s) and self.s[j + 1] == "'":
                    j += 2
                    continue
                break
            if q == '"' and self.s[j] == "\\":
                j += 2
                continue
            if q == '"' and self.s[j] == '"':
                break
            j += 1
        if j >= len(self.s):
            raise YamlError("unterminated quote in flow: %r" % self.s)
        tok = self.s[self.i:j + 1]
        self.i = j + 1
        return tok

    def seq(self):
        self.i += 1
        out = []
        while True:
            self.ws()
            if self.s[self.i] == "]":
                self.i += 1
                return out
            out.append(self.value(",]"))
            self.ws()
            if self.s[self.i] == ",":
                self.i += 1

    def map(self):
        self.i += 1
        out = {}
        while True:
            self.ws()
            if self.s[self.i] == "}":
                self.i += 1
                return out
            if self.s[self.i] in "'\"":
                k = _scalar(self.quoted())
                self.ws()
            else:
                start = self.i
                while self.s[self.i] != ":":
                    self.i += 1
                k = self.s[start:self.i].strip()
            if self.s[self.i] != ":":
                raise YamlError("expected ':' in flow mapping: %r" % self.s)
            self.i += 1
            out[k] = self.value(",}")
            self.ws()
            if self.s[self.i] == ",":
                self.i += 1


def _flow(text):
    f = _Flow(text)
    v = f.value("")
    f.ws()
    if f.i != len(f.s):
        raise YamlError("trailing text after flow value: %r" % text[f.i:])
    return v


def _balanced(s):
    depth, q, i = 0, None, 0
    while i < len(s):
        c = s[i]
        if q:
            if q == "'" and c == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    i += 2
                    continue
                q = None
            elif q == '"' and c == "\\":
                i += 2
                continue
            elif q == '"' and c == '"':
                q = None
        elif c in "'\"":
            q = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        i += 1
    return depth <= 0 and q is None


def _split_key(text):
    """Return (key, rest) if text is 'key: value' / 'key:'; else None."""
    if text[:1] in "'\"":
        f = _Flow(text)
        tok = f.quoted()
        rest = text[f.i:]
        if rest.startswith(":") and (len(rest) == 1 or rest[1] in " \t"):
            return _scalar(tok), rest[1:].strip()
        return None
    if text[:1] in "[{":
        return None
    m = re.match(r"([^:#]+?):(?:[ \t]+(.*)|$)", text)
    if not m:
        return None
    return m.group(1).strip(), (m.group(2) or "").strip()


class _Parser:
    def __init__(self, text):
        self.raw = text.replace("\r\n", "\n").replace("\t", "    ").split("\n")
        self.toks = []  # (indent, text, raw_line_index)
        for n, line in enumerate(self.raw):
            if not line.strip() or line.lstrip().startswith("#") or line.strip() in ("---", "..."):
                self.toks.append(None)
                continue
            ind = len(line) - len(line.lstrip(" "))
            self.toks.append((ind, line.strip(), n))
        self.i = 0

    def peek(self):
        while self.i < len(self.toks) and self.toks[self.i] is None:
            self.i += 1
        return self.toks[self.i] if self.i < len(self.toks) else None

    def block_scalar(self, indicator, parent_ind):
        lines = []
        block_ind = None
        while self.i < len(self.raw):
            line = self.raw[self.i].replace("\t", "    ")
            if line.strip() == "":
                lines.append("")
                self.i += 1
                continue
            ind = len(line) - len(line.lstrip(" "))
            if ind <= parent_ind:
                break
            if block_ind is None:
                block_ind = ind
            lines.append(line[block_ind:])
            self.i += 1
        while lines and lines[-1] == "":
            lines.pop()
        if indicator.startswith(">"):
            text = " ".join(l if l else "\n" for l in lines).replace(" \n ", "\n")
        else:
            text = "\n".join(lines)
        return text if indicator.endswith("-") else text + "\n"

    def inline_value(self, rest, ind):
        """Value text after 'key:' or '- '."""
        if rest in ("|", "|-", ">", ">-"):
            self.i += 1
            return self.block_scalar(rest, ind)
        had_comment = _strip_comment(rest) != rest.rstrip()
        rest = _strip_comment(rest)
        if rest[:1] in "[{":
            buf = rest
            self.i += 1
            while not _balanced(buf):
                if self.i >= len(self.raw):
                    raise YamlError("unbalanced flow value starting %r" % rest)
                buf += " " + _strip_comment(self.raw[self.i].strip())
                self.i += 1
            return _flow(buf)
        self.i += 1
        if rest[:1] not in "'\"" and not had_comment:
            rest = self.plain_continuation(rest, ind)
        return _scalar(rest)

    def plain_continuation(self, rest, ind):
        """A plain (unquoted) scalar may continue on the following lines when they are indented past `ind` (YAML
        multi-line plain scalar): lines are folded with one space, a run of n empty lines becomes n newlines; a
        comment line or a line not indented past `ind` ends it. (2026-12-13: Sentinel rule YAML written by PyYAML
        wraps long descriptions this way; cross-checked against PyYAML by gen_sentinel_import.py --selftest.)"""
        parts, j, blanks = [rest], self.i, 0
        while j < len(self.raw):
            line = self.raw[j].replace("\t", "    ")
            if not line.strip():
                blanks += 1
                j += 1
                continue
            lind = len(line) - len(line.lstrip(" "))
            s = line.strip()
            if lind <= ind or s.startswith("#"):
                break
            body = _strip_comment(s)
            parts.append("\n" * blanks if blanks else " ")
            parts.append(body)
            blanks = 0
            j += 1
            self.i = j
            if body != s:          # a comment ends the scalar
                break
        return "".join(parts)

    def node(self, ind):
        t = self.peek()
        if t is None:
            return None
        if t[1] == "-" or t[1].startswith("- "):
            return self.seq(t[0])
        return self.map(t[0])

    def seq(self, ind):
        out = []
        while True:
            t = self.peek()
            if t is None or t[0] < ind:
                return out
            if t[0] > ind:
                raise YamlError("bad indentation at line %d: %r" % (t[2] + 1, t[1]))
            if not (t[1] == "-" or t[1].startswith("- ")):
                return out
            rest = t[1][1:].strip()
            if rest == "":
                self.i += 1
                nt = self.peek()
                out.append(self.node(nt[0]) if nt and nt[0] > ind else None)
                continue
            kv = _split_key(_strip_comment(rest)) if rest[:1] not in "[{" else None
            if kv is not None:
                # "- key: value": re-enter as a mapping indented past the dash
                new_ind = ind + 2 + (len(t[1][1:]) - len(t[1][1:].lstrip(" ")) - 1)
                self.toks[self.i] = (new_ind, rest, t[2])
                out.append(self.map(new_ind))
            else:
                out.append(self.inline_value(rest, ind))

    def map(self, ind):
        out = {}
        while True:
            t = self.peek()
            if t is None or t[0] < ind:
                return out
            if t[0] > ind:
                raise YamlError("bad indentation at line %d: %r" % (t[2] + 1, t[1]))
            if t[1].startswith("- ") or t[1] == "-":
                return out
            kv = _split_key(t[1] if t[1].rstrip().endswith(("|", "|-", ">", ">-")) else _strip_comment(t[1]))
            if kv is None:
                raise YamlError("expected 'key: value' at line %d: %r" % (t[2] + 1, t[1]))
            k, rest = kv
            if k in out:
                raise YamlError("duplicate key %r at line %d" % (k, t[2] + 1))
            if rest == "" or rest.startswith("#"):
                self.i += 1
                nt = self.peek()
                if nt is not None and (nt[0] > ind or (nt[0] == ind and (nt[1].startswith("- ") or nt[1] == "-"))):
                    out[k] = self.node(nt[0])
                else:
                    out[k] = None
            else:
                out[k] = self.inline_value(rest, ind)


def loads(text):
    p = _Parser(text)
    t = p.peek()
    if t is None:
        return None
    v = p.node(t[0])
    if p.peek() is not None:
        t = p.peek()
        raise YamlError("unparsed content at line %d: %r" % (t[2] + 1, t[1]))
    return v


def load_file(path):
    with open(path, encoding="utf-8") as fh:
        return loads(fh.read())
