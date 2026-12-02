"""RFC 8785 (JCS) canonicalization — the subset required by matchmaking/0.1.

Numbers: integers and doubles whose Python repr equals the ECMAScript
Number::toString form. The protocol forbids non-integer numerics in signed
documents for v0.1 except such simple decimals; validators reject anything else.
"""


def canonical_json(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        text = repr(value)
        if "e" in text or "E" in text or text in ("-inf", "inf", "nan"):
            raise ValueError(f"float not representable in JCS subset: {value!r}")
        return text
    if isinstance(value, str):
        out = ['"']
        for ch in value:
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            elif ord(ch) < 0x20:
                out.append("\\u%04x" % ord(ch))
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0])
        return "{" + ",".join(canonical_json(k) + ":" + canonical_json(v) for k, v in items) + "}"
    raise TypeError(f"unsupported type for canonicalization: {type(value)}")


def canonical_bytes(value) -> bytes:
    return canonical_json(value).encode("utf-8")
