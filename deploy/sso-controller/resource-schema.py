#!/usr/bin/env python3
"""Print spec.resource's Kubernetes structural schema from `pathwardctl sso schema` on stdin.

Kubernetes structurally declares the union of variant fields and validates secret refs
at admission. Pathwarden validates the selected protocol, enrollment and policy itself.
"""
import json
import sys

schema = json.load(sys.stdin)


def structural(node):
    if "$ref" in node:
        return structural(schema["$defs"][node["$ref"].rsplit("/", 1)[1]])
    if "anyOf" in node:
        (value,) = [v for v in node["anyOf"] if v.get("type") != "null"]
        return dict(structural(value), nullable=True)
    out = {k: node[k] for k in ("type", "pattern", "enum", "required", "minimum", "maximum") if k in node}
    if isinstance(out.get("type"), list):
        (out["type"],) = [t for t in out["type"] if t != "null"]
        out["nullable"] = True
    if "const" in node:
        out["enum"] = [node["const"]]
    if "items" in node:
        out["items"] = structural(node["items"])
    if isinstance(node.get("additionalProperties"), dict):
        out["additionalProperties"] = structural(node["additionalProperties"])
    properties = {k: structural(v) for k, v in node.get("properties", {}).items()}
    if "oneOf" in node:
        out["type"] = "object"
        kinds = []
        for variant in node["oneOf"]:
            if "const" in variant:
                return {"type": variant["type"], "enum": [v["const"] for v in node["oneOf"]]}
            props = dict(variant["properties"])
            kinds.append(props.pop("kind")["const"])
            for k, v in props.items():
                rendered = structural(v)
                if k in properties and rendered != properties[k]:
                    raise ValueError(f"incompatible variants for {k}")
                properties[k] = rendered
        properties["kind"] = {"type": "string", "enum": kinds}
        out["required"] = [*out.get("required", []), "kind"]
    if properties:
        out["properties"] = properties
    return out


resource = structural(schema)
for key in ("schema_version", "revision", "name", "enabled"):
    del resource["properties"][key]
resource["required"] = ["kind"]
# JSON is YAML: one field per line leaves changes reviewable without a YAML dependency.
print("                type: object\n                required: [kind]\n                properties:")
for name, field in sorted(resource["properties"].items()):
    print(f"                  {name}: {json.dumps(field, separators=(',', ':'))}")
