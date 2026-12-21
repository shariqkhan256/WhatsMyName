"""Interoperable exports: GraphML (Maltego / Gephi / yEd) and STIX 2.1 (threat-intel platforms)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape

NS = uuid.UUID("6f8a3c1e-9b2d-4c1a-8e7f-0a1b2c3d4e5f")


def _graph(data: dict[str, Any]) -> tuple[dict[str, dict[str, str]], list[tuple[str, str, str]]]:
    nodes: dict[str, dict[str, str]] = {}
    edges: list[tuple[str, str, str]] = []

    def node(nid: str, kind: str, label: str, **attrs: Any) -> str:
        nodes.setdefault(nid, {"kind": kind, "label": label, **{k: str(v) for k, v in attrs.items() if v not in (None, "")}})
        return nid

    ident = (data.get("profile") or {}).get("identity") or {}
    root = node("target", "target", ident.get("primary_name") or data["query"], query=data["query"], type=(data.get("target") or {}).get("type"))
    for p in data.get("profiles") or []:
        pid = node(f"acct:{p['platform']}:{p['username']}".lower(), "account", f"{p['platform']}: {p['username']}", url=p.get("url"),
                   display_name=p.get("display_name"), confidence=p.get("confidence"), source=p.get("source"), location=p.get("location"))
        edges.append((root, pid, f"confidence {p.get('confidence')}"))
        for e in p.get("emails") or []:
            edges.append((pid, node(f"email:{e.lower()}", "email", e), "lists email"))
        for ph in p.get("phones") or []:
            edges.append((pid, node(f"phone:{ph}", "phone", ph), "lists phone"))
        if p.get("location"):
            edges.append((pid, node(f"loc:{p['location'].lower()}", "location", p["location"]), "states location"))
        if p.get("website"):
            edges.append((pid, node(f"url:{p['website'].lower()}", "website", p["website"]), "links website"))
        for a in p.get("linked_accounts") or []:
            aid = node(f"acct:{a.get('service')}:{a.get('handle')}".lower(), "account", f"{a.get('service')}: {a.get('handle')}", url=a.get("url"))
            edges.append((pid, aid, a.get("verified") or "links account"))
    for r in data.get("results") or []:
        if r["status"] == "FOUND":
            sid = f"acct:{r['site']}:{r['username']}".lower()
            if sid not in nodes:
                node(sid, "account", f"{r['site']}: {r['username']}", url=r.get("profile_url"), source="whatsmyname")
                edges.append((root, sid, "username match"))
    for d in data.get("domains") or []:
        did = node(f"domain:{d['domain']}", "domain", d["domain"])
        edges.append((root, did, "domain"))
        for ip in ((d.get("dns") or {}).get("records") or {}).get("A") or []:
            edges.append((did, node(f"ip:{ip}", "ip", ip), "resolves to"))
    return nodes, edges


def graphml(data: dict[str, Any]) -> str:
    nodes, edges = _graph(data)
    keys = sorted({k for n in nodes.values() for k in n})
    out = ['<?xml version="1.0" encoding="UTF-8"?>', '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">']
    out += [f'  <key id="{k}" for="node" attr.name="{k}" attr.type="string"/>' for k in keys]
    out += ['  <key id="relation" for="edge" attr.name="relation" attr.type="string"/>', f'  <graph id="{escape(data["id"])}" edgedefault="directed">']
    for nid, attrs in nodes.items():
        out.append(f'    <node id="{escape(nid, {chr(34): "&quot;"})}">' + "".join(f'<data key="{k}">{escape(v)}</data>' for k, v in attrs.items()) + "</node>")
    for i, (a, b, rel) in enumerate(edges):
        out.append(f'    <edge id="e{i}" source="{escape(a, {chr(34): "&quot;"})}" target="{escape(b, {chr(34): "&quot;"})}"><data key="relation">{escape(rel)}</data></edge>')
    out += ["  </graph>", "</graphml>"]
    return "\n".join(out)


def _sid(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, f'{kind}:{value}')}"


def stix_bundle(data: dict[str, Any]) -> dict[str, Any]:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objs: dict[str, dict[str, Any]] = {}
    rels: list[dict[str, Any]] = []
    tool = {"type": "identity", "spec_version": "2.1", "id": _sid("identity", "whatsmyname-osint-console"), "created": ts, "modified": ts,
            "name": "WhatsMyName OSINT Console", "identity_class": "system"}
    objs[tool["id"]] = tool
    ident = (data.get("profile") or {}).get("identity") or {}
    subject = {"type": "identity", "spec_version": "2.1", "id": _sid("identity", f"subject:{data['id']}"), "created": ts, "modified": ts,
               "created_by_ref": tool["id"], "name": ident.get("primary_name") or data["query"], "identity_class": "individual",
               "description": (data.get("profile") or {}).get("summary", "")[:2000]}
    if ident.get("primary_location"):
        subject["x_osint_location"] = ident["primary_location"]
    objs[subject["id"]] = subject

    def sco(obj: dict[str, Any], key: str) -> str:
        obj = {"spec_version": "2.1", "id": _sid(obj["type"], key), **{k: v for k, v in obj.items() if v is not None}}
        objs.setdefault(obj["id"], obj)
        return obj["id"]

    def rel(src: str, dst: str, kind: str = "related-to", desc: str | None = None) -> None:
        r = {"type": "relationship", "spec_version": "2.1", "id": _sid("relationship", f"{src}>{dst}>{kind}"), "created": ts, "modified": ts,
             "relationship_type": kind, "source_ref": src, "target_ref": dst, "created_by_ref": tool["id"]}
        if desc:
            r["description"] = desc
        rels.append(r)

    observed: list[str] = []
    for p in data.get("profiles") or []:
        acct = sco({"type": "user-account", "account_login": p["username"], "account_type": p["platform"].lower(), "display_name": p.get("display_name") or p["username"],
                    **({"x_url": p["url"]} if p.get("url") else {}), "x_confidence": p.get("confidence")}, f"{p['platform']}:{p['username']}".lower())
        observed.append(acct)
        rel(acct, subject["id"], "attributed-to", f"confidence {p.get('confidence')}")
        for e in p.get("emails") or []:
            em = sco({"type": "email-addr", "value": e}, e.lower())
            observed.append(em)
            rel(acct, em, "related-to", "listed on profile")
        if p.get("url"):
            observed.append(sco({"type": "url", "value": p["url"]}, p["url"]))
    for d in data.get("domains") or []:
        dn = sco({"type": "domain-name", "value": d["domain"]}, d["domain"])
        observed.append(dn)
        for ip in ((d.get("dns") or {}).get("records") or {}).get("A") or []:
            observed.append(sco({"type": "ipv4-addr", "value": ip}, ip))
    started = data.get("started_at") or ts
    if observed:
        od = {"type": "observed-data", "spec_version": "2.1", "id": _sid("observed-data", data["id"]), "created": ts, "modified": ts, "created_by_ref": tool["id"],
              "first_observed": _z(started), "last_observed": _z(data.get("finished_at") or started), "number_observed": 1, "object_refs": sorted(set(observed))}
        objs[od["id"]] = od
    report = {"type": "report", "spec_version": "2.1", "id": _sid("report", data["id"]), "created": ts, "modified": ts, "created_by_ref": tool["id"],
              "name": f"OSINT investigation: {data['query']}", "published": ts, "report_types": ["identity"],
              "description": (data.get("profile") or {}).get("summary", ""), "object_refs": sorted([subject["id"], *({r['id'] for r in rels}), *(o for o in objs if o.startswith("observed-data"))])}
    bundle_objs = list(objs.values()) + rels + [report]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": bundle_objs}


def _z(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    except ValueError:
        return iso
