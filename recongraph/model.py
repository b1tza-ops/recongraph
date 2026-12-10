"""Core data model: entities, transform results and the transform registry."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit
from typing import Callable

ENTITY_TYPES = [
    "Domain", "IP", "URL", "Email", "ASN", "Netblock", "Organization",
    "Port", "Technology", "Registrar", "Location", "Certificate", "Repository", "CodeFile",
]


def _norm_ip(v: str) -> str:
    try:
        return ipaddress.ip_address(v.strip("[] ")).compressed
    except ValueError:
        return v


def normalise(etype: str, value: str) -> str:
    """Canonical form of a value, so the same thing written differently becomes one entity."""
    v = (value or "").strip()
    if etype == "Domain":
        v = v.lower().rstrip(".")
        if v.startswith("*."):
            v = v[2:]
        try:
            v = v.encode("idna").decode("ascii") if any(ord(c) > 127 for c in v) else v
        except UnicodeError:
            pass
        return v
    if etype == "IP":
        return _norm_ip(v)
    if etype == "Netblock":
        try:
            return str(ipaddress.ip_network(v, strict=False))
        except ValueError:
            return v
    if etype == "Email":
        return v.lower()
    if etype == "ASN":
        digits = re.sub(r"(?i)^as", "", v).strip()
        return f"AS{digits}" if digits.isdigit() else v
    if etype == "Port":
        host, _, port = v.rpartition(":")
        return f"{_norm_ip(host)}:{port}" if host and port.isdigit() else v
    if etype == "URL":
        if "://" not in v:
            v = "https://" + v
        try:
            u = urlsplit(v)
            scheme = u.scheme.lower()
            host = (u.hostname or "").rstrip(".")
            if ":" in host:
                host = f"[{_norm_ip(host)}]"
            port = u.port
            netloc = host if port is None or (scheme, port) in (("http", 80), ("https", 443)) else f"{host}:{port}"
            if u.username:
                netloc = f"{u.username}@{netloc}"
            path = "" if u.path == "/" and not u.query else u.path
            return urlunsplit((scheme, netloc, path, u.query, ""))
        except ValueError:
            return v
    return v


def guess_type(v: str) -> str:
    v = v.strip()
    try:
        ipaddress.ip_address(v.strip("[]"))
        return "IP"
    except ValueError:
        pass
    if "/" in v and "://" not in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "Netblock"
        except ValueError:
            pass
    if re.match(r"(?i)^https?://", v):
        return "URL"
    if re.match(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", v, re.I):
        return "Email"
    if re.match(r"(?i)^as\d+$", v):
        return "ASN"
    return "Domain"


@dataclass
class Entity:
    type: str
    value: str
    props: dict = field(default_factory=dict)

    def __post_init__(self):
        self.value = normalise(self.type, self.value)

    @property
    def id(self) -> str:
        v = self.value
        if self.type == "URL":  # host is already lower-cased; paths can be case sensitive
            return f"URL:{v}"
        return f"{self.type}:{v.lower()}"

    def to_dict(self) -> dict:
        return {"id": self.id, "type": self.type, "value": self.value, "props": self.props}


@dataclass
class TransformResult:
    children: list[tuple[Entity, str]] = field(default_factory=list)  # (entity, edge label)
    props: dict = field(default_factory=dict)  # properties to merge into the input node
    links: list[tuple[str, str, str]] = field(default_factory=list)  # extra edges between results (src id, tgt id, label)

    def link(self, src: Entity | str, tgt: Entity | str, label: str) -> None:
        s = src.id if isinstance(src, Entity) else src
        t = tgt.id if isinstance(tgt, Entity) else tgt
        if (s, t, label) not in self.links:
            self.links.append((s, t, label))

    def add(self, etype: str, value: str, label: str | None, **props) -> Entity | None:
        """Adds a result node. label=None: no edge from the input node (link it with .link instead)."""
        value = (value or "").strip()
        if not value:
            return None
        ent = Entity(etype, value, props)
        for e, _ in self.children:
            if e.id == ent.id:
                return e
        self.children.append((ent, label))
        return ent


@dataclass
class Transform:
    name: str
    input_type: str
    description: str
    func: Callable[[Entity], TransformResult]
    needs_key: str | None = None  # config key name, e.g. "shodan"
    active: bool = False  # sends probes/traffic to the target itself -> subject to scope


REGISTRY: dict[tuple[str, str], Transform] = {}  # (input_type, name) -> Transform


class OutOfScope(RuntimeError):
    pass


def transform(name: str, input_type: str, description: str = "", needs_key: str | None = None,
              active: bool = False):
    def deco(func):
        REGISTRY[(input_type, name)] = Transform(name, input_type, description, func, needs_key, active)
        return func
    return deco


def transforms_for(entity_type: str) -> list[Transform]:
    return [t for (itype, _), t in REGISTRY.items() if itype == entity_type]


def run_transform(name: str, entity: Entity) -> TransformResult:
    t = REGISTRY.get((entity.type, name))
    if t is None:
        raise KeyError(f"No transform '{name}' for {entity.type}")
    if t.active:
        from . import config
        ok, why = config.scope_check(entity.type, entity.value)
        if not ok:
            raise OutOfScope(why)
    return t.func(entity)
