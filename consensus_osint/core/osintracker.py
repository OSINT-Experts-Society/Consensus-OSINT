"""Local Osintracker investigation JSON export. See wiki.osintracker.com/data/import-json."""
from __future__ import annotations

import math
import re
from collections import defaultdict
from datetime import datetime, timedelta
from decimal import Decimal, localcontext
from itertools import pairwise
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit
from uuid import uuid4

from .models import INFO_CATEGORIES, Status
from .presentation import assessment
from .provenance import information_source
from .reports import _CTRL_RE, _clean_text, _safe_http_url, group_by_query
from .scan_budget import budget_notice

TYPE_IDS = {
    "username": "clh6rf805twci0bujhft9fc5m",
    "email": "clh6r9r6wtvwa0buj4osvepjb",
    "phone": "clh6rdbkqtw6p0bujaqrekndj",
    "identifier": "clh6reqwwtwud0bw1swjh5lp9",
    "profile": "clpd4fozt8nxl0bulo4caw7qx",
    "website": "clh7j08iov9zr0bujfjxlbvnk",
    "page": "clh6si4attwyd0buuk5kfo26u",
}

_PROFILE_METHODS = {
    "identity-bound community API", "public-profile JSON binding",
    "bound public profile page", "public profile page evidence", "query-bound Threads profile evidence",
}
# Only share query strings used to identify public pages. Discard a URL as a
# whole when it contains unrelated state rather than silently changing its target.
_PUBLIC_PARAMS = {"id", "uid", "u", "user", "username", "name", "mod", "action", "author",
                  "profile", "page", "member", "member_id", "title", "userid", "showuser"}
_PRIVATE_PATH = re.compile(r"(?:^|[/;?&=#])(?:auth|oauth|login|session(?:id)?|jsessionid|phpsessid|reset|"
                           r"password|recover|token|access_token|signature|invite)(?:$|[/;?&=.#_-])", re.I)


def import_hint(include_all):
    scope = "All available observations" if include_all else "Matches"
    return (f"{scope} exported. In Osintracker open your investigation, deselect any graph item, "
            "then choose the information panel's menu > Entities and relationships > Import .json.")


def _observation_date(ts):
    """Use the recorded decimal seconds for the UTC note and the containing millisecond."""
    if type(ts) not in (int, float):
        return "Not recorded", None
    try:
        second = math.floor(ts)
        date = datetime(1970, 1, 1) + timedelta(seconds=second)
    except (OverflowError, ValueError):
        return "Not recorded", None
    stamp = Decimal(str(ts))
    # A negative fraction is expressed relative to the preceding second.
    # Retain all its places, including when the input uses scientific notation.
    with localcontext() as context:
        context.prec = max(len(stamp.as_tuple().digits), -stamp.as_tuple().exponent + 1)
        fraction = format(stamp - second, "f").partition(".")[2].rstrip("0")
    utc = date.isoformat(sep=" ") + ("." + fraction if fraction else "") + " UTC"
    return utc, math.floor(stamp * 1000)


def _shareable_url(value):
    url = _safe_http_url(value)
    if not url:
        return None
    parts = urlsplit(url)
    decoded = unquote(url)
    if ("***" in decoded or "\\" in decoded or _PRIVATE_PATH.search(decoded) or "=" in unquote(parts.fragment)
            or any(c in decoded for c in "\r\n\x00")
            or any(k.lower() not in _PUBLIC_PARAMS or re.search(r"[?&#;][^=?&#;]+=", v)
                   for k, v in parse_qsl(parts.query, keep_blank_values=True))):
        return None
    return url


def _native_email_target(f, url):
    """Match the saved URL to the identifier returned by the native email lookup."""
    if f.site_id == "extras-flickr":
        nsid = f.extra.get("nsid")
        if (isinstance(nsid, str) and re.fullmatch(r"[0-9]+@N[0-9]{2}", nsid)
                and url == f"https://www.flickr.com/people/{quote(nsid, safe='')}/"):
            return "profile"
    elif f.site_id == "extras-duolingo":
        username = f.extra.get("username")
        if (f.extra.get("_email_query_matched") is True and isinstance(username, str)
                and username and username not in (".", "..")
                and not _CTRL_RE.search(username) and not any(c in username for c in "/\\?#%\r\n\t")
                and url == "https://www.duolingo.com/profile/" + quote(username, safe="")):
            return "profile"
    elif f.site_id == "extras-github-search":
        login = f.extra.get("login")
        if (isinstance(login, str) and re.fullmatch(r"[a-zA-Z0-9-]+", login)
                and type(f.extra.get("user_id")) is int and f.extra["user_id"] > 0
                and f.extra.get("profile") == url == "https://github.com/" + login):
            return "page"
    return None


def _target(f, tone):
    """Only recorded, query-bound profile evidence earns the account/profile type."""
    if (f.source == "sites-db" and f.query_type == "username"
            and f.site_id in ("twitter-archived-profile", "twitter-archived-tweets")):
        from .twitter_archive_contracts import snapshot_url

        if f.found:
            archive = snapshot_url(f.extra.get("snapshot_url"), f.extra.get("timestamp"), f.query,
                                   f.site_id == "twitter-archived-tweets")
            if url := _shareable_url(archive):
                return "page", url
        return "website", None
    if (f.found and tone != "warn" and f.source == "user-scanner" and f.site_id == "us-user-learning-pedsovet"
            and f.query_type == "username" and f.extra.get("_profile_url_source") == "resolved from labelled profile link"):
        login, member_id = f.extra.get("login"), f.extra.get("id")
        profile = _shareable_url(f.extra.get("profile_url"))
        if (isinstance(login, str) and login.casefold() == f.query.casefold()
                and isinstance(member_id, str) and re.fullmatch(r"[1-9]\d*", member_id)
                and profile == f"https://pedsovet.su/index/8-{member_id}"):
            return "profile", profile
    url = _shareable_url(f.url)
    if f.found and url and f.extra.get("_profile_url_source") != "constructed":
        if f.source == "extras" and f.query_type == "email" and tone != "warn":
            if role := _native_email_target(f, url):
                return role, url
        bound = (f.extra.get("profile_confirmed") is True
                 or (f.source == "rules" and f.site_id in ("rule-arduino", "rule-soundcloud")
                     and f.extra.get("_positive_marker") is True and isinstance(f.extra.get("_profile_binding"), str)
                     and bool(f.extra["_profile_binding"]))
                 or (f.source == "sites-db" and (f.method or "").partition(" (")[0] in _PROFILE_METHODS))
        parts = urlsplit(url)
        specific = (parts.path not in ("", "/") or bool(parts.query)
                    or (parts.hostname or "").split(".")[0].casefold() == f.query.casefold())
        gravatar_profile = (f.source == "extras" and f.site_id in {"extras-gravatar", "extras-gravatar-username"}
                            and f.extra.get("profile_url") == url and parts.hostname in {"gravatar.com", "www.gravatar.com"}
                            and f.query_type in {"email", "username"})
        if specific and tone != "warn" and (gravatar_profile or (bound and f.query_type == "username")):
            return "profile", url
        if (f.source == "search-engines" or
                (f.source == "sites-db" and f.query_type == "username" and tone == "ok"
                 and f.extra.get("_page_mentions_query") is True and specific)):
            return "page", url
    # A provider-only signal may carry a constructed or failed lookup URL.
    # Only a plain provider homepage is suitable as a website link.
    if url:
        parts = urlsplit(url)
        if parts.path in ("", "/") and not parts.query and not parts.fragment:
            return "website", url
    return "website", None


def _ring_positions(count):
    """Distribute bearings across rings so outer spokes pass between inner nodes."""
    if count < 2:
        return [(0, 0)] * count
    rings = math.ceil(math.sqrt(count / 12))
    sectors = math.ceil(count / rings)
    points = []
    for i in range(count):
        ring, slot = divmod(i, sectors)
        angle = (slot + ring / rings) * math.tau / sectors - math.pi / 3
        rx = max(165, sectors * 155 / math.tau) + 135 * ring
        ry = max(175, sectors * 110 / math.tau) + 110 * ring
        points.append((rx * math.cos(angle), ry * math.sin(angle)))
    return points


def _fan_offsets(count):
    """Return outward and sideways distances, with a clear bearing for each leaf."""
    if not count:
        return []
    rings = math.ceil(math.sqrt(count / 8))
    sectors = math.ceil(count / rings)
    offsets = []
    for i in range(count):
        ring, slot = divmod(i, sectors)
        angle = ((slot + (ring + 0.5) / rings) / sectors - 0.5) * math.pi
        radius = max(155, sectors * 132 / math.pi) + 130 * ring
        offsets.append((radius * math.cos(angle), radius * math.sin(angle)))
    return offsets


def _component_positions(members, hubs, neighbours):
    queries = [node for node in members if node in hubs]
    leaves = defaultdict(list)
    shared = []
    for node in members:
        if node not in hubs:
            if len(neighbours[node]) == 1:
                leaves[next(iter(neighbours[node]))].append(node)
            else:
                shared.append(node)

    if len(queries) == 1:
        query = queries[0]
        targets = leaves[query]
        offsets = [(100, -165)] if len(targets) == 1 else _ring_positions(len(targets))
        points = dict(zip(targets, offsets, strict=True))
        points[query] = (0, 0)
        return points

    if not shared:
        # Keep each discovery branch consecutive around the circle. Alphabetical
        # hub order can make unrelated parent/child chords cross, even in a tree.
        rank = {q: i for i, q in enumerate(queries)}
        stack = [queries[0]]
        seen = set()
        queries = []
        while stack:
            q = stack.pop()
            if q not in seen:
                seen.add(q)
                queries.append(q)
                linked = (node for node in neighbours[q] if node in hubs and node not in seen)
                stack.extend(sorted(linked, key=rank.__getitem__, reverse=True))

    # Allocate an outward-facing sector to each query, sized for its private
    # results. All links to shared evidence stay inside the circle of queries.
    fans = {q: _fan_offsets(len(leaves[q])) for q in queries}
    spans = {q: max((abs(tangent) for _, tangent in fan), default=0) + 115 for q, fan in fans.items()}
    total_span = sum(spans.values())
    cells = _ring_positions(len(shared))
    core_radius = max((math.hypot(x, y) for x, y in cells), default=0)
    radius = max(total_span / math.pi, core_radius + 180)
    points = {}
    offset = 0
    for q in queries:
        angle = math.tau * (offset + spans[q] / 2) / total_span - math.pi / 2
        offset += spans[q]
        ux, uy = math.cos(angle), math.sin(angle)
        x, y = points[q] = (radius * ux, radius * uy)
        for node, (outward, tangent) in zip(leaves[q], fans[q], strict=True):
            points[node] = (x + ux * outward - uy * tangent, y + uy * outward + ux * tangent)

    # Give each shared result a bearing close to its contributing queries.
    def bearing(node):
        return math.atan2(math.fsum(points[q][1] for q in neighbours[node]),
                          math.fsum(points[q][0] for q in neighbours[node]))
    shared.sort(key=bearing)
    cells.sort(key=lambda p: math.atan2(p[1], p[0]))
    points.update(zip(shared, cells, strict=True))
    return points


def _space_labels(points, nodes):
    """Separate graph captions with small vertical shifts inside one component."""
    bottom = {}
    # In the importer a caption is up to 154 graph units wide and 12 high.
    # A large identifier's caption starts 10 units lower than a regular one.
    captions = []
    for node, (x, y) in points.items():
        offset = 10 if nodes[node].get("nodeSize") == "L" else 0
        captions.append((y + offset, x, node, offset))
    for top, x, node, offset in sorted(captions):
        half_width = min(80, 5 * len(nodes[node]["value"]) + 5)
        columns = range(math.floor((x - half_width) / 16), math.floor((x + half_width) / 16) + 1)
        top = max(top, *(bottom.get(col, top) for col in columns))
        points[node] = (x, top - offset)
        for col in columns:
            bottom[col] = top + 16


def _compact_axis(points, axis, perpendicular, canvas_size, clearance, band):
    """Remove excess space along one axis, preserving local room for labels and markers."""
    start = min(p[axis] for p in points)
    span = max(p[axis] for p in points) - start
    min_zoom = 0.1
    if (span + clearance) * min_zoom <= canvas_size - 12:
        return span
    # Target the importer's usual 50-pixel fit margins on either end.
    limit = (canvas_size - 100) / min_zoom - 60
    occupied = {}
    for p in sorted(points, key=lambda point: point[axis]):
        first = math.floor((p[perpendicular] - band / 2) / 32)
        last = math.floor((p[perpendicular] + band / 2) / 32)
        lanes = range(first, last + 1)
        proposed = start + round((p[axis] - start) * limit / span)
        clear = max(occupied.get(lane, proposed) for lane in lanes)
        # The original layout already handles adjacent captions individually.
        # Never push a record past its original position to satisfy a padded box.
        p[axis] = min(p[axis], max(proposed, clear))
        for lane in lanes:
            occupied[lane] = p[axis] + clearance
    return max(p[axis] for p in points) - start


def _allow_caption_margins(nodes):
    """Keep outer captions visible when the importer fits a compact graph."""
    points = [n["position"] for n in nodes.values()]
    if len(points) < 2:
        return
    # A full label and marker fit in a 164 x 84 box in graph coordinates.
    span_x = _compact_axis(points, "x", "y", 937, 164, 84)
    span_y = _compact_axis(points, "y", "x", 727, 84, 164)
    required_y = span_y
    # The graph fits marker bounds with 50 px of padding. HTML captions can
    # span 154 units and extend 20 units below a marker. Allow also for the
    # difference between regular and large marker radii when centering. These
    # desktop canvas sizes exclude the toolbar and investigation sidebar.
    for width, height in ((937, 727), (1071, 884), (1491, 1039)):
        zoom = min((width - 100) / (span_x + 40), (height - 100) / (span_y + 40))
        safe_zoom = min((width - 8) / (span_x + 170), 46 / 20)
        if zoom > safe_zoom:
            required_y = max(required_y, math.ceil((height - 100) / safe_zoom) - 38)
    if required_y <= span_y:
        return
    if span_y < span_x / 3:
        # Tilt a flat row without folding a multi-row cluster onto its own
        # captions. If neighboring columns share label space, stretch the
        # existing height instead. A perfectly flat row has no height to scale.
        columns = sorted(points, key=lambda p: p["x"])
        if not span_y or all(b["x"] - a["x"] >= 154 for a, b in pairwise(columns)):
            bottom = -math.inf
            for p in columns:
                p["y"] = max(p["y"] + p["x"], bottom)
                bottom = p["y"] + 84
            span_y = columns[-1]["y"] - columns[0]["y"]
    scale = max(1, required_y / span_y)
    for p in points:
        p["y"] = round(p["y"] * scale)


def _position_entities(entities, relations):
    nodes = {node["id"]: node for _, node in sorted(entities.items())}
    neighbours = {node: set() for node in nodes}
    origins = set()
    for relation in relations:
        a, b = relation["originId"], relation["targetId"]
        neighbours[a].add(b)
        neighbours[b].add(a)
        origins.add(a)
    hubs = set()
    for key, node in entities.items():
        if key[0] == "query":
            node.update(nodeSize="L", colorNum="4")
            if node["id"] in origins or not neighbours[node["id"]]:
                hubs.add(node["id"])

    if len(nodes) == 2:
        # The importer fits the markers before drawing their captions. Give
        # a pair enough space for the lower caption, even with no connecting edge.
        first, second = sorted(nodes, key=lambda nid: (nid not in hubs, nid not in origins))
        nodes[first]["position"] = {"x": 0, "y": 0}
        nodes[second]["position"] = {"x": 160, "y": 400}
        return

    # Pack disconnected investigations independently. Semantic key order makes
    # a repeated export independent of fresh UUIDs and the order of findings.
    rank = {node: i for i, node in enumerate(nodes)}
    seen = set()
    blocks = []
    for first in nodes:
        if first in seen:
            continue
        members, stack = [], [first]
        seen.add(first)
        while stack:
            node = stack.pop()
            members.append(node)
            for other in neighbours[node]:
                if other not in seen:
                    seen.add(other)
                    stack.append(other)
        points = _component_positions(sorted(members, key=rank.__getitem__), hubs, neighbours)
        _space_labels(points, nodes)
        x0 = min(x for x, y in points.values())
        y0 = min(y for x, y in points.values())
        width = max(x for x, y in points.values()) - x0 + 250
        height = max(y for x, y in points.values()) - y0 + 165
        blocks.append((points, x0, y0, width, height))
    width = max(max(b[3] for b in blocks), math.sqrt(sum(b[3] * b[4] for b in blocks) * 1.3))
    left = top = row_height = 0
    for points, x0, y0, w, h in blocks:
        if left and left + w > width:
            top += row_height
            left = row_height = 0
        for node, (x, y) in points.items():
            nodes[node]["position"] = {"x": round(left + x - x0), "y": round(top + y - y0)}
        left += w
        row_height = max(row_height, h)
    _allow_caption_margins(nodes)


def _name_targets(entities, multiple_names):
    """Disambiguate graph and sidebar captions using the recorded address or check."""
    by_name = defaultdict(list)
    targets = {key: node for key, node in entities.items() if key[0] != "query"}
    for key, node in targets.items():
        if key not in multiple_names:
            by_name[node["value"]].append(key)
    for keys in by_name.values():
        if len(keys) > 1:
            multiple_names.update(keys)
    if not multiple_names:
        return
    for key in multiple_names:
        node = targets[key]
        if key[0] == "website":
            node["value"] = f"{_clean_text(key[2])} · {node['value']}"
        else:
            parts = urlsplit(node["url"])
            path = urlunsplit(("", "", parts.path, parts.query, parts.fragment)).lstrip("/")
            node["value"] = f"{path} · {parts.netloc}" if path else parts.netloc
    # Two sources can supply the same check ID, and two protocols the same path.
    by_name.clear()
    for key, node in targets.items():
        by_name[node["value"]].append(key)
    for keys in by_name.values():
        if len(keys) > 1:
            for key in keys:
                node = targets[key]
                if key[0] == "website":
                    node["value"] = f"{node['value']} · {_clean_text(key[1])}"
                else:
                    node["value"] = f"{key[0]} · {node['url']}"


def build_graph(summary, include_all=False):
    """Build one self-contained import with fresh IDs and deduplicated observations."""
    entities, relations = {}, {}
    queries_by_value = defaultdict(set)
    multiple_names = set()
    conflicting_homepages = set()

    def entity(key, kind, value, **fields):
        if key not in entities:
            entities[key] = {"id": str(uuid4()), "typeId": TYPE_IDS[kind], "value": value, **fields}
        elif kind in ("profile", "page") and entities[key]["value"] != value:
            multiple_names.add(key)
        elif kind == "website":
            node = entities[key]
            if node["value"] != value:
                node["value"] = _clean_text(key[2]) or min(node["value"], value)
            homepage = fields.get("url")
            if homepage and key not in conflicting_homepages:
                if node.get("url", homepage) == homepage:
                    node["url"] = homepage
                else:
                    node.pop("url")
                    conflicting_homepages.add(key)
        return entities[key]["id"]

    def relation(origin, target, label, **fields):
        key = (origin, target, label, tuple(fields.items()))
        if key not in relations:
            relations[key] = dict(id=str(uuid4()), originId=origin, targetId=target, label=label, **fields)

    discovered = set()
    limits = budget_notice(summary.options)
    if summary.options.get("interrupted"):
        limits += " The scan was interrupted. Only collected results are available."
    omissions = summary.options.get("_input_omitted_results")
    if type(omissions) is int and omissions > 0:
        limits += f" The saved input omitted {omissions} observations."
    for view in group_by_query(summary):
        query = view.query
        if _CTRL_RE.search(query):
            raise ValueError("Osintracker identifier contains an unsupported control or Unicode character")
        if not query.strip():
            raise ValueError("Osintracker requires a nonblank identifier")
        key = (view.query_type, view.query)
        kind = view.query_type if view.query_type in ("username", "email", "phone") else "identifier"
        notes = [f"Consensus search input ({_clean_text(view.query_type)})."]
        if limits.strip():
            notes.append(limits.strip())
        qid = entity(("query", *key), kind, query)
        queries_by_value[view.query].add(qid)
        for f in view.findings:
            if f.parent:
                discovered.add((f.parent, qid))
            if f.category in INFO_CATEGORIES:
                if include_all:
                    note = information_source(f) or "Supporting information"
                    notes.append(_clean_text(note))
                continue
            if not include_all and not f.found:
                continue
            verdict, _, tone = assessment(f)
            role, url = _target(f, tone)
            site = _clean_text(f.site or f.site_id) or "Unknown provider"
            if role == "website":
                target_key = ("website", f.source, f.site_id or site)
                value = site
            else:
                target_key = (role, url)
                value = f"{site} · {query}"
            target = entity(target_key, role, value, **({"url": url} if url else {}))
            observed, milliseconds = _observation_date(f.ts)
            check = _clean_text(f.site_id)
            note = [f"Check: {check}", f"Result: {f.effective_status.value}", f"Observed: {observed}"]
            if f.status != f.effective_status:
                note.append(f"Primary result: {f.status.value}")
            note.append(f"Site: {site}")
            engine = f.extra.get("engine")
            search_result = (f.source == "search-engines" and f.category == "search"
                             and isinstance(f.extra.get("username_in_url"), bool)
                             and isinstance(engine, str) and engine == f.method
                             and re.fullmatch(r"[a-z][a-z0-9_-]{0,40}", engine))
            if search_result:
                note.append(f"Search engine: {engine}")
            if f.source == "extras" and f.site_id == "extras-github-search" and f.query_type == "email" and f.found:
                note.append("Evidence: Public email search candidate")
                if f.extra.get("search_incomplete") is True:
                    note.append("Coverage: Incomplete search")
            if (f.source == "extras" and f.site_id == "extras-duolingo" and f.query_type == "email"
                    and f.found and f.extra.get("_email_query_matched") is not True):
                note.append("Evidence: This lookup has no recorded matching email")
            lookup_key = f.extra.get("_lookup_id")
            if isinstance(lookup_key, str) and re.fullmatch(r"[\w.:-]+", lookup_key):
                note.append("Lookup ID: " + _clean_text(lookup_key))
            lookup = f.extra.get("_lookup_query")
            if isinstance(lookup, str) and lookup != f.query and "://" not in lookup:
                note.append(f"Lookup value: {lookup!r}")
            if f.negative_verification:
                note.append("Negative control: " + f.negative_verification["outcome"])
            label = verdict
            if role == "profile":
                label = "Public profile association" if f.query_type == "email" else "Matched username"
            elif role == "page":
                label = "Result page"
            if label != verdict:
                note.append(f"Assessment: {verdict}")
            fields = {"source": _clean_text(f.source or "Consensus"), "comments": "\n".join(note)}
            search_mention = (search_result and f.status is Status.UNKNOWN and not f.negative_verification
                              and f.extra["username_in_url"] is False)
            if role == "website" and (f.found or search_mention) and f.extra.get("_profile_url_source") != "constructed":
                resource = _shareable_url(f.url)
                if resource:
                    fields["resource"] = resource
            if milliseconds is not None:
                fields["creationDate"] = milliseconds
            relation(qid, target, label, **fields)
        entities[("query", *key)]["comments"] = "\n".join(dict.fromkeys(notes))

    for item in summary.queries:
        if not isinstance(item, dict) or not isinstance(item.get("parent"), str):
            continue
        child = item.get("query")
        if not isinstance(child, str):
            continue
        kind = item.get("query_type") or item.get("type")
        if isinstance(kind, str):
            node = entities.get(("query", kind, child))
            if node:
                discovered.add((item["parent"], node["id"]))
        elif kind is None and len(queries_by_value[child]) == 1:
            discovered.add((item["parent"], next(iter(queries_by_value[child]))))
    for parent, child in sorted(discovered):
        origins = queries_by_value.get(parent, set())
        if len(origins) == 1 and child not in origins:
            relation(next(iter(origins)), child, "Discovered identifier", source="Consensus")
    if not entities:
        raise ValueError("Osintracker export has nothing to import")
    _name_targets(entities, multiple_names)
    _position_entities(entities, relations.values())
    return {"entities": list(entities.values()), "relations": list(relations.values())}
