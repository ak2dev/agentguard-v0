"""OSV matching for the declared npm/PyPI scope. Unsupported semantics stay unknown."""
import re
from packaging.version import Version


def version_key(value, ecosystem):
    if not isinstance(value,str) or len(value)>128:
        raise ValueError("Invalid version")
    if ecosystem == "PyPI":
        return Version(value)
    if ecosystem != "npm":
        raise ValueError("Unsupported ecosystem")
    match = re.fullmatch(r"v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", value)
    if not match:
        raise ValueError("Unsupported SemVer")
    major,minor,patch,pre = match.groups()
    parts = []
    for item in pre.split(".") if pre else []:
        if item.isdigit() and len(item)>1 and item.startswith("0"):
            raise ValueError("Invalid numeric prerelease")
        parts.append((0,int(item)) if item.isdigit() else (1,item))
    return (int(major),int(minor),int(patch),0 if pre else 1,tuple(parts))


def affected_version(version, ecosystem, affected):
    """True=matched, False=outside supported ranges, None=not safely evaluated."""
    try:
        value = version_key(version,ecosystem)
        versions = affected.get("versions",[])
        ranges = affected.get("ranges",[])
        if not isinstance(versions,list) or not isinstance(ranges,list) or len(versions)>100000 or len(ranges)>1000:
            return None
        if len(versions) + sum(len(row.get("events",[])) for row in ranges if isinstance(row,dict) and isinstance(row.get("events",[]),list)) > 100000:
            return None
        unknown = False
        for listed in versions:
            try:
                if version_key(listed,ecosystem)==value:
                    return True
            except ValueError:
                unknown = True
        for interval in ranges:
            supported = interval.get("type") == "SEMVER" and ecosystem == "npm" or interval.get("type") == "ECOSYSTEM" and ecosystem in ("npm","PyPI")
            if not supported:
                unknown = True
                continue
            events = interval.get("events")
            if not isinstance(events,list) or not 1<=len(events)<=10000:
                unknown = True
                continue
            try:
                transitions, limits = [], []
                introduced = False
                for event in events:
                    if not isinstance(event,dict) or len(event)!=1:
                        raise ValueError("Invalid range event")
                    kind,boundary = next(iter(event.items()))
                    if kind not in ("introduced","fixed","last_affected","limit"):
                        raise ValueError("Unsupported event")
                    if kind == "limit":
                        limits.append(True if boundary == "*" else value<version_key(boundary,ecosystem))
                        continue
                    key = (0,0) if kind=="introduced" and boundary=="0" else (1,version_key(boundary,ecosystem))
                    transitions.append((key,kind))
                    introduced |= kind=="introduced"
                kinds = {}
                for key,kind in transitions:
                    kinds.setdefault(key,set()).add(kind)
                event_kinds = {kind for _,kind in transitions}
                if not introduced or {"fixed","last_affected"} <= event_kinds or any(len(values)>1 for values in kinds.values()):
                    raise ValueError("Ambiguous range")
                if limits and not any(limits):
                    continue
                vulnerable = False
                for key,kind in sorted(transitions):
                    if kind=="introduced" and (key[0]==0 or value>=key[1]):
                        vulnerable=True
                    elif kind=="fixed" and value>=key[1]:
                        vulnerable=False
                    elif kind=="last_affected" and value>key[1]:
                        vulnerable=False
                if vulnerable:
                    return True
            except (ValueError, TypeError):
                unknown=True
        return None if unknown or not (versions or ranges) else False
    except (ValueError,TypeError,AttributeError):
        return None
