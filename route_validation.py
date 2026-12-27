"""Reject wrong-route/date/disconnected itineraries; preserve private diagnostic evidence."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import uuid


def airport(value):
    value = value.upper() if isinstance(value, str) else ""
    return value if re.fullmatch(r"[A-Z]{3}", value) else "<invalid>"


class RouteMismatch(ValueError):
    def __init__(self, origin, destination, day, returned, stage, reason):
        self.requested = {"origin": origin, "destination": destination, "date": str(day)}
        self.returned, self.stage, self.reason = returned, stage, reason
        super().__init__(f"Route mismatch: requested {origin}-{destination} {day}; "
                         f"returned {json.dumps(returned, ensure_ascii=True)}; stage={stage}; reason={reason}")


def validate_flights(origin, destination, day, flights, stage="inventory"):
    for flight in flights:
        segments = flight.get("segments") if isinstance(flight, dict) else None
        if not isinstance(segments, list) or not segments or not all(isinstance(segment, dict) for segment in segments):
            raise RouteMismatch(origin, destination, day, {}, stage, "missing_segments")
        first, last = segments[0], segments[-1]
        actual_day = str(first.get("departureTime", ""))[:10]
        returned = {"origin": airport(first.get("originCode")), "destination": airport(last.get("destinationCode")), "date": actual_day}
        if returned["origin"] != origin or returned["destination"] != destination:
            raise RouteMismatch(origin, destination, day, returned, stage, "endpoint_mismatch")
        if actual_day != str(day) or str(flight.get("departureTime", ""))[:10] != str(day):
            raise RouteMismatch(origin, destination, day, returned, stage, "departure_date_mismatch")
        for left, right in zip(segments, segments[1:]):
            if airport(left.get("destinationCode")) != airport(right.get("originCode")):
                returned["gap"] = [airport(left.get("destinationCode")), airport(right.get("originCode"))]
                raise RouteMismatch(origin, destination, day, returned, stage, "disconnected_segments")


def validate_response_context(response, origin, destination, day, stage):
    """Check explicit echoed bound-1 routes when present, including empty responses.

    Lack of an echoed route is not fabricated into proof of a route match.
    Calendar selected dates can move within its window; final itinerary dates
    are checked independently after the dispatcher.
    """
    found = False
    def walk(node):
        nonlocal found
        if isinstance(node, dict):
            if "B_LOCATION_1" in node and "E_LOCATION_1" in node:
                found = True
                returned = {"origin": airport(node["B_LOCATION_1"]), "destination": airport(node["E_LOCATION_1"])}
                if returned["origin"] != origin or returned["destination"] != destination:
                    raise RouteMismatch(origin, destination, day, returned, stage, "echoed_search_route_mismatch")
            for value in node.values():
                if isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(response)
    return found


def save_evidence(directory, error, **responses):
    root = Path(directory)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    path = root / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8] + ".json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"requested": error.requested, "returned": error.returned,
                   "stage": error.stage, "reason": error.reason, **responses}, f)
    return str(path)


def validate_stored_row(row):
    """Read-only validation used by query.py; does not erase or rewrite history."""
    try:
        details = json.loads(row["details_json"])
    except (ValueError, TypeError):
        raise RouteMismatch(row["origin"], row["destination"], row["departure_date"], {}, "stored_row", "invalid_details") from None
    if not isinstance(details, dict):
        raise RouteMismatch(row["origin"], row["destination"], row["departure_date"], {}, "stored_row", "invalid_details")
    validate_flights(row["origin"], row["destination"], row["departure_date"], [details], "stored_row")
