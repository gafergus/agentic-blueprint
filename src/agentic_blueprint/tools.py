"""Deterministic B2B Vendor & Procurement Investigation Tools invoked by the Agent."""

from __future__ import annotations

from typing import Any


# Reference vendor master directory, corporate hierarchy, sanctions watchlist & invoice ledger
VENDOR_MASTER: dict[str, dict[str, Any]] = {
    "V-1001": {
        "legal_name": "Acme Industrial Supply LLC",
        "aliases": ["acme industrial", "acme supply", "acme mfg"],
        "parent_id": None,
        "bank_fingerprint": "BANK-FP-ACME-01",
        "address": "410 Commerce Way, Chicago, IL",
        "spend_share_pct": 12.5,
        "sanctioned": False,
    },
    "V-1002": {
        "legal_name": "Acme Precision Fasteners Inc",
        "aliases": ["acme precision", "acme fasteners"],
        "parent_id": "V-1001",
        "bank_fingerprint": "BANK-FP-ACME-SUB",
        "address": "88 Mill Rd, Rockford, IL",
        "spend_share_pct": 4.0,
        "sanctioned": False,
    },
    "V-1003": {
        "legal_name": "Nordic Cloud Logistics AB",
        "aliases": ["nordic cloud", "nordic logistics"],
        "parent_id": None,
        "bank_fingerprint": "BANK-FP-NORDIC-01",
        "address": "Sveavagen 44, Stockholm",
        "spend_share_pct": 29.0,  # Exceeds 25% concentration limit!
        "sanctioned": False,
    },
    "V-1004": {
        "legal_name": "Vostok Maritime Holdings Ltd",
        "aliases": ["vostok maritime", "vostok shipping", "vostok holdings"],
        "parent_id": None,
        "bank_fingerprint": "BANK-FP-VOSTOK-99",
        "address": "Limassol Port Tower, CY",
        "spend_share_pct": 1.5,
        "sanctioned": True,  # On sanctions watchlist!
    },
    "V-1005": {
        "legal_name": "Summit Medical Packaging Corp",
        "aliases": ["summit medical", "summit packaging"],
        "parent_id": None,
        "bank_fingerprint": "BANK-FP-SUMMIT-01",
        "address": "220 Biotech Blvd, Boston, MA",
        "spend_share_pct": 8.0,
        "sanctioned": False,
    },
}

HISTORICAL_INVOICES: list[dict[str, Any]] = [
    {"invoice_id": "INV-8801", "vendor_id": "V-1001", "amount_usd": 18500.0, "date": "2026-11-10", "po": "PO-501"},
    {"invoice_id": "INV-8802", "vendor_id": "V-1005", "amount_usd": 32000.0, "date": "2026-11-12", "po": "PO-512"},
    {"invoice_id": "INV-8803", "vendor_id": "V-1003", "amount_usd": 14200.0, "date": "2026-11-15", "po": "PO-520"},
]


def _normalize(s: str) -> str:
    return " ".join(s.lower().replace(",", "").replace(".", "").split())


def lookup_corporate_registry(vendor_name: str) -> dict[str, Any]:
    q = _normalize(vendor_name)
    for vid, info in VENDOR_MASTER.items():
        if q in _normalize(info["legal_name"]) or any(a in q for a in info["aliases"]):
            return {"found": True, "vendor_id": vid, "legal_name": info["legal_name"], "parent_id": info["parent_id"]}
    return {"found": False, "vendor_id": None, "legal_name": None, "parent_id": None}


def resolve_parent_subsidiary(vendor_name: str) -> dict[str, Any]:
    reg = lookup_corporate_registry(vendor_name)
    if not reg["found"]:
        return {"is_subsidiary": False, "parent_id": None, "vendor_id": None}
    vid = reg["vendor_id"]
    parent_id = VENDOR_MASTER[vid]["parent_id"]
    return {
        "is_subsidiary": parent_id is not None,
        "vendor_id": vid,
        "parent_id": parent_id,
        "parent_name": VENDOR_MASTER[parent_id]["legal_name"] if parent_id else None,
    }


def search_historical_invoices(vendor_id: str | None, amount_usd: float, po_number: str = "") -> dict[str, Any]:
    matches = []
    for inv in HISTORICAL_INVOICES:
        same_vendor = (vendor_id is not None and inv["vendor_id"] == vendor_id)
        same_po = bool(po_number and inv["po"] == po_number)
        close_amt = abs(inv["amount_usd"] - amount_usd) < 1.0
        if (same_vendor and close_amt) or (same_po and close_amt):
            matches.append(inv)
    return {"duplicate_found": len(matches) > 0, "matching_invoices": matches}


def check_bank_and_address_drift(vendor_id: str | None, bank_fingerprint: str) -> dict[str, Any]:
    if not vendor_id or vendor_id not in VENDOR_MASTER:
        return {"drift_detected": False, "expected_bank": None}
    expected = VENDOR_MASTER[vendor_id]["bank_fingerprint"]
    drift = bool(bank_fingerprint and bank_fingerprint != expected)
    return {"drift_detected": drift, "expected_bank": expected, "provided_bank": bank_fingerprint}


def check_sanctions_watchlist(vendor_name: str, vendor_id: str | None = None) -> dict[str, Any]:
    if vendor_id and vendor_id in VENDOR_MASTER:
        info = VENDOR_MASTER[vendor_id]
        return {
            "sanctioned": bool(info["sanctioned"]),
            "spend_share_pct": float(info["spend_share_pct"]),
            "vendor_id": vendor_id,
        }
    q = _normalize(vendor_name)
    for vid, info in VENDOR_MASTER.items():
        if any(a in q for a in info["aliases"]):
            return {
                "sanctioned": bool(info["sanctioned"]),
                "spend_share_pct": float(info["spend_share_pct"]),
                "vendor_id": vid,
            }
    return {"sanctioned": False, "spend_share_pct": 0.0, "vendor_id": None}


TOOL_REGISTRY = {
    "lookup_corporate_registry": lookup_corporate_registry,
    "resolve_parent_subsidiary": resolve_parent_subsidiary,
    "search_historical_invoices": search_historical_invoices,
    "check_bank_and_address_drift": check_bank_and_address_drift,
    "check_sanctions_watchlist": check_sanctions_watchlist,
}
