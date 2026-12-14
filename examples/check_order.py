"""Check one synthetic order offline. No broker, external anchor or saved key."""

from copy import deepcopy

import veritaschain_vcp as vcp


def main() -> None:
    """Compare an edit after signing with an unchanged order missing a trusted key."""
    key = vcp.generate_key()  # Ephemeral demo key, kept in memory.
    producer = vcp.Producer(
        key, actor_id="demo", chain_id="orders", policy_id="org.example:demo"
    )
    order = producer.create(
        "ORD",
        {
            "VCP-TRADE": {
                "Symbol": "USDJPY",
                "Side": "BUY",
                "Price": "151.230",
                "Quantity": "100000",
            }
        },
    )
    edited = deepcopy(order)
    edited["Payload"]["VCP-TRADE"]["Price"] = "151.231"

    cases = [
        ("Original", order, key.verify_key),
        ("Edited", edited, key.verify_key),
        ("No trusted key", order, None),
    ]
    for label, event, trusted_key in cases:
        report = vcp.verify_event(event, trusted_key, require_sign_algo="ED25519")
        price = event["Payload"]["VCP-TRADE"]["Price"]
        print(f"{label:16} {price}  {report.status}")
        for check in report.failed():
            print(f"  {check.name}  {check.reason}")


if __name__ == "__main__":
    main()
