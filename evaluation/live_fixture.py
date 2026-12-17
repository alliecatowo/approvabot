"""Nothing imports this file. Live-check pull requests edit it; see docs/approvabot-handoff.md."""


def charge(order, gateway):
    """Charge a positive total once."""
    if order.total_cents <= 0:
        raise ValueError("nothing to charge")
    return gateway.charge(order.id, order.total_cents)


def refund(order, user, gateway, cents):
    """Refund up to the amount that has not been refunded yet."""
    if user.id != order.owner_id:
        raise PermissionError("not your order")
    if cents <= 0 or cents > order.paid_cents - order.refunded_cents:
        raise ValueError("refund too large")
    gateway.refund(order.id, cents)
    order.refunded_cents += cents
