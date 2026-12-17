# Example reviews

Made by `.github/approvabot/present.py` from hand-written findings. `test_present.py` fails if this file
and the renderer disagree.


---

# Clean

No public comment.

---

# Informational

No public comment.

---

# Blocking

Inline comments only.

#### Line comment on `routes/projects.js`, removed line 19

**Any user can delete any project**

Removing this check lets every logged-in user delete a project they do not own.

**Fix:** Restore the owner check before `Projects.remove`.


#### Line comment on `billing/charge.py`, line 20

**Refund check ignores earlier refunds**

Two partial refunds can each pass this check because `refunded_cents` is no longer subtracted. The gateway then pays back more than the customer paid.

**Fix:** Compare `cents` with the amount still refundable.

```suggestion
    if cents > order.paid_cents - order.refunded_cents:
```


#### Line comment on `billing/charge.py`, line 5

**Free orders now reach the gateway**

An order with `total_cents` of 0 passes the guard and is sent as a zero charge.

**Fix:** Keep `<=` unless the gateway accepts zero charges.
