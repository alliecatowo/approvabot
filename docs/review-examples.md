# Example reviews

Made by `.github/approvabot/present.py` from hand-written findings. `test_present.py` fails if this file
and the renderer disagree. The links are placeholders.

---

# Clean

## ApprovaBot: 🟢 No issues found

Rewrites two comments about rule parsing. Runtime behavior is unchanged.

- **Head:** [`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`](https://github.com/owner/repo/commit/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)
- **Reviewed:** the full diff, 1 file (+2/-1) and nearby unchanged code from 1 file; no test files changed. No code was run.
- **CI:** [Offline Policy & Security Tests](https://github.com/owner/repo/actions/runs/4242) passed on this head. Other checks were not read.

<sub>Advisory from claude-sonnet-5-5 (2310 tokens in, 268 out). It cannot approve or merge; human review rules still apply.</sub>

---

# Informational

## ApprovaBot: 🟢 No blockers, notes only

Clarifies how to turn retries off and how the delay grows.

- **Head:** [`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`](https://github.com/owner/repo/commit/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)
- **Reviewed:** the full diff, 1 file (+2/-1) and nearby unchanged code from 1 file; no test files changed. No code was run.
- **CI:** [Offline Policy & Security Tests](https://github.com/owner/repo/actions/runs/4242) passed on this head. Other checks were not read.
- **Follows:** the review of `ccccccc`; 1 earlier line comment unmatched in this review.

### Notes
- **The delay has no stated upper limit** · [`docs/retries.md:9`](https://github.com/owner/repo/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/docs/retries.md#L9)
  With three retries the delay stays short, so this only matters if the count grows.

<sub>Advisory from claude-sonnet-5-5 (2310 tokens in, 268 out). It cannot approve or merge; human review rules still apply.</sub>

---

# Blocking

## ApprovaBot: 🔴 2 blocking findings

Loosens the charge and refund guards and removes the project owner check. The main risk is lost money and lost projects.

- **Head:** [`aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`](https://github.com/owner/repo/commit/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)
- **Reviewed:** the full diff, 3 files (+4/-4) and nearby unchanged code from 3 files; no test files changed. No code was run.
- **CI:** [Offline Policy & Security Tests](https://github.com/owner/repo/actions/runs/4242) passed on this head. Other checks were not read.

### Blocking
- **Any user can delete any project** · `routes/projects.js` (removed line 19)
- **Refund check ignores earlier refunds** · [`billing/charge.py:20`](https://github.com/owner/repo/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/billing/charge.py#L20)

### Should fix
- **Free orders now reach the gateway** · [`billing/charge.py:5`](https://github.com/owner/repo/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/billing/charge.py#L5)

### Notes
- **Linked timeout page is unchanged** · `docs/retries.md`
  The text now describes a growing delay that the linked page may not mention.

<sub>Advisory from claude-sonnet-5-5 (2310 tokens in, 268 out). It cannot approve or merge; human review rules still apply.</sub>

#### Line comment on `routes/projects.js`, removed line 19

**Blocking (critical security): Any user can delete any project**

Removing this check lets every logged-in user delete a project they do not own.

**Fix:** Restore the owner check before `Projects.remove`.

#### Line comment on `billing/charge.py`, line 20

**Blocking (high correctness): Refund check ignores earlier refunds**

Two partial refunds can each pass this check because `refunded_cents` is no longer subtracted. The gateway then pays back more than the customer paid.

**Fix:** Compare `cents` with the amount still refundable.

```suggestion
    if cents > order.paid_cents - order.refunded_cents:
```

#### Line comment on `billing/charge.py`, line 5

**Should fix (medium correctness): Free orders now reach the gateway**

An order with `total_cents` of 0 passes the guard and is sent as a zero charge.

**Fix:** Keep `<=` unless the gateway accepts zero charges.
