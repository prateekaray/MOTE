/-!
  Mote v0.3 — Pool invariant example (§3).
  Separates swaps (`next.totalLP = prev.totalLP`, 0.3% fee on inflows via saturating `Nat` sub)
  from liquidity additions/removals (`next.totalLP ≠ prev.totalLP`, neither reserve/share may fall).
  Pool creation is a separate rule that permanently locks `minLockedLP` shares.
-/

namespace Mote

structure PoolState where
  reserveX : Nat
  reserveY : Nat
  totalLP : Nat
deriving DecidableEq, Repr

/-- Exact §3 invariant from the Mote v0.3 whitepaper. -/
def PoolInvariant (prev next : PoolState) : Prop :=
  prev.reserveX > 0 ∧ prev.reserveY > 0 ∧ prev.totalLP > 0 ∧
  next.reserveX > 0 ∧ next.reserveY > 0 ∧ next.totalLP > 0 ∧
  -- Swap: share supply fixed, 0.3% fee on whatever flows in
  (next.totalLP = prev.totalLP →
    (1000 * next.reserveX - 3 * (next.reserveX - prev.reserveX)) *
    (1000 * next.reserveY - 3 * (next.reserveY - prev.reserveY))
    ≥ 1000000 * prev.reserveX * prev.reserveY) ∧
  -- Add or remove: neither reserve per share may fall
  (next.totalLP ≠ prev.totalLP →
    next.reserveX * prev.totalLP ≥ prev.reserveX * next.totalLP ∧
    next.reserveY * prev.totalLP ≥ prev.reserveY * next.totalLP)

/-- Separate pool creation invariant: permanently locks `minLockedLP` shares against first-depositor rounding. -/
def PoolCreateInvariant (next : PoolState) (minLockedLP : Nat) : Prop :=
  next.reserveX > 0 ∧ next.reserveY > 0 ∧ next.totalLP ≥ minLockedLP ∧ minLockedLP > 0

theorem swap_preserves_lp_and_reserves_positive
    (prev next : PoolState) (h : PoolInvariant prev next) :
    next.reserveX > 0 ∧ next.reserveY > 0 ∧ next.totalLP > 0 := by
  exact ⟨h.2.2.2.1, h.2.2.2.2.1, h.2.2.2.2.2.1⟩

theorem liquidity_change_preserves_reserve_x_per_share
    (prev next : PoolState) (h : PoolInvariant prev next) (hne : next.totalLP ≠ prev.totalLP) :
    next.reserveX * prev.totalLP ≥ prev.reserveX * next.totalLP := by
  exact (h.2.2.2.2.2.2.2 hne).1

theorem liquidity_change_preserves_reserve_y_per_share
    (prev next : PoolState) (h : PoolInvariant prev next) (hne : next.totalLP ≠ prev.totalLP) :
    next.reserveY * prev.totalLP ≥ prev.reserveY * next.totalLP := by
  exact (h.2.2.2.2.2.2.2 hne).2

theorem pool_invariant_no_drain_swap
    (prev next : PoolState) (h : PoolInvariant prev next) (heq : next.totalLP = prev.totalLP) :
    (1000 * next.reserveX - 3 * (next.reserveX - prev.reserveX)) *
    (1000 * next.reserveY - 3 * (next.reserveY - prev.reserveY))
    ≥ 1000000 * prev.reserveX * prev.reserveY := by
  exact h.2.2.2.2.2.2.1 heq

-- Concrete decidable check: equal reserves with fixed LP trivially satisfies swap invariant.
example : PoolInvariant
    { reserveX := 1000, reserveY := 1000, totalLP := 100 }
    { reserveX := 1000, reserveY := 1000, totalLP := 100 } := by
  unfold PoolInvariant
  simp

-- Concrete decidable check: one-sided withdrawal keeping LP fixed is rejected.
example : ¬ PoolInvariant
    { reserveX := 1000, reserveY := 1000, totalLP := 100 }
    { reserveX := 999, reserveY := 1000, totalLP := 100 } := by
  unfold PoolInvariant
  intro h
  have hs := h.2.2.2.2.2.2.1 rfl
  simp at hs

end Mote
