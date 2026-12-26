/-
  Mote.AmmConstantProduct — Constant-product AMM invariant & no-drain theorems.
  Pure Lean 4 core (zero sorry axioms).
-/

import Mote.Basic

namespace Mote

/-- Constant-product AMM pool state matching `mote_kernel::predicate::AmmPoolState`. -/
structure AmmPool where
  reserveX : Nat
  reserveY : Nat
  feeBps : Nat
  lpShares : Nat
  deriving Repr, DecidableEq

/-- Constant product invariant quantity `k = x * y`. -/
def AmmPool.k (p : AmmPool) : Nat :=
  p.reserveX * p.reserveY

/-- Well-formed pool invariant: strictly positive reserves and valid fee (< 100%). -/
def AmmPool.wellFormed (p : AmmPool) : Prop :=
  p.reserveX > 0 ∧ p.reserveY > 0 ∧ p.feeBps < 10000

/-- Valid constant-product swap transition predicate. -/
def validAmmSwap (prior next : AmmPool) : Prop :=
  prior.wellFormed
  ∧ next.wellFormed
  ∧ next.feeBps = prior.feeBps
  ∧ next.lpShares = prior.lpShares
  ∧ prior.k ≤ next.k

/-- Safety Theorem: every valid swap preserves or increases `k = x * y`. -/
theorem swap_preserves_k
    (prior next : AmmPool)
    (h : validAmmSwap prior next) :
    prior.k ≤ next.k := by
  exact h.2.2.2.2

/-- No-Drain Theorem: neither reserve can ever reach zero after a valid swap. -/
theorem swap_no_drain
    (prior next : AmmPool)
    (h : validAmmSwap prior next) :
    next.reserveX > 0 ∧ next.reserveY > 0 := by
  exact ⟨h.2.1.1, h.2.1.2.1⟩

/-- Fee-adjusted X-to-Y swap rule enforced off-chain and verified inside the STARK proof. -/
def validFeeSwapXToY (prior next : AmmPool) (dxIn : Nat) : Prop :=
  prior.wellFormed
  ∧ next.wellFormed
  ∧ next.feeBps = prior.feeBps
  ∧ next.lpShares = prior.lpShares
  ∧ next.reserveX = prior.reserveX + dxIn
  ∧ next.reserveY ≤ prior.reserveY
  ∧ prior.reserveX * prior.reserveY * 10000
      ≤ (prior.reserveX * 10000 + dxIn * (10000 - prior.feeBps)) * next.reserveY

/-- Theorem: any fee-adjusted X-to-Y swap strictly satisfies the constant-product invariant. -/
theorem fee_swap_preserves_k
    (prior next : AmmPool) (dxIn : Nat)
    (h : validFeeSwapXToY prior next dxIn) :
    validAmmSwap prior next := by
  rcases h with ⟨hPriorWf, hNextWf, hFeeEq, hLpEq, hNextX, _hNextYLe, hFeeIneq⟩
  refine ⟨hPriorWf, hNextWf, hFeeEq, hLpEq, ?_⟩
  unfold AmmPool.k
  have hFeeFactorLe : 10000 - prior.feeBps ≤ 10000 := Nat.sub_le 10000 prior.feeBps
  have hTermLe : dxIn * (10000 - prior.feeBps) ≤ dxIn * 10000 :=
    Nat.mul_le_mul_left dxIn hFeeFactorLe
  have hEffLe :
      prior.reserveX * 10000 + dxIn * (10000 - prior.feeBps)
        ≤ (prior.reserveX + dxIn) * 10000 := by
    rw [Nat.add_mul]
    exact Nat.add_le_add_left hTermLe (prior.reserveX * 10000)
  have hRhsLe :
      (prior.reserveX * 10000 + dxIn * (10000 - prior.feeBps)) * next.reserveY
        ≤ next.reserveX * next.reserveY * 10000 := by
    have hStep :
        (prior.reserveX * 10000 + dxIn * (10000 - prior.feeBps)) * next.reserveY
          ≤ next.reserveX * 10000 * next.reserveY := by
      rw [hNextX]
      exact Nat.mul_le_mul_right next.reserveY hEffLe
    have hComm : next.reserveX * 10000 * next.reserveY = next.reserveX * next.reserveY * 10000 := by
      rw [Nat.mul_right_comm]
    rw [hComm] at hStep
    exact hStep
  have hScaled : prior.reserveX * prior.reserveY * 10000 ≤ next.reserveX * next.reserveY * 10000 :=
    Nat.le_trans hFeeIneq hRhsLe
  exact Nat.le_of_mul_le_mul_right hScaled (by decide)

/-- Inductive chain of valid swaps. -/
inductive SwapChain : AmmPool → AmmPool → Prop where
  | refl (p : AmmPool) : SwapChain p p
  | step {p q r : AmmPool} : validAmmSwap p q → SwapChain q r → SwapChain p r

/-- Multi-swap invariant: across arbitrarily many swaps, `k` never decreases. -/
theorem multi_swap_preserves_k
    {p q : AmmPool} (h : SwapChain p q) :
    p.k ≤ q.k := by
  induction h with
  | refl _ => exact Nat.le_refl _
  | step hSwap _ ih => exact Nat.le_trans (swap_preserves_k _ _ hSwap) ih

/-- Declared invariant specification for `AmmConstantProduct`. -/
def ammConstantProductSpec : InvariantSpec AmmPool where
  id := .ammConstantProduct
  wellFormed := AmmPool.wellFormed
  validTransition := validAmmSwap

end Mote
