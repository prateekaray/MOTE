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

/-- Fee-adjusted Y-to-X swap rule mirroring symmetric fee enforcement in Rust. -/
def validFeeSwapYToX (prior next : AmmPool) (dyIn : Nat) : Prop :=
  prior.wellFormed
  ∧ next.wellFormed
  ∧ next.feeBps = prior.feeBps
  ∧ next.lpShares = prior.lpShares
  ∧ next.reserveY = prior.reserveY + dyIn
  ∧ next.reserveX ≤ prior.reserveX
  ∧ prior.reserveY * prior.reserveX * 10000
      ≤ (prior.reserveY * 10000 + dyIn * (10000 - prior.feeBps)) * next.reserveX

/-- Theorem: any fee-adjusted Y-to-X swap strictly satisfies the constant-product invariant. -/
theorem fee_swap_y_to_x_preserves_k
    (prior next : AmmPool) (dyIn : Nat)
    (h : validFeeSwapYToX prior next dyIn) :
    validAmmSwap prior next := by
  rcases h with ⟨hPriorWf, hNextWf, hFeeEq, hLpEq, hNextY, _hNextXLe, hFeeIneq⟩
  refine ⟨hPriorWf, hNextWf, hFeeEq, hLpEq, ?_⟩
  unfold AmmPool.k
  have hFeeFactorLe : 10000 - prior.feeBps ≤ 10000 := Nat.sub_le 10000 prior.feeBps
  have hTermLe : dyIn * (10000 - prior.feeBps) ≤ dyIn * 10000 :=
    Nat.mul_le_mul_left dyIn hFeeFactorLe
  have hEffLe :
      prior.reserveY * 10000 + dyIn * (10000 - prior.feeBps)
        ≤ (prior.reserveY + dyIn) * 10000 := by
    rw [Nat.add_mul]
    exact Nat.add_le_add_left hTermLe (prior.reserveY * 10000)
  have hRhsLe :
      (prior.reserveY * 10000 + dyIn * (10000 - prior.feeBps)) * next.reserveX
        ≤ next.reserveY * next.reserveX * 10000 := by
    have hStep :
        (prior.reserveY * 10000 + dyIn * (10000 - prior.feeBps)) * next.reserveX
          ≤ next.reserveY * 10000 * next.reserveX := by
      rw [hNextY]
      exact Nat.mul_le_mul_right next.reserveX hEffLe
    have hComm : next.reserveY * 10000 * next.reserveX = next.reserveY * next.reserveX * 10000 := by
      rw [Nat.mul_right_comm]
    rw [hComm] at hStep
    exact hStep
  have hScaled : prior.reserveY * prior.reserveX * 10000 ≤ next.reserveY * next.reserveX * 10000 :=
    Nat.le_trans hFeeIneq hRhsLe
  have hUnscaled : prior.reserveY * prior.reserveX ≤ next.reserveY * next.reserveX :=
    Nat.le_of_mul_le_mul_right hScaled (by decide)
  rw [Nat.mul_comm prior.reserveX prior.reserveY, Nat.mul_comm next.reserveX next.reserveY]
  exact hUnscaled

/-- Authorization rule for AMM transitions: shared pools permit any signer; owned pools require the owner. -/
def authorizedAmmTransition
    (ownership : OwnershipMode) (signer owner : Digest) (prior next : AmmPool) : Prop :=
  (ownership = .shared ∨ signer = owner) ∧ validAmmSwap prior next

/-- Any authorized AMM transition preserves or increases `k`. -/
theorem authorized_amm_preserves_k
    (ownership : OwnershipMode) (signer owner : Digest) (prior next : AmmPool)
    (h : authorizedAmmTransition ownership signer owner prior next) :
    prior.k ≤ next.k :=
  swap_preserves_k prior next h.2

/-- Non-shared AMM pools reject transitions signed by a non-owner. -/
theorem owned_amm_rejects_non_owner
    (signer owner : Digest) (prior next : AmmPool)
    (hNe : signer ≠ owner) :
    ¬ authorizedAmmTransition .owned signer owner prior next := by
  intro h
  rcases h.1 with hShared | hEq
  · cases hShared
  · exact hNe hEq

/-- Declared invariant specification for `AmmConstantProduct`. -/
def ammConstantProductSpec : InvariantSpec AmmPool where
  id := .ammConstantProduct
  wellFormed := AmmPool.wellFormed
  validTransition := validAmmSwap

end Mote
