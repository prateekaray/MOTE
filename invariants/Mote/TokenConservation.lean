/-
  Mote.TokenConservation — Zero-inflation token transfer & fee-split invariants.
  Pure Lean 4 core (zero sorry axioms).
-/

import Mote.Basic

namespace Mote

/-- Two-party token balance snapshot plus global supply commitment. -/
structure TokenState where
  balanceA : Nat
  balanceB : Nat
  totalSupply : Nat
  deriving Repr, DecidableEq

/-- Supply invariant: tracked balances sum exactly to `totalSupply`. -/
def TokenState.supplyBalanced (s : TokenState) : Prop :=
  s.balanceA + s.balanceB = s.totalSupply

/-- Valid zero-inflation transfer of `amount` from party A to party B. -/
def validTokenTransfer (prior next : TokenState) (amount : Nat) : Prop :=
  prior.supplyBalanced
  ∧ amount ≤ prior.balanceA
  ∧ next.balanceA = prior.balanceA - amount
  ∧ next.balanceB = prior.balanceB + amount
  ∧ next.totalSupply = prior.totalSupply

/-- Core Safety Theorem: every valid token transfer preserves exact total supply. -/
theorem conservation_of_supply
    (prior next : TokenState) (amount : Nat)
    (h : validTokenTransfer prior next amount) :
    next.supplyBalanced ∧ next.balanceA + next.balanceB = prior.balanceA + prior.balanceB := by
  rcases h with ⟨hBal, hLe, hA, hB, hSup⟩
  unfold TokenState.supplyBalanced at hBal ⊢
  constructor <;> omega

/-- Valid transfer with fee burn (`70%` burned from circulating supply). -/
def validTokenTransferWithBurn
    (prior next : TokenState) (amount feeBurned : Nat) : Prop :=
  prior.supplyBalanced
  ∧ amount + feeBurned ≤ prior.balanceA
  ∧ next.balanceA = prior.balanceA - amount - feeBurned
  ∧ next.balanceB = prior.balanceB + amount
  ∧ next.totalSupply = prior.totalSupply - feeBurned

/-- Fee burning strictly reduces total supply by `feeBurned` and never inflates balances. -/
theorem fee_burn_never_inflates
    (prior next : TokenState) (amount feeBurned : Nat)
    (h : validTokenTransferWithBurn prior next amount feeBurned) :
    next.supplyBalanced
    ∧ next.balanceA + next.balanceB + feeBurned = prior.balanceA + prior.balanceB
    ∧ next.balanceA + next.balanceB ≤ prior.balanceA + prior.balanceB := by
  rcases h with ⟨hBal, hLe, hA, hB, hSup⟩
  unfold TokenState.supplyBalanced at hBal ⊢
  refine ⟨?_, ?_, ?_⟩ <;> omega

/-- Exact PoF base-fee split (70% burned, 20% LP security tip, 10% Folder execution tip). -/
structure FeeSplit where
  burned : Nat
  lpTip : Nat
  folderTip : Nat
  deriving Repr, DecidableEq

/-- Compute canonical fee split assigning rounding dust to `burned`. -/
def computeFeeSplit (totalFee : Nat) : FeeSplit :=
  let lpTip := totalFee * 20 / 100
  let folderTip := totalFee * 10 / 100
  let burned := totalFee - lpTip - folderTip
  { burned := burned, lpTip := lpTip, folderTip := folderTip }

/-- Fee split theorem: `burned + lpTip + folderTip = totalFee` with zero inflation. -/
theorem fee_split_conserves_total (totalFee : Nat) :
    let s := computeFeeSplit totalFee
    s.burned + s.lpTip + s.folderTip = totalFee := by
  simp only [computeFeeSplit]
  omega

/-- Authorized zero-inflation transfer requiring signer to match the object owner. -/
def authorizedTokenTransfer
    (signer owner : Digest) (prior next : TokenState) (amount : Nat) : Prop :=
  signer = owner ∧ validTokenTransfer prior next amount

/-- Authorized transfers preserve exact total supply. -/
theorem authorized_transfer_preserves_supply
    (signer owner : Digest) (prior next : TokenState) (amount : Nat)
    (h : authorizedTokenTransfer signer owner prior next amount) :
    next.supplyBalanced ∧ next.balanceA + next.balanceB = prior.balanceA + prior.balanceB :=
  conservation_of_supply prior next amount h.2

/-- A transfer signed by any non-owner is rejected. -/
theorem unauthorized_transfer_rejected
    (signer owner : Digest) (prior next : TokenState) (amount : Nat)
    (hNe : signer ≠ owner) :
    ¬ authorizedTokenTransfer signer owner prior next amount :=
  fun h => hNe h.1

/-- Declared invariant specification for `TokenConservation`. -/
def tokenConservationSpec : InvariantSpec TokenState where
  id := .tokenConservation
  wellFormed := TokenState.supplyBalanced
  validTransition := fun prior next => ∃ amount, validTokenTransfer prior next amount

end Mote
