/-
  Mote.LpCooldownBond — Productive Liquidity Slashing (1-epoch cooldown) invariant.
  Pure Lean 4 core (zero sorry axioms).
-/

import Mote.Basic

namespace Mote

/-- Minimum unbonding cooldown before active LP bond liquidity can exit slashing scope. -/
def cooldownEpochs : Nat := 1

/-- Productive DeFi LP bond state matching `mote_kernel::predicate::LpBondState`. -/
structure LpBondState where
  activeBond : Nat
  unbondingAmount : Nat
  unlockEpoch : Nat
  currentEpoch : Nat
  isSlashed : Bool
  deriving Repr, DecidableEq

/-- Total slashable liquidity held under the bond invariant. -/
def LpBondState.totalSlashable (s : LpBondState) : Nat :=
  s.activeBond + s.unbondingAmount

/-- Permitted state transitions for a Folder's productive LP bond. -/
inductive LpBondAction where
  | deposit (amount : Nat)
  | requestUnbond (amount : Nat)
  | finalizeUnbond (amount : Nat)
  | slash (slashAmount : Nat)
  deriving Repr, DecidableEq

/-- Transition predicate enforcing 1-epoch cooldown and slashing lock. -/
def validLpBondTransition
    (prior next : LpBondState) (action : LpBondAction) : Prop :=
  match action with
  | .deposit amount =>
      next.activeBond = prior.activeBond + amount
      ∧ next.unbondingAmount = prior.unbondingAmount
      ∧ next.unlockEpoch = prior.unlockEpoch
      ∧ next.currentEpoch ≥ prior.currentEpoch
      ∧ next.isSlashed = prior.isSlashed
  | .requestUnbond amount =>
      amount ≤ prior.activeBond
      ∧ next.activeBond = prior.activeBond - amount
      ∧ next.unbondingAmount = prior.unbondingAmount + amount
      ∧ next.unlockEpoch ≥ prior.currentEpoch + cooldownEpochs
      ∧ next.currentEpoch ≥ prior.currentEpoch
      ∧ next.isSlashed = prior.isSlashed
  | .finalizeUnbond amount =>
      prior.isSlashed = false
      ∧ prior.currentEpoch ≥ prior.unlockEpoch
      ∧ amount ≤ prior.unbondingAmount
      ∧ next.activeBond = prior.activeBond
      ∧ next.unbondingAmount = prior.unbondingAmount - amount
      ∧ next.unlockEpoch = prior.unlockEpoch
      ∧ next.currentEpoch ≥ prior.currentEpoch
      ∧ next.isSlashed = false
  | .slash slashAmount =>
      slashAmount ≤ prior.totalSlashable
      ∧ next.totalSlashable + slashAmount = prior.totalSlashable
      ∧ next.unlockEpoch = prior.unlockEpoch
      ∧ next.currentEpoch ≥ prior.currentEpoch
      ∧ next.isSlashed = true

/-- Cooldown Safety Theorem: requesting unbond always sets `unlockEpoch ≥ currentEpoch + 1`,
    and finalizing unbond is only permitted when `currentEpoch ≥ unlockEpoch` and not slashed. -/
theorem cooldown_prevents_instant_flight
    (prior mid after : LpBondState) (reqAmt finAmt : Nat)
    (hReq : validLpBondTransition prior mid (.requestUnbond reqAmt))
    (hSameEpoch : mid.currentEpoch = prior.currentEpoch)
    (hFin : validLpBondTransition mid after (.finalizeUnbond finAmt)) :
    False := by
  rcases hReq with ⟨_, _, _, hUnlock, _, _⟩
  rcases hFin with ⟨_, hReady, _, _, _, _, _, _⟩
  unfold cooldownEpochs at hUnlock
  omega

/-- Requesting an unbond never removes capital from total slashable liquidity. -/
theorem request_unbond_stays_slashable
    (prior next : LpBondState) (amount : Nat)
    (h : validLpBondTransition prior next (.requestUnbond amount)) :
    next.totalSlashable = prior.totalSlashable := by
  rcases h with ⟨hLe, hAct, hUnb, _, _, _⟩
  unfold LpBondState.totalSlashable
  omega

/-- A slashed bond can never execute `finalizeUnbond`. -/
theorem slashed_bond_cannot_withdraw
    (prior next : LpBondState) (amount : Nat)
    (hSlashed : prior.isSlashed = true)
    (hFin : validLpBondTransition prior next (.finalizeUnbond amount)) :
    False := by
  rcases hFin with ⟨hNotSlashed, _, _, _, _, _, _, _⟩
  rw [hSlashed] at hNotSlashed
  contradiction

/-- Slashing removes exactly `slashAmount` from total slashable liquidity. -/
theorem slash_exact_accounting
    (prior next : LpBondState) (slashAmount : Nat)
    (h : validLpBondTransition prior next (.slash slashAmount)) :
    next.totalSlashable + slashAmount = prior.totalSlashable ∧ next.isSlashed = true := by
  exact ⟨h.2.1, h.2.2.2.2⟩

/-- Authorization and trusted-epoch precondition matching `mote_kernel::verifier`.
    Slashing requires protocol-level authorization (`allowSlash = true`);
    non-slash transitions require the bond owner's signature (`signer = owner`). -/
def authorizedLpBondTransition
    (signer owner : Digest) (trustedEpoch : Nat) (allowSlash : Bool)
    (prior next : LpBondState) (action : LpBondAction) : Prop :=
  prior.currentEpoch = trustedEpoch
  ∧ (match action with
     | .slash _ => allowSlash = true
     | _ => signer = owner)
  ∧ validLpBondTransition prior next action

/-- Unauthorized callers cannot slash an LP bond when `allowSlash = false`. -/
theorem unauthorized_slash_rejected
    (signer owner : Digest) (trustedEpoch slashAmount : Nat) (prior next : LpBondState) :
    ¬ authorizedLpBondTransition signer owner trustedEpoch false prior next (.slash slashAmount) := by
  intro h
  have hAllow : false = true := h.2.1
  cases hAllow

/-- Spoofed `prior.currentEpoch` is rejected against `trustedEpoch`. -/
theorem spoofed_epoch_rejected
    (signer owner : Digest) (trustedEpoch : Nat) (allowSlash : Bool)
    (prior next : LpBondState) (action : LpBondAction)
    (hNe : prior.currentEpoch ≠ trustedEpoch) :
    ¬ authorizedLpBondTransition signer owner trustedEpoch allowSlash prior next action :=
  fun h => hNe h.1

/-- Declared invariant specification for `LpCooldownBond`. -/
def lpCooldownBondSpec : InvariantSpec LpBondState where
  id := .lpCooldownBond
  wellFormed := fun _ => True
  validTransition := fun prior next =>
    ∃ action, validLpBondTransition prior next action

end Mote
