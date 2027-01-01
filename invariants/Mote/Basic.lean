/-!
  Mote v0.3 — Core state object and conservation types (§2).
  Draft specification aligned with `docs/Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf`.
  Note: Lean 4 (`lake`) is not run in this environment; verify with `lake build` in CI.
-/

namespace Mote

abbrev Digest := Nat
abbrev AssetId := Nat

inductive Ownership where
  | owned (owner : Digest)
  | shared
deriving DecidableEq, Repr

structure VersionedObject where
  id : Digest
  version : Nat
  invariantId : Digest
  ownership : Ownership
deriving DecidableEq, Repr

/-- Per-asset balance equation for a single atomic transition (§2.1). -/
structure AssetFlow where
  asset : AssetId
  inputSum : Nat
  outputSum : Nat
  declaredFee : Nat
  minted : Nat
  burned : Nat
deriving DecidableEq, Repr

/-- Conservation: inputs + minted = outputs + declaredFee + burned.
    Only an asset's own invariant may set `minted > 0` or `burned > 0`. -/
def AssetConserved (f : AssetFlow) (authorizedMintBurn : Bool) : Prop :=
  f.inputSum + f.minted = f.outputSum + f.declaredFee + f.burned ∧
  ((f.minted > 0 ∨ f.burned > 0) → authorizedMintBurn = true)

theorem unauthorized_transition_cannot_mint_or_burn
    (f : AssetFlow) (h : AssetConserved f false) :
    f.minted = 0 ∧ f.burned = 0 := by
  have hmb := h.2
  constructor
  · by_cases hm : f.minted > 0
    · exfalso; have := hmb (Or.inl hm); cases this
    · omega
  · by_cases hb : f.burned > 0
    · exfalso; have := hmb (Or.inr hb); cases this
    · omega

theorem conserved_no_mint_balances
    (f : AssetFlow) (h : AssetConserved f false) :
    f.inputSum = f.outputSum + f.declaredFee := by
  have ⟨hm, hb⟩ := unauthorized_transition_cannot_mint_or_burn f h
  have hc := h.1
  omega

end Mote
