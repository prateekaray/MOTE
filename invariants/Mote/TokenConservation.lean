/-!
  Mote v0.3 — Multi-object token conservation and capped supply (§2.1, §9).
  Supply is capped at 1,000,000,000 MOTE (1,000,000,000 * 1,000,000 base units).
-/

namespace Mote

def MaxSupplyMote : Nat := 1000000000
def OneMoteUnits : Nat := 1000000
def MaxSupplyUnits : Nat := MaxSupplyMote * OneMoteUnits

structure TokenTransition where
  inputTotal : Nat
  outputTotal : Nat
  baseFeeBurned : Nat
  serviceFee : Nat
  priorSupply : Nat
  nextSupply : Nat
  isAssetInvariant : Bool
deriving DecidableEq, Repr

/-- Valid token transition: exact conservation, supply cap respected,
    and minting/burning permitted only by the asset's own invariant. -/
def TokenConservation (t : TokenTransition) : Prop :=
  t.priorSupply ≤ MaxSupplyUnits ∧
  t.nextSupply ≤ MaxSupplyUnits ∧
  t.inputTotal = t.outputTotal + t.baseFeeBurned + t.serviceFee ∧
  t.nextSupply + t.baseFeeBurned = t.priorSupply ∧
  (t.baseFeeBurned > 0 → t.isAssetInvariant = true)

theorem transfer_never_exceeds_supply_cap
    (t : TokenTransition) (h : TokenConservation t) :
    t.nextSupply ≤ MaxSupplyUnits :=
  h.2.1

theorem base_fee_burn_reduces_supply
    (t : TokenTransition) (h : TokenConservation t) :
    t.nextSupply ≤ t.priorSupply := by
  have := h.2.2.2.1
  omega

theorem transfer_without_burn_preserves_supply
    (t : TokenTransition) (h : TokenConservation t) (hzero : t.baseFeeBurned = 0) :
    t.nextSupply = t.priorSupply := by
  have := h.2.2.2.1
  omega

end Mote
