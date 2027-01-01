/-!
  Mote v0.3 — Bond withdrawal window, evidence window, LP cap, and equivocation slashing (§7).
-/

namespace Mote

def UnbondingDays : Nat := 28
def EvidenceWindowDays : Nat := 21
def OperatorFirstLossBps : Nat := 1000 -- 10%
def MaxLpWeightNum : Nat := 1
def MaxLpWeightDen : Nat := 3

theorem unbonding_exceeds_evidence_window :
    UnbondingDays > EvidenceWindowDays := by
  decide

/-- Effective LP-backed voting weight is capped at 1/3 of total weight. -/
def LpWeightAllowed (lpWeight totalWeight : Nat) : Prop :=
  lpWeight * MaxLpWeightDen ≤ totalWeight * MaxLpWeightNum

/-- Operator must post at least 10% first-loss capital of total bonded weight
    (`totalBond = operator_mote + delegated_mote + lp_mote_equivalent`). -/
def OperatorTrancheValid (operatorBond totalBond : Nat) : Prop :=
  operatorBond * 10000 ≥ totalBond * OperatorFirstLossBps

/-- Correlated equivocation penalty numerator out of `denom`: min(denom, 3 * equivWeight). -/
def equivocationSlash (bond equivWeight totalWeight : Nat) : Nat :=
  if totalWeight = 0 then 0
  else if equivWeight * 3 ≥ totalWeight then bond
  else (bond * equivWeight * 3) / totalWeight

theorem one_third_equivocation_slashes_all (bond equivWeight totalWeight : Nat)
    (ht : totalWeight > 0) (he : equivWeight * 3 ≥ totalWeight) :
    equivocationSlash bond equivWeight totalWeight = bond := by
  unfold equivocationSlash
  have hne : totalWeight ≠ 0 := by omega
  simp [hne, he]

end Mote
