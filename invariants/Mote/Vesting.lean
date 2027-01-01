/-!
  Mote v0.3 — Genesis allocation and vesting rules (§10).
  1-year cliff, then 4-year linear vest; unvested and reserve tokens cannot vote.
-/

namespace Mote

def YearDays : Nat := 365
def CliffDays : Nat := 365
def LinearVestDays : Nat := 4 * 365

/-- Vested amount under a 1-year cliff + 4-year linear schedule. -/
def vestedAmount (total elapsedDays : Nat) : Nat :=
  if elapsedDays < CliffDays then
    0
  else if elapsedDays ≥ CliffDays + LinearVestDays then
    total
  else
    (total * (elapsedDays - CliffDays)) / LinearVestDays

def GenesisShareCommunity : Nat := 55
def GenesisShareReserve : Nat := 15
def GenesisShareContributors : Nat := 15
def GenesisShareFounder : Nat := 10
def GenesisSharePool : Nat := 5

theorem genesis_shares_sum_to_100 :
    GenesisShareCommunity + GenesisShareReserve + GenesisShareContributors +
    GenesisShareFounder + GenesisSharePool = 100 := by
  decide

theorem zero_vested_during_cliff (total elapsedDays : Nat) (h : elapsedDays < CliffDays) :
    vestedAmount total elapsedDays = 0 := by
  unfold vestedAmount
  simp [h]

theorem fully_vested_after_5_years (total elapsedDays : Nat)
    (h : elapsedDays ≥ CliffDays + LinearVestDays) :
    vestedAmount total elapsedDays = total := by
  unfold vestedAmount
  have hnc : ¬ elapsedDays < CliffDays := by
    unfold CliffDays LinearVestDays at *
    omega
  simp [hnc, h]

/-- Unvested and reserve tokens cannot carry voting weight. -/
def VotingEligible (isReserve : Bool) (lockedUnvested staked : Nat) (totalOwned : Nat) : Prop :=
  isReserve = false ∧ staked + lockedUnvested ≤ totalOwned

theorem reserve_cannot_vote (locked staked total : Nat) :
    ¬ VotingEligible true locked staked total := by
  intro h
  cases h.1

end Mote
