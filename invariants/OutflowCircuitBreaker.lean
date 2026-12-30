/-
  OutflowCircuitBreaker — Mote Kernel-Level Outflow Circuit Breaker ("Blast Door").
  Standalone pure Lean 4 core module (zero Mathlib, zero sorry axioms).
  Verified for `leanprover/lean4:v4.14.0` with `autoImplicit := false`.
-/

namespace Mote.CircuitBreaker

/-- Epoch-scoped reserve state for a Mote liquidity pool. -/
structure PoolEpochState where
  epochStartReserve : Nat
  prevReserve       : Nat
  nextReserve       : Nat
  maxDrainBps       : Nat -- Basis points (e.g. 500 = 5% max net drain; 10000 = 100%)
  deriving Repr, DecidableEq

/-- Kernel-level Outflow Circuit Breaker ("Blast Door") predicate using exact integer math. -/
def OutflowCircuitBreaker (s : PoolEpochState) : Prop :=
  s.maxDrainBps ≤ 10000 ∧
  s.nextReserve > 0 ∧
  s.nextReserve * 10000 ≥ s.epochStartReserve * (10000 - s.maxDrainBps)

/-- Single-slot anomaly predicate triggering exit escrow when withdrawal exceeds `slotThresholdBps`. -/
def RequiresExitEscrow (s : PoolEpochState) (slotThresholdBps : Nat := 200) : Prop :=
  s.prevReserve > s.nextReserve ∧
  (s.prevReserve - s.nextReserve) * 10000 > s.epochStartReserve * slotThresholdBps

instance (s : PoolEpochState) : Decidable (OutflowCircuitBreaker s) := by
  unfold OutflowCircuitBreaker
  infer_instance

instance (s : PoolEpochState) (slotThresholdBps : Nat) :
    Decidable (RequiresExitEscrow s slotThresholdBps) := by
  unfold RequiresExitEscrow
  infer_instance

/--
  No-Full-Drain Theorem:
  With a 500 bps (5%) epoch cap, no atomic drain or sequence of swaps can ever leave
  the pool below 95% of its epoch-starting reserve.
-/
theorem no_full_drain
    (s : PoolEpochState)
    (hStart : s.epochStartReserve > 0)
    (hCap : s.maxDrainBps = 500)
    (hOk : OutflowCircuitBreaker s) :
    s.nextReserve * 100 ≥ s.epochStartReserve * 95 := by
  have _ : s.epochStartReserve > 0 := hStart
  rcases hOk with ⟨_, _, hBound⟩
  have hSub : 10000 - 500 = 9500 := by decide
  rw [hCap, hSub] at hBound
  have hLhs : s.nextReserve * 100 * 100 = s.nextReserve * 10000 := by
    rw [Nat.mul_assoc]
  have hRhs : s.epochStartReserve * 95 * 100 = s.epochStartReserve * 9500 := by
    rw [Nat.mul_assoc]
  rw [← hLhs, ← hRhs] at hBound
  exact Nat.le_of_mul_le_mul_right hBound (by decide)

/--
  Safe-Inflow Theorem:
  Any transition that maintains or increases reserves (deposits / fee accrual)
  always satisfies the Outflow Circuit Breaker and never trips the blast door.
-/
theorem safe_inflow_always_allowed
    (s : PoolEpochState)
    (hInflow : s.nextReserve ≥ s.epochStartReserve)
    (hStart : s.epochStartReserve > 0)
    (hCap : s.maxDrainBps ≤ 10000) :
    OutflowCircuitBreaker s := by
  refine ⟨hCap, Nat.lt_of_lt_of_le hStart hInflow, ?_⟩
  have h1 : s.epochStartReserve * (10000 - s.maxDrainBps) ≤ s.epochStartReserve * 10000 :=
    Nat.mul_le_mul_left s.epochStartReserve (Nat.sub_le 10000 s.maxDrainBps)
  have h2 : s.epochStartReserve * 10000 ≤ s.nextReserve * 10000 :=
    Nat.mul_le_mul_right 10000 hInflow
  exact Nat.le_trans h1 h2

-- =============================================================================
-- Kernel-checked concrete counterexample & unit checks (no `#eval`, zero sorry)
-- =============================================================================

/-- 10% drain attempt in one epoch (1000 -> 900 with 500 bps cap): must be REJECTED. -/
private def drain10Pct : PoolEpochState :=
  { epochStartReserve := 1000, prevReserve := 1000, nextReserve := 900, maxDrainBps := 500 }

/-- 3% normal swap (1000 -> 970 with 500 bps cap): PASSES blast door, triggers >2% slot escrow. -/
private def swap3Pct : PoolEpochState :=
  { epochStartReserve := 1000, prevReserve := 1000, nextReserve := 970, maxDrainBps := 500 }

/-- 2% exact withdrawal (1000 -> 980): boundary check, does NOT trigger strict >200 bps escrow. -/
private def swap2PctExact : PoolEpochState :=
  { epochStartReserve := 1000, prevReserve := 1000, nextReserve := 980, maxDrainBps := 500 }

/-- 100% atomic flash-loan drain (1000 -> 0): must be REJECTED. -/
private def drainAll : PoolEpochState :=
  { epochStartReserve := 1000, prevReserve := 1000, nextReserve := 0, maxDrainBps := 500 }

/-- Net deposit / inflow (1000 -> 1250): must PASS blast door without triggering exit escrow. -/
private def depositInflow : PoolEpochState :=
  { epochStartReserve := 1000, prevReserve := 1000, nextReserve := 1250, maxDrainBps := 500 }

example : ¬ OutflowCircuitBreaker drain10Pct := by
  unfold OutflowCircuitBreaker drain10Pct
  decide

example : OutflowCircuitBreaker swap3Pct := by
  unfold OutflowCircuitBreaker swap3Pct
  decide

example : RequiresExitEscrow swap3Pct := by
  unfold RequiresExitEscrow swap3Pct
  decide

example : ¬ RequiresExitEscrow swap2PctExact := by
  unfold RequiresExitEscrow swap2PctExact
  decide

example : ¬ OutflowCircuitBreaker drainAll := by
  unfold OutflowCircuitBreaker drainAll
  decide

example : OutflowCircuitBreaker depositInflow ∧ ¬ RequiresExitEscrow depositInflow := by
  unfold OutflowCircuitBreaker RequiresExitEscrow depositInflow
  decide

end Mote.CircuitBreaker
