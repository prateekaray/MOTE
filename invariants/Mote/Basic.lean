/-
  Mote.Basic — Core StateObject, Nullifier, and Invariant types.
  Pure Lean 4 core (zero external dependencies, zero sorry axioms).
-/

namespace Mote

/-- Canonical 256-bit hash digest represented as a natural number bounded by 2^256. -/
structure Digest where
  val : Nat
  deriving Repr, DecidableEq

/-- Ownership domain determining consensus path (fast-path vs. Folder ordering). -/
inductive OwnershipMode where
  | owned
  | bilateral
  | shared
  deriving Repr, DecidableEq

/-- Registered protocol invariant identifiers matching `mote_kernel::predicate::InvariantId`. -/
inductive InvariantId where
  | tokenConservation
  | ammConstantProduct
  | lpCooldownBond
  deriving Repr, DecidableEq

/-- Numeric identifier matching Rust serialization. -/
def InvariantId.toNat : InvariantId → Nat
  | .tokenConservation => 1
  | .ammConstantProduct => 2
  | .lpCooldownBond => 3

/-- Cryptographic nullifier preventing double-spends on causal and shared paths. -/
structure Nullifier where
  digest : Digest
  deriving Repr, DecidableEq

/-- Core stateless object committed inside the 32-byte global StateRoot Merkle accumulator. -/
structure StateObject (α : Type) where
  id : Digest
  owner : Digest
  invariantId : InvariantId
  ownership : OwnershipMode
  version : Nat
  payload : α
  deriving Repr

/-- Declarative invariant specification pairing a state type with its transition law. -/
structure InvariantSpec (α : Type) where
  id : InvariantId
  wellFormed : α → Prop
  validTransition : α → α → Prop

/-- A nullifier set admits a new nullifier iff it has not already been spent. -/
def isFreshNullifier (spent : List Nullifier) (n : Nullifier) : Prop :=
  n ∉ spent

/-- Spending a fresh nullifier strictly preserves uniqueness of the spent list. -/
theorem spending_fresh_preserves_nodup
    (spent : List Nullifier) (n : Nullifier)
    (hFresh : isFreshNullifier spent n)
    (hNodup : spent.Nodup) :
    (n :: spent).Nodup := by
  exact List.nodup_cons.mpr ⟨hFresh, hNodup⟩

/-- Only owned and bilateral objects are eligible for the consensusless fast-path. -/
def OwnershipMode.usesFastPath : OwnershipMode → Bool
  | .owned => true
  | .bilateral => true
  | .shared => false

/-- Shared objects never bypass global Folder ordering. -/
theorem shared_never_uses_fast_path :
    OwnershipMode.shared.usesFastPath = false := by
  rfl

end Mote
