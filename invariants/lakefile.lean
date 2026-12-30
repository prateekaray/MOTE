import Lake
open Lake DSL

package «mote-invariants» where
  leanOptions := #[
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib Mote where
  roots := #[`Mote]

@[default_target]
lean_lib OutflowCircuitBreaker where
  roots := #[`OutflowCircuitBreaker]
