import Lake
open Lake DSL

package «mote» where
  version := v!"0.3.0"

@[default_target]
lean_lib «Mote» where
  roots := #[`Mote]
