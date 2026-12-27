export default function init(moduleOrPath?: string | URL | Response | BufferSource): Promise<WebAssembly.Exports>;
export function init_genesis(genesisJson: string | object): {
  chain_id: string;
  version: string;
  state_root: string;
  slot: number;
  epoch: number;
  kappa: number;
  epoch_length_slots: number;
  reserve_x: string;
  reserve_y: string;
  fee_bps: number;
  lp_shares: string;
  invariants: Record<string, string>;
};
export function create_pq_wallet(): {
  address: string;
  pubkey_hash: string;
  mss_root: string;
  pub_seed: string;
  tree_height: number;
  ots_remaining: number;
  seed_hex: string;
};
export function prove_and_submit_transition(invariant: string, payloadJson: string | object): Record<string, unknown>;
export function verify_transition(transitionJson: string | object): {
  valid: boolean;
  verify_ms: number;
  state_root: string;
  invariant: string;
  size_bytes: number;
  size_kb: number;
  error?: string;
};
export function verify_genesis_to_tip(blockProofJson: string | object): {
  valid: boolean;
  verify_ms: number;
  genesis_root: string;
  state_root: string;
  height?: number;
  slot?: number;
  epoch?: number;
  block_txs?: number;
  total_txs?: number;
  tip_size_kb: number;
  full_size_kb: number;
  error?: string;
};
export function compute_folder_weight(bondUsd: number, feeBurn90d: number): {
  bond_usd: number;
  fee_burn_90d: number;
  kappa: number;
  fee_cap: number;
  effective_weight: number;
  cap_status: "BOND-CAPPED" | "FOLD-CAPPED" | "BALANCED";
  bond_coverage_pct: number;
  fee_split_70_20_10: [number, number, number];
};
