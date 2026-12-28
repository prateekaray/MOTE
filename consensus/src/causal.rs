//! Consensusless 1-round causal broadcast fast-path for owned and bilateral objects.
//!
//! Owned and bilateral objects completely bypass Folder global ordering. Transfers settle
//! immediately upon verifying the owner's (and counterparty's, for bilateral) post-quantum
//! signature, cryptographic nullifier freshness, and invariant predicate. Even under 100%
//! shared-object censorship by Folders, causal P2P transfers remain 100% live.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use mote_kernel::hash::{domain_hash, Digest, Nullifier, OwnershipMode, StateObject};
use mote_kernel::pq_sig::{PqError, PqPublicKey, PqSignature};
use mote_kernel::predicate::{PredicateError, TransitionPayload};

/// Errors produced during causal fast-path settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CausalError {
    /// Shared objects must be ordered by Folders and cannot enter the causal fast-path.
    SharedObjectNotAllowed,
    /// Object was already spent via the same cryptographic nullifier.
    DoubleSpend(Nullifier),
    /// Signer public key does not match the object owner commitment.
    UnauthorizedOwner,
    /// Bilateral transition requires a valid counterparty signature.
    MissingCounterpartySignature,
    /// Post-quantum signature verification failed.
    InvalidSignature(PqError),
    /// State invariant predicate rejected the transition.
    Predicate(PredicateError),
    /// Prior object commitment did not match the known object state.
    StaleObjectVersion,
}

impl fmt::Display for CausalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SharedObjectNotAllowed => {
                write!(f, "shared objects cannot use the causal fast-path")
            }
            Self::DoubleSpend(n) => write!(f, "double-spend rejected: nullifier {} already spent", n.digest()),
            Self::UnauthorizedOwner => write!(f, "signer does not own this object"),
            Self::MissingCounterpartySignature => {
                write!(f, "bilateral transfer requires counterparty signature")
            }
            Self::InvalidSignature(e) => write!(f, "invalid PQ signature: {e}"),
            Self::Predicate(e) => write!(f, "invariant predicate rejected transfer: {e}"),
            Self::StaleObjectVersion => write!(f, "prior object version or commitment is stale"),
        }
    }
}

impl std::error::Error for CausalError {}

/// A 1-round fast-path transfer for an owned or bilateral object.
#[derive(Clone, Debug)]
pub struct CausalTransfer {
    /// Prior state object being consumed.
    pub prior_object: StateObject,
    /// New state object committed after settlement.
    pub next_object: StateObject,
    /// Typed invariant transition delta.
    pub payload: TransitionPayload,
    /// Cryptographic nullifier for `prior_object`.
    pub nullifier: Nullifier,
    /// Owner's post-quantum public key.
    pub owner_pk: PqPublicKey,
    /// Owner's post-quantum WOTS+/MSS signature.
    pub owner_sig: PqSignature,
    /// Optional counterparty public key and signature (required for [`OwnershipMode::Bilateral`]).
    pub counterparty: Option<(PqPublicKey, PqSignature)>,
}

impl CausalTransfer {
    /// Canonical message signed by the owner (and counterparty for bilateral objects).
    pub fn sign_message(
        prior_object: &StateObject,
        next_object: &StateObject,
        nullifier: &Nullifier,
    ) -> Digest {
        domain_hash(
            b"MOTE:CAUSAL:V1",
            &[
                prior_object.id.as_bytes(),
                &prior_object.commitment().0,
                &next_object.commitment().0,
                nullifier.digest().as_bytes(),
            ],
        )
    }

    /// Returns the signing digest for this transfer.
    pub fn message(&self) -> Digest {
        Self::sign_message(&self.prior_object, &self.next_object, &self.nullifier)
    }
}

/// Receipt emitted after immediate 1-round causal finality.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CausalReceipt {
    /// Object identifier settled.
    pub object_id: Digest,
    /// Consumed nullifier now permanently recorded.
    pub nullifier: Nullifier,
    /// New committed object digest.
    pub next_commitment: Digest,
    /// Causal receipt digest certifying 1-round settlement.
    pub receipt_digest: Digest,
}

/// In-memory causal fast-path ledger tracking live object commitments and spent nullifiers.
#[derive(Clone, Default, Debug)]
pub struct CausalFastPath {
    spent_nullifiers: BTreeSet<Nullifier>,
    live_objects: BTreeMap<Digest, Digest>,
    settled_count: u64,
}

impl CausalFastPath {
    /// Creates an empty causal fast-path ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an initial owned or bilateral object commitment (rejects overwriting existing IDs).
    pub fn register_object(&mut self, object: &StateObject) -> Result<(), CausalError> {
        if !object.ownership.uses_fast_path() {
            return Err(CausalError::SharedObjectNotAllowed);
        }
        if self.live_objects.contains_key(&object.id) {
            return Err(CausalError::StaleObjectVersion);
        }
        self.live_objects.insert(object.id, object.commitment());
        Ok(())
    }

    /// Returns `true` if `nullifier` has already been consumed.
    pub fn is_spent(&self, nullifier: &Nullifier) -> bool {
        self.spent_nullifiers.contains(nullifier)
    }

    /// Returns the total count of settled causal transfers.
    pub fn settled_count(&self) -> u64 {
        self.settled_count
    }

    /// Settles an owned or bilateral transfer in a single causal round without touching Folders.
    pub fn process_transfer(&mut self, tx: &CausalTransfer) -> Result<CausalReceipt, CausalError> {
        if !tx.prior_object.ownership.uses_fast_path()
            || !tx.next_object.ownership.uses_fast_path()
        {
            return Err(CausalError::SharedObjectNotAllowed);
        }

        if self.spent_nullifiers.contains(&tx.nullifier) {
            return Err(CausalError::DoubleSpend(tx.nullifier));
        }

        let owner_hash = tx.owner_pk.key_hash();
        if tx.prior_object.owner != owner_hash {
            return Err(CausalError::UnauthorizedOwner);
        }

        let expected_nullifier =
            Nullifier::derive(&owner_hash, &tx.prior_object.id, tx.prior_object.version);
        if tx.nullifier != expected_nullifier {
            return Err(CausalError::StaleObjectVersion);
        }

        let known_comm = self
            .live_objects
            .get(&tx.prior_object.id)
            .ok_or(CausalError::StaleObjectVersion)?;
        if *known_comm != tx.prior_object.commitment() {
            return Err(CausalError::StaleObjectVersion);
        }

        let expected_inv = tx.payload.invariant_id().as_u32();
        if tx.prior_object.invariant_id != expected_inv
            || tx.next_object.invariant_id != expected_inv
            || tx.next_object.ownership != tx.prior_object.ownership
        {
            return Err(CausalError::StaleObjectVersion);
        }

        if tx.next_object.id != tx.prior_object.id
            || tx.prior_object.version.checked_add(1) != Some(tx.next_object.version)
        {
            return Err(CausalError::StaleObjectVersion);
        }

        // Bind encoded StateObject payloads to TransitionPayload prior/next states.
        match &tx.payload {
            TransitionPayload::Token { prior, next, .. } => {
                if tx.prior_object.payload != prior.encode()
                    || tx.next_object.payload != next.encode()
                {
                    return Err(CausalError::StaleObjectVersion);
                }
            }
            TransitionPayload::AmmSwap { prior, next, .. } => {
                if tx.prior_object.payload != prior.encode()
                    || tx.next_object.payload != next.encode()
                {
                    return Err(CausalError::StaleObjectVersion);
                }
            }
            TransitionPayload::LpBond { prior, next, .. } => {
                if tx.prior_object.payload != prior.encode()
                    || tx.next_object.payload != next.encode()
                {
                    return Err(CausalError::StaleObjectVersion);
                }
            }
        }

        let msg = tx.message();
        tx.owner_pk
            .verify(&msg, &tx.owner_sig)
            .map_err(CausalError::InvalidSignature)?;

        if tx.prior_object.ownership == OwnershipMode::Bilateral {
            let (cp_pk, cp_sig) = tx
                .counterparty
                .as_ref()
                .ok_or(CausalError::MissingCounterpartySignature)?;
            if cp_pk.key_hash() == owner_hash {
                return Err(CausalError::UnauthorizedOwner);
            }
            cp_pk
                .verify(&msg, cp_sig)
                .map_err(CausalError::InvalidSignature)?;
        }

        tx.payload.check().map_err(CausalError::Predicate)?;

        let next_comm = tx.next_object.commitment();
        self.spent_nullifiers.insert(tx.nullifier);
        self.live_objects.insert(tx.next_object.id, next_comm);
        self.settled_count += 1;

        let receipt_digest = domain_hash(
            b"MOTE:CAUSAL_RCPT:V1",
            &[
                tx.next_object.id.as_bytes(),
                tx.nullifier.digest().as_bytes(),
                next_comm.as_bytes(),
            ],
        );

        Ok(CausalReceipt {
            object_id: tx.next_object.id,
            nullifier: tx.nullifier,
            next_commitment: next_comm,
            receipt_digest,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::pq_sig::PqKeypair;
    use mote_kernel::predicate::{InvariantId, TokenState};

    #[test]
    fn owned_fast_path_settles_and_blocks_double_spend() {
        let mut kp = PqKeypair::from_seed([0x77u8; 32], 3).unwrap();
        let pk = kp.public_key();
        let prior_state = TokenState {
            balance_a: 500,
            balance_b: 100,
            total_supply: 600,
        };
        let next_state = TokenState {
            balance_a: 300,
            balance_b: 300,
            total_supply: 600,
        };
        let prior_obj = StateObject {
            id: domain_hash(b"OBJ", &[b"p2p-wallet"]),
            owner: pk.key_hash(),
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
            version: 0,
            payload: prior_state.encode(),
        };
        let next_obj = StateObject {
            version: 1,
            payload: next_state.encode(),
            ..prior_obj.clone()
        };
        let nullifier = Nullifier::derive(&pk.key_hash(), &prior_obj.id, 0);
        let msg = CausalTransfer::sign_message(&prior_obj, &next_obj, &nullifier);
        let sig = kp.sign(&msg).unwrap();

        let tx = CausalTransfer {
            prior_object: prior_obj.clone(),
            next_object: next_obj,
            payload: TransitionPayload::Token {
                prior: prior_state,
                next: next_state,
                fee_burned: 0,
            },
            nullifier,
            owner_pk: pk,
            owner_sig: sig,
            counterparty: None,
        };

        let mut fast_path = CausalFastPath::new();
        fast_path.register_object(&prior_obj).unwrap();
        assert!(fast_path.process_transfer(&tx).is_ok());
        assert_eq!(fast_path.settled_count(), 1);
        // Replay/double-spend MUST fail immediately.
        assert_eq!(
            fast_path.process_transfer(&tx),
            Err(CausalError::DoubleSpend(nullifier))
        );
    }

    #[test]
    fn shared_objects_rejected_by_causal_fast_path() {
        let mut kp = PqKeypair::from_seed([0x88u8; 32], 2).unwrap();
        let pk = kp.public_key();
        let state = TokenState {
            balance_a: 10,
            balance_b: 0,
            total_supply: 10,
        };
        let shared = StateObject {
            id: domain_hash(b"OBJ", &[b"shared"]),
            owner: pk.key_hash(),
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Shared,
            version: 0,
            payload: state.encode(),
        };
        let mut next = shared.clone();
        next.version = 1;
        let nullifier = Nullifier::derive(&pk.key_hash(), &shared.id, 0);
        let sig = kp
            .sign(&CausalTransfer::sign_message(&shared, &next, &nullifier))
            .unwrap();
        let tx = CausalTransfer {
            prior_object: shared,
            next_object: next,
            payload: TransitionPayload::Token {
                prior: state,
                next: state,
                fee_burned: 0,
            },
            nullifier,
            owner_pk: pk,
            owner_sig: sig,
            counterparty: None,
        };
        let mut fp = CausalFastPath::new();
        assert_eq!(
            fp.process_transfer(&tx),
            Err(CausalError::SharedObjectNotAllowed)
        );
    }

    #[test]
    fn causal_rejects_unregistered_object_and_bilateral_self_sign() {
        let mut kp = PqKeypair::from_seed([0x66u8; 32], 3).unwrap();
        let pk = kp.public_key();
        let prior_state = TokenState {
            balance_a: 100,
            balance_b: 0,
            total_supply: 100,
        };
        let next_state = TokenState {
            balance_a: 60,
            balance_b: 40,
            total_supply: 100,
        };
        let prior_obj = StateObject {
            id: domain_hash(b"OBJ", &[b"unreg"]),
            owner: pk.key_hash(),
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Bilateral,
            version: 0,
            payload: prior_state.encode(),
        };
        let next_obj = StateObject {
            version: 1,
            payload: next_state.encode(),
            ..prior_obj.clone()
        };
        let nullifier = Nullifier::derive(&pk.key_hash(), &prior_obj.id, 0);
        let msg = CausalTransfer::sign_message(&prior_obj, &next_obj, &nullifier);
        let sig_a = kp.sign(&msg).unwrap();
        let sig_b = kp.sign(&msg).unwrap();
        let tx = CausalTransfer {
            prior_object: prior_obj.clone(),
            next_object: next_obj,
            payload: TransitionPayload::Token {
                prior: prior_state,
                next: next_state,
                fee_burned: 0,
            },
            nullifier,
            owner_pk: pk,
            owner_sig: sig_a,
            counterparty: Some((pk, sig_b)),
        };

        let mut fp = CausalFastPath::new();
        // Unregistered prior object must fail closed.
        assert_eq!(fp.process_transfer(&tx), Err(CausalError::StaleObjectVersion));

        // Even once registered, bilateral self-signature must be rejected.
        fp.register_object(&prior_obj).unwrap();
        assert_eq!(fp.process_transfer(&tx), Err(CausalError::UnauthorizedOwner));
    }
}
