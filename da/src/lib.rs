//! **Mote v0.3 Data Availability** (`mote-da`, §5).
//!
//! Provides systematic Reed-Solomon `GF(2^8)` erasure coding ([`erasure`]) and
//! Merkle-committed Data Availability Sampling ([`das`]). Sampling proves
//! publication before voting; long-term archival retention remains an open market design.

pub mod das;
pub mod erasure;
