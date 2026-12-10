//! Transaction identified from its wire bytes, typed conversion deferred
//!
//! - [`TransactionBytes`] = encoding; this adds the txid, computed without curve arithmetic
//! - [`CompressedTransaction::decompress`] = typed conversion (point decoding, range checks)

use core::ops::Deref;

use corez::io::{self, Read};
use zcash_protocol::consensus::BranchId;

use super::{
    Transaction, TransactionData, TxId, TxVersion,
    bytes::{self, TransactionBytes},
    util::sha256d::HashReader,
    zip248::{BundleDigestProvider, BundleId, V7DigestError},
};

/// [`TransactionBytes`] with its transaction identifier
///
/// - Parse checks wire structure only (curve points & value ranges left as bytes)
/// - [`Self::decompress`] must succeed before any field is trusted as a protocol value
/// - Equality = encoding equality, auth data included (unlike [`Transaction`], compared by txid)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedTransaction {
    txid: TxId,
    bytes: TransactionBytes,
}

impl Deref for CompressedTransaction {
    type Target = TransactionBytes;

    fn deref(&self) -> &TransactionBytes {
        &self.bytes
    }
}

impl CompressedTransaction {
    /// Reads a transaction & computes its txid, without typed conversion
    ///
    /// - Accepts what [`Transaction::read`] accepts, short of [`Self::decompress`]'s checks
    /// - V7 effecting identifiers without a byte codec rejected before their payloads are read
    ///
    /// # Errors
    ///
    /// Malformed encoding, or a txid that [`TransactionBytes::txid`] cannot compute
    pub fn read<R: Read>(reader: R) -> io::Result<Self> {
        Self::read_with_effects_check(reader, &(), |key| {
            if bytes::has_recognized_effect_codec(key.bundle_type(), key.bundle_variant()) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    alloc::format!("{}", V7DigestError::MissingEffectsDigest { key }),
                ))
            }
        })
    }

    /// Reads a transaction, taking the digests of uninterpreted V7 bundles from `provider`
    ///
    /// `provider` trusted as described by [`BundleDigestProvider`]
    ///
    /// # Errors
    ///
    /// As [`Self::read`], or an effecting digest that `provider` does not supply
    pub fn read_with_bundle_digests<R: Read>(
        reader: R,
        provider: &impl BundleDigestProvider,
    ) -> io::Result<Self> {
        Self::read_with_effects_check(reader, provider, |_| Ok(()))
    }

    fn read_with_effects_check<R: Read>(
        reader: R,
        provider: &impl BundleDigestProvider,
        check_effect: impl Fn(BundleId) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut reader = HashReader::new(reader);
        let version = TxVersion::read(&mut reader)?;
        match version {
            TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => {
                let bytes = TransactionBytes::read_after_version(&mut reader, version)?;
                Ok(Self {
                    txid: TxId::from_bytes(reader.into_hash().into()),
                    bytes,
                })
            }
            TxVersion::V5 | TxVersion::V6 | TxVersion::V7 => Self::from_bytes(
                TransactionBytes::read_after_version_with_effects_check(
                    reader.into_base_reader(),
                    version,
                    check_effect,
                )?,
                provider,
            ),
        }
    }

    /// Computes the txid of `bytes`, as [`TransactionBytes::txid`] does
    ///
    /// # Errors
    ///
    /// The errors of [`TransactionBytes::txid`]
    pub fn from_bytes(
        bytes: TransactionBytes,
        provider: &impl BundleDigestProvider,
    ) -> io::Result<Self> {
        Ok(Self {
            txid: bytes.txid(provider)?,
            bytes,
        })
    }

    /// Returns the txid, computed at parse or [`Self::from_bytes`]
    pub fn txid(&self) -> TxId {
        self.txid
    }

    /// Returns the wire representation
    pub fn bytes(&self) -> &TransactionBytes {
        &self.bytes
    }

    /// Consumes this transaction, returning its wire representation
    pub fn into_bytes(self) -> TransactionBytes {
        self.bytes
    }

    /// Converts to a [`Transaction`], as [`TransactionData::from_bytes`] does
    ///
    /// - Decodes every curve point & checks every value range
    /// - Txid carries over (defined over the encoding), no digest recomputed
    /// - `consensus_branch_id` used only for v1–v4 (v5+ encode their own)
    ///
    /// # Errors
    ///
    /// The errors of [`TransactionData::from_bytes`], or V7 fields that no typed transaction
    /// can represent
    pub fn decompress(self, consensus_branch_id: BranchId) -> io::Result<Transaction> {
        let data = TransactionData::from_bytes(self.bytes, consensus_branch_id)?;
        if data.version == TxVersion::V7 {
            data.check_v7_representability()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        }
        Ok(Transaction {
            txid: self.txid,
            data,
        })
    }
}

impl Transaction {
    /// Converts to a [`CompressedTransaction`], forgetting the typed invariants
    ///
    /// # Errors
    ///
    /// Fields that [`Transaction::write`] cannot encode (retained V7 bundles)
    pub fn compress(&self) -> io::Result<CompressedTransaction> {
        Ok(CompressedTransaction {
            txid: self.txid,
            bytes: self.to_bytes(self.version)?,
        })
    }
}
