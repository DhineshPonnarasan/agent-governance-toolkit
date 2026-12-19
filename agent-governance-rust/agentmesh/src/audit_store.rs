// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Cross-process durable audit store for [`AuditLogger`](crate::audit::AuditLogger).
//!
//! Design: append-only JSONL store at `<path>`, sidecar lock `<path>.lock`
//! (created once, never deleted) providing the cross-process lock, and
//! quarantine-based explicit repair.
//!
//! Locking rules:
//!
//! * The sidecar file lock is acquired *before* the logger state mutex.
//! * No operation acquires the sidecar lock while already holding the state
//!   mutex.
//! * The sidecar handle is opened per operation; cores never re-enter it.
//!
//! Repair sequence: scan the store → capture the invalid tail to
//! `<path>.part` → content sync → directory fsync → rename to
//! `<path>.quarantine-<unix_ts>` → directory fsync → validate both
//! post-images (the store prefix and the captured tail) → only then
//! `set_len` truncation → re-verify → publish the report. Truncation is
//! only ever reachable through a passing validation.

use crate::types::AuditEntry;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Maximum number of validation cycles before repair aborts with
/// [`PersistenceError::RepairRace`].
pub(crate) const MAX_REPAIR_ATTEMPTS: usize = 3;

/// Discriminator for a retention seam line. The value is checked on parse so
/// a foreign object that happens to carry a `_seam` key cannot be mistaken
/// for a chain anchor.
pub(crate) const SEAM_MARKER: &str = "audit-seam-v1";

/// Default retention period: AUDIT-COMPLIANCE-1.0 §22.3 requires 90 days.
pub const DEFAULT_RETENTION_PERIOD: Duration = Duration::from_secs(90 * 24 * 60 * 60);

/// Default bound on a single store-lock acquisition. The lock only guards
/// short append/repair critical sections, and `log()` sits on the governed
/// path, so waiting is capped by default and configurable through
/// [`StoreOptions::lock_timeout`].
pub(crate) const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

// ─────────────────────────── Public status types ───────────────────────────

/// Persistence state of a single audit entry, derived from the store
/// watermarks (`durable_up_to`, `on_disk_up_to`) for persistent loggers, or
/// [`EntryStatus::MemoryOnly`] for memory-only loggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryStatus {
    /// No persistence configured (memory-only logger).
    MemoryOnly,
    /// Allocated in memory; not (yet) present in the store file.
    Pending,
    /// Written to the store file; not confirmed by `sync_all`.
    Written,
    /// Written and confirmed by `sync_all` (or reloaded from disk on open).
    Durable,
}

/// High-level persistence mode of an [`AuditLogger`](crate::audit::AuditLogger).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PersistenceMode {
    /// Default: no store configured; `verify()` checks the in-memory chain only.
    MemoryOnly,
    /// Persistent store configured, no pending entries, no conflicts.
    Healthy,
    /// Some entries are not yet persisted (write failures, closed logger, or
    /// an unrepairable store). `verify()` reports integrity, not durability.
    Pending {
        /// Number of entries with [`EntryStatus::Pending`].
        pending: usize,
    },
    /// The store contains a contradicting chain island; `verify()` is `false`.
    Conflicted,
    /// `close()` completed; further appends are not persisted.
    Closed,
}

/// Origin of a verified quarantine artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArtifactOrigin {
    /// Captured by the current `repair()` invocation.
    CurrentInvocation,
    /// Discovered on disk from an earlier invocation (readable, re-synced,
    /// hash recorded at discovery).
    PriorInvocation,
    /// A discovered `.part` file byte-equal to the invalid tail, promoted
    /// with a fresh `sync_all`.
    PromotedPart,
}

/// Why a quarantine artifact is not counted as preservation evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnverifiedReason {
    /// Partial write: shorter than the invalid tail with a matching prefix.
    PartialWrite,
    /// Content matches no known capture.
    ContentMismatch,
    /// No established sync state (e.g. a `.part` on a healthy store with no
    /// invalid region to compare against).
    SyncUnknown,
    /// Bytes changed after verification.
    ExternalModification,
}

/// A quarantine artifact verified complete: on-disk length and SHA-256 match
/// the recorded capture, and its sync state is established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuarantine {
    pub path: PathBuf,
    pub length: u64,
    /// Hex SHA-256 recorded at capture (or at discovery for prior artifacts).
    pub sha256: String,
    pub origin: ArtifactOrigin,
}

/// A retained quarantine artifact that does not count as preservation evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedQuarantine {
    pub path: PathBuf,
    pub reason: UnverifiedReason,
}

/// Result of a successful `repair()` call.
#[derive(Debug, Clone, Default)]
pub struct RestoreReport {
    /// Byte offset the store was truncated to (equal to the pre-repair valid
    /// prefix length when no truncation was needed).
    pub truncated_at: u64,
    /// Number of entries removed from the store file by truncation.
    pub entries_removed: u64,
    /// Every quarantine artifact classified as complete preservation evidence.
    pub quarantines: Vec<VerifiedQuarantine>,
    /// Retained artifacts that are not preservation evidence.
    pub unverified: Vec<UnverifiedQuarantine>,
}

/// Chain seam written as the first line when a retention purge removes the
/// oldest entries (AUDIT-COMPLIANCE-1.0 §22.3).
///
/// `seq`/`hash` are the sequence number and hash of the last purged entry.
/// Surviving entries keep their original `previous_hash` (the purged entry's
/// hash) and sequence numbers, so they link to this seam exactly as they did
/// to the entry it replaces. Verification therefore still covers the whole
/// surviving chain without re-rooting history or renumbering entries; the
/// retained hash is the "retain chain hashes" requirement in §22.3.
///
/// The remaining fields are compliance metadata: they record what was removed
/// and under which policy, and are included in the line but not used for
/// linkage. A seam may only appear as the first line of a store. Unknown
/// fields are rejected so a tampered or foreign object cannot be accepted as
/// a seam with extra smuggled content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeamRecord {
    /// Discriminator; always the literal `"audit-seam-v1"`.
    #[serde(rename = "_seam")]
    pub seam: String,
    /// Sequence number of the last purged entry (the chain anchor).
    pub seq: u64,
    /// Hash of the last purged entry (retained for linkage).
    pub hash: String,
    /// Total number of entries purged across all retention operations.
    pub purged_entries: u64,
    /// Timestamp of the newest purged entry (ISO-8601 UTC).
    pub purged_through: String,
    /// Retention period applied, in seconds, at the time of the last purge.
    pub retention_secs: u64,
}

/// Result of a retention purge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeReport {
    /// Entries removed from the active store by this call.
    pub purged_entries: u64,
    /// Anchor sequence retained in the head seam.
    pub anchor_seq: u64,
    /// Anchor hash retained in the head seam.
    pub anchor_hash: String,
    /// ISO-8601 timestamp of the newest purged entry, when any were purged.
    pub purged_through: Option<String>,
    /// Archive file containing the purged lines, when archival was enabled
    /// and entries were removed. The file is synced before the store changes.
    pub archive: Option<PathBuf>,
    /// Store length in bytes after the purge.
    pub store_len: u64,
}

/// Strategy for resolving a detected conflict island.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConflictResolution {
    /// Refuse to mutate the store; returns [`PersistenceError::ConflictUnresolved`]
    /// carrying the whole conflict set.
    Refuse,
    /// Quarantine the whole island, atomically rewrite the store without it,
    /// and return the discarded entries byte-identical.
    Discard,
}

/// Options for a persistent audit store.
///
/// `#[non_exhaustive]` so fields can be added without breaking callers:
/// start from [`StoreOptions::default`] and assign the fields you need.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct StoreOptions {
    /// When `true`, every append is followed by `sync_all` before the entry
    /// is reported [`EntryStatus::Durable`]. Default `false`: plain `log()`
    /// entries are `Written`, which is not power-loss durable.
    pub fsync_each_write: bool,
    /// When `true`, opening a logger fails instead of opening fail-closed:
    /// a damaged store returns [`PersistenceError::RepairRequired`] and an
    /// unresolved conflict returns [`PersistenceError::ConflictUnresolved`].
    /// Default `false`, which opens the logger with entries held in memory
    /// as `Pending` until `repair()`/`resolve_conflicts()` runs (callers can
    /// still detect this through `persistence_mode()` and `verify()`).
    pub strict_open: bool,
    /// Maximum time one store-lock acquisition waits before giving up and
    /// recording the entry in memory as `Pending`. Default 5 seconds; a logger
    /// also stops retrying the lock for a growing backoff after a failure,
    /// so a held lock cannot stall every governed call. Size it to the store:
    /// opening a large store holds the lock while it scans.
    pub lock_timeout: Duration,
    /// Retention period for persisted entries (AUDIT-COMPLIANCE-1.0 §22.3).
    /// `None` uses the 90-day default; `Some(Duration::ZERO)` disables
    /// retention purging entirely. Expired entries are those whose age is
    /// greater than or equal to this period.
    pub retention_period: Option<Duration>,
    /// When `true` (default), entries removed by a retention purge are first
    /// exported to a sibling `.archive-<unix_ms>.jsonl` file, content-synced
    /// before the store is rewritten. Set to `false` only when an external
    /// cold-storage pipeline owns archival.
    pub archive_purged: bool,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            fsync_each_write: false,
            strict_open: false,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            retention_period: None,
            archive_purged: true,
        }
    }
}

impl StoreOptions {
    /// Effective retention period: 90 days when unset.
    pub fn retention(&self) -> Duration {
        self.retention_period.unwrap_or(DEFAULT_RETENTION_PERIOD)
    }

    /// Whether retention purging is enabled for this store.
    pub fn retention_enabled(&self) -> bool {
        !self.retention().is_zero()
    }
}

// ───────────────────────────── Error type ──────────────────────────────────

/// Errors surfaced by persistent audit operations.
///
/// Hand-implemented `Display` so [`PersistenceError::ConflictUnresolved`]
/// can report distinct sequence numbers (duplicate-seq islands included).
#[derive(Debug)]
#[non_exhaustive]
pub enum PersistenceError {
    /// Operation requires a persistent store; none is configured.
    NoStore,
    /// `log_durable()` could not allocate a durable entry.
    NotAllocated { reason: NotAllocatedReason },
    /// The logger has been closed; the operation is no longer available.
    Closed,
    /// The store bytes are damaged or truncated; `repair()` is required.
    /// Appends are fail-closed: no bytes are written while this is active.
    RepairRequired { detail: String },
    /// The store contains a contradicting chain island and the operation
    /// requires a clean chain.
    ConflictUnresolved { conflicts: Vec<AuditEntry> },
    /// `flush()` persisted part of the pending remainder.
    FlushIncomplete {
        resolved: usize,
        unresolved: usize,
        detail: String,
    },
    /// Repair aborted after exhausting its validation cycles without ever
    /// performing a destructive store operation.
    RepairRace {
        attempts: usize,
        last_offset: u64,
        complete: Vec<VerifiedQuarantine>,
        unverified: Vec<UnverifiedQuarantine>,
    },
    /// Any other I/O or store failure.
    Store(String),
}

/// Reason a durable allocation was not possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotAllocatedReason {
    /// Memory-only logger: no store is configured.
    NoStore,
    /// Logger closed: further entries are not persisted.
    Closed,
    /// Store unavailable (corrupt, locked, or I/O failure); entry recorded
    /// as `Pending` in memory only.
    Unavailable,
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PersistenceError::NoStore => {
                write!(f, "audit persistence is not configured (memory-only logger)")
            }
            PersistenceError::NotAllocated { reason } => match reason {
                NotAllocatedReason::NoStore => write!(
                    f,
                    "durable logging requires a persistent audit store: none configured"
                ),
                NotAllocatedReason::Closed => {
                    write!(f, "durable logging requires an open audit logger: logger is closed")
                }
                NotAllocatedReason::Unavailable => write!(
                    f,
                    "durable logging requires a healthy audit store: store unavailable"
                ),
            },
            PersistenceError::Closed => write!(f, "audit logger is closed"),
            PersistenceError::RepairRequired { detail } => {
                write!(f, "audit store is corrupt and requires repair: {detail}")
            }
            PersistenceError::ConflictUnresolved { conflicts } => {
                // Distinct sequence numbers only: duplicate-seq islands must not repeat.
                let mut seq_numbers: Vec<u64> = conflicts.iter().map(|e| e.seq).collect();
                seq_numbers.sort_unstable();
                seq_numbers.dedup();
                let listed: Vec<String> = seq_numbers.iter().map(u64::to_string).collect();
                write!(
                    f,
                    "audit store has unresolved conflicts at {} distinct seq(s): {}",
                    listed.len(),
                    listed.join(", ")
                )
            }
            PersistenceError::FlushIncomplete {
                resolved,
                unresolved,
                detail,
            } => write!(
                f,
                "flush incomplete: {resolved} entry/entries persisted, {unresolved} unresolved: {detail}"
            ),
            PersistenceError::RepairRace {
                attempts,
                complete,
                unverified,
                ..
            } => write!(
                f,
                "repair aborted after {attempts} attempts due to concurrent external modification; \
                 no truncation was performed; {} complete artifact(s) verified; \
                 {} incomplete/unverified artifact(s) retained — not counted as preserved evidence",
                complete.len(),
                unverified.len()
            ),
            PersistenceError::Store(msg) => write!(f, "audit store error: {msg}"),
        }
    }
}

impl std::error::Error for PersistenceError {}

impl From<std::io::Error> for PersistenceError {
    fn from(err: std::io::Error) -> Self {
        PersistenceError::Store(err.to_string())
    }
}

// ─────────────────────────── Sidecar lock ─────────────────────────────────

/// Path of the sidecar lock file for a store. The file is created once and
/// never deleted, so lock identity is stable across runs.
pub(crate) fn lock_path(store: &Path) -> PathBuf {
    let mut os = store.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Refuse a symlinked store or lock path: opening through a symlink would
/// write outside the directory the operator chose. A missing path is fine
/// (it will be created normally).
pub(crate) fn reject_symlink(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing symlinked audit store path '{}'", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Open `path` for writing through `options` and, on Unix, force owner-only
/// permissions and confirm the handle still names `path` itself.
///
/// The check runs on every reopen, not only at logger construction: a path
/// swapped for a symlink (or a different file) after open must not be written
/// through. An existing file with loose permissions is tightened here too.
fn open_secure(path: &Path, options: &mut OpenOptions) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        // Refuse a symlink before opening: for a dangling link the open
        // below would create its target first.
        if std::fs::symlink_metadata(path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlinked audit store path '{}'", path.display()),
            ));
        }
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = file.metadata()?;
        match std::fs::symlink_metadata(path) {
            Ok(link)
                if !link.file_type().is_symlink()
                    && meta.dev() == link.dev()
                    && meta.ino() == link.ino() => {}
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing symlinked or replaced audit store path '{}'",
                        path.display()
                    ),
                ))
            }
            Err(err) => return Err(err),
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Cross-process exclusive lock over a store's sidecar file.
///
/// Acquisition waits at most `timeout` for the lock, so a process holding it
/// cannot stall `log()` on the governed path indefinitely. Dropping the guard
/// releases the lock; the sidecar file itself is never removed and is kept
/// owner-only (`0600`) on Unix.
pub(crate) struct SidecarLock {
    file: File,
}

impl SidecarLock {
    pub(crate) fn acquire(store: &Path, timeout: Duration) -> std::io::Result<Self> {
        let path = lock_path(store);
        let mut options = OpenOptions::new();
        options
            .create(true)
            .truncate(false) // never truncate an existing lock file
            .read(true)
            .write(true);
        let file = open_secure(&path, &mut options)?;

        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    if start.elapsed() >= timeout {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            format!("timed out after {timeout:?} waiting for the audit store lock"),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(std::fs::TryLockError::Error(err)) => return Err(err),
            }
        }
        Ok(Self { file })
    }
}

impl Drop for SidecarLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

// ───────────────────────────── Store scan ──────────────────────────────────

/// Role of a parsed line in the store's chain analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineRole {
    /// Continues the accepted (healthy) chain.
    Accepted,
    /// Self-valid but contradicting: member of a conflict island.
    Island,
}

/// One parsed, self-consistent store line.
#[derive(Debug)]
pub(crate) struct ScannedLine {
    pub entry: AuditEntry,
    pub role: LineRole,
    /// Exact line bytes including the trailing newline, preserved for
    /// byte-identical conflict rewrites.
    pub raw: Vec<u8>,
}

/// Result of scanning store bytes.
#[derive(Debug)]
pub(crate) struct ScanResult {
    pub file_len: u64,
    pub state: ScanState,
    /// Retention seam at the head of the store, when present. It supplies the
    /// anchor `(hash, seq)` the first entry links to.
    pub seam: Option<SeamRecord>,
    /// All self-consistent entries in file order, each classified.
    pub lines: Vec<ScannedLine>,
}

/// Health of a store as determined by a full scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanState {
    /// Store file does not exist yet.
    Missing,
    /// Whole file is a valid, linked, sequentially-numbered chain.
    Healthy,
    /// Bytes at offset `at` are damaged, truncated, or fail hash
    /// verification. Everything from `at` to EOF is uncertain.
    Corrupt { at: u64 },
    /// Entries from index `root` onward form a self-valid island that
    /// contradicts the accepted chain.
    Conflicted { root: usize },
}

/// SHA-256 hex of raw bytes (shared with `audit`).
pub(crate) fn sha256_hex_bytes(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input);
    let result = hasher.finalize();
    result.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Recompute an entry's hash exactly as `audit::compute_hash` does.
/// `audit` owns the canonical implementation; this wrapper keeps the store
/// module free of a duplicated hashing algorithm.
pub(crate) fn entry_hash(entry: &AuditEntry) -> String {
    crate::audit::compute_hash_for_store(entry)
}

/// Read the whole store file; `Ok(None)` when the file does not exist.
pub(crate) fn read_store(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Full scan of store bytes (full verification on every open).
///
/// Classification rules:
///
/// * the first line must be the genesis entry (sequence 0, empty previous
///   hash): the store is append-only and only ever rewritten to a valid
///   prefix, so anything else means the head was deleted or replaced and is
///   reported as [`ScanState::Corrupt`] at offset 0 (truncation, not a
///   silently shorter chain);
/// * an unterminated final line is a torn write → [`ScanState::Corrupt`] at
///   its start offset (a missing trailing newline must not be appended to);
/// * unparseable line, empty line, or self-hash mismatch → [`ScanState::Corrupt`]
///   at that line's start offset (damage/truncation; repair quarantines from there);
/// * self-valid entry that fails link/sequence continuity against the accepted
///   tip → [`LineRole::Island`] (conflict, not damage); later entries are island
///   members when they descend from the island tip, and are accepted when they
///   chain from the accepted tip instead (membership by descent, not seq occupancy).
pub(crate) fn scan_bytes(bytes: &[u8]) -> ScanResult {
    // Build partial results through one helper so every early-return path
    // carries the seam and cannot accidentally drop it.
    fn result(
        file_len: u64,
        state: ScanState,
        seam: Option<SeamRecord>,
        lines: Vec<ScannedLine>,
    ) -> ScanResult {
        ScanResult {
            file_len,
            state,
            seam,
            lines,
        }
    }

    let file_len = bytes.len() as u64;
    if bytes.is_empty() {
        // Zero-length file: a valid empty store.
        return result(file_len, ScanState::Healthy, None, Vec::new());
    }

    let mut lines: Vec<ScannedLine> = Vec::new();
    let mut seam: Option<SeamRecord> = None;
    let mut accepted_tip: Option<(String, u64)> = None; // (hash, seq)
    let mut island_root: Option<usize> = None;
    let corrupt = |at: usize, seam: Option<SeamRecord>, lines: Vec<ScannedLine>| {
        result(file_len, ScanState::Corrupt { at: at as u64 }, seam, lines)
    };

    let mut line_start: usize = 0;
    while line_start < bytes.len() {
        let rel = match bytes[line_start..].iter().position(|&b| b == b'\n') {
            Some(idx) => line_start + idx,
            // A final line without its trailing newline is a torn write:
            // appending to it would join two entries into one unparseable
            // line. Fail closed so repair quarantines it.
            None => return corrupt(line_start, seam, lines),
        };
        let raw = &bytes[line_start..rel];
        let end = if rel < bytes.len() {
            (rel + 1) as u64
        } else {
            rel as u64
        };
        let line_bytes = &bytes[line_start..end as usize];

        if raw.is_empty() {
            if rel == bytes.len() {
                break; // trailing newline: no more lines
            }
            // Blank line inside the file: damage.
            return corrupt(line_start, seam, lines);
        }

        // A retention seam is only valid as the very first line. It supplies
        // the tip the surviving entries link to, standing in for the purged
        // prefix with the same hash/sequence continuity.
        if is_seam_line(raw) {
            if line_start != 0 || seam.is_some() {
                return corrupt(line_start, seam, lines);
            }
            match parse_seam(raw) {
                Ok(record) => {
                    accepted_tip = Some((record.hash.clone(), record.seq));
                    seam = Some(record);
                }
                Err(_) => return corrupt(line_start, seam, lines),
            }
            line_start = rel + 1;
            continue;
        }

        let entry: AuditEntry = match serde_json::from_slice(raw) {
            Ok(entry) => entry,
            Err(_) => return corrupt(line_start, seam, lines),
        };

        // Self-consistency: the entry must hash to its recorded hash.
        if entry_hash(&entry) != entry.hash {
            return corrupt(line_start, seam, lines);
        }

        let role = match accepted_tip {
            None => {
                // The store is append-only and is only ever rewritten to a
                // valid prefix, so the first line must be the genesis entry:
                // sequence 0 with an empty previous hash (unless a retention
                // seam established an anchor above). Anything else means the
                // head lines were deleted (or the file replaced); fail closed
                // as truncation instead of trusting an arbitrary root.
                if entry.seq != 0 || !entry.previous_hash.is_empty() {
                    return corrupt(line_start, seam, lines);
                }
                LineRole::Accepted
            }
            Some((ref a_hash, a_seq)) => {
                // A line continues the accepted chain only when it links the
                // accepted tip exactly; everything else is island membership
                // (first contradiction becomes the island root, later members
                // join by descent from the island tip or by contradicting the
                // accepted tip while an island exists).
                if entry.previous_hash == *a_hash && a_seq.checked_add(1) == Some(entry.seq) {
                    LineRole::Accepted
                } else {
                    LineRole::Island
                }
            }
        };

        let index = lines.len();
        match role {
            LineRole::Accepted => {
                accepted_tip = Some((entry.hash.clone(), entry.seq));
            }
            LineRole::Island => {
                if island_root.is_none() {
                    island_root = Some(index);
                }
            }
        }

        lines.push(ScannedLine {
            entry,
            role,
            raw: line_bytes.to_vec(),
        });
        line_start = rel + 1;
    }

    let state = match island_root {
        Some(root) => ScanState::Conflicted { root },
        None => ScanState::Healthy,
    };
    result(file_len, state, seam, lines)
}

/// Convenience wrapper: read and scan the store file.
pub(crate) fn scan_store(path: &Path) -> std::io::Result<ScanResult> {
    Ok(match read_store(path)? {
        None => ScanResult {
            file_len: 0,
            state: ScanState::Missing,
            seam: None,
            lines: Vec::new(),
        },
        Some(bytes) => scan_bytes(&bytes),
    })
}

// ───────────────────── Retention seams and purging ────────────────────────

/// Cheap discriminator check for a serialized retention seam line.
///
/// Audit entries always serialize with `"seq"` first, so this prefix cannot
/// match an entry whose agent/action text happens to contain `_seam`.
pub fn is_seam_line(raw: &[u8]) -> bool {
    raw.starts_with(b"{\"_seam\"")
}

fn parse_seam(raw: &[u8]) -> Result<SeamRecord, PersistenceError> {
    let record: SeamRecord = serde_json::from_slice(raw)
        .map_err(|err| PersistenceError::Store(format!("invalid retention seam: {err}")))?;
    if record.seam != SEAM_MARKER {
        return Err(PersistenceError::Store(format!(
            "unknown retention seam marker '{}'",
            record.seam
        )));
    }
    // Entry hashes are canonical lowercase hex (`audit::hex_encode`); an
    // uppercase or non-hex anchor can never be a hash this SDK produced.
    if record.hash.len() != 64
        || !record
            .hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(PersistenceError::Store(
            "retention seam hash is not a 64-character lowercase SHA-256 hex digest".to_string(),
        ));
    }
    // Genesis-rooted invariant: purging only ever removes a contiguous
    // accepted prefix seq 0..=anchor, exactly once each, so the cumulative
    // count must be anchor_seq + 1. A mismatch means the metadata (or the
    // anchor seq itself) was edited or the line was not produced by a purge.
    match record.seq.checked_add(1) {
        Some(expected) if record.purged_entries == expected => {}
        _ => {
            return Err(PersistenceError::Store(
                "retention seam purged_entries does not match its anchor sequence".to_string(),
            ))
        }
    }
    if parse_iso8601_utc(&record.purged_through).is_none() {
        return Err(PersistenceError::Store(
            "retention seam purged_through is not a canonical ISO-8601 UTC timestamp".to_string(),
        ));
    }
    if record.retention_secs == 0 {
        return Err(PersistenceError::Store(
            "retention seam retention_secs must be positive".to_string(),
        ));
    }
    Ok(record)
}

pub(crate) fn serialize_seam(record: &SeamRecord) -> Result<Vec<u8>, PersistenceError> {
    serde_json::to_vec(record)
        .map_err(|err| PersistenceError::Store(format!("cannot serialize retention seam: {err}")))
}

/// Days from 1970-01-01 to a civil date (Howard Hinnant's algorithm), the
/// inverse of the formatter in `audit.rs`. Kept here so the store module can
/// age entries without a date/time dependency.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Parse the fixed ISO-8601 UTC timestamp written by `AuditLogger`
/// (`YYYY-MM-DDTHH:MM:SSZ`). Returns `None` for any other representation so
/// an undatable entry is never purged.
fn parse_iso8601_utc(value: &str) -> Option<SystemTime> {
    let b = value.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
        || !b[..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
        || !b[11..13].iter().all(u8::is_ascii_digit)
        || !b[14..16].iter().all(u8::is_ascii_digit)
        || !b[17..19].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u64> {
        std::str::from_utf8(&b[from..to]).ok()?.parse().ok()
    };
    let year = number(0, 4)? as i64;
    let month = number(5, 7)? as u32;
    let day = number(8, 10)? as u32;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Reject impossible calendar dates (e.g. Feb 30) instead of silently
    // aging them to a neighbouring day.
    let days = days_from_civil(year, month, day)?;
    // Our formatter round-trips days_from_civil; a date that normalizes to a
    // different day was invalid on input.
    let normalized = days_since_epoch_to_ymd(days)?;
    if normalized != (year, month, day) {
        return None;
    }
    let time_of_day = (hour as i64)
        .checked_mul(3600)?
        .checked_add((minute as i64) * 60)?
        .checked_add(second as i64)?;
    let seconds = days.checked_mul(86_400)?.checked_add(time_of_day)?;
    if seconds < 0 {
        return Some(UNIX_EPOCH); // pre-epoch timestamps are maximally expired
    }
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds as u64))
}

/// Inverse of [`days_from_civil`], used only to validate calendar dates.
fn days_since_epoch_to_ymd(days: i64) -> Option<(i64, u32, u32)> {
    let z = days.checked_add(719_468)?;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    Some((if month <= 2 { y + 1 } else { y }, month, day))
}

/// `(part, final)` archival paths for timestamp `ts`:
/// `<store>.archive-<unix_ms>.jsonl.part` staged, then renamed to
/// `<store>.archive-<unix_ms>.jsonl` once complete and synced, so a partial
/// archive is never mistaken for a complete one.
fn archive_candidates(store: &Path, ts: u64) -> (PathBuf, PathBuf) {
    let file_name = store
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".to_string());
    let parent = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let final_path = parent.join(format!("{file_name}.archive-{ts}.jsonl"));
    let mut part_os = final_path.as_os_str().to_os_string();
    part_os.push(".part");
    (PathBuf::from(part_os), final_path)
}

/// Write `lines` (raw JSONL bytes, each including its newline) to a fresh
/// archive file: stage under `.part` with `create_new`, content-sync,
/// directory-sync, rename to the final name, directory-sync. A failure
/// leaves at most a `.part` orphan (never a complete-looking final file)
/// and the store untouched; a `create_new` collision (concurrent creator
/// or a pre-planted name) bumps the timestamp and retries.
fn write_archive(store: &Path, lines: &[ScannedLine], now_ms: u64) -> std::io::Result<PathBuf> {
    let mut ts = now_ms;
    loop {
        let (part_path, final_path) = archive_candidates(store, ts);
        if final_path.exists() || part_path.exists() {
            ts = ts.saturating_add(1);
            continue;
        }
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        let mut file = match open_secure(&part_path, &mut options) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                ts = ts.saturating_add(1);
                continue;
            }
            Err(err) => return Err(err),
        };
        for line in lines {
            file.write_all(&line.raw)?;
        }
        file.sync_all()?;
        drop(file);
        sync_parent_dir(store);
        std::fs::rename(&part_path, &final_path)?;
        sync_parent_dir(store);
        return Ok(final_path);
    }
}

/// Purge entries older than `retention` from `store`.
///
/// The caller must hold the sidecar lock. Only a contiguous, on-disk prefix
/// of the accepted chain is eligible; an undatable timestamp stops the scan
/// so nothing is removed on ambiguous evidence. Purged lines are archived
/// (content-synced) before an atomic rewrite installs a head
/// [`SeamRecord`] plus the surviving raw lines.
///
/// A damaged or conflicted store is refused without mutation. `Ok(None)`
/// means nothing was expired (or the store does not exist yet).
pub(crate) fn purge_store(
    store: &Path,
    retention: Duration,
    now: SystemTime,
    archive: bool,
) -> Result<Option<PurgeReport>, PersistenceError> {
    if retention.is_zero() {
        return Ok(None);
    }
    let bytes = match read_store(store)? {
        Some(bytes) => bytes,
        None => return Ok(None),
    };
    let scan = scan_bytes(&bytes);
    match scan.state {
        ScanState::Missing => return Ok(None),
        ScanState::Corrupt { at } => {
            return Err(PersistenceError::RepairRequired {
                detail: format!(
                    "audit store is damaged at offset {at}; repair before retention purging"
                ),
            })
        }
        ScanState::Conflicted { .. } => {
            return Err(PersistenceError::ConflictUnresolved {
                conflicts: scan
                    .lines
                    .iter()
                    .filter(|line| line.role == LineRole::Island)
                    .map(|line| line.entry.clone())
                    .collect(),
            })
        }
        ScanState::Healthy => {}
    }

    // Only an on-disk prefix can be purged; stop at the first survivor, the
    // first island entry, or an entry whose timestamp cannot be interpreted.
    let mut kept_from = 0usize;
    let mut anchor: Option<(u64, String, String)> = None; // (seq, hash, timestamp)
    for (index, line) in scan.lines.iter().enumerate() {
        if line.role != LineRole::Accepted {
            break;
        }
        let Some(logged_at) = parse_iso8601_utc(&line.entry.timestamp) else {
            break;
        };
        let expired = logged_at
            .checked_add(retention)
            .map(|deadline| deadline <= now)
            .unwrap_or(false);
        if !expired {
            break;
        }
        kept_from = index + 1;
        anchor = Some((
            line.entry.seq,
            line.entry.hash.clone(),
            line.entry.timestamp.clone(),
        ));
    }
    let Some((anchor_seq, anchor_hash, purged_through)) = anchor else {
        return Ok(None);
    };
    let purged_count = kept_from as u64;

    let now_ms = unix_millis_now();
    let archive_path = if archive {
        Some(write_archive(store, &scan.lines[..kept_from], now_ms)?)
    } else {
        None
    };

    // Accumulate the prior purge count so the seam remains a complete record
    // of how much history was removed across successive purges.
    let prior_purged = scan.seam.as_ref().map(|s| s.purged_entries).unwrap_or(0);
    let mut seam_line = serialize_seam(&SeamRecord {
        seam: SEAM_MARKER.to_string(),
        seq: anchor_seq,
        hash: anchor_hash.clone(),
        purged_entries: prior_purged.saturating_add(purged_count),
        purged_through: purged_through.clone(),
        // Round sub-second periods up so the recorded value is never the
        // misleading 0 that `parse_seam` rejects.
        retention_secs: retention
            .as_secs()
            .saturating_add(u64::from(retention.subsec_nanos() > 0)),
    })?;
    seam_line.push(b'\n');

    let mut new_bytes = seam_line;
    for line in &scan.lines[kept_from..] {
        new_bytes.extend_from_slice(&line.raw);
    }

    // Validate the post-image before mutating anything on disk. A failure here
    // leaves both the store and the archive intact (the archive is preserved
    // as evidence and reported only on success; on error it is left on disk
    // for the operator).
    if !matches!(scan_bytes(&new_bytes).state, ScanState::Healthy) {
        return Err(PersistenceError::Store(
            "retention purge produced an invalid store; nothing was rewritten".to_string(),
        ));
    }
    rewrite_store(store, &new_bytes)?;

    Ok(Some(PurgeReport {
        purged_entries: purged_count,
        anchor_seq,
        anchor_hash,
        purged_through: Some(purged_through),
        archive: archive_path,
        store_len: new_bytes.len() as u64,
    }))
}

// ─────────────────────────── Quarantine artifacts ─────────────────────────

/// A quarantine artifact created (or promoted) by the current repair call,
/// with its content recorded for later verification.
#[derive(Debug, Clone)]
pub(crate) struct CapturedQuarantine {
    pub path: PathBuf,
    pub content: Vec<u8>,
    pub origin: ArtifactOrigin,
}

impl CapturedQuarantine {
    fn verified(&self) -> VerifiedQuarantine {
        VerifiedQuarantine {
            path: self.path.clone(),
            length: self.content.len() as u64,
            sha256: sha256_hex_bytes(&self.content),
            origin: self.origin,
        }
    }
}

/// `(<part>, <final>)` quarantine names for `store`: `<store>.quarantine-<unix_ms>`
/// and the same with a `.part` suffix. The timestamp is bumped until both names
/// are free so attempts never overwrite earlier artifacts.
fn fresh_quarantine_paths(store: &Path) -> (PathBuf, PathBuf) {
    let file_name = store
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".to_string());
    let parent = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut ts = unix_millis_now();
    loop {
        let final_path = parent.join(format!("{file_name}.quarantine-{ts}"));
        let part_path = parent.join(format!("{file_name}.quarantine-{ts}.part"));
        if !final_path.exists() && !part_path.exists() {
            return (part_path, final_path);
        }
        ts += 1;
    }
}

fn unix_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// List every quarantine artifact belonging to `store` (final names and
/// `.part` leftovers), sorted by path.
pub(crate) fn list_quarantine_artifacts(store: &Path) -> Vec<PathBuf> {
    let file_name = match store.file_name() {
        Some(name) => name.to_string_lossy().into_owned(),
        None => return Vec::new(),
    };
    let prefix = format!("{file_name}.quarantine-");
    let parent = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut found: Vec<PathBuf> = match std::fs::read_dir(parent) {
        Ok(entries) => entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().starts_with(&prefix))
                    .unwrap_or(false)
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    found.sort();
    found
}

fn is_part(path: &Path) -> bool {
    path.extension().map(|e| e == "part").unwrap_or(false)
}

/// Capture the invalid `tail` into a fresh quarantine artifact.
///
/// Write the `.part` file → content `sync_all` → directory fsync → rename to
/// the final name → directory fsync. Only after the final fsync does the
/// artifact count as complete preservation evidence.
pub(crate) fn capture_tail(store: &Path, tail: &[u8]) -> std::io::Result<CapturedQuarantine> {
    let (part_path, final_path) = fresh_quarantine_paths(store);
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    let mut file = open_secure(&part_path, &mut options)?;
    file.write_all(tail)?;
    file.sync_all()?;
    drop(file);
    sync_parent_dir(store);
    std::fs::rename(&part_path, &final_path)?;
    sync_parent_dir(store);
    Ok(CapturedQuarantine {
        path: final_path,
        content: tail.to_vec(),
        origin: ArtifactOrigin::CurrentInvocation,
    })
}

/// Promote a discovered `.part` that byte-equals `tail`: fresh content
/// `sync_all` (re-establishing durability), rename to the final name, and
/// directory fsync.
fn promote_part(part: &Path, content: &[u8]) -> std::io::Result<CapturedQuarantine> {
    let final_path = part.with_extension(""); // strips ".part"
    if final_path.exists() {
        // Never overwrite an existing artifact (no silent deletion rule).
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "quarantine target already exists",
        ));
    }
    let mut options = OpenOptions::new();
    options.write(true);
    let file = open_secure(part, &mut options)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(part, &final_path)?;
    sync_parent_dir(&final_path);
    Ok(CapturedQuarantine {
        path: final_path,
        content: content.to_vec(),
        origin: ArtifactOrigin::PromotedPart,
    })
}

/// Append a growth delta to an existing quarantine artifact and re-sync it.
/// The artifact stays complete only after the delta's `sync_all` and record
/// update.
pub(crate) fn append_delta(cap: &mut CapturedQuarantine, delta: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.append(true);
    let mut file = open_secure(&cap.path, &mut options)?;
    file.write_all(delta)?;
    file.sync_all()?;
    cap.content.extend_from_slice(delta);
    Ok(())
}

/// Two-tier artifact classification.
///
/// Returns `(complete, unverified)`: the lists are disjoint and exhaustive
/// over the store's quarantine directory. Only `complete` counts as
/// preservation evidence; `unverified` entries are retained (never deleted)
/// and reported with a reason.
pub(crate) fn classify_artifacts(
    store: &Path,
    current: &[CapturedQuarantine],
    expected_tail: Option<&[u8]>,
) -> (Vec<VerifiedQuarantine>, Vec<UnverifiedQuarantine>) {
    let mut complete = Vec::new();
    let mut unverified = Vec::new();

    for path in list_quarantine_artifacts(store) {
        // 1. Artifact captured by this invocation: re-read and verify against
        //    the recorded capture (length + content hash).
        if let Some(cap) = current.iter().find(|c| c.path == path) {
            match std::fs::read(&path) {
                Ok(bytes)
                    if bytes.len() == cap.content.len()
                        && sha256_hex_bytes(&bytes) == sha256_hex_bytes(&cap.content) =>
                {
                    complete.push(cap.verified());
                }
                Ok(_) => unverified.push(UnverifiedQuarantine {
                    path,
                    reason: UnverifiedReason::ExternalModification,
                }),
                Err(_) => unverified.push(UnverifiedQuarantine {
                    path,
                    reason: UnverifiedReason::ExternalModification,
                }),
            }
            continue;
        }

        // 2. Discovered `.part` leftovers.
        if is_part(&path) {
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(_) => {
                    unverified.push(UnverifiedQuarantine {
                        path,
                        reason: UnverifiedReason::SyncUnknown,
                    });
                    continue;
                }
            };
            match expected_tail {
                Some(tail) if bytes.as_slice() == tail => match promote_part(&path, &bytes) {
                    Ok(cap) => complete.push(cap.verified()),
                    Err(_) => unverified.push(UnverifiedQuarantine {
                        path,
                        reason: UnverifiedReason::SyncUnknown,
                    }),
                },
                Some(tail) if bytes.len() < tail.len() && tail.starts_with(bytes.as_slice()) => {
                    unverified.push(UnverifiedQuarantine {
                        path,
                        reason: UnverifiedReason::PartialWrite,
                    });
                }
                Some(_) => unverified.push(UnverifiedQuarantine {
                    path,
                    reason: UnverifiedReason::ContentMismatch,
                }),
                None => unverified.push(UnverifiedQuarantine {
                    path,
                    reason: UnverifiedReason::SyncUnknown,
                }),
            }
            continue;
        }

        // 3. Discovered final-named artifact from a prior invocation: the
        //    final name implies the content sync, rename, and directory fsync
        //    held; verify readable, re-sync, and
        //    record length + hash at discovery.
        match std::fs::read(&path) {
            Ok(bytes) => {
                let re_synced = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.sync_all());
                if re_synced.is_ok() {
                    complete.push(VerifiedQuarantine {
                        length: bytes.len() as u64,
                        sha256: sha256_hex_bytes(&bytes),
                        path,
                        origin: ArtifactOrigin::PriorInvocation,
                    });
                } else {
                    unverified.push(UnverifiedQuarantine {
                        path,
                        reason: UnverifiedReason::ExternalModification,
                    });
                }
            }
            Err(_) => unverified.push(UnverifiedQuarantine {
                path,
                reason: UnverifiedReason::ExternalModification,
            }),
        }
    }

    (complete, unverified)
}

// ─────────────────────────── Repair engine ────────────────────────────────

/// Test-injection points for the repair loop (fault-injection tests only).
#[derive(Debug, Clone, Copy)]
pub(crate) enum RepairEvent {
    /// Fired immediately before each validation cycle, with the 1-based
    /// cycle number. Tests use this to inject external writers.
    BeforeValidation {
        #[allow(dead_code)] // read by the RA race tests
        cycle: usize,
    },
}

/// Count JSONL lines in a byte region (used for `entries_removed`).
fn count_lines(region: &[u8]) -> u64 {
    if region.is_empty() {
        return 0;
    }
    let newlines = region.iter().filter(|&&b| b == b'\n').count() as u64;
    if region[region.len() - 1] == b'\n' {
        newlines
    } else {
        newlines + 1
    }
}

/// Capture the invalid tail, preferring promotion of a discovered `.part`
/// that byte-equals it (crash-recovery state).
fn capture_or_promote(store: &Path, tail: &[u8]) -> Result<CapturedQuarantine, PersistenceError> {
    for path in list_quarantine_artifacts(store) {
        if is_part(&path) {
            if let Ok(bytes) = std::fs::read(&path) {
                if bytes == tail {
                    return promote_part(&path, &bytes).map_err(Into::into);
                }
            }
        }
    }
    capture_tail(store, tail).map_err(Into::into)
}

fn island_entries(scan: &ScanResult, root: usize) -> Vec<AuditEntry> {
    scan.lines[root..]
        .iter()
        .filter(|l| l.role == LineRole::Island)
        .map(|l| l.entry.clone())
        .collect()
}

/// `true` when the store's first line parses as an entry that does not start
/// at genesis: the head lines were deleted (or the file replaced). Repair
/// must refuse such a store: truncating would destroy the remaining evidence
/// and re-rooting would silently rewrite history.
fn head_is_missing(bytes: &[u8]) -> bool {
    let end = bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len());
    let first = &bytes[..end];
    // A retention seam is a legitimate head: its anchor stands in for the
    // purged prefix. A *damaged* seam is not repairable by truncation — the
    // anchor is the only evidence linking the surviving chain — so refuse
    // just as for a deleted genesis line.
    if is_seam_line(first) {
        return true;
    }
    match serde_json::from_slice::<AuditEntry>(first) {
        Ok(entry) => entry.seq != 0 || !entry.previous_hash.is_empty(),
        // Unparseable first line: an ordinary torn write, repairable.
        Err(_) => false,
    }
}

fn head_missing_error() -> PersistenceError {
    PersistenceError::Store(
        "audit store head is missing (first line is not the genesis entry); \
         restore the store before repairing"
            .to_string(),
    )
}

/// Explicit repair (the only operation that may mutate store bytes).
///
/// * Healthy/missing store → no-op report; quarantine artifacts are still
///   classified (never deleted).
/// * Conflict island → [`PersistenceError::ConflictUnresolved`] (repair is
///   not the conflict tool; no mutation).
/// * Corruption → scan, quarantine capture, then up to
///   [`MAX_REPAIR_ATTEMPTS`] validation cycles; truncation is
///   reachable only through a passing validation. Exhaustion aborts with
///   [`PersistenceError::RepairRace`] having performed zero destructive
///   store operations.
pub(crate) fn repair_store(
    store: &Path,
    mut hook: Option<&mut dyn FnMut(RepairEvent)>,
) -> Result<RestoreReport, PersistenceError> {
    // Scan the store.
    let bytes = read_store(store)?.unwrap_or_default();
    let scan = scan_bytes(&bytes);

    match scan.state {
        ScanState::Missing | ScanState::Healthy => {
            let (complete, unverified) = classify_artifacts(store, &[], None);
            Ok(RestoreReport {
                truncated_at: scan.file_len,
                entries_removed: 0,
                quarantines: complete,
                unverified,
            })
        }
        ScanState::Conflicted { root } => Err(PersistenceError::ConflictUnresolved {
            conflicts: island_entries(&scan, root),
        }),
        ScanState::Corrupt { mut at } => {
            if at == 0 && head_is_missing(&bytes) {
                return Err(head_missing_error());
            }
            let mut prefix_hash = sha256_hex_bytes(&bytes[..at as usize]);
            let mut tail_capture = bytes[at as usize..].to_vec();
            let mut current: Vec<CapturedQuarantine> = Vec::new();
            let mut quarantine = capture_or_promote(store, &tail_capture)?;
            current.push(quarantine.clone());
            let mut cycle: usize = 0;

            loop {
                if cycle >= MAX_REPAIR_ATTEMPTS {
                    // Abort: zero destructive store operations have run
                    // Truncation is unreachable without a passing validation.
                    let (complete, unverified) =
                        classify_artifacts(store, &current, Some(&tail_capture));
                    return Err(PersistenceError::RepairRace {
                        attempts: cycle,
                        last_offset: at,
                        complete,
                        unverified,
                    });
                }
                cycle += 1;
                if let Some(hook) = hook.as_deref_mut() {
                    hook(RepairEvent::BeforeValidation { cycle });
                }

                // Re-read the store for this validation cycle.
                let now = match read_store(store)? {
                    Some(now) => now,
                    None => {
                        // Store vanished externally: nothing to repair.
                        let (complete, unverified) = classify_artifacts(store, &current, None);
                        return Ok(RestoreReport {
                            truncated_at: 0,
                            entries_removed: 0,
                            quarantines: complete,
                            unverified,
                        });
                    }
                };

                // Validate BOTH post-images: the store prefix [0, at)
                // against the scan and the store tail [at, EOF) against the capture.
                let prefix_ok = now.len() >= at as usize
                    && sha256_hex_bytes(&now[..at as usize]) == prefix_hash;
                if !prefix_ok {
                    // Prefix mutated: full restart under a fresh quarantine
                    // name; prior artifacts stay retained and reported.
                    match restart_capture(
                        store,
                        &current,
                        &mut at,
                        &mut prefix_hash,
                        &mut tail_capture,
                    )? {
                        Restart::Continue(q) => {
                            current.push(q.clone());
                            quarantine = q;
                            continue;
                        }
                        Restart::Done(report) => return Ok(report),
                        Restart::Conflict(conflicts) => {
                            return Err(PersistenceError::ConflictUnresolved { conflicts })
                        }
                    }
                }

                let now_tail = &now[at as usize..];
                if now_tail == tail_capture.as_slice() {
                    // Exact match → truncation.
                    {
                        let mut options = OpenOptions::new();
                        options.write(true);
                        let file = open_secure(store, &mut options)?;
                        file.set_len(at)?;
                        file.sync_all()?;
                    }
                    // Re-verify after truncation.
                    let post = scan_store(store)?;
                    let entries_removed = count_lines(&tail_capture);
                    let (complete, unverified) = classify_artifacts(store, &current, None);
                    match post.state {
                        ScanState::Corrupt { .. } => {
                            return Err(PersistenceError::RepairRequired {
                                detail: "store still invalid after truncation".to_string(),
                            });
                        }
                        ScanState::Healthy | ScanState::Missing | ScanState::Conflicted { .. } => {
                            // Publish the report. A remaining conflict island
                            // (if any) stays detectable via `conflicts()`/`verify()`.
                            return Ok(RestoreReport {
                                truncated_at: at,
                                entries_removed,
                                quarantines: complete,
                                unverified,
                            });
                        }
                    }
                } else if now_tail.starts_with(&tail_capture) {
                    // Tail-only growth → delta-recapture: append the delta to
                    // the existing quarantine artifact and re-sync it.
                    let delta = now_tail[tail_capture.len()..].to_vec();
                    append_delta(&mut quarantine, &delta)?;
                    // Keep the invocation's capture in step with the artifact
                    // so the final report verifies the delta-extended content
                    // instead of flagging it as an external modification.
                    if let Some(cap) = current.iter_mut().find(|c| c.path == quarantine.path) {
                        cap.content.clone_from(&quarantine.content);
                    }
                    tail_capture = quarantine.content.clone();
                    continue;
                } else {
                    // Non-append tail change: full restart.
                    match restart_capture(
                        store,
                        &current,
                        &mut at,
                        &mut prefix_hash,
                        &mut tail_capture,
                    )? {
                        Restart::Continue(q) => {
                            current.push(q.clone());
                            quarantine = q;
                            continue;
                        }
                        Restart::Done(report) => return Ok(report),
                        Restart::Conflict(conflicts) => {
                            return Err(PersistenceError::ConflictUnresolved { conflicts })
                        }
                    }
                }
            }
        }
    }
}

enum Restart {
    /// Fresh capture created; loop continues under the new quarantine name.
    Continue(CapturedQuarantine),
    /// Store became healthy/missing externally: publish a no-op report.
    Done(RestoreReport),
    /// Store became conflicted: repair refuses to act.
    Conflict(Vec<AuditEntry>),
}

/// Full restart after a failed validation: re-scan and capture under a fresh
/// quarantine name, retaining all prior-attempt artifacts.
fn restart_capture(
    store: &Path,
    current: &[CapturedQuarantine],
    at: &mut u64,
    prefix_hash: &mut String,
    tail_capture: &mut Vec<u8>,
) -> Result<Restart, PersistenceError> {
    let fresh_bytes = read_store(store)?.unwrap_or_default();
    let fresh = scan_bytes(&fresh_bytes);
    match fresh.state {
        ScanState::Corrupt { at: at2 } => {
            if at2 == 0 && head_is_missing(&fresh_bytes) {
                return Err(head_missing_error());
            }
            *at = at2;
            *prefix_hash = sha256_hex_bytes(&fresh_bytes[..at2 as usize]);
            *tail_capture = fresh_bytes[at2 as usize..].to_vec();
            let q = capture_or_promote(store, tail_capture)?;
            Ok(Restart::Continue(q))
        }
        ScanState::Healthy | ScanState::Missing => {
            let (complete, unverified) = classify_artifacts(store, current, None);
            Ok(Restart::Done(RestoreReport {
                truncated_at: fresh.file_len,
                entries_removed: 0,
                quarantines: complete,
                unverified,
            }))
        }
        ScanState::Conflicted { root } => Ok(Restart::Conflict(island_entries(&fresh, root))),
    }
}

/// Process-local counter making rewrite temp names collision-resistant
/// across retries within the same millisecond and PID.
static REWRITE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Best-effort removal of stale rewrite temp files for `store` in its
/// directory. Callers hold the sidecar lock, and a live rewrite holds that
/// lock for its whole lifetime, so any temp found here belongs to a crashed
/// or failed earlier rewrite. Symlinks and directories are left alone.
fn sweep_stale_rewrite_tmps(store: &Path, file_name: &str) {
    let parent = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let prefix = format!(".{file_name}.rewrite-");
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) || !name.ends_with(".tmp") {
            continue;
        }
        let path = entry.path();
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {
                let _ = std::fs::remove_file(&path);
            }
            _ => {}
        }
    }
}

/// Atomically rewrite the store with `new_bytes` (retention purge and
/// conflict `Discard`). Callers hold the sidecar lock.
///
/// Temp file → content sync → rename over the store → directory fsync, so a
/// crash leaves either the old or the new store, never a torn mix. The temp
/// name carries PID + millisecond + a process counter so a leftover from a
/// crashed attempt can never block a retry, and every failure path after
/// creation removes the temp file.
pub(crate) fn rewrite_store(store: &Path, new_bytes: &[u8]) -> std::io::Result<()> {
    let file_name = store
        .file_name()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "rewrite target must include a file name",
            )
        })?
        .to_string_lossy()
        .into_owned();
    let parent = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    sweep_stale_rewrite_tmps(store, &file_name);

    // Create the temp file, retrying with a fresh counter value if the
    // (already unlikely) name collides with a leftover or a racing creator.
    let (tmp, mut file) = loop {
        let seq = REWRITE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{file_name}.rewrite-{}-{}-{}.tmp",
            std::process::id(),
            unix_millis_now(),
            seq
        ));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        match open_secure(&candidate, &mut options) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    let staged = (|| -> std::io::Result<()> {
        file.write_all(new_bytes)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, store) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    sync_parent_dir(store);
    Ok(())
}

/// Append one serialized JSONL line to the store, creating it if needed.
///
/// When `sync` is set the file is `sync_all`ed before returning, which is
/// what promotes an entry from `Written` to `Durable`.
pub(crate) fn append_line(path: &Path, line: &[u8], sync: bool) -> std::io::Result<u64> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    let mut file = open_secure(path, &mut options)?;
    file.write_all(line)?;
    let end = file.stream_position()?;
    if sync {
        file.sync_all()?;
    }
    Ok(end)
}

/// Byte offset after appending (used by store-backed appends); also syncs the
/// parent directory on Unix so a newly created store file is durable.
pub(crate) fn append_line_durable_dir(
    path: &Path,
    line: &[u8],
    sync: bool,
) -> std::io::Result<u64> {
    let existed = path.exists();
    let end = append_line(path, line, sync)?;
    if !existed {
        sync_parent_dir(path);
    }
    Ok(end)
}

/// Parent-directory sync where the platform exposes it (Unix); no-op
/// elsewhere, matching `governance_support::sync_parent_directory`.
pub(crate) fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;

    fn sample_seam() -> SeamRecord {
        SeamRecord {
            seam: SEAM_MARKER.to_string(),
            seq: 40,
            hash: "ab".repeat(32),
            purged_entries: 41,
            purged_through: "2026-12-18T00:00:00Z".to_string(),
            retention_secs: DEFAULT_RETENTION_PERIOD.as_secs(),
        }
    }

    fn sample_entry(seq: u64, previous_hash: String) -> AuditEntry {
        let mut entry = AuditEntry {
            seq,
            timestamp: "2026-12-18T00:00:00Z".to_string(),
            agent_id: "agent".to_string(),
            action: "a".to_string(),
            decision: "allow".to_string(),
            previous_hash,
            hash: String::new(),
            skill_audit_metadata: None,
        };
        entry.hash = entry_hash(&entry);
        entry
    }

    #[test]
    fn seam_prefix_cannot_match_an_audit_entry() {
        let entry = sample_entry(0, String::new());
        let line = serde_json::to_vec(&entry).unwrap();
        assert!(!is_seam_line(&line));
        let seam = sample_seam();
        let line = serde_json::to_vec(&seam).unwrap();
        assert!(is_seam_line(&line));
    }

    #[test]
    fn seam_parser_rejects_unknown_marker_and_malformed_hash() {
        let line = serde_json::to_vec(&sample_seam()).unwrap();
        assert!(parse_seam(&line).is_ok());

        let mut bad = sample_seam();
        bad.seam = "something-else".to_string();
        let line = serde_json::to_vec(&bad).unwrap();
        assert!(parse_seam(&line).is_err());

        let mut bad = sample_seam();
        bad.hash = "short".to_string();
        let line = serde_json::to_vec(&bad).unwrap();
        assert!(parse_seam(&line).is_err());

        assert!(parse_seam(b"{\"_seam\": not json").is_err());
    }

    #[test]
    fn seam_parser_rejects_noncanonical_metadata() {
        // Uppercase hex is not a hash this SDK produces (canonical lowercase).
        let mut bad = sample_seam();
        bad.hash = "AB".repeat(32);
        let line = serde_json::to_vec(&bad).unwrap();
        assert!(
            parse_seam(&line).is_err(),
            "uppercase hash must be rejected"
        );

        // Cumulative count must satisfy purged_entries == seq + 1.
        let mut bad = sample_seam();
        bad.purged_entries = 40;
        let line = serde_json::to_vec(&bad).unwrap();
        assert!(
            parse_seam(&line).is_err(),
            "count/seq mismatch must be rejected"
        );

        // purged_through must be a canonical timestamp.
        let mut bad = sample_seam();
        bad.purged_through = "2026-02-30T00:00:00Z".to_string();
        let line = serde_json::to_vec(&bad).unwrap();
        assert!(
            parse_seam(&line).is_err(),
            "invalid calendar date must be rejected"
        );

        // Unknown fields are rejected, not silently ignored.
        let extra = format!(
            "{{\"_seam\":\"audit-seam-v1\",\"seq\":0,\"hash\":\"{}\",\
             \"purged_entries\":1,\"purged_through\":\"2026-12-18T00:00:00Z\",\
             \"retention_secs\":60,\"unexpected\":true}}",
            "ab".repeat(32)
        );
        assert!(
            parse_seam(extra.as_bytes()).is_err(),
            "unknown field must be rejected"
        );
    }

    #[test]
    fn timestamp_parser_accepts_canonical_form_and_rejects_bad_dates() {
        let parsed = parse_iso8601_utc("2026-12-18T06:03:47Z").expect("valid timestamp");
        let secs = parsed.duration_since(UNIX_EPOCH).unwrap().as_secs();
        // 2026-12-18 is day 20,805 since the epoch.
        assert_eq!(secs, 20_805 * 86_400 + 6 * 3600 + 3 * 60 + 47);
        assert!(
            parse_iso8601_utc("2024-02-29T00:00:00Z").is_some(),
            "leap day"
        );
        assert!(
            parse_iso8601_utc("2026-02-30T00:00:00Z").is_none(),
            "invalid day"
        );
        assert!(
            parse_iso8601_utc("2026-13-01T00:00:00Z").is_none(),
            "invalid month"
        );
        assert!(
            parse_iso8601_utc("2026-12-18T24:00:00Z").is_none(),
            "invalid hour"
        );
        assert!(
            parse_iso8601_utc("2026-12-18T06:03:47").is_none(),
            "missing Z"
        );
    }

    #[test]
    fn scan_links_a_surviving_entry_to_the_head_seam() {
        let seam = sample_seam();
        let entry = sample_entry(seam.seq + 1, seam.hash.clone());
        let bytes = format!(
            "{}\n{}\n",
            serde_json::to_string(&seam).unwrap(),
            serde_json::to_string(&entry).unwrap()
        );
        let scan = scan_bytes(bytes.as_bytes());
        assert_eq!(scan.state, ScanState::Healthy);
        assert_eq!(scan.seam.as_ref().unwrap().hash, seam.hash);
        assert_eq!(scan.lines.len(), 1);
        assert_eq!(scan.lines[0].role, LineRole::Accepted);

        // Breaking the link to the seam is a conflict, not a valid chain.
        let forked = sample_entry(entry.seq, "cd".repeat(32));
        let bytes = format!(
            "{}\n{}\n",
            serde_json::to_string(&seam).unwrap(),
            serde_json::to_string(&forked).unwrap()
        );
        assert!(matches!(
            scan_bytes(bytes.as_bytes()).state,
            ScanState::Conflicted { .. }
        ));
    }

    #[test]
    fn seam_only_store_is_a_valid_empty_chain() {
        let bytes = format!("{}\n", serde_json::to_string(&sample_seam()).unwrap());
        let scan = scan_bytes(bytes.as_bytes());
        assert_eq!(scan.state, ScanState::Healthy);
        assert!(scan.lines.is_empty());
        assert!(scan.seam.is_some());
    }

    #[test]
    fn seam_outside_the_head_is_corrupt() {
        let seam = sample_seam();
        let entry = sample_entry(0, String::new());
        let bytes = format!(
            "{}\n{}\n",
            serde_json::to_string(&entry).unwrap(),
            serde_json::to_string(&seam).unwrap()
        );
        assert!(matches!(
            scan_bytes(bytes.as_bytes()).state,
            ScanState::Corrupt { .. }
        ));
    }
}
