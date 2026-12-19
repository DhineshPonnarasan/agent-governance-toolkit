// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Retention management tests for the durable audit store
//! (AUDIT-COMPLIANCE-1.0 §22.3, issue #4721).
//!
//! Covers the configurable period and 90-day default, the expiry boundary,
//! hash-chain integrity and sequence continuity after a purge, seam-only
//! stores, archival, restart/recovery, damaged/conflicted stores, windowed
//! loggers, and concurrent appends during a purge.

use agentmesh::audit::{
    is_seam_line, EntryStatus, PersistenceError, PurgeReport, SeamRecord, StoreOptions,
    DEFAULT_RETENTION_PERIOD,
};
use agentmesh::types::AuditEntry;
use agentmesh::AuditLogger;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

const DAY: Duration = Duration::from_secs(86_400);
/// Fixed future instant (~2033) so boundary tests are independent of the
/// machine clock. Automatic purge-on-open uses the real clock and therefore
/// never touches these artificially dated entries.
fn fixed_now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(2_000_000_000)
}

fn temp_store() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    (dir, path)
}

fn options(retention: Option<Duration>, archive: bool) -> StoreOptions {
    let mut options = StoreOptions::default();
    options.retention_period = retention;
    options.archive_purged = archive;
    options.fsync_each_write = true;
    options
}

/// Hex SHA-256 of the legacy (metadata-free) hash encoding. Test entries are
/// produced by `log()` without skill metadata, so this is the canonical hash.
fn legacy_hash(entry: &AuditEntry) -> String {
    let input = format!(
        "{}|{}|{}|{}|{}|{}",
        entry.seq,
        entry.timestamp,
        entry.agent_id,
        entry.action,
        entry.decision,
        entry.previous_hash
    );
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Format `SystemTime` as the ISO-8601 UTC timestamp written by `AuditLogger`.
fn iso8601(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let days = (secs / 86_400) as i64;
    let time_of_day = secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        time_of_day / 3600,
        (time_of_day % 3600) / 60,
        time_of_day % 60
    )
}

/// Re-date specific entries in the store, relinking and re-hashing the whole
/// chain so the test store stays self-consistent while ages change.
fn redate<F>(path: &Path, mut change: F)
where
    F: FnMut(usize, &mut AuditEntry),
{
    let bytes = fs::read(path).expect("store bytes");
    let mut out = Vec::new();
    let mut previous_hash = String::new();
    for (index, line) in bytes.split(|&b| b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        if is_seam_line(line) {
            let seam: SeamRecord = serde_json::from_slice(line).expect("parse seam");
            previous_hash = seam.hash;
            out.extend_from_slice(line);
            out.push(b'\n');
            continue;
        }
        let mut entry: AuditEntry = serde_json::from_slice(line).expect("parse entry");
        change(index, &mut entry);
        entry.previous_hash = previous_hash;
        entry.hash = legacy_hash(&entry);
        previous_hash = entry.hash.clone();
        let line = serde_json::to_string(&entry).expect("serialize entry");
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    fs::write(path, out).expect("rewrite store");
}

fn read_seam(path: &Path) -> SeamRecord {
    let bytes = fs::read(path).expect("store bytes");
    let first = bytes.split(|&b| b == b'\n').next().unwrap();
    assert!(is_seam_line(first), "expected a head seam, got {:?}", first);
    serde_json::from_slice(first).expect("parse seam")
}

fn set_readonly(path: &Path, yes: bool) {
    let mut perms = fs::metadata(path).expect("metadata").permissions();
    perms.set_readonly(yes);
    fs::set_permissions(path, perms).expect("set permissions");
}

fn archive_files(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .map(|n| {
                    let name = n.to_string_lossy();
                    name.contains(".archive-") && name.ends_with(".jsonl")
                })
                .unwrap_or(false)
        })
        .collect();
    found.sort();
    found
}

// ── Configuration and default ──────────────────────────────────────────────

#[test]
fn default_retention_is_ninety_days_and_can_be_disabled() {
    assert_eq!(DEFAULT_RETENTION_PERIOD, DAY.mul_f64(90.0));
    let defaults = StoreOptions::default();
    assert_eq!(defaults.retention(), DEFAULT_RETENTION_PERIOD);
    assert!(defaults.retention_enabled());
    assert!(defaults.archive_purged);

    let mut disabled = StoreOptions::default();
    disabled.retention_period = Some(Duration::ZERO);
    assert!(!disabled.retention_enabled());
}

#[test]
fn no_purge_happens_when_retention_is_disabled() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(None, true))
            .expect("open with retention disabled");
        logger.log("agent-1", "a", "allow");
    }
    redate(&path, |_, e| e.timestamp = iso8601(fixed_now() - 365 * DAY));
    let logger =
        AuditLogger::with_store_and_options(&path, None, options(Some(Duration::ZERO), true))
            .expect("reopen with retention disabled");
    assert_eq!(logger.entries().len(), 1);
    let report = logger.purge_expired_at(fixed_now()).expect("no-op purge");
    assert_eq!(report.purged_entries, 0);
    assert!(logger.verify());
}

// ── Expiry boundary and chain integrity ────────────────────────────────────

#[test]
fn boundary_at_expiry_is_purged_just_before_is_kept() {
    let (dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        for i in 0..3 {
            logger.log("agent-1", &format!("action.{i}"), "allow");
        }
    }
    // e0: 2 days old (expired); e1: exactly at the 1-day boundary (expired);
    // e2: one second before the boundary (must survive).
    redate(&path, |index, e| {
        e.timestamp = match index {
            0 => iso8601(fixed_now() - 2 * DAY),
            1 => iso8601(fixed_now() - DAY),
            _ => iso8601(fixed_now() - DAY + Duration::from_secs(1)),
        };
    });

    let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
        .expect("reopen (auto purge uses the real clock and is a no-op)");
    assert_eq!(logger.entries().len(), 3, "nothing is expired in real time");

    let report: PurgeReport = logger.purge_expired_at(fixed_now()).expect("purge");
    assert_eq!(report.purged_entries, 2);
    assert_eq!(report.anchor_seq, 1);
    let survivor = logger.entries();
    assert_eq!(survivor.len(), 1);
    assert_eq!(survivor[0].seq, 2);
    assert_eq!(survivor[0].action, "action.2");
    assert!(logger.verify(), "seam-anchored chain must verify");

    let seam = read_seam(&path);
    assert_eq!(seam.seq, 1);
    assert_eq!(seam.hash, survivor[0].previous_hash);
    assert_eq!(seam.purged_entries, 2);
    assert_eq!(seam.retention_secs, DAY.as_secs());

    // Sequence numbers never repeat after a purge.
    let next = logger.log("agent-1", "action.3", "allow");
    assert_eq!(next.seq, 3);
    assert_eq!(next.previous_hash, survivor[0].hash);
    assert!(logger.verify());
    assert_eq!(archive_files(dir.path()).len(), 1);
}

#[test]
fn purge_preserves_links_and_continuity_over_many_entries() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        for i in 0..6 {
            logger.log("agent-1", &format!("a{i}"), "allow");
        }
    }
    redate(&path, |index, e| {
        e.timestamp = if index < 4 {
            iso8601(fixed_now() - 3 * DAY)
        } else {
            iso8601(fixed_now() - Duration::from_secs(60))
        };
    });

    let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), false))
        .expect("reopen");
    let report = logger.purge_expired_at(fixed_now()).expect("purge");
    assert_eq!(report.purged_entries, 4);
    assert_eq!(report.anchor_seq, 3);
    let entries = logger.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 4);
    assert_eq!(entries[1].seq, 5);
    assert_eq!(entries[0].previous_hash, report.anchor_hash);
    assert_eq!(entries[1].previous_hash, entries[0].hash);
    assert!(logger.verify());
    assert_eq!(logger.entry_status(5), Some(EntryStatus::Durable));
    assert_eq!(
        logger.entry_status(0),
        None,
        "purged seq is no longer active"
    );
    assert!(report.archive.is_none(), "archival disabled");
}

#[test]
fn purge_all_entries_keeps_a_seam_only_store_and_continues_sequence() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        for i in 0..4 {
            logger.log("agent-1", &format!("a{i}"), "allow");
        }
    }
    redate(&path, |_, e| e.timestamp = iso8601(fixed_now() - 2 * DAY));

    let logger =
        AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true)).expect("reopen");
    let report = logger
        .purge_expired_at(fixed_now())
        .expect("purge everything");
    assert_eq!(report.purged_entries, 4);
    assert_eq!(report.anchor_seq, 3);
    assert!(logger.entries().is_empty());
    assert!(logger.verify(), "a seam-only store is a valid empty chain");

    let bytes = fs::read(&path).expect("store");
    assert_eq!(
        bytes.iter().filter(|&&b| b == b'\n').count(),
        1,
        "only the seam line remains"
    );

    let next = logger.log("agent-1", "after.purge", "allow");
    assert_eq!(next.seq, 4, "sequence continues from the retained anchor");
    assert_eq!(next.previous_hash, report.anchor_hash);
    assert!(logger.verify());
}

// ── Archival ───────────────────────────────────────────────────────────────

#[test]
fn archive_contains_purged_lines_byte_identically_before_rewrite() {
    let (dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        for i in 0..3 {
            logger.log("agent-1", &format!("a{i}"), "allow");
        }
    }
    redate(&path, |index, e| {
        if index < 2 {
            e.timestamp = iso8601(SystemTime::now() - 2 * DAY);
        }
    });
    let before = fs::read(&path).expect("store bytes");
    let first_line_end = before.iter().position(|&b| b == b'\n').unwrap() + 1;
    let second_line_end = before[first_line_end..]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap()
        + first_line_end
        + 1;
    let expected_archive = &before[..second_line_end];

    // Opening is the automatic trigger: the aged prefix is purged and
    // archived before the logger is returned.
    let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
        .expect("reopen (automatic purge on open)");
    let archives = archive_files(dir.path());
    assert_eq!(archives.len(), 1, "one archive for the automatic purge");
    assert_eq!(
        fs::read(&archives[0]).expect("archive bytes"),
        expected_archive,
        "purged lines are preserved byte-identically"
    );
    assert!(archives[0].to_string_lossy().contains(".archive-"));

    // An explicit purge with nothing expired is a no-op and creates no file.
    let report = logger.purge_expired().expect("no-op purge");
    assert_eq!(report.purged_entries, 0);
    assert!(report.archive.is_none());
    assert_eq!(archive_files(dir.path()).len(), 1);
}

// ── Recovery / restart ─────────────────────────────────────────────────────

#[test]
fn purge_survives_restart_and_adopts_later_appends() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        for i in 0..5 {
            logger.log("agent-1", &format!("a{i}"), "allow");
        }
    }
    redate(&path, |index, e| {
        e.timestamp = if index < 3 {
            iso8601(fixed_now() - 2 * DAY)
        } else {
            iso8601(fixed_now() - Duration::from_secs(60))
        };
    });
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("reopen");
        logger.purge_expired_at(fixed_now()).expect("purge");
    }

    // Reopen with retention disabled: the seam must be understood without
    // another purge, and durable appends continue from the retained anchor.
    let reopened =
        AuditLogger::with_store_and_options(&path, None, options(Some(Duration::ZERO), true))
            .expect("reopen after purge");
    assert!(reopened.verify());
    let entries = reopened.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 3);
    assert_eq!(entries[0].previous_hash, read_seam(&path).hash);
    assert_eq!(reopened.entry_status(4), Some(EntryStatus::Durable));

    let appended = reopened.log("agent-1", "post.restart", "allow");
    assert_eq!(appended.seq, 5);
    assert_eq!(appended.previous_hash, entries[1].hash);
    assert!(reopened.verify());
}

#[test]
fn windowed_logger_keeps_the_seam_through_eviction_and_restart() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, Some(2), options(Some(DAY), true))
            .expect("open windowed");
        for i in 0..5 {
            logger.log("agent-1", &format!("a{i}"), "allow");
        }
    }
    redate(&path, |index, e| {
        e.timestamp = if index < 3 {
            iso8601(fixed_now() - 2 * DAY)
        } else {
            iso8601(fixed_now() - Duration::from_secs(60))
        };
    });

    let logger = AuditLogger::with_store_and_options(&path, Some(2), options(Some(DAY), true))
        .expect("reopen windowed");
    logger.purge_expired_at(fixed_now()).expect("purge");
    assert_eq!(logger.entries().len(), 2);
    assert_eq!(logger.entries()[0].seq, 3);
    assert!(logger.verify(), "in-memory eviction must not lose the seam");
    let survivor_tip = logger.entries().last().expect("survivors").hash.clone();

    drop(logger);
    let reopened =
        AuditLogger::with_store_and_options(&path, Some(0), options(Some(Duration::ZERO), true))
            .expect("reopen with an empty window");
    assert!(reopened.entries().is_empty());
    assert!(reopened.verify());
    let next = reopened.log("agent-1", "after.eviction", "allow");
    assert_eq!(next.seq, 5);
    assert_eq!(next.previous_hash, survivor_tip);
    assert!(reopened.verify());
}

#[test]
fn purge_does_not_overwrite_a_newer_window_seam() {
    // max=1: the memory window holds only seq 4 and its seam is seq 3 (an
    // evicted but still on-disk entry). Purging the older seq 0 must not
    // re-anchor the window to seq 0, or verify() would fail.
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, Some(1), options(Some(DAY), true))
            .expect("open windowed");
        for i in 0..5 {
            logger.log("agent-1", &format!("a{i}"), "allow");
        }
    }
    redate(&path, |index, e| {
        e.timestamp = if index == 0 {
            iso8601(fixed_now() - 3 * DAY)
        } else {
            iso8601(fixed_now() - Duration::from_secs(60))
        };
    });

    let logger = AuditLogger::with_store_and_options(&path, Some(1), options(Some(DAY), true))
        .expect("reopen windowed");
    assert_eq!(logger.entries().len(), 1);
    assert_eq!(logger.entries()[0].seq, 4);
    let report = logger.purge_expired_at(fixed_now()).expect("purge seq 0");
    assert_eq!(report.purged_entries, 1);
    assert_eq!(report.anchor_seq, 0);
    assert_eq!(logger.entries().len(), 1);
    assert_eq!(logger.entries()[0].seq, 4);
    assert!(
        logger.verify(),
        "window seam must still be the evicted seq 3 entry, not the purge anchor"
    );
    let window_tip = logger.entries()[0].hash.clone();
    let next = logger.log("agent-1", "after.window", "allow");
    assert_eq!(next.seq, 5);
    assert_eq!(next.previous_hash, window_tip);
    assert!(logger.verify());
}

// ── Fail-closed behavior ───────────────────────────────────────────────────

#[test]
fn purge_refuses_a_damaged_store_without_mutating_it() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "a", "allow");
        logger.log("agent-1", "b", "allow");
    }
    redate(&path, |_, e| e.timestamp = iso8601(fixed_now() - 2 * DAY));
    let bytes = fs::read(&path).expect("bytes");
    fs::write(&path, &bytes[..bytes.len() - 10]).expect("truncate tail");
    let damaged = fs::read(&path).expect("damaged bytes");

    let logger = AuditLogger::with_store(&path).expect("fail-closed open");
    assert!(matches!(
        logger.purge_expired_at(fixed_now()),
        Err(PersistenceError::RepairRequired { .. })
    ));
    assert_eq!(
        fs::read(&path).expect("bytes"),
        damaged,
        "purge is read-only"
    );
}

#[test]
fn purge_refuses_a_conflicted_store_without_mutating_it() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "a", "allow");
        logger.log("agent-1", "b", "allow");
        logger.close().expect("close");
    }
    let original = fs::read(&path).expect("bytes");
    let line1 = original.iter().position(|&b| b == b'\n').unwrap() + 1;
    let mut forked = original.clone();
    forked.extend_from_slice(&original[line1..]);
    fs::write(&path, &forked).expect("write fork");

    let logger = AuditLogger::with_store(&path).expect("conflicted open");
    assert!(logger.has_conflicts());
    assert!(matches!(
        logger.purge_expired_at(fixed_now()),
        Err(PersistenceError::ConflictUnresolved { .. })
    ));
    assert_eq!(fs::read(&path).expect("bytes"), forked);
}

#[test]
fn tampered_seam_fails_closed_and_repair_refuses_to_reroot() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        logger.log("agent-1", "a", "allow");
        logger.log("agent-1", "b", "allow");
    }
    redate(&path, |index, e| {
        if index == 0 {
            e.timestamp = iso8601(SystemTime::now() - 2 * DAY);
        }
    });
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("reopen");
        logger.purge_expired().expect("purge");
    }

    // Corrupt only the seam's anchor hash.
    let bytes = fs::read(&path).expect("bytes");
    let first_end = bytes.iter().position(|&b| b == b'\n').unwrap();
    let mut seam: Value = serde_json::from_slice(&bytes[..first_end]).expect("parse seam");
    seam["hash"] = Value::String("0".repeat(64));
    let mut tampered = serde_json::to_vec(&seam).expect("serialize seam");
    tampered.push(b'\n');
    tampered.extend_from_slice(&bytes[first_end + 1..]);
    fs::write(&path, &tampered).expect("write tampered seam");
    let before = fs::read(&path).expect("bytes");

    let reopened = AuditLogger::with_store(&path).expect("fail-closed open");
    assert!(!reopened.verify(), "a torn/invalid seam must fail closed");
    assert!(reopened.repair().is_err(), "repair must not re-root a seam");
    assert_eq!(
        fs::read(&path).expect("bytes"),
        before,
        "no destructive repair"
    );
}

#[test]
fn pending_entries_are_drained_before_purge_and_never_removed() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        logger.log("agent-1", "old", "allow");
    }
    // One hour old: not expired under a 1-day policy at the real clock (so
    // automatic purge-on-open leaves it), but expired at the explicit test
    // cutoff below.
    redate(&path, |_, e| {
        e.timestamp = iso8601(SystemTime::now() - Duration::from_secs(3600))
    });

    let logger =
        AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true)).expect("reopen");
    // Force a write failure so the fresh entry stays Pending; it must not be
    // purged, and the purge must drain it first.
    set_readonly(&path, true);
    let pending = logger.log("agent-1", "pending", "allow");
    assert_eq!(logger.entry_status(pending.seq), Some(EntryStatus::Pending));
    assert!(logger.has_pending());
    set_readonly(&path, false);
    // Cutoff between the old entry's expiry (now + 23h) and the pending
    // entry's expiry (now + 24h).
    let cutoff = SystemTime::now() + Duration::from_secs(23 * 3600 + 1800);
    let report = logger.purge_expired_at(cutoff).expect("purge drains first");
    assert_eq!(report.purged_entries, 1);
    assert!(!logger.has_pending());
    let entries = logger.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].hash, pending.hash);
    assert_eq!(entries[0].seq, 1, "the pending seq is not renumbered");
    assert!(logger.verify());
}

#[test]
fn successive_purges_accumulate_seam_metadata_and_keep_links() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        for i in 0..5 {
            logger.log("agent-1", &format!("a{i}"), "allow");
        }
    }
    redate(&path, |index, e| {
        e.timestamp = if index < 2 {
            iso8601(fixed_now() - 3 * DAY)
        } else {
            iso8601(fixed_now() - Duration::from_secs(60))
        };
    });

    let logger =
        AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true)).expect("reopen");
    let first = logger.purge_expired_at(fixed_now()).expect("first purge");
    assert_eq!(first.purged_entries, 2);
    assert_eq!(read_seam(&path).purged_entries, 2);

    let second = logger
        .purge_expired_at(fixed_now() + 2 * DAY)
        .expect("second purge");
    assert_eq!(second.purged_entries, 3);
    let seam = read_seam(&path);
    assert_eq!(seam.purged_entries, 5, "prior purges are not forgotten");
    assert_eq!(seam.seq, 4);
    assert!(logger.verify(), "repeated purges keep the chain valid");
    assert!(logger.entries().is_empty());
    let next = logger.log("agent-1", "after.both", "allow");
    assert_eq!(next.seq, 5);
    assert_eq!(next.previous_hash, seam.hash);
    assert!(logger.verify());
}

#[test]
fn purge_adopts_external_appends_before_rewrite() {
    // Regression (final review, Critical): logger A open with no pending
    // entries must adopt logger B's append before purging; otherwise A's
    // stale next_seq duplicates B's sequence and forks the chain.
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("seed");
        for i in 0..3 {
            logger.log("agent-1", &format!("a{i}"), "allow");
        }
    }
    redate(&path, |index, e| {
        e.timestamp = if index < 2 {
            iso8601(fixed_now() - 2 * DAY)
        } else {
            iso8601(fixed_now() - Duration::from_secs(60))
        };
    });

    let a =
        AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true)).expect("open A");
    let b =
        AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true)).expect("open B");
    let b_entry = b.log("agent-1", "from.b", "allow");
    assert_eq!(b_entry.seq, 3);
    assert!(!a.has_pending(), "A has not synced B's append yet");

    let report = a.purge_expired_at(fixed_now()).expect("purge adopts first");
    assert_eq!(report.purged_entries, 2);
    assert_eq!(report.anchor_seq, 1);
    assert!(!a.has_conflicts());
    assert!(!a.has_pending());

    let a_entry = a
        .try_log("agent-1", "after.purge", "allow")
        .expect("append after purge continues from the adopted tip");
    assert_eq!(a_entry.seq, 4, "no duplicate of B's sequence 3");
    assert_eq!(a_entry.previous_hash, b_entry.hash);
    assert!(a.verify(), "chain must verify with no fork");
    let seqs: Vec<u64> = a.entries().iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![2, 3, 4]);
    assert_eq!(a.entries()[0].previous_hash, report.anchor_hash);
}

#[test]
fn tampered_seam_only_anchor_fails_verification() {
    // Seam-only store: no survivor links to the seam, so verify() must bind
    // the on-disk seam to the open logger's snapshot tip.
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("open");
        logger.log("agent-1", "a", "allow");
        logger.log("agent-1", "b", "allow");
    }
    redate(&path, |_, e| {
        e.timestamp = iso8601(SystemTime::now() - 2 * DAY)
    });
    {
        // Automatic purge on open removes both aged entries.
        let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
            .expect("reopen");
        assert!(
            logger.entries().is_empty(),
            "auto-purge on open emptied the store"
        );
    }
    assert_eq!(read_seam(&path).purged_entries, 2);

    let logger =
        AuditLogger::with_store_and_options(&path, None, options(Some(Duration::ZERO), true))
            .expect("open seam store");
    assert!(logger.verify());
    assert_eq!(logger.entries().len(), 0, "seam-only store");

    // Tamper only the seam hash (still well-formed lowercase hex, count
    // invariant untouched): scan alone sees a healthy seam-only file, so the
    // snapshot binding must fail closed.
    let bytes = fs::read(&path).expect("bytes");
    let first_end = bytes.iter().position(|&b| b == b'\n').unwrap();
    let mut seam: Value = serde_json::from_slice(&bytes[..first_end]).expect("parse seam");
    seam["hash"] = Value::String("f".repeat(64));
    let mut tampered = serde_json::to_vec(&seam).expect("serialize seam");
    tampered.push(b'\n');
    tampered.extend_from_slice(&bytes[first_end + 1..]);
    fs::write(&path, &tampered).expect("write tampered seam");
    assert!(!logger.verify(), "tampered seam anchor must fail verify()");
    drop(logger);

    // Tampering the cumulative count breaks the seq invariant on fresh open.
    let mut seam: Value = serde_json::from_slice(&bytes[..first_end]).expect("parse seam");
    seam["purged_entries"] = Value::from(99u64);
    let mut tampered = serde_json::to_vec(&seam).expect("serialize seam");
    tampered.push(b'\n');
    tampered.extend_from_slice(&bytes[first_end + 1..]);
    fs::write(&path, &tampered).expect("write tampered count");
    let reopened =
        AuditLogger::with_store_and_options(&path, None, options(Some(Duration::ZERO), true))
            .expect("fail-closed open");
    assert!(!reopened.verify(), "count/seq mismatch must fail closed");
}

#[test]
fn purge_after_close_refuses_without_mutating() {
    let (_dir, path) = temp_store();
    let logger =
        AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true)).expect("open");
    logger.log("agent-1", "a", "allow");
    logger.close().expect("close");
    let before = fs::read(&path).expect("bytes");
    assert!(matches!(
        logger.purge_expired(),
        Err(PersistenceError::Closed)
    ));
    // A post-close memory-only entry does not make purge available either.
    logger.log("agent-1", "after.close", "allow");
    assert!(matches!(
        logger.purge_expired(),
        Err(PersistenceError::Closed)
    ));
    assert_eq!(
        fs::read(&path).expect("bytes"),
        before,
        "closed purge is read-only"
    );
}

fn seed_one_expired_entry(path: &Path) {
    {
        let logger = AuditLogger::with_store_and_options(path, None, options(Some(DAY), true))
            .expect("seed");
        logger.log("agent-1", "old", "allow");
        logger.log("agent-1", "fresh", "allow");
    }
    redate(path, |index, e| {
        if index == 0 {
            e.timestamp = iso8601(SystemTime::now() - 2 * DAY);
        }
    });
}

#[cfg(unix)]
#[test]
fn automatic_purge_failure_fails_constructor_on_healthy_store() {
    let (dir, path) = temp_store();
    seed_one_expired_entry(&path);
    let before = fs::read(&path).expect("bytes");
    // Read-only directory: the store loads and locks fine, but the purge
    // archive cannot be created, so opening must fail rather than return a
    // healthy logger with the expired entry still in place.
    set_readonly(dir.path(), true);
    let result = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true));
    set_readonly(dir.path(), false);
    assert!(
        matches!(result, Err(PersistenceError::Store(_))),
        "expected constructor purge failure, got Ok(logger)"
    );
    assert_eq!(fs::read(&path).expect("bytes"), before, "store untouched");
    assert!(!is_seam_line(
        &before[..before.iter().position(|&b| b == b'\n').unwrap()]
    ));
}

#[cfg(windows)]
#[test]
fn automatic_purge_failure_fails_constructor_on_healthy_store() {
    let (_dir, path) = temp_store();
    seed_one_expired_entry(&path);
    let before = fs::read(&path).expect("bytes");
    // Read-only store file: archive creation succeeds but the atomic rename
    // over the store is refused, so opening must fail rather than return a
    // healthy logger with the expired entry still in place.
    set_readonly(&path, true);
    let result = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true));
    set_readonly(&path, false);
    assert!(
        matches!(result, Err(PersistenceError::Store(_))),
        "expected constructor purge failure, got Ok(logger)"
    );
    assert_eq!(fs::read(&path).expect("bytes"), before, "store untouched");
}

#[test]
fn stale_rewrite_temps_do_not_block_purge_and_are_swept() {
    let (dir, path) = temp_store();
    seed_one_expired_entry(&path);
    // Leftover from a crashed earlier rewrite (old deterministic naming and
    // a plausible unique naming): neither may block this purge.
    fs::write(
        dir.path()
            .join(format!(".audit.jsonl.rewrite-{}.tmp", std::process::id())),
        b"junk",
    )
    .expect("plant stale temp");
    fs::write(
        dir.path().join(".audit.jsonl.rewrite-999999-1-0.tmp"),
        b"junk",
    )
    .expect("plant stale temp");

    let logger = AuditLogger::with_store_and_options(&path, None, options(Some(DAY), true))
        .expect("open (automatic purge must not be blocked)");
    assert!(logger.verify());
    assert_eq!(logger.entries().len(), 1, "expired entry purged on open");
    let leftovers: Vec<String> = fs::read_dir(dir.path())
        .expect("read dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".rewrite-") && name.ends_with(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "stale temps swept, got: {leftovers:?}"
    );
    assert_eq!(archive_files(dir.path()).len(), 1);
    let parts: Vec<String> = fs::read_dir(dir.path())
        .expect("read dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".archive-") && name.ends_with(".part"))
        .collect();
    assert!(
        parts.is_empty(),
        "no staged archive parts remain, got: {parts:?}"
    );
}

// ── Concurrency ────────────────────────────────────────────────────────────

#[test]
fn concurrent_appends_during_purge_lose_no_entries() {
    let (_dir, path) = temp_store();
    // Timestamps are second-granularity, so a multi-second period avoids
    // boundary jitter for entries logged moments before the purge.
    let retention = Duration::from_secs(2);
    let opts = options(Some(retention), true);
    let logger = Arc::new(AuditLogger::with_store_and_options(&path, None, opts).expect("open"));
    for i in 0..10 {
        logger.log("agent-1", &format!("old-{i}"), "allow");
    }
    thread::sleep(retention + Duration::from_secs(1));

    const WORKERS: usize = 4;
    const PER_WORKER: usize = 20;
    let barrier = Arc::new(Barrier::new(WORKERS + 1));
    let mut handles = Vec::new();
    for worker in 0..WORKERS {
        let logger = Arc::clone(&logger);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..PER_WORKER {
                logger.log("agent-1", &format!("w{worker}-{i}"), "allow");
            }
        }));
    }

    barrier.wait();
    let report = logger.purge_expired().expect("purge while writers run");
    assert_eq!(
        report.purged_entries, 10,
        "exactly the aged prefix is purged"
    );
    for handle in handles {
        handle.join().expect("worker did not panic");
    }

    assert!(
        logger.verify(),
        "chain must remain valid after concurrent purge"
    );
    assert!(!logger.has_conflicts());
    assert!(!logger.has_pending());
    let entries = logger.entries();
    assert_eq!(entries.len(), WORKERS * PER_WORKER);
    let mut seqs: Vec<u64> = entries.iter().map(|e| e.seq).collect();
    seqs.sort_unstable();
    assert_eq!(
        seqs,
        (10..10 + (WORKERS * PER_WORKER) as u64).collect::<Vec<_>>()
    );
    assert_eq!(entries[0].previous_hash, report.anchor_hash);
}
