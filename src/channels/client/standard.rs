//! A standard client channel:
//! `channels_sv2::client::standard::StandardChannel`.

use channels_sv2::client::error::StandardChannelError;
use channels_sv2::client::standard::StandardChannel;
use mining_sv2::SubmitSharesStandardOwned;

use crate::channels::client::{
    client_accounting, client_share_status, error_code_str, from_chain_tip, new_extended_job, new_standard_job,
    set_new_prev_hash, wire_prefix, wire_prefix_bytes, Sv2FfiChainTip, Sv2FfiClientChannelOpen,
    Sv2FfiClientShareAccounting, Sv2FfiClientStandardJob,
};
use crate::channels::server::{hash_out, le_target, user_identity};
use crate::channels::{
    SV2_FFI_ERR_CH_CHAIN_TIP, SV2_FFI_ERR_CH_COINBASE, SV2_FFI_ERR_CH_EXTRANONCE_SIZE, SV2_FFI_ERR_CH_JOB_ID,
    SV2_FFI_ERR_CH_NTIME_START, SV2_FFI_ERR_CH_OTHER, SV2_FFI_ERR_CH_TARGET,
};
use crate::ffi::{guard, obj, obj_mut, output, ret};
use crate::messages::{
    Sv2FfiNewExtendedMiningJob, Sv2FfiNewMiningJob, Sv2FfiSetNewPrevHashMining, Sv2FfiSubmitSharesStandard,
};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

/// One client standard channel.  Opaque to C.
pub struct Sv2FfiClientStandardChannel {
    inner: StandardChannel,
}

fn err(e: StandardChannelError) -> i32 {
    match e {
        StandardChannelError::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        StandardChannelError::NewExtranoncePrefixTooLarge => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        StandardChannelError::InvalidTarget => SV2_FFI_ERR_CH_TARGET,
        StandardChannelError::InvalidCoinbase => SV2_FFI_ERR_CH_COINBASE,
        StandardChannelError::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
    }
}

/// # Safety
/// As `sv2_ffi_client_standard_channel_new()`.
unsafe fn new(o: *const Sv2FfiClientChannelOpen) -> Result<Sv2FfiClientStandardChannel, i32> {
    // SAFETY: forwarded to the caller
    let o = unsafe { obj(o)? };
    // SAFETY: forwarded to the caller
    let (user, target, prefix) = unsafe {
        (
            user_identity(&o.user_identity)?,
            le_target(o.target)?,
            wire_prefix_bytes(&o.extranonce_prefix)?,
        )
    };
    let inner = StandardChannel::new(
        o.channel_id,
        user,
        prefix,
        target,
        o.nominal_hash_rate,
        (o.max_past_jobs != 0).then_some(o.max_past_jobs as usize),
    )
    .map_err(err)?;
    Ok(Sv2FfiClientStandardChannel { inner })
}

/// Open a client standard channel from an OpenStandardMiningChannel.Success
/// reply.  Ignores `o->extranonce_size` and `o->no_version_rolling`.
/// Returns NULL with `*status` set on error (zero target is
/// `SV2_FFI_ERR_CH_TARGET`, extranonce prefix above 32 bytes is
/// `SV2_FFI_ERR_CH_EXTRANONCE_SIZE`, non-UTF-8 `user_identity` is
/// `SV2_FFI_ERR_INVALID`).  Free with
/// `sv2_ffi_client_standard_channel_free()`.
///
/// # Safety
/// `o` must point at a record whose byte fields describe readable memory and
/// whose `target` points at 32 bytes, and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_new(
    o: *const Sv2FfiClientChannelOpen,
    status: *mut i32,
) -> *mut Sv2FfiClientStandardChannel {
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let r = unsafe { new(o) };
        let (p, s) = match r {
            Ok(ch) => (Box::into_raw(Box::new(ch)), SV2_FFI_OK),
            Err(e) => (core::ptr::null_mut(), e),
        };
        // SAFETY: forwarded to the caller
        if let Ok(status) = unsafe { obj_mut(status) } {
            *status = s;
        }
        p
    })
}

/// Free a client standard channel.
///
/// # Safety
/// `ch` must be NULL or a pointer from
/// `sv2_ffi_client_standard_channel_new()`, not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_free(ch: *mut Sv2FfiClientStandardChannel) {
    guard((), || {
        if !ch.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(ch) });
        }
    })
}

/// As `sv2_ffi_client_extended_channel_extranonce_prefix()`.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at `cap` writable bytes
/// (or be NULL when `cap` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_extranonce_prefix(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u8,
    cap: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, cap as usize)?) };
            let prefix = ch.inner.get_extranonce_prefix();
            if prefix.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..prefix.len()].copy_from_slice(prefix);
            Ok(prefix.len() as i32)
        })())
    })
}

/// SetExtranoncePrefix: replace the channel's extranonce prefix.  Jobs
/// received before this call keep the prefix bytes they were created under;
/// new jobs use `prefix`.  Refused with `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` if
/// `prefix_len` exceeds 32 bytes.
///
/// # Safety
/// `ch` must be a live channel and `prefix` must point at `prefix_len`
/// readable bytes (or be NULL when `prefix_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_set_extranonce_prefix(
    ch: *mut Sv2FfiClientStandardChannel,
    prefix: *const u8,
    prefix_len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, pfx) = unsafe { (obj_mut(ch)?, wire_prefix(prefix, prefix_len)?) };
            ch.inner.set_extranonce_prefix(pfx).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_target()`.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_target(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, 32)?) };
            out.copy_from_slice(&ch.inner.get_target().to_le_bytes());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_set_target()`.
///
/// # Safety
/// `ch` must be a live channel and `target` must point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_set_target(
    ch: *mut Sv2FfiClientStandardChannel,
    target: *const u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, t) = unsafe { (obj_mut(ch)?, le_target(target)?) };
            ch.inner.set_target(t).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_chain_tip()`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_chain_tip(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut Sv2FfiChainTip,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            let tip = ch.inner.get_chain_tip().ok_or(SV2_FFI_ERR_CH_CHAIN_TIP)?;
            *out = from_chain_tip(tip);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Handle a NewMiningJob addressed to this standard channel.  A future job
/// (`has_ntime_start` false) is queued until
/// `sv2_ffi_client_standard_channel_on_set_new_prev_hash()`; otherwise it
/// becomes the active job (`SV2_FFI_ERR_CH_NTIME_START` if `ntime_start` is
/// below the current tip's).
///
/// # Safety
/// `ch` must be a live channel and `job` must be readable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_new_mining_job(
    ch: *mut Sv2FfiClientStandardChannel,
    job: *const Sv2FfiNewMiningJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job) = unsafe { (obj_mut(ch)?, new_standard_job(job)?) };
            ch.inner.on_new_mining_job(job).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Handle a NewExtendedMiningJob addressed to the group channel this
/// standard channel belongs to: derives the job's merkle root using this
/// channel's extranonce prefix and installs it as a future or active
/// standard job.  Returns `SV2_FFI_ERR_CH_COINBASE` if the coinbase bytes
/// are malformed, or `SV2_FFI_ERR_CH_NTIME_START` if active with
/// `ntime_start` below the current tip's.
///
/// # Safety
/// `ch` must be a live channel and `job` must point at a record whose byte
/// fields describe readable memory.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_new_group_channel_job(
    ch: *mut Sv2FfiClientStandardChannel,
    job: *const Sv2FfiNewExtendedMiningJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job) = unsafe { (obj_mut(ch)?, new_extended_job(job)?) };
            ch.inner.on_new_group_channel_job(job).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_on_set_new_prev_hash()`.
///
/// # Safety
/// `ch` must be a live channel and `msg` must be readable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_set_new_prev_hash(
    ch: *mut Sv2FfiClientStandardChannel,
    msg: *const Sv2FfiSetNewPrevHashMining,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, msg) = unsafe { (obj_mut(ch)?, set_new_prev_hash(msg)?) };
            ch.inner.on_set_new_prev_hash(msg).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Read the channel's active job into `*out`, or `SV2_FFI_ERR_CH_JOB_ID`
/// when no job is active yet.  `*out` holds plain value data with no
/// borrowed pointers.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_active_job(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut Sv2FfiClientStandardJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            let job = ch.inner.get_active_job().ok_or(SV2_FFI_ERR_CH_JOB_ID)?;
            let ntime_start = job
                .job_message
                .ntime_start
                .as_ref()
                .copied()
                .ok_or(SV2_FFI_ERR_CH_OTHER)?;
            let mut merkle_root = [0u8; 32];
            merkle_root.copy_from_slice(job.job_message.merkle_root.as_bytes());
            let pfx = job.extranonce_prefix.as_slice();
            if pfx.len() > 32 {
                return Err(SV2_FFI_ERR_CH_OTHER);
            }
            let mut extranonce_prefix = [0u8; 32];
            extranonce_prefix[..pfx.len()].copy_from_slice(pfx);
            *out = Sv2FfiClientStandardJob {
                job_id: job.job_message.job_id,
                ntime_start,
                version: job.job_message.version,
                merkle_root,
                extranonce_prefix,
                extranonce_prefix_len: pfx.len() as u8,
                target: job.target.to_le_bytes(),
            };
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Validate a candidate SubmitSharesStandard before sending it upstream, as
/// `sv2_ffi_client_extended_channel_validate_share()`.
///
/// # Safety
/// `ch` must be a live channel, `share` must be readable, and `hash` must
/// point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_validate_share(
    ch: *mut Sv2FfiClientStandardChannel,
    share: *const Sv2FfiSubmitSharesStandard,
    hash: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, s, hash) = unsafe { (obj_mut(ch)?, obj(share)?, hash_out(hash)?) };
            let share = SubmitSharesStandardOwned {
                channel_id: ch.inner.get_channel_id(),
                sequence_number: s.sequence_number,
                job_id: s.job_id,
                nonce: s.nonce,
                ntime: s.ntime,
                version: s.version,
            };
            Ok(client_share_status(ch.inner.validate_share(share), hash))
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_on_share_acknowledgement()`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_share_acknowledgement(
    ch: *mut Sv2FfiClientStandardChannel,
    new_submits_accepted_count: u32,
    new_shares_sum: u64,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            ch.inner
                .on_share_acknowledgement(new_submits_accepted_count, new_shares_sum);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_on_share_rejection()`.
///
/// # Safety
/// `ch` must be a live channel and `error_code` must point at
/// `error_code_len` readable bytes (or be NULL when `error_code_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_share_rejection(
    ch: *mut Sv2FfiClientStandardChannel,
    error_code: *const u8,
    error_code_len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, code) = unsafe { (obj_mut(ch)?, error_code_str(error_code, error_code_len)?) };
            ch.inner.on_share_rejection(code);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_share_accounting()`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_share_accounting(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut Sv2FfiClientShareAccounting,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = client_accounting(ch.inner.get_share_accounting());
            Ok(SV2_FFI_OK)
        })())
    })
}
