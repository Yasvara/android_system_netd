// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency `libbinder_ndk.so` raw C FFI bindings and safe RAII wrappers
//! for Pure Rust Android 17 `netd`.
//!
//! Covers:
//! - `AIBinder_Class_define`, `AIBinder_Class_setOnDump`, `AIBinder_new`
//! - `AIBinder_getCallingUid`, `AIBinder_getCallingPid`, `AIBinder_getUserData`
//! - `AIBinder_incStrong`, `AIBinder_decStrong`, `AIBinder_markVintfStability`
//! - `AIBinder_prepareTransaction`, `AIBinder_transact`, `AIBinder_isAlive`
//! - `AIBinder_DeathRecipient` (`new`, `setOnUnlinked`, `delete`, `linkToDeath`, `unlinkToDeath`)
//! - `AServiceManager_addService`, `AServiceManager_getService`, `AServiceManager_checkService`,
//!   `AServiceManager_waitForService`
//! - `ABinderProcess_startThreadPool`, `ABinderProcess_joinThreadPool`,
//!   `ABinderProcess_setThreadPoolMaxThreadCount`, `ABinderProcess_disableBackgroundScheduling`
//! - `AParcel` primitive, string, array, FD, strong binder, status header, and
//!   AIDL parcelable header helpers
//! - `AStatus` construction, inspection, and RAII cleanup

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::fd::RawFd;
use std::ptr::{self, NonNull};

// ---------------------------------------------------------------------------
// Opaque C types from <android/binder_*.h>
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct AIBinder {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AIBinder_Class {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AIBinder_DeathRecipient {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AParcel {
    _private: [u8; 0],
}

#[repr(C)]
pub struct AStatus {
    _private: [u8; 0],
}

pub type BinderStatus = i32;
pub type BinderException = i32;
pub type TransactionCode = u32;
pub type BinderFlags = u32;

// ---------------------------------------------------------------------------
// Transaction codes & flags (binder_ibinder.h)
// ---------------------------------------------------------------------------

pub const FLAG_ONEWAY: BinderFlags = 0x01;

pub const FIRST_CALL_TRANSACTION: TransactionCode = 0x0000_0001;
pub const LAST_CALL_TRANSACTION: TransactionCode = 0x00FF_FFFF;

/// Standard AIDL `getInterfaceVersion()` transaction code (`FIRST_CALL_TRANSACTION + 16777214`).
pub const TRANSACTION_GET_INTERFACE_VERSION: TransactionCode = 0x00FF_FFFF;

/// Standard AIDL `getInterfaceHash()` transaction code (`FIRST_CALL_TRANSACTION + 16777213`).
pub const TRANSACTION_GET_INTERFACE_HASH: TransactionCode = 0x00FF_FFFE;

// ---------------------------------------------------------------------------
// Low-level binder_status_t constants (binder_status.h, Linux errno values)
// ---------------------------------------------------------------------------

pub const STATUS_OK: BinderStatus = 0;
pub const STATUS_UNKNOWN_ERROR: BinderStatus = i32::MIN;
pub const STATUS_NO_MEMORY: BinderStatus = -12; // -ENOMEM
pub const STATUS_INVALID_OPERATION: BinderStatus = -38; // -ENOSYS
pub const STATUS_BAD_VALUE: BinderStatus = -22; // -EINVAL
pub const STATUS_BAD_TYPE: BinderStatus = STATUS_UNKNOWN_ERROR + 1;
pub const STATUS_NAME_NOT_FOUND: BinderStatus = -2; // -ENOENT
pub const STATUS_PERMISSION_DENIED: BinderStatus = -1; // -EPERM
pub const STATUS_NO_INIT: BinderStatus = -19; // -ENODEV
pub const STATUS_ALREADY_EXISTS: BinderStatus = -17; // -EEXIST
pub const STATUS_DEAD_OBJECT: BinderStatus = -32; // -EPIPE
pub const STATUS_FAILED_TRANSACTION: BinderStatus = STATUS_UNKNOWN_ERROR + 2;
pub const STATUS_BAD_INDEX: BinderStatus = -75; // -EOVERFLOW
pub const STATUS_NOT_ENOUGH_DATA: BinderStatus = -61; // -ENODATA
pub const STATUS_WOULD_BLOCK: BinderStatus = -11; // -EWOULDBLOCK
pub const STATUS_TIMED_OUT: BinderStatus = -110; // -ETIMEDOUT
pub const STATUS_UNKNOWN_TRANSACTION: BinderStatus = -74; // -EBADMSG
pub const STATUS_FDS_NOT_ALLOWED: BinderStatus = STATUS_UNKNOWN_ERROR + 7;
pub const STATUS_UNEXPECTED_NULL: BinderStatus = STATUS_UNKNOWN_ERROR + 8;

// ---------------------------------------------------------------------------
// Top-level AIDL binder_exception_t constants (binder_status.h)
// ---------------------------------------------------------------------------

pub const EX_NONE: BinderException = 0;
pub const EX_SECURITY: BinderException = -1;
pub const EX_BAD_PARCELABLE: BinderException = -2;
pub const EX_ILLEGAL_ARGUMENT: BinderException = -3;
pub const EX_NULL_POINTER: BinderException = -4;
pub const EX_ILLEGAL_STATE: BinderException = -5;
pub const EX_NETWORK_MAIN_THREAD: BinderException = -6;
pub const EX_UNSUPPORTED_OPERATION: BinderException = -7;
pub const EX_SERVICE_SPECIFIC: BinderException = -8;
pub const EX_PARCELABLE: BinderException = -9;
pub const EX_TRANSACTION_FAILED: BinderException = -129;

// ---------------------------------------------------------------------------
// Callback typedefs matching <android/binder_*.h>
// ---------------------------------------------------------------------------

pub type AIBinderClassOnCreate = unsafe extern "C" fn(args: *mut c_void) -> *mut c_void;
pub type AIBinderClassOnDestroy = unsafe extern "C" fn(user_data: *mut c_void);
pub type AIBinderClassOnTransact = unsafe extern "C" fn(
    binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus;
pub type AIBinderOnDump = unsafe extern "C" fn(
    binder: *mut AIBinder,
    fd: c_int,
    args: *mut *const c_char,
    num_args: u32,
) -> BinderStatus;

pub type AIBinderDeathRecipientOnBinderDied = unsafe extern "C" fn(cookie: *mut c_void);
pub type AIBinderDeathRecipientOnBinderUnlinked = unsafe extern "C" fn(cookie: *mut c_void);

pub type AParcelStringAllocator = unsafe extern "C" fn(
    string_data: *mut c_void,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool;

pub type AParcelStringArrayAllocator =
    unsafe extern "C" fn(array_data: *mut c_void, length: i32) -> bool;

pub type AParcelStringArrayElementAllocator = unsafe extern "C" fn(
    array_data: *mut c_void,
    index: usize,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool;

pub type AParcelStringArrayElementGetter = unsafe extern "C" fn(
    array_data: *const c_void,
    index: usize,
    out_length: *mut i32,
) -> *const c_char;

pub type AParcelByteArrayAllocator = unsafe extern "C" fn(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i8,
) -> bool;

pub type AParcelInt32ArrayAllocator = unsafe extern "C" fn(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i32,
) -> bool;

pub type AParcelInt64ArrayAllocator = unsafe extern "C" fn(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i64,
) -> bool;

// ---------------------------------------------------------------------------
// Raw extern "C" declarations for libbinder_ndk.so
// ---------------------------------------------------------------------------

#[link(name = "binder_ndk")]
unsafe extern "C" {
    // AIBinder_Class & AIBinder lifecycle
    pub fn AIBinder_Class_define(
        interface_descriptor: *const c_char,
        on_create: AIBinderClassOnCreate,
        on_destroy: AIBinderClassOnDestroy,
        on_transact: AIBinderClassOnTransact,
    ) -> *mut AIBinder_Class;
    pub fn AIBinder_Class_setOnDump(clazz: *mut AIBinder_Class, on_dump: AIBinderOnDump);
    pub fn AIBinder_new(clazz: *const AIBinder_Class, args: *mut c_void) -> *mut AIBinder;
    pub fn AIBinder_incStrong(binder: *mut AIBinder);
    pub fn AIBinder_decStrong(binder: *mut AIBinder);
    pub fn AIBinder_getUserData(binder: *mut AIBinder) -> *mut c_void;
    pub fn AIBinder_associateClass(binder: *mut AIBinder, clazz: *const AIBinder_Class) -> bool;
    pub fn AIBinder_isAlive(binder: *const AIBinder) -> bool;
    pub fn AIBinder_isRemote(binder: *const AIBinder) -> bool;
    pub fn AIBinder_markVintfStability(binder: *mut AIBinder);

    // Caller identity
    pub fn AIBinder_getCallingUid() -> u32;
    pub fn AIBinder_getCallingPid() -> i32;

    // Outgoing transactions
    pub fn AIBinder_prepareTransaction(
        binder: *mut AIBinder,
        in_parcel: *mut *mut AParcel,
    ) -> BinderStatus;
    pub fn AIBinder_transact(
        binder: *mut AIBinder,
        code: TransactionCode,
        in_parcel: *mut *mut AParcel,
        out_parcel: *mut *mut AParcel,
        flags: BinderFlags,
    ) -> BinderStatus;

    // Death recipients
    pub fn AIBinder_DeathRecipient_new(
        on_binder_died: AIBinderDeathRecipientOnBinderDied,
    ) -> *mut AIBinder_DeathRecipient;
    pub fn AIBinder_DeathRecipient_setOnUnlinked(
        recipient: *mut AIBinder_DeathRecipient,
        on_unlinked: AIBinderDeathRecipientOnBinderUnlinked,
    );
    pub fn AIBinder_DeathRecipient_delete(recipient: *mut AIBinder_DeathRecipient);
    pub fn AIBinder_linkToDeath(
        binder: *mut AIBinder,
        recipient: *mut AIBinder_DeathRecipient,
        cookie: *mut c_void,
    ) -> BinderStatus;
    pub fn AIBinder_unlinkToDeath(
        binder: *mut AIBinder,
        recipient: *mut AIBinder_DeathRecipient,
        cookie: *mut c_void,
    ) -> BinderStatus;

    // ServiceManager
    pub fn AServiceManager_addService(
        binder: *mut AIBinder,
        instance: *const c_char,
    ) -> BinderException;
    pub fn AServiceManager_getService(instance: *const c_char) -> *mut AIBinder;
    pub fn AServiceManager_checkService(instance: *const c_char) -> *mut AIBinder;
    pub fn AServiceManager_waitForService(instance: *const c_char) -> *mut AIBinder;

    // Binder process threadpool
    pub fn ABinderProcess_startThreadPool();
    pub fn ABinderProcess_joinThreadPool();
    pub fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    pub fn ABinderProcess_disableBackgroundScheduling(disable: bool);

    // AParcel lifecycle & positioning
    pub fn AParcel_delete(parcel: *mut AParcel);
    pub fn AParcel_getDataPosition(parcel: *const AParcel) -> i32;
    pub fn AParcel_setDataPosition(parcel: *const AParcel, position: i32) -> BinderStatus;
    pub fn AParcel_getDataSize(parcel: *const AParcel) -> i32;

    // AParcel primitives
    pub fn AParcel_writeInt32(parcel: *mut AParcel, value: i32) -> BinderStatus;
    pub fn AParcel_readInt32(parcel: *const AParcel, value: *mut i32) -> BinderStatus;
    pub fn AParcel_writeInt64(parcel: *mut AParcel, value: i64) -> BinderStatus;
    pub fn AParcel_readInt64(parcel: *const AParcel, value: *mut i64) -> BinderStatus;
    pub fn AParcel_writeBool(parcel: *mut AParcel, value: bool) -> BinderStatus;
    pub fn AParcel_readBool(parcel: *const AParcel, value: *mut bool) -> BinderStatus;
    pub fn AParcel_writeByte(parcel: *mut AParcel, value: i8) -> BinderStatus;
    pub fn AParcel_readByte(parcel: *const AParcel, value: *mut i8) -> BinderStatus;

    // AParcel strings & string arrays
    pub fn AParcel_writeString(
        parcel: *mut AParcel,
        string: *const c_char,
        length: i32,
    ) -> BinderStatus;
    pub fn AParcel_readString(
        parcel: *const AParcel,
        string_data: *mut c_void,
        allocator: AParcelStringAllocator,
    ) -> BinderStatus;
    pub fn AParcel_writeStringArray(
        parcel: *mut AParcel,
        array_data: *const c_void,
        length: i32,
        getter: AParcelStringArrayElementGetter,
    ) -> BinderStatus;
    pub fn AParcel_readStringArray(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcelStringArrayAllocator,
        element_allocator: AParcelStringArrayElementAllocator,
    ) -> BinderStatus;

    // AParcel primitive arrays
    pub fn AParcel_writeByteArray(
        parcel: *mut AParcel,
        array_data: *const i8,
        length: i32,
    ) -> BinderStatus;
    pub fn AParcel_readByteArray(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcelByteArrayAllocator,
    ) -> BinderStatus;
    pub fn AParcel_writeInt32Array(
        parcel: *mut AParcel,
        array_data: *const i32,
        length: i32,
    ) -> BinderStatus;
    pub fn AParcel_readInt32Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcelInt32ArrayAllocator,
    ) -> BinderStatus;
    pub fn AParcel_writeInt64Array(
        parcel: *mut AParcel,
        array_data: *const i64,
        length: i32,
    ) -> BinderStatus;
    pub fn AParcel_readInt64Array(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: AParcelInt64ArrayAllocator,
    ) -> BinderStatus;

    // AParcel binders, FDs, and status headers
    pub fn AParcel_writeStrongBinder(
        parcel: *mut AParcel,
        binder: *mut AIBinder,
    ) -> BinderStatus;
    pub fn AParcel_readStrongBinder(
        parcel: *const AParcel,
        binder: *mut *mut AIBinder,
    ) -> BinderStatus;
    pub fn AParcel_writeParcelFileDescriptor(parcel: *mut AParcel, fd: c_int) -> BinderStatus;
    pub fn AParcel_readParcelFileDescriptor(
        parcel: *const AParcel,
        fd: *mut c_int,
    ) -> BinderStatus;
    pub fn AParcel_writeStatusHeader(
        parcel: *mut AParcel,
        status: *const AStatus,
    ) -> BinderStatus;
    pub fn AParcel_readStatusHeader(
        parcel: *const AParcel,
        status: *mut *mut AStatus,
    ) -> BinderStatus;

    // AStatus lifecycle & queries
    pub fn AStatus_newOk() -> *mut AStatus;
    pub fn AStatus_fromExceptionCode(exception: BinderException) -> *mut AStatus;
    pub fn AStatus_fromExceptionCodeWithMessage(
        exception: BinderException,
        message: *const c_char,
    ) -> *mut AStatus;
    pub fn AStatus_fromServiceSpecificError(service_specific: i32) -> *mut AStatus;
    pub fn AStatus_fromServiceSpecificErrorWithMessage(
        service_specific: i32,
        message: *const c_char,
    ) -> *mut AStatus;
    pub fn AStatus_fromStatus(status: BinderStatus) -> *mut AStatus;
    pub fn AStatus_isOk(status: *const AStatus) -> bool;
    pub fn AStatus_getExceptionCode(status: *const AStatus) -> BinderException;
    pub fn AStatus_getServiceSpecificError(status: *const AStatus) -> i32;
    pub fn AStatus_getStatus(status: *const AStatus) -> BinderStatus;
    pub fn AStatus_getMessage(status: *const AStatus) -> *const c_char;
    pub fn AStatus_delete(status: *mut AStatus);
}

// ---------------------------------------------------------------------------
// Safe RAII wrappers
// ---------------------------------------------------------------------------

/// Owned strong reference to an `AIBinder`. Calls `AIBinder_decStrong` on drop.
pub struct StrongBinder {
    ptr: NonNull<AIBinder>,
}

// SAFETY: `AIBinder` refcounts and transactions are thread-safe in libbinder_ndk.
unsafe impl Send for StrongBinder {}
unsafe impl Sync for StrongBinder {}

impl StrongBinder {
    /// Takes ownership of a raw `AIBinder*` that already has a strong refcount
    /// (e.g. from `AIBinder_new`, `AServiceManager_getService`, or `AParcel_readStrongBinder`).
    ///
    /// # Safety
    /// `ptr` must either be null or a valid `AIBinder*` with +1 strong refcount owned by caller.
    pub unsafe fn from_raw(ptr: *mut AIBinder) -> Option<Self> {
        NonNull::new(ptr).map(|ptr| Self { ptr })
    }

    /// Borrows the raw `AIBinder*` without changing its refcount.
    #[inline]
    pub fn as_ptr(&self) -> *mut AIBinder {
        self.ptr.as_ptr()
    }

    /// Marks this local binder with VINTF stability (`@VintfStability`).
    pub fn mark_vintf_stability(&self) {
        // SAFETY: `self.ptr` is a valid live `AIBinder`.
        unsafe { AIBinder_markVintfStability(self.ptr.as_ptr()) }
    }

    /// Returns whether the binder is still known to be alive.
    pub fn is_alive(&self) -> bool {
        // SAFETY: `self.ptr` is a valid `AIBinder`.
        unsafe { AIBinder_isAlive(self.ptr.as_ptr()) }
    }

    /// Registers this binder with `servicemanager` under `instance`.
    pub fn add_service(&self, instance: &str) -> Result<(), BinderException> {
        let c_inst = CString::new(instance).map_err(|_| EX_ILLEGAL_ARGUMENT)?;
        // SAFETY: `self.ptr` and `c_inst` are valid for the duration of the call.
        let ex = unsafe { AServiceManager_addService(self.ptr.as_ptr(), c_inst.as_ptr()) };
        if ex == EX_NONE {
            Ok(())
        } else {
            Err(ex)
        }
    }
}

impl Clone for StrongBinder {
    fn clone(&self) -> Self {
        // SAFETY: `self.ptr` has at least one live strong reference.
        unsafe { AIBinder_incStrong(self.ptr.as_ptr()) };
        Self { ptr: self.ptr }
    }
}

impl Drop for StrongBinder {
    fn drop(&mut self) {
        // SAFETY: Matches the owned strong refcount held by this `StrongBinder`.
        unsafe { AIBinder_decStrong(self.ptr.as_ptr()) };
    }
}

/// Owned `AStatus*` wrapper. Calls `AStatus_delete` on drop.
pub struct Status {
    ptr: NonNull<AStatus>,
}

impl Status {
    pub fn ok() -> Self {
        // SAFETY: `AStatus_newOk` returns a newly allocated non-null `AStatus*`.
        let ptr = unsafe { AStatus_newOk() };
        Self {
            ptr: NonNull::new(ptr).expect("AStatus_newOk returned null"),
        }
    }

    pub fn from_exception(code: BinderException) -> Self {
        // SAFETY: `AStatus_fromExceptionCode` returns a newly allocated `AStatus*`.
        let ptr = unsafe { AStatus_fromExceptionCode(code) };
        Self {
            ptr: NonNull::new(ptr).expect("AStatus_fromExceptionCode returned null"),
        }
    }

    pub fn from_exception_msg(code: BinderException, msg: &str) -> Self {
        let c_msg = CString::new(msg).unwrap_or_else(|_| CString::new("error").unwrap());
        // SAFETY: `c_msg` is a valid NUL-terminated string.
        let ptr = unsafe { AStatus_fromExceptionCodeWithMessage(code, c_msg.as_ptr()) };
        Self {
            ptr: NonNull::new(ptr).expect("AStatus_fromExceptionCodeWithMessage returned null"),
        }
    }

    pub fn from_service_specific(code: i32) -> Self {
        // SAFETY: `AStatus_fromServiceSpecificError` returns a newly allocated `AStatus*`.
        let ptr = unsafe { AStatus_fromServiceSpecificError(code) };
        Self {
            ptr: NonNull::new(ptr).expect("AStatus_fromServiceSpecificError returned null"),
        }
    }

    pub fn from_service_specific_msg(code: i32, msg: &str) -> Self {
        let c_msg = CString::new(msg).unwrap_or_else(|_| CString::new("error").unwrap());
        // SAFETY: `c_msg` is a valid NUL-terminated string.
        let ptr = unsafe { AStatus_fromServiceSpecificErrorWithMessage(code, c_msg.as_ptr()) };
        Self {
            ptr: NonNull::new(ptr)
                .expect("AStatus_fromServiceSpecificErrorWithMessage returned null"),
        }
    }

    pub fn from_status(status: BinderStatus) -> Self {
        // SAFETY: `AStatus_fromStatus` returns a newly allocated `AStatus*`.
        let ptr = unsafe { AStatus_fromStatus(status) };
        Self {
            ptr: NonNull::new(ptr).expect("AStatus_fromStatus returned null"),
        }
    }

    /// Converts a negative POSIX errno (or 0) into `EX_NONE` or `EX_SERVICE_SPECIFIC(-err)`.
    /// Mirrors `statusFromErrcode()` in `system/netd/include/binder_utils/BinderUtil.h`.
    pub fn from_errcode(ret: i32) -> Self {
        if ret == 0 {
            Self::ok()
        } else {
            let positive = ret.saturating_neg();
            Self::from_service_specific(positive)
        }
    }

    #[inline]
    pub fn is_ok(&self) -> bool {
        // SAFETY: `self.ptr` is a valid `AStatus`.
        unsafe { AStatus_isOk(self.ptr.as_ptr()) }
    }

    #[inline]
    pub fn exception_code(&self) -> BinderException {
        // SAFETY: `self.ptr` is a valid `AStatus`.
        unsafe { AStatus_getExceptionCode(self.ptr.as_ptr()) }
    }

    #[inline]
    pub fn service_specific_error(&self) -> i32 {
        // SAFETY: `self.ptr` is a valid `AStatus`.
        unsafe { AStatus_getServiceSpecificError(self.ptr.as_ptr()) }
    }

    pub fn message(&self) -> String {
        // SAFETY: `AStatus_getMessage` returns a valid NUL-terminated string owned by `self.ptr`.
        let p = unsafe { AStatus_getMessage(self.ptr.as_ptr()) };
        if p.is_null() {
            String::new()
        } else {
            // SAFETY: `p` is non-null and NUL-terminated for lifetime of `self`.
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        }
    }

    #[inline]
    pub fn as_ptr(&self) -> *const AStatus {
        self.ptr.as_ptr()
    }
}

impl Drop for Status {
    fn drop(&mut self) {
        // SAFETY: Matches the owned `AStatus*` allocation.
        unsafe { AStatus_delete(self.ptr.as_ptr()) };
    }
}

/// Owned `AIBinder_DeathRecipient*` wrapper. Calls `AIBinder_DeathRecipient_delete` on drop.
pub struct DeathRecipient {
    ptr: NonNull<AIBinder_DeathRecipient>,
}

// SAFETY: `AIBinder_DeathRecipient` is thread-safe in libbinder_ndk.
unsafe impl Send for DeathRecipient {}
unsafe impl Sync for DeathRecipient {}

impl DeathRecipient {
    pub fn new(
        on_died: AIBinderDeathRecipientOnBinderDied,
        on_unlinked: Option<AIBinderDeathRecipientOnBinderUnlinked>,
    ) -> Option<Self> {
        // SAFETY: `on_died` is a valid `extern "C"` function pointer.
        let ptr = NonNull::new(unsafe { AIBinder_DeathRecipient_new(on_died) })?;
        if let Some(cb) = on_unlinked {
            // SAFETY: `ptr` is freshly created and not yet linked.
            unsafe { AIBinder_DeathRecipient_setOnUnlinked(ptr.as_ptr(), cb) };
        }
        Some(Self { ptr })
    }

    /// Links `binder` to this death recipient with `cookie`.
    ///
    /// # Safety
    /// `cookie` must remain valid until `on_unlinked` is invoked (or forever if static).
    pub unsafe fn link(&self, binder: &StrongBinder, cookie: *mut c_void) -> BinderStatus {
        // SAFETY: `binder` and `self.ptr` are valid; caller upholds `cookie` lifetime.
        unsafe { AIBinder_linkToDeath(binder.as_ptr(), self.ptr.as_ptr(), cookie) }
    }

    /// Unlinks `binder` from this death recipient.
    ///
    /// # Safety
    /// `cookie` must match the exact pointer passed to [`Self::link`].
    pub unsafe fn unlink(&self, binder: &StrongBinder, cookie: *mut c_void) -> BinderStatus {
        // SAFETY: `binder` and `self.ptr` are valid.
        unsafe { AIBinder_unlinkToDeath(binder.as_ptr(), self.ptr.as_ptr(), cookie) }
    }
}

impl Drop for DeathRecipient {
    fn drop(&mut self) {
        // SAFETY: Matches the owned `AIBinder_DeathRecipient*`.
        unsafe { AIBinder_DeathRecipient_delete(self.ptr.as_ptr()) };
    }
}

// ---------------------------------------------------------------------------
// Caller identity & Process helpers
// ---------------------------------------------------------------------------

#[inline]
pub fn calling_uid() -> u32 {
    // SAFETY: `AIBinder_getCallingUid` is thread-safe and has no preconditions.
    unsafe { AIBinder_getCallingUid() }
}

#[inline]
pub fn calling_pid() -> i32 {
    // SAFETY: `AIBinder_getCallingPid` is thread-safe and has no preconditions.
    unsafe { AIBinder_getCallingPid() }
}

pub fn get_service(instance: &str) -> Option<StrongBinder> {
    let c_inst = CString::new(instance).ok()?;
    // SAFETY: `AServiceManager_getService` returns a new strong ref or null.
    unsafe { StrongBinder::from_raw(AServiceManager_getService(c_inst.as_ptr())) }
}

pub fn check_service(instance: &str) -> Option<StrongBinder> {
    let c_inst = CString::new(instance).ok()?;
    // SAFETY: `AServiceManager_checkService` returns a new strong ref or null.
    unsafe { StrongBinder::from_raw(AServiceManager_checkService(c_inst.as_ptr())) }
}

pub fn start_thread_pool() {
    // SAFETY: Process-wide threadpool startup.
    unsafe { ABinderProcess_startThreadPool() }
}

pub fn join_thread_pool() {
    // SAFETY: Joins current thread to the binder threadpool (blocks forever).
    unsafe { ABinderProcess_joinThreadPool() }
}

pub fn set_thread_pool_max_threads(num_threads: u32) -> bool {
    // SAFETY: Process-wide threadpool configuration.
    unsafe { ABinderProcess_setThreadPoolMaxThreadCount(num_threads) }
}

pub fn disable_background_scheduling(disable: bool) {
    // SAFETY: Process-wide binder scheduling hint.
    unsafe { ABinderProcess_disableBackgroundScheduling(disable) }
}

// ---------------------------------------------------------------------------
// AParcel read/write helpers
// ---------------------------------------------------------------------------

/// Writes an `AStatus` header to `out`.
///
/// # Safety
/// `out` must be a valid writable `AParcel*`.
#[inline]
pub unsafe fn parcel_write_status(out: *mut AParcel, status: &Status) -> BinderStatus {
    // SAFETY: Caller guarantees `out` is valid; `status.as_ptr()` is valid.
    unsafe { AParcel_writeStatusHeader(out, status.as_ptr()) }
}

/// Writes an `EX_NONE` OK header to `out`.
///
/// # Safety
/// `out` must be a valid writable `AParcel*`.
#[inline]
pub unsafe fn parcel_write_ok(out: *mut AParcel) -> BinderStatus {
    let ok = Status::ok();
    // SAFETY: Caller guarantees `out` is valid.
    unsafe { parcel_write_status(out, &ok) }
}

/// Reads an `i32` from `parcel`.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
#[inline]
pub unsafe fn parcel_read_i32(parcel: *const AParcel) -> Result<i32, BinderStatus> {
    let mut v = 0i32;
    // SAFETY: Caller guarantees `parcel` is valid.
    let rc = unsafe { AParcel_readInt32(parcel, &mut v) };
    if rc == STATUS_OK { Ok(v) } else { Err(rc) }
}

/// Writes an `i32` to `parcel`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
#[inline]
pub unsafe fn parcel_write_i32(parcel: *mut AParcel, v: i32) -> BinderStatus {
    // SAFETY: Caller guarantees `parcel` is valid.
    unsafe { AParcel_writeInt32(parcel, v) }
}

/// Reads an `i64` from `parcel`.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
#[inline]
pub unsafe fn parcel_read_i64(parcel: *const AParcel) -> Result<i64, BinderStatus> {
    let mut v = 0i64;
    // SAFETY: Caller guarantees `parcel` is valid.
    let rc = unsafe { AParcel_readInt64(parcel, &mut v) };
    if rc == STATUS_OK { Ok(v) } else { Err(rc) }
}

/// Writes an `i64` to `parcel`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
#[inline]
pub unsafe fn parcel_write_i64(parcel: *mut AParcel, v: i64) -> BinderStatus {
    // SAFETY: Caller guarantees `parcel` is valid.
    unsafe { AParcel_writeInt64(parcel, v) }
}

/// Reads a `bool` from `parcel`.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
#[inline]
pub unsafe fn parcel_read_bool(parcel: *const AParcel) -> Result<bool, BinderStatus> {
    let mut v = false;
    // SAFETY: Caller guarantees `parcel` is valid.
    let rc = unsafe { AParcel_readBool(parcel, &mut v) };
    if rc == STATUS_OK { Ok(v) } else { Err(rc) }
}

/// Writes a `bool` to `parcel`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
#[inline]
pub unsafe fn parcel_write_bool(parcel: *mut AParcel, v: bool) -> BinderStatus {
    // SAFETY: Caller guarantees `parcel` is valid.
    unsafe { AParcel_writeBool(parcel, v) }
}

/// Reads a `ParcelFileDescriptor` (`RawFd`) from `parcel`. Caller owns the FD.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
#[inline]
pub unsafe fn parcel_read_fd(parcel: *const AParcel) -> Result<RawFd, BinderStatus> {
    let mut fd: c_int = -1;
    // SAFETY: Caller guarantees `parcel` is valid.
    let rc = unsafe { AParcel_readParcelFileDescriptor(parcel, &mut fd) };
    if rc == STATUS_OK { Ok(fd) } else { Err(rc) }
}

/// Reads a strong binder from `parcel`.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
#[inline]
pub unsafe fn parcel_read_binder(
    parcel: *const AParcel,
) -> Result<Option<StrongBinder>, BinderStatus> {
    let mut raw: *mut AIBinder = ptr::null_mut();
    // SAFETY: Caller guarantees `parcel` is valid.
    let rc = unsafe { AParcel_readStrongBinder(parcel, &mut raw) };
    if rc == STATUS_OK {
        // SAFETY: `AParcel_readStrongBinder` transfers +1 strong ref to caller.
        Ok(unsafe { StrongBinder::from_raw(raw) })
    } else {
        Err(rc)
    }
}

/// Writes a strong binder (or null) to `parcel`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
#[inline]
pub unsafe fn parcel_write_binder(
    parcel: *mut AParcel,
    binder: Option<&StrongBinder>,
) -> BinderStatus {
    let raw = binder.map_or(ptr::null_mut(), StrongBinder::as_ptr);
    // SAFETY: Caller guarantees `parcel` is valid.
    unsafe { AParcel_writeStrongBinder(parcel, raw) }
}

unsafe extern "C" fn string_allocator(
    data: *mut c_void,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool {
    if data.is_null() {
        return false;
    }
    // SAFETY: `data` points to a valid `Vec<u8>` owned by `parcel_read_string`.
    let out = unsafe { &mut *(data as *mut Vec<u8>) };
    if length < 0 {
        out.clear();
        if !buffer.is_null() {
            // SAFETY: `buffer` is non-null.
            unsafe { *buffer = ptr::null_mut() };
        }
        return true;
    }
    out.resize(length as usize, 0);
    if !buffer.is_null() {
        // SAFETY: `buffer` is non-null and `out` has `length` writable bytes.
        unsafe { *buffer = out.as_mut_ptr().cast::<c_char>() };
    }
    true
}

/// Reads a UTF-8 string from `parcel` (null strings decode as empty string).
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
pub unsafe fn parcel_read_string(parcel: *const AParcel) -> Result<String, BinderStatus> {
    let mut buf: Vec<u8> = Vec::new();
    // SAFETY: `buf` lives for the entire `AParcel_readString` call.
    let rc = unsafe {
        AParcel_readString(
            parcel,
            (&mut buf as *mut Vec<u8>).cast::<c_void>(),
            string_allocator,
        )
    };
    if rc != STATUS_OK {
        return Err(rc);
    }
    // `AParcel_readString` includes the trailing NUL byte in `length`.
    if buf.last() == Some(&0) {
        buf.pop();
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Writes a UTF-8 string to `parcel`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
pub unsafe fn parcel_write_string(parcel: *mut AParcel, s: &str) -> BinderStatus {
    let Ok(len) = i32::try_from(s.len()) else {
        return STATUS_BAD_VALUE;
    };
    // SAFETY: `AParcel_writeString` reads `length` bytes from `s.as_ptr()`.
    unsafe { AParcel_writeString(parcel, s.as_ptr().cast::<c_char>(), len) }
}

unsafe extern "C" fn string_array_allocator(data: *mut c_void, length: i32) -> bool {
    if data.is_null() {
        return false;
    }
    // SAFETY: `data` points to `Vec<Vec<u8>>` owned by `parcel_read_string_array`.
    let out = unsafe { &mut *(data as *mut Vec<Vec<u8>>) };
    if length < 0 {
        out.clear();
        return true;
    }
    out.resize_with(length as usize, Vec::new);
    true
}

unsafe extern "C" fn string_array_elem_allocator(
    data: *mut c_void,
    index: usize,
    length: i32,
    buffer: *mut *mut c_char,
) -> bool {
    if data.is_null() {
        return false;
    }
    // SAFETY: `data` points to `Vec<Vec<u8>>` resized by `string_array_allocator`.
    let out = unsafe { &mut *(data as *mut Vec<Vec<u8>>) };
    let Some(slot) = out.get_mut(index) else {
        return false;
    };
    if length < 0 {
        slot.clear();
        if !buffer.is_null() {
            // SAFETY: `buffer` is non-null.
            unsafe { *buffer = ptr::null_mut() };
        }
        return true;
    }
    slot.resize(length as usize, 0);
    if !buffer.is_null() {
        // SAFETY: `buffer` is non-null and `slot` has `length` writable bytes.
        unsafe { *buffer = slot.as_mut_ptr().cast::<c_char>() };
    }
    true
}

/// Reads a `String[]` from `parcel`.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
pub unsafe fn parcel_read_string_array(
    parcel: *const AParcel,
) -> Result<Vec<String>, BinderStatus> {
    let mut raw: Vec<Vec<u8>> = Vec::new();
    // SAFETY: `raw` lives for the entire `AParcel_readStringArray` call.
    let rc = unsafe {
        AParcel_readStringArray(
            parcel,
            (&mut raw as *mut Vec<Vec<u8>>).cast::<c_void>(),
            string_array_allocator,
            string_array_elem_allocator,
        )
    };
    if rc != STATUS_OK {
        return Err(rc);
    }
    let mut out = Vec::with_capacity(raw.len());
    for mut item in raw {
        if item.last() == Some(&0) {
            item.pop();
        }
        out.push(String::from_utf8_lossy(&item).into_owned());
    }
    Ok(out)
}

unsafe extern "C" fn string_array_getter(
    data: *const c_void,
    index: usize,
    out_length: *mut i32,
) -> *const c_char {
    if data.is_null() || out_length.is_null() {
        return ptr::null();
    }
    // SAFETY: `data` points to `&[String]` owned by `parcel_write_string_array`.
    let slice = unsafe { &*(data as *const &[String]) };
    let Some(s) = slice.get(index) else {
        // SAFETY: `out_length` is non-null.
        unsafe { *out_length = -1 };
        return ptr::null();
    };
    // SAFETY: `out_length` is non-null.
    unsafe { *out_length = s.len() as i32 };
    s.as_ptr().cast::<c_char>()
}

/// Writes a `String[]` to `parcel`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
pub unsafe fn parcel_write_string_array(parcel: *mut AParcel, items: &[String]) -> BinderStatus {
    let Ok(len) = i32::try_from(items.len()) else {
        return STATUS_BAD_VALUE;
    };
    let slice_ref: &[String] = items;
    // SAFETY: `slice_ref` lives for the duration of `AParcel_writeStringArray`.
    unsafe {
        AParcel_writeStringArray(
            parcel,
            (&slice_ref as *const &[String]).cast::<c_void>(),
            len,
            string_array_getter,
        )
    }
}

unsafe extern "C" fn byte_array_allocator(
    data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i8,
) -> bool {
    if data.is_null() {
        return false;
    }
    // SAFETY: `data` points to `Vec<u8>`.
    let out = unsafe { &mut *(data as *mut Vec<u8>) };
    if length <= 0 {
        out.clear();
        if !out_buffer.is_null() {
            // SAFETY: `out_buffer` is non-null.
            unsafe { *out_buffer = ptr::null_mut() };
        }
        return true;
    }
    out.resize(length as usize, 0);
    if !out_buffer.is_null() {
        // SAFETY: `out_buffer` is non-null.
        unsafe { *out_buffer = out.as_mut_ptr().cast::<i8>() };
    }
    true
}

/// Reads a `byte[]` from `parcel`.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
pub unsafe fn parcel_read_byte_array(parcel: *const AParcel) -> Result<Vec<u8>, BinderStatus> {
    let mut out: Vec<u8> = Vec::new();
    // SAFETY: `out` lives for the entire `AParcel_readByteArray` call.
    let rc = unsafe {
        AParcel_readByteArray(
            parcel,
            (&mut out as *mut Vec<u8>).cast::<c_void>(),
            byte_array_allocator,
        )
    };
    if rc == STATUS_OK { Ok(out) } else { Err(rc) }
}

unsafe extern "C" fn int32_array_allocator(
    data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i32,
) -> bool {
    if data.is_null() {
        return false;
    }
    // SAFETY: `data` points to `Vec<i32>`.
    let out = unsafe { &mut *(data as *mut Vec<i32>) };
    if length <= 0 {
        out.clear();
        if !out_buffer.is_null() {
            // SAFETY: `out_buffer` is non-null.
            unsafe { *out_buffer = ptr::null_mut() };
        }
        return true;
    }
    out.resize(length as usize, 0);
    if !out_buffer.is_null() {
        // SAFETY: `out_buffer` is non-null.
        unsafe { *out_buffer = out.as_mut_ptr() };
    }
    true
}

/// Reads an `int[]` from `parcel`.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
pub unsafe fn parcel_read_i32_array(parcel: *const AParcel) -> Result<Vec<i32>, BinderStatus> {
    let mut out: Vec<i32> = Vec::new();
    // SAFETY: `out` lives for the entire `AParcel_readInt32Array` call.
    let rc = unsafe {
        AParcel_readInt32Array(
            parcel,
            (&mut out as *mut Vec<i32>).cast::<c_void>(),
            int32_array_allocator,
        )
    };
    if rc == STATUS_OK { Ok(out) } else { Err(rc) }
}

/// Writes an `int[]` to `parcel`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
pub unsafe fn parcel_write_i32_array(parcel: *mut AParcel, items: &[i32]) -> BinderStatus {
    let Ok(len) = i32::try_from(items.len()) else {
        return STATUS_BAD_VALUE;
    };
    // SAFETY: `items.as_ptr()` is valid for `len` `i32`s.
    unsafe { AParcel_writeInt32Array(parcel, items.as_ptr(), len) }
}

/// Writes a `long[]` to `parcel`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
pub unsafe fn parcel_write_i64_array(parcel: *mut AParcel, items: &[i64]) -> BinderStatus {
    let Ok(len) = i32::try_from(items.len()) else {
        return STATUS_BAD_VALUE;
    };
    // SAFETY: `items.as_ptr()` is valid for `len` `i64`s.
    unsafe { AParcel_writeInt64Array(parcel, items.as_ptr(), len) }
}

/// Reads a structured AIDL parcelable framed with `(non_null_flag: i32, size: i32, fields...)`.
///
/// # Safety
/// `parcel` must be a valid readable `AParcel*`.
pub unsafe fn parcel_read_parcelable<T>(
    parcel: *const AParcel,
    read_fields: impl FnOnce(*const AParcel, i32) -> Result<T, BinderStatus>,
) -> Result<Option<T>, BinderStatus> {
    // SAFETY: Caller guarantees `parcel` is valid.
    let present = unsafe { parcel_read_i32(parcel) }?;
    if present == 0 {
        return Ok(None);
    }
    // SAFETY: Caller guarantees `parcel` is valid.
    let start_pos = unsafe { AParcel_getDataPosition(parcel) };
    // SAFETY: Caller guarantees `parcel` is valid.
    let parcelable_size = unsafe { parcel_read_i32(parcel) }?;
    if parcelable_size < 4 {
        return Err(STATUS_BAD_VALUE);
    }
    let end_pos = start_pos
        .checked_add(parcelable_size)
        .ok_or(STATUS_BAD_VALUE)?;
    let val = read_fields(parcel, end_pos)?;
    // SAFETY: Advance cursor to exact end of parcelable for forward compatibility.
    let rc = unsafe { AParcel_setDataPosition(parcel, end_pos) };
    if rc != STATUS_OK {
        return Err(rc);
    }
    Ok(Some(val))
}

/// Writes a structured AIDL parcelable framed with `(1i32, size_i32, fields...)`.
///
/// # Safety
/// `parcel` must be a valid writable `AParcel*`.
pub unsafe fn parcel_write_parcelable(
    parcel: *mut AParcel,
    write_fields: impl FnOnce(*mut AParcel) -> BinderStatus,
) -> BinderStatus {
    // SAFETY: Caller guarantees `parcel` is valid.
    let rc = unsafe { parcel_write_i32(parcel, 1) };
    if rc != STATUS_OK {
        return rc;
    }
    // SAFETY: Caller guarantees `parcel` is valid.
    let start_pos = unsafe { AParcel_getDataPosition(parcel) };
    // Placeholder for parcelable byte size.
    // SAFETY: Caller guarantees `parcel` is valid.
    let rc = unsafe { parcel_write_i32(parcel, 0) };
    if rc != STATUS_OK {
        return rc;
    }
    let rc = write_fields(parcel);
    if rc != STATUS_OK {
        return rc;
    }
    // SAFETY: Backpatch parcelable byte size.
    let end_pos = unsafe { AParcel_getDataPosition(parcel) };
    let size = end_pos - start_pos;
    let rc = unsafe { AParcel_setDataPosition(parcel, start_pos) };
    if rc != STATUS_OK {
        return rc;
    }
    let rc = unsafe { parcel_write_i32(parcel, size) };
    if rc != STATUS_OK {
        return rc;
    }
    // SAFETY: Restore write cursor to `end_pos`.
    unsafe { AParcel_setDataPosition(parcel, end_pos) }
}

/// Sends a oneway transaction with no reply parcel.
///
/// # Safety
/// `binder` must be a valid `StrongBinder` already associated with the target class.
pub unsafe fn transact_oneway(
    binder: &StrongBinder,
    code: TransactionCode,
    fill_in: impl FnOnce(*mut AParcel) -> BinderStatus,
) -> BinderStatus {
    let mut in_parcel: *mut AParcel = ptr::null_mut();
    let mut out_parcel: *mut AParcel = ptr::null_mut();
    // SAFETY: Caller guarantees `binder` is valid and associated.
    let rc = unsafe { AIBinder_prepareTransaction(binder.as_ptr(), &mut in_parcel) };
    if rc != STATUS_OK {
        return rc;
    }
    let rc = fill_in(in_parcel);
    if rc != STATUS_OK {
        // SAFETY: `in_parcel` was not consumed by `AIBinder_transact`.
        unsafe { AParcel_delete(in_parcel) };
        return rc;
    }
    // SAFETY: `AIBinder_transact` takes ownership of `in_parcel`.
    let rc = unsafe {
        AIBinder_transact(
            binder.as_ptr(),
            code,
            &mut in_parcel,
            &mut out_parcel,
            FLAG_ONEWAY,
        )
    };
    if !out_parcel.is_null() {
        // SAFETY: `out_parcel` is owned by caller.
        unsafe { AParcel_delete(out_parcel) };
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aidl_transaction_codes_match_ndk() {
        assert_eq!(FIRST_CALL_TRANSACTION, 1);
        assert_eq!(TRANSACTION_GET_INTERFACE_VERSION, 0x00FF_FFFF);
        assert_eq!(TRANSACTION_GET_INTERFACE_HASH, 0x00FF_FFFE);
        assert_eq!(EX_SECURITY, -1);
        assert_eq!(EX_ILLEGAL_STATE, -5);
        assert_eq!(EX_UNSUPPORTED_OPERATION, -7);
        assert_eq!(EX_SERVICE_SPECIFIC, -8);
    }
}
