/**
 * KernLock Security - Windows Filesystem Minifilter Driver (FLTMGR)
 * Header Definition: Structures and Communication Protocols
 */

#ifndef KERNLOCK_FILTER_H
#define KERNLOCK_FILTER_H

#define KERNLOCK_FILTER_PORT_NAME     L"\\KernLockFilterPort"
#define KERNLOCK_FILTER_ALTITUDE      L"325000"

/* Registry configuration, under the driver service key:
 *   HKLM\SYSTEM\CurrentControlSet\Services\KernLockFilter\Parameters
 *   StrictMode       REG_DWORD  0 or 1. Loaded in DriverEntry before
 *                               filtering starts, so a persisted Strict
 *                               configuration fails closed from boot,
 *                               before any daemon connects. Updated
 *                               (persisted) only by an authenticated
 *                               production client.
 *   DaemonImagePath  REG_SZ     Optional. If set, the connecting
 *                               process image must match it (NT device
 *                               path for an exact match; a Win32 path
 *                               such as C:\... is matched as the suffix
 *                               after the drive letter - see README).
 *   DaemonServiceSid REG_SZ     Optional string SID (S-1-...) of the
 *                               daemon service account. If set, that
 *                               SID is added to the port DACL and is
 *                               accepted by ConnectNotify in addition
 *                               to SYSTEM and Administrators.
 * The Parameters key must remain writable only by SYSTEM/Administrators
 * (the default service-key ACL); anyone who can write it can reconfigure
 * authentication, which is equivalent to administrator access. */
#define KERNLOCK_PARAMETERS_SUBKEY    L"\\Parameters"
#define KERNLOCK_REG_STRICT_MODE      L"StrictMode"
#define KERNLOCK_REG_DAEMON_IMAGE     L"DaemonImagePath"
#define KERNLOCK_REG_DAEMON_SID       L"DaemonServiceSid"

typedef enum _EXECUTION_VERDICT {
    VerdictAllow = 0,
    VerdictBlock = 1,
    VerdictAudit = 2
} EXECUTION_VERDICT;

/* Port connection context protocol (unchanged wire format, v2).
 * Version 2 adds ConnectionKind so health probes cannot disturb a live
 * production connection. Legacy v1 contexts are REJECTED: an old daemon
 * must not be able to claim the production slot under weaker rules.
 *   Version: 2 only
 *   ConnectionKind: 0 = production, 1 = health probe (must not change
 *     g_StrictMode, must not replace g_ClientPort, must not clear it
 *     on disconnect, and must not send policy updates)
 *   StrictMode: exactly 0 or 1; Reserved: exactly 0.
 * The context is only a claim: ConnectNotify independently validates
 * the connecting process token (SYSTEM, Administrators group, or the
 * configured daemon service SID) and, if configured, its image path,
 * before honouring either kind. Invalid contexts are rejected WITHOUT
 * touching g_StrictMode or the production client. */
#define KERNLOCK_PORT_CONTEXT_VERSION 2
#define KERNLOCK_CONNECTION_PRODUCTION 0
#define KERNLOCK_CONNECTION_PROBE 1

typedef struct _KERNLOCK_PORT_CONTEXT {
    unsigned long Version;        // Context version: 2 only
    unsigned long StrictMode;     // 1 for Strict mode (fail-closed), 0 for Protection/Audit
    unsigned long ConnectionKind; // 0 = production, 1 = health probe
    unsigned long Reserved;       // Must be 0
} KERNLOCK_PORT_CONTEXT, *PKERNLOCK_PORT_CONTEXT;

/* Message protocol v3. Every message carries an explicit version and
 * type and is size-checked exactly. Execution requests carry a
 * driver-issued monotonic Sequence (== MessageId) and a nonzero Nonce;
 * the verdict reply must echo MessageId, Sequence and Nonce exactly,
 * so a stale, replayed or mismatched reply is rejected. Policy updates
 * carry a client sequence that must strictly increase within one
 * authenticated production connection, so a replayed update (for
 * example an old "clear Strict") is rejected. The nonce is a freshness
 * binding, not a secret: authenticity comes from the authenticated
 * port connection, not from the nonce. */
#define KERNLOCK_MESSAGE_PROTOCOL_VERSION 3
#define KERNLOCK_MSG_POLICY_UPDATE 1
#define KERNLOCK_MSG_EXECUTION_REQUEST 2

typedef struct _KERNLOCK_POLICY_UPDATE_MSG {
    unsigned long    Version;     // KERNLOCK_MESSAGE_PROTOCOL_VERSION
    unsigned long    MessageType; // KERNLOCK_MSG_POLICY_UPDATE
    unsigned long    StrictMode;  // Exactly 0 or 1
    unsigned long    Reserved;    // Must be 0
    unsigned __int64 Sequence;    // Strictly increasing per connection, nonzero
} KERNLOCK_POLICY_UPDATE_MSG, *PKERNLOCK_POLICY_UPDATE_MSG;

#pragma pack(push, 1)

typedef struct _MINIFILTER_MSG_HEADER {
    unsigned __int64 MessageId;
    unsigned long    ProcessId;
    unsigned long    ThreadId;
    unsigned __int64 Timestamp;   // KeQuerySystemTime (FILETIME ticks)
    unsigned long    Version;     // KERNLOCK_MESSAGE_PROTOCOL_VERSION
    unsigned long    MessageType; // KERNLOCK_MSG_EXECUTION_REQUEST
    unsigned __int64 Sequence;    // Monotonic, == MessageId, nonzero
    unsigned __int64 Nonce;       // Driver-issued, nonzero, echoed in reply
} MINIFILTER_MSG_HEADER, *PMINIFILTER_MSG_HEADER;

typedef struct _EXECUTION_REQUEST_MSG {
    MINIFILTER_MSG_HEADER Header;
    unsigned long         DesiredAccess;
    unsigned long         ParentProcessId; // 0 = not available in pre-op
    unsigned __int64      FileId;          // 0 = could not be obtained
    unsigned long         VolumeSerialNumber;
    unsigned long         FileAttributes;  // incl. FILE_ATTRIBUTE_REPARSE_POINT
    unsigned long         ReparseTag;      // Valid if reparse attribute set
    unsigned __int64      FileSize;        // EndOfFile, best effort
    unsigned __int64      LastWriteTime;   // FILETIME ticks, best effort
    wchar_t               FilePath[1024];  // Normalized name, NUL-terminated
} EXECUTION_REQUEST_MSG, *PEXECUTION_REQUEST_MSG;

typedef struct _EXECUTION_RESPONSE_MSG {
    unsigned __int64  MessageId;  // Echo of request MessageId
    unsigned __int64  Sequence;   // Echo of request Sequence
    unsigned __int64  Nonce;      // Echo of request Nonce
    unsigned long     Version;    // KERNLOCK_MESSAGE_PROTOCOL_VERSION
    EXECUTION_VERDICT Verdict;    // Allow/Block/Audit only
    unsigned long     NtStatus;   // STATUS_SUCCESS for Allow/Audit,
                                  // STATUS_ACCESS_DENIED for Block
    unsigned long     Reserved;   // Must be 0
    char              Reason[256];
} EXECUTION_RESPONSE_MSG, *PEXECUTION_RESPONSE_MSG;

#pragma pack(pop)

#endif // KERNLOCK_FILTER_H
