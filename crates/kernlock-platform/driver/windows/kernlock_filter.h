/**
 * KernLock Security - Windows Filesystem Minifilter Driver (FLTMGR)
 * Header Definition: Structures and Communication Protocols
 */

#ifndef KERNLOCK_FILTER_H
#define KERNLOCK_FILTER_H

#define KERNLOCK_FILTER_PORT_NAME     L"\\KernLockFilterPort"
#define KERNLOCK_FILTER_ALTITUDE      L"325000"

typedef enum _EXECUTION_VERDICT {
    VerdictAllow = 0,
    VerdictBlock = 1,
    VerdictAudit = 2
} EXECUTION_VERDICT;

/* Port connection context protocol.
 * Version 2 adds ConnectionKind so health probes cannot disturb a live
 * production connection. Version 1 (no kind field, Reserved==0) is
 * treated as a production connection for backward compatibility.
 *   Version: 2 = current, 1 = legacy production-only
 *   ConnectionKind: 0 = production, 1 = health probe (must not change
 *     g_StrictMode, must not replace g_ClientPort, must not clear it
 *     on disconnect)
 * Invalid version, unknown kind, NULL context or a short context must
 * be rejected WITHOUT resetting g_StrictMode (previously any of those
 * silently reset Strict mode to 0, i.e. fail-open). */
#define KERNLOCK_PORT_CONTEXT_VERSION 2
#define KERNLOCK_PORT_CONTEXT_VERSION_LEGACY 1
#define KERNLOCK_CONNECTION_PRODUCTION 0
#define KERNLOCK_CONNECTION_PROBE 1

typedef struct _KERNLOCK_PORT_CONTEXT {
    unsigned long Version;        // Context version: 2 (1 = legacy)
    unsigned long StrictMode;     // 1 for Strict mode (fail-closed on disconnect/timeout), 0 for Protection/Audit
    unsigned long ConnectionKind; // 0 = production, 1 = health probe (v2 only)
    unsigned long Reserved;
} KERNLOCK_PORT_CONTEXT, *PKERNLOCK_PORT_CONTEXT;

typedef struct _KERNLOCK_POLICY_UPDATE_MSG {
    unsigned long MessageType; // 1 = PolicyUpdate
    unsigned long StrictMode;  // 1 = Strict, 0 = Protection/Audit
} KERNLOCK_POLICY_UPDATE_MSG, *PKERNLOCK_POLICY_UPDATE_MSG;

#pragma pack(push, 1)

typedef struct _MINIFILTER_MSG_HEADER {
    unsigned __int64 MessageId;
    unsigned long    ProcessId;
    unsigned long    ThreadId;
    unsigned __int64 Timestamp;
} MINIFILTER_MSG_HEADER, *PMINIFILTER_MSG_HEADER;

typedef struct _EXECUTION_REQUEST_MSG {
    MINIFILTER_MSG_HEADER Header;
    unsigned long         DesiredAccess;
    unsigned long         ParentProcessId;
    unsigned __int64      FileId;
    unsigned long         VolumeSerialNumber;
    wchar_t               FilePath[1024];
} EXECUTION_REQUEST_MSG, *PEXECUTION_REQUEST_MSG;

typedef struct _EXECUTION_RESPONSE_MSG {
    unsigned __int64  MessageId;
    EXECUTION_VERDICT Verdict;
    unsigned long     NtStatus;
    char              Reason[256];
} EXECUTION_RESPONSE_MSG, *PEXECUTION_RESPONSE_MSG;

#pragma pack(pop)

#endif // KERNLOCK_FILTER_H
