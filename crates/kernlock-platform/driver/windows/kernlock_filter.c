/**
 * KernLock Security - Windows Filesystem Minifilter Driver (FLTMGR)
 * Implementation: Pre-operation execution interception and user-mode verdict communication.
 *
 * Authentication design (see README.md in this directory):
 *   - The communication port DACL grants FLT_PORT_ALL_ACCESS only to
 *     SYSTEM, the Administrators group, and the optional configured
 *     daemon service SID (registry Parameters\DaemonServiceSid).
 *     Everyone else is denied by the object manager at connect time.
 *     (The previous FltBuildDefaultSecurityDescriptor also limited
 *     access to SYSTEM/Administrators; the gap was that ANY such
 *     process could claim the production slot, clear Strict mode and
 *     answer Allow to every verdict, with no identity check.)
 *   - ConnectNotify additionally validates the connecting process:
 *     primary-token user SID is SYSTEM or the configured daemon
 *     service SID, or the token carries the enabled Administrators
 *     group; and if Parameters\DaemonImagePath is configured, the
 *     process image path must match it. Rejection touches no state.
 *   - Exactly one authenticated production client may be connected.
 *     Probe connections are authenticated the same way but can never
 *     change Strict mode, replace the production client, or send
 *     policy updates (enforced by connection cookie in
 *     PortMessageNotify/DisconnectNotify).
 *   - Strict mode is persisted in Parameters\StrictMode, loaded in
 *     DriverEntry before filtering starts (fail-closed from boot if
 *     persisted), and updated only by the authenticated production
 *     client. A failed persist when clearing Strict leaves Strict on.
 *   - Message protocol v3: version/type/exact-size validation,
 *     monotonic policy-update sequences (replay rejected), and
 *     verdict replies must echo the driver-issued message id,
 *     sequence and nonce. Invalid replies deny in every mode.
 *
 * Compilation with Windows Driver Kit (WDK):
 *   msbuild kernlock_filter.vcxproj /p:Configuration=Release /p:Platform=x64
 * Altitude 325000 is a development placeholder in the FSFilter
 * Anti-Virus band (320000-329999); production requires a
 * Microsoft-assigned altitude and WHQL attestation signing.
 * Runtime behaviour is NOT verified in the development environment
 * (no Windows host); see the disposable-VM runbook in README.md.
 */

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>
#include "kernlock_filter.h"

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers")

/* Token group attribute bits (winnt.h values). fltKernel.h does not
 * pull in the header that declares them in kernel mode, so define
 * them if absent; values are the documented SE_GROUP_* constants. */
#ifndef SE_GROUP_ENABLED
#define SE_GROUP_ENABLED 0x00000004L
#endif
#ifndef SE_GROUP_USE_FOR_DENY_ONLY
#define SE_GROUP_USE_FOR_DENY_ONLY 0x00000010L
#endif

#define KERNLOCK_POOL_TAG 0x4B6C4B4B /* 'KlkK' */
#define KERNLOCK_MAX_IMAGE_PATH_CHARS 1024
#define KERNLOCK_MAX_REGISTRY_PATH_CHARS 512

/* ExAllocatePool2/POOL_FLAG_* require NTDDI >= Windows 10 2004, but the
 * project targets base Windows10, where they are not declared (the P14
 * CI driver build failed on this). Use the documented equivalent
 * available on every supported target, preserving ExAllocatePool2's
 * zero-initialisation semantics explicitly. */
static PVOID
KernLockAllocateZeroed (
    _In_ SIZE_T Size
    )
{
#pragma warning(push)
#pragma warning(disable : 4996) /* dontuse.h deprecation; see above */
    PVOID memory = ExAllocatePoolWithTag(NonPagedPoolNx, Size,
                                         KERNLOCK_POOL_TAG);
#pragma warning(pop)
    if (memory != NULL) {
        RtlZeroMemory(memory, Size);
    }
    return memory;
}

/* Connection cookies: distinct non-NULL sentinels so a probe can
 * never be mistaken for the production client (or for no cookie). */
#define KERNLOCK_COOKIE_PROBE ((PVOID)(ULONG_PTR)1)
#define KERNLOCK_COOKIE_PRODUCTION ((PVOID)(ULONG_PTR)2)

PFLT_FILTER g_FilterHandle = NULL;
PFLT_PORT g_ServerPort = NULL;
PFLT_PORT g_ClientPort = NULL;
static volatile LONG64 g_MessageCounter = 0;
static volatile LONG g_StrictMode = 0;
static volatile LONG g_ProductionConnected = 0;
static volatile LONG64 g_LastPolicySequence = 0;

/* Configuration loaded from the driver service Parameters key. */
static WCHAR g_RegistryPathBuffer[KERNLOCK_MAX_REGISTRY_PATH_CHARS];
static UNICODE_STRING g_RegistryPath = {0, 0, NULL};
static WCHAR g_DaemonImagePathBuffer[KERNLOCK_MAX_IMAGE_PATH_CHARS];
static UNICODE_STRING g_DaemonImagePath = {0, 0, NULL};
static PSID g_DaemonServiceSid = NULL; /* allocated, or NULL */
static PSID g_SystemSid = NULL;        /* allocated in DriverEntry */
static PSID g_AdminsSid = NULL;        /* allocated in DriverEntry */

/* Forward declarations */
FLT_PREOP_CALLBACK_STATUS
KernLockPreCreate (
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

FLT_PREOP_CALLBACK_STATUS
KernLockPreAcquireForSectionSynchronization (
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    );

NTSTATUS
KernLockFilterUnload (
    _In_ FLT_FILTER_UNLOAD_FLAGS Flags
    );

CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,
      0,
      KernLockPreCreate,
      NULL },

    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
      0,
      KernLockPreAcquireForSectionSynchronization,
      NULL },

    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),         /* Size */
    FLT_REGISTRATION_VERSION,         /* Version */
    0,                                /* Flags */
    NULL,                             /* Context */
    Callbacks,                        /* Operation callbacks */
    KernLockFilterUnload,             /* FilterUnload */
    NULL,                             /* InstanceSetup */
    NULL,                             /* InstanceQueryTeardown */
    NULL,                             /* InstanceTeardownStart */
    NULL,                             /* InstanceTeardownComplete */
    NULL,                             /* GenerateFileName */
    NULL,                             /* NormalizeNameComponent */
    NULL                              /* NormalizeContextCleanup */
};

/* ------------------------------------------------------------------ */
/* SID helpers                                                         */
/* ------------------------------------------------------------------ */

static NTSTATUS
KernLockBuildSid (
    _In_ UCHAR SubAuthorityCount,
    _In_ ULONG SubAuthority0,
    _In_ ULONG SubAuthority1,
    _Outptr_ PSID *Sid
    )
{
    /* Built manually: RtlAllocateAndInitializeSid is declared
     * dllimport in current WDK headers but not exported by the
     * import library (LNK2019 in CI). RtlInitializeSid +
     * RtlSubAuthoritySid are the documented equivalents. */
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    ULONG sidLength = RtlLengthRequiredSid(SubAuthorityCount);
    PSID sid = KernLockAllocateZeroed(sidLength);
    NTSTATUS status;

    *Sid = NULL;
    if (sid == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = RtlInitializeSid(sid, &ntAuthority, SubAuthorityCount);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(sid, KERNLOCK_POOL_TAG);
        return status;
    }
    *RtlSubAuthoritySid(sid, 0) = SubAuthority0;
    if (SubAuthorityCount > 1) {
        *RtlSubAuthoritySid(sid, 1) = SubAuthority1;
    }
    if (!RtlValidSid(sid)) {
        ExFreePoolWithTag(sid, KERNLOCK_POOL_TAG);
        return STATUS_INVALID_SID;
    }
    *Sid = sid;
    return STATUS_SUCCESS;
}

static NTSTATUS
KernLockBuildWellKnownSids (VOID)
{
    NTSTATUS status;

    /* S-1-5-18 (LocalSystem) */
    status = KernLockBuildSid(1, SECURITY_LOCAL_SYSTEM_RID, 0, &g_SystemSid);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    /* S-1-5-32-544 (BUILTIN\Administrators) */
    status = KernLockBuildSid(2, SECURITY_BUILTIN_DOMAIN_RID,
                              DOMAIN_ALIAS_RID_ADMINS, &g_AdminsSid);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(g_SystemSid, KERNLOCK_POOL_TAG);
        g_SystemSid = NULL;
        return status;
    }
    return STATUS_SUCCESS;
}

/* Parse a string SID ("S-1-5-18", "S-1-5-80-...", ...) into an
 * allocated SID. Revision must be 1, 1..15 sub-authorities, every
 * component decimal and in range. Anything else is rejected so a
 * malformed registry value cannot silently widen authentication. */
static NTSTATUS
KernLockParseSidString (
    _In_reads_(LengthChars) PCWSTR Text,
    _In_ ULONG LengthChars,
    _Outptr_ PSID *Sid
    )
{
    ULONG subAuthorities[SID_MAX_SUB_AUTHORITIES];
    ULONG subCount = 0;
    ULONGLONG authority = 0;
    ULONG i = 0;
    ULONG component;
    PSID sid;
    ULONG sidLength;
    SID_IDENTIFIER_AUTHORITY identifierAuthority;
    NTSTATUS status;

    *Sid = NULL;
    /* Minimum form "S-1-5-0" is 7 characters. */
    if (Text == NULL || LengthChars < 7 || LengthChars > 256) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!((Text[0] == L'S' || Text[0] == L's') && Text[1] == L'-')) {
        return STATUS_INVALID_PARAMETER;
    }
    i = 2;

    /* Revision, then authority, then sub-authorities: each a decimal
     * number separated by '-'. The first two are handled specially. */
    for (component = 0; ; component++) {
        ULONGLONG value = 0;
        BOOLEAN anyDigit = FALSE;

        while (i < LengthChars && Text[i] >= L'0' && Text[i] <= L'9') {
            anyDigit = TRUE;
            value = value * 10 + (ULONGLONG)(Text[i] - L'0');
            if (value > 0xFFFFFFFFFFFFULL) { /* 48-bit authority max */
                return STATUS_INVALID_PARAMETER;
            }
            i++;
        }
        if (!anyDigit) {
            return STATUS_INVALID_PARAMETER;
        }
        if (component == 0) {
            if (value != 1) { /* SID revision */
                return STATUS_INVALID_PARAMETER;
            }
        } else if (component == 1) {
            authority = value;
        } else {
            if (value > 0xFFFFFFFFULL || subCount >= SID_MAX_SUB_AUTHORITIES) {
                return STATUS_INVALID_PARAMETER;
            }
            subAuthorities[subCount] = (ULONG)value;
            subCount++;
        }
        if (i >= LengthChars) {
            break;
        }
        if (Text[i] != L'-') {
            return STATUS_INVALID_PARAMETER;
        }
        i++;
        if (i >= LengthChars) {
            return STATUS_INVALID_PARAMETER; /* trailing '-' */
        }
    }
    if (subCount == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(&identifierAuthority, sizeof(identifierAuthority));
    identifierAuthority.Value[0] = (UCHAR)(authority >> 40);
    identifierAuthority.Value[1] = (UCHAR)(authority >> 32);
    identifierAuthority.Value[2] = (UCHAR)(authority >> 24);
    identifierAuthority.Value[3] = (UCHAR)(authority >> 16);
    identifierAuthority.Value[4] = (UCHAR)(authority >> 8);
    identifierAuthority.Value[5] = (UCHAR)(authority);

    sidLength = RtlLengthRequiredSid((UCHAR)subCount);
    sid = KernLockAllocateZeroed(sidLength);
    if (sid == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = RtlInitializeSid(sid, &identifierAuthority, (UCHAR)subCount);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(sid, KERNLOCK_POOL_TAG);
        return status;
    }
    for (i = 0; i < subCount; i++) {
        *RtlSubAuthoritySid(sid, i) = subAuthorities[i];
    }
    if (!RtlValidSid(sid)) {
        ExFreePoolWithTag(sid, KERNLOCK_POOL_TAG);
        return STATUS_INVALID_PARAMETER;
    }
    *Sid = sid;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Registry configuration                                              */
/* ------------------------------------------------------------------ */

/* Build "<RegistryPath>\Parameters" into the caller's buffer. */
static NTSTATUS
KernLockParametersKeyPath (
    _Out_ PUNICODE_STRING Path,
    _Out_writes_(BufferChars) PWCHAR Buffer,
    _In_ ULONG BufferChars
    )
{
    NTSTATUS status;

    Path->Buffer = Buffer;
    Path->Length = 0;
    Path->MaximumLength = (USHORT)(BufferChars * sizeof(WCHAR));
    status = RtlAppendUnicodeStringToString(Path, &g_RegistryPath);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    return RtlAppendUnicodeToString(Path, KERNLOCK_PARAMETERS_SUBKEY);
}

/* Read one Parameters value into a pool buffer (caller frees).
 * Returns STATUS_OBJECT_NAME_NOT_FOUND if the key/value is absent. */
static NTSTATUS
KernLockReadConfigValue (
    _In_ PCWSTR ValueName,
    _Out_ PULONG ValueType,
    _Outptr_ PVOID *ValueData,
    _Out_ PULONG ValueLength
    )
{
    WCHAR keyPathBuffer[KERNLOCK_MAX_REGISTRY_PATH_CHARS];
    UNICODE_STRING keyPath;
    UNICODE_STRING valueName;
    OBJECT_ATTRIBUTES oa;
    HANDLE keyHandle = NULL;
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;
    ULONG infoLength = (ULONG)(sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 4096);
    ULONG resultLength = 0;
    NTSTATUS status;

    *ValueData = NULL;
    *ValueLength = 0;
    *ValueType = 0;

    status = KernLockParametersKeyPath(&keyPath, keyPathBuffer,
                                       KERNLOCK_MAX_REGISTRY_PATH_CHARS);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    InitializeObjectAttributes(&oa, &keyPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);
    status = ZwOpenKey(&keyHandle, KEY_READ, &oa);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    info = KernLockAllocateZeroed(infoLength);
    if (info == NULL) {
        ZwClose(keyHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlInitUnicodeString(&valueName, ValueName);
    status = ZwQueryValueKey(keyHandle, &valueName, KeyValuePartialInformation,
                             info, infoLength, &resultLength);
    ZwClose(keyHandle);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(info, KERNLOCK_POOL_TAG);
        return status;
    }
    if (info->DataLength > 4096) {
        ExFreePoolWithTag(info, KERNLOCK_POOL_TAG);
        return STATUS_INVALID_PARAMETER;
    }
    *ValueType = info->Type;
    *ValueLength = info->DataLength;
    /* Hand the caller the whole allocation; data starts at info->Data.
     * Adjust the pointer so the caller can free the base: store the
     * base in the first bytes is fragile, so copy instead. */
    {
        PVOID copy = KernLockAllocateZeroed(
            info->DataLength != 0 ? info->DataLength : 1);
        if (copy == NULL) {
            ExFreePoolWithTag(info, KERNLOCK_POOL_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlCopyMemory(copy, info->Data, info->DataLength);
        *ValueData = copy;
    }
    ExFreePoolWithTag(info, KERNLOCK_POOL_TAG);
    return STATUS_SUCCESS;
}

/* Load Parameters config. Called in DriverEntry before filtering
 * starts, so persisted Strict mode is already in force at boot.
 * Absent key/values are defaults (Strict off, no image/SID pinning).
 * A malformed StrictMode fails closed (Strict on). A malformed
 * DaemonImagePath/DaemonServiceSid fails DriverEntry: silently
 * ignoring them would widen authentication beyond what the
 * administrator configured. */
static NTSTATUS
KernLockLoadConfig (
    _In_ PUNICODE_STRING RegistryPath
    )
{
    PVOID data = NULL;
    ULONG dataLength = 0;
    ULONG valueType = 0;
    NTSTATUS status;

    if (RegistryPath == NULL || RegistryPath->Buffer == NULL ||
        RegistryPath->Length == 0 ||
        (ULONG)RegistryPath->Length >= (ULONG)sizeof(g_RegistryPathBuffer)) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(g_RegistryPathBuffer, RegistryPath->Buffer, RegistryPath->Length);
    g_RegistryPath.Buffer = g_RegistryPathBuffer;
    g_RegistryPath.Length = RegistryPath->Length;
    g_RegistryPath.MaximumLength = (USHORT)sizeof(g_RegistryPathBuffer);

    /* StrictMode */
    status = KernLockReadConfigValue(KERNLOCK_REG_STRICT_MODE, &valueType,
                                     &data, &dataLength);
    if (NT_SUCCESS(status)) {
        if (valueType == REG_DWORD && dataLength == (ULONG)sizeof(ULONG)) {
            ULONG value;
            RtlCopyMemory(&value, data, (ULONG)sizeof(value));
            if (value == 0 || value == 1) {
                g_StrictMode = (LONG)value;
            } else {
                DbgPrint("KernLock: invalid StrictMode %lu, failing closed\n", value);
                g_StrictMode = 1;
            }
        } else {
            DbgPrint("KernLock: malformed StrictMode value, failing closed\n");
            g_StrictMode = 1;
        }
        ExFreePoolWithTag(data, KERNLOCK_POOL_TAG);
        data = NULL;
    } else if (status != STATUS_OBJECT_NAME_NOT_FOUND) {
        DbgPrint("KernLock: cannot read StrictMode (0x%08lx), failing closed\n", (ULONG)status);
        g_StrictMode = 1;
    }

    /* DaemonImagePath (optional REG_SZ) */
    status = KernLockReadConfigValue(KERNLOCK_REG_DAEMON_IMAGE, &valueType,
                                     &data, &dataLength);
    if (NT_SUCCESS(status)) {
        ULONG chars;
        if (valueType != REG_SZ || (dataLength % (ULONG)sizeof(WCHAR)) != 0) {
            ExFreePoolWithTag(data, KERNLOCK_POOL_TAG);
            return STATUS_INVALID_PARAMETER;
        }
        chars = dataLength / (ULONG)sizeof(WCHAR);
        while (chars > 0 && ((PWCHAR)data)[chars - 1] == L'\0') {
            chars--;
        }
        if (chars >= KERNLOCK_MAX_IMAGE_PATH_CHARS) {
            ExFreePoolWithTag(data, KERNLOCK_POOL_TAG);
            return STATUS_INVALID_PARAMETER;
        }
        if (chars > 0) {
            RtlCopyMemory(g_DaemonImagePathBuffer, data, chars * sizeof(WCHAR));
            g_DaemonImagePathBuffer[chars] = L'\0';
            g_DaemonImagePath.Buffer = g_DaemonImagePathBuffer;
            g_DaemonImagePath.Length = (USHORT)(chars * sizeof(WCHAR));
            g_DaemonImagePath.MaximumLength = (USHORT)sizeof(g_DaemonImagePathBuffer);
        }
        ExFreePoolWithTag(data, KERNLOCK_POOL_TAG);
        data = NULL;
    } else if (status != STATUS_OBJECT_NAME_NOT_FOUND) {
        return status;
    }

    /* DaemonServiceSid (optional REG_SZ string SID) */
    status = KernLockReadConfigValue(KERNLOCK_REG_DAEMON_SID, &valueType,
                                     &data, &dataLength);
    if (NT_SUCCESS(status)) {
        ULONG chars;
        if (valueType != REG_SZ || (dataLength % (ULONG)sizeof(WCHAR)) != 0) {
            ExFreePoolWithTag(data, KERNLOCK_POOL_TAG);
            return STATUS_INVALID_PARAMETER;
        }
        chars = dataLength / (ULONG)sizeof(WCHAR);
        while (chars > 0 && ((PWCHAR)data)[chars - 1] == L'\0') {
            chars--;
        }
        if (chars > 0) {
            status = KernLockParseSidString((PWCHAR)data, chars, &g_DaemonServiceSid);
            if (!NT_SUCCESS(status)) {
                DbgPrint("KernLock: invalid DaemonServiceSid, refusing to load\n");
                ExFreePoolWithTag(data, KERNLOCK_POOL_TAG);
                return status;
            }
        }
        ExFreePoolWithTag(data, KERNLOCK_POOL_TAG);
        data = NULL;
    } else if (status != STATUS_OBJECT_NAME_NOT_FOUND) {
        return status;
    }

    return STATUS_SUCCESS;
}

/* Persist StrictMode under Parameters (creating the key if needed).
 * PASSIVE_LEVEL only (DriverEntry / port callbacks). */
static NTSTATUS
KernLockPersistStrictMode (
    _In_ LONG StrictMode
    )
{
    WCHAR keyPathBuffer[KERNLOCK_MAX_REGISTRY_PATH_CHARS];
    UNICODE_STRING keyPath;
    UNICODE_STRING valueName;
    OBJECT_ATTRIBUTES oa;
    HANDLE keyHandle = NULL;
    ULONG value = (StrictMode != 0) ? 1 : 0;
    NTSTATUS status;

    status = KernLockParametersKeyPath(&keyPath, keyPathBuffer,
                                       KERNLOCK_MAX_REGISTRY_PATH_CHARS);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    InitializeObjectAttributes(&oa, &keyPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);
    status = ZwCreateKey(&keyHandle, KEY_WRITE, &oa, 0, NULL,
                         REG_OPTION_NON_VOLATILE, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlInitUnicodeString(&valueName, KERNLOCK_REG_STRICT_MODE);
    status = ZwSetValueKey(keyHandle, &valueName, 0, REG_DWORD,
                           &value, (ULONG)sizeof(value));
    ZwClose(keyHandle);
    return status;
}

/* Apply a Strict-mode change from the authenticated production
 * client, persisting it first. If persisting fails while enabling
 * Strict, Strict is still enabled in memory and the error is
 * reported. If persisting fails while clearing Strict, Strict stays
 * on (in memory and across reboot) and the error is reported: a
 * clear that cannot be persisted must not take effect. */
static NTSTATUS
KernLockApplyStrictMode (
    _In_ LONG StrictMode
    )
{
    NTSTATUS status = KernLockPersistStrictMode(StrictMode);
    if (NT_SUCCESS(status)) {
        InterlockedExchange(&g_StrictMode, StrictMode != 0 ? 1 : 0);
        return STATUS_SUCCESS;
    }
    DbgPrint("KernLock: failed to persist StrictMode=%ld (0x%08lx)\n",
             StrictMode, (ULONG)status);
    if (StrictMode != 0) {
        InterlockedExchange(&g_StrictMode, 1);
    }
    return status;
}

/* ------------------------------------------------------------------ */
/* Port security descriptor                                            */
/* ------------------------------------------------------------------ */

/* Build a DACL granting FLT_PORT_ALL_ACCESS only to SYSTEM,
 * Administrators, and the configured daemon service SID (if any).
 * No other principal is granted anything (default deny). Caller
 * frees *SecurityDescriptor and *Acl after FltCreateCommunicationPort
 * (the object manager captures its own copy). Failure is fatal to
 * DriverEntry: there is no fallback to a wider descriptor. */
static NTSTATUS
KernLockBuildPortSecurityDescriptor (
    _Outptr_ PSECURITY_DESCRIPTOR *SecurityDescriptor,
    _Outptr_ PACL *Acl
    )
{
    ULONG aclLength;
    PACL acl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    NTSTATUS status;

    *SecurityDescriptor = NULL;
    *Acl = NULL;

    aclLength = (ULONG)(sizeof(ACL) +
        (sizeof(ACCESS_ALLOWED_ACE) - sizeof(ULONG) + RtlLengthSid(g_SystemSid)) +
        (sizeof(ACCESS_ALLOWED_ACE) - sizeof(ULONG) + RtlLengthSid(g_AdminsSid)));
    if (g_DaemonServiceSid != NULL) {
        aclLength += (ULONG)(sizeof(ACCESS_ALLOWED_ACE) - sizeof(ULONG)) +
                     RtlLengthSid(g_DaemonServiceSid);
    }
    aclLength = (aclLength + 3) & ~3UL;

    acl = KernLockAllocateZeroed(aclLength);
    if (acl == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = RtlCreateAcl(acl, aclLength, ACL_REVISION);
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION,
                                        FLT_PORT_ALL_ACCESS, g_SystemSid);
    }
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION,
                                        FLT_PORT_ALL_ACCESS, g_AdminsSid);
    }
    if (NT_SUCCESS(status) && g_DaemonServiceSid != NULL) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION,
                                        FLT_PORT_ALL_ACCESS, g_DaemonServiceSid);
    }
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(acl, KERNLOCK_POOL_TAG);
        return status;
    }

    sd = KernLockAllocateZeroed(sizeof(SECURITY_DESCRIPTOR));
    if (sd == NULL) {
        ExFreePoolWithTag(acl, KERNLOCK_POOL_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = RtlCreateSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    if (NT_SUCCESS(status)) {
        status = RtlSetOwnerSecurityDescriptor(sd, g_SystemSid, FALSE);
    }
    if (NT_SUCCESS(status)) {
        status = RtlSetGroupSecurityDescriptor(sd, g_AdminsSid, FALSE);
    }
    if (NT_SUCCESS(status)) {
        status = RtlSetDaclSecurityDescriptor(sd, TRUE, acl, FALSE);
    }
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(sd, KERNLOCK_POOL_TAG);
        ExFreePoolWithTag(acl, KERNLOCK_POOL_TAG);
        return status;
    }
    *SecurityDescriptor = sd;
    *Acl = acl;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Connecting-process authentication                                   */
/* ------------------------------------------------------------------ */

/* Case-insensitive suffix test on counted wide strings. */
static BOOLEAN
KernLockUnicodeEndsWith (
    _In_reads_(TextChars) PCWSTR Text,
    _In_ ULONG TextChars,
    _In_reads_(SuffixChars) PCWSTR Suffix,
    _In_ ULONG SuffixChars
    )
{
    ULONG i;
    if (SuffixChars == 0 || TextChars < SuffixChars) {
        return FALSE;
    }
    for (i = 0; i < SuffixChars; i++) {
        WCHAR a = Text[TextChars - SuffixChars + i];
        WCHAR b = Suffix[i];
        if (RtlUpcaseUnicodeChar(a) != RtlUpcaseUnicodeChar(b)) {
            return FALSE;
        }
    }
    return TRUE;
}

/* Image-path pinning. SeLocateProcessImageName returns an NT device
 * path (\Device\HarddiskVolume2\...). A configured NT path must match
 * exactly (case-insensitive). A configured Win32 path (C:\...) is
 * matched as the suffix after the drive letter, which does not pin
 * the volume; configure the NT path for an exact pin (README). */
static BOOLEAN
KernLockImagePathMatches (
    _In_ PUNICODE_STRING ImageName
    )
{
    ULONG configuredChars = (ULONG)g_DaemonImagePath.Length / (ULONG)sizeof(WCHAR);
    ULONG imageChars = (ULONG)ImageName->Length / (ULONG)sizeof(WCHAR);
    PCWSTR configured = g_DaemonImagePath.Buffer;

    if (configuredChars >= 2 && configured[1] == L':') {
        /* Win32 drive path: suffix from the backslash after "C:". */
        return KernLockUnicodeEndsWith(ImageName->Buffer, imageChars,
                                       configured + 2, configuredChars - 2);
    }
    if (imageChars != configuredChars) {
        return FALSE;
    }
    return KernLockUnicodeEndsWith(ImageName->Buffer, imageChars,
                                   configured, configuredChars);
}

/* Validate the connecting process. PASSIVE_LEVEL (ConnectNotify).
 * Identity is the process primary token (thread impersonation is
 * ignored): user SID SYSTEM or the configured daemon service SID, or
 * an enabled, non-deny-only Administrators group. If a daemon image
 * path is configured it must also match. No PID-only check: PIDs are
 * reused and prove nothing about identity. */
static BOOLEAN
KernLockAuthenticateConnectingProcess (VOID)
{
    PEPROCESS process = PsGetCurrentProcess();
    PACCESS_TOKEN token;
    PTOKEN_USER tokenUser = NULL;
    PTOKEN_GROUPS tokenGroups = NULL;
    BOOLEAN authorized = FALSE;
    NTSTATUS status;
    ULONG i;

    token = PsReferencePrimaryToken(process);

    status = SeQueryInformationToken(token, TokenUser, (PVOID *)&tokenUser);
    if (NT_SUCCESS(status) && tokenUser != NULL) {
        if (RtlEqualSid(tokenUser->User.Sid, g_SystemSid)) {
            authorized = TRUE;
        } else if (g_DaemonServiceSid != NULL &&
                   RtlEqualSid(tokenUser->User.Sid, g_DaemonServiceSid)) {
            authorized = TRUE;
        }
    }
    if (tokenUser != NULL) {
        ExFreePool(tokenUser);
    }

    if (!authorized) {
        status = SeQueryInformationToken(token, TokenGroups, (PVOID *)&tokenGroups);
        if (NT_SUCCESS(status) && tokenGroups != NULL) {
            for (i = 0; i < tokenGroups->GroupCount; i++) {
                ULONG attributes = tokenGroups->Groups[i].Attributes;
                if ((attributes & SE_GROUP_ENABLED) != 0 &&
                    (attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0 &&
                    RtlEqualSid(tokenGroups->Groups[i].Sid, g_AdminsSid)) {
                    authorized = TRUE;
                    break;
                }
            }
        }
        if (tokenGroups != NULL) {
            ExFreePool(tokenGroups);
        }
    }

    PsDereferencePrimaryToken(token);

    if (!authorized) {
        return FALSE;
    }

    if (g_DaemonImagePath.Length != 0) {
        PUNICODE_STRING imageName = NULL;
        status = SeLocateProcessImageName(process, &imageName);
        if (!NT_SUCCESS(status) || imageName == NULL) {
            if (imageName != NULL) {
                ExFreePool(imageName);
            }
            return FALSE;
        }
        authorized = KernLockImagePathMatches(imageName);
        ExFreePool(imageName);
    }
    return authorized;
}

/* ------------------------------------------------------------------ */
/* Communication port callbacks                                        */
/* ------------------------------------------------------------------ */

NTSTATUS
KernLockPortConnectNotify (
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie
    )
{
    PKERNLOCK_PORT_CONTEXT ctx;

    UNREFERENCED_PARAMETER(ServerPortCookie);

    /* Reject NULL/short/oversized/invalid contexts WITHOUT touching
     * g_StrictMode or the production client. Legacy v1 contexts are
     * rejected: an old daemon must not claim the production slot. */
    if (ConnectionContext == NULL ||
        SizeOfContext != (ULONG)sizeof(KERNLOCK_PORT_CONTEXT)) {
        return STATUS_INVALID_PARAMETER;
    }
    ctx = (PKERNLOCK_PORT_CONTEXT)ConnectionContext;
    if (ctx->Version != KERNLOCK_PORT_CONTEXT_VERSION ||
        ctx->StrictMode > 1 ||
        ctx->Reserved != 0 ||
        (ctx->ConnectionKind != KERNLOCK_CONNECTION_PRODUCTION &&
         ctx->ConnectionKind != KERNLOCK_CONNECTION_PROBE)) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Authenticate the connecting process before honouring either
     * kind. Failure changes no driver state. */
    if (!KernLockAuthenticateConnectingProcess()) {
        DbgPrint("KernLock: rejected unauthenticated port connection from PID %lu\n",
                 (ULONG)(ULONG_PTR)PsGetCurrentProcessId());
        return STATUS_ACCESS_DENIED;
    }

    if (ctx->ConnectionKind == KERNLOCK_CONNECTION_PROBE) {
        /* Probe: observe only. Do not replace g_ClientPort, do not
         * change g_StrictMode, and (via the cookie) never accept
         * policy updates from it. */
        if (ConnectionPortCookie != NULL) {
            *ConnectionPortCookie = KERNLOCK_COOKIE_PROBE;
        }
        return STATUS_SUCCESS;
    }

    /* Production: exactly one. A second production connection (for
     * example another administrator process racing the daemon, or a
     * reconnect before the old disconnect is processed; the daemon
     * retries) is rejected without disturbing the live client. */
    if (InterlockedCompareExchange(&g_ProductionConnected, 1, 0) != 0) {
        return STATUS_ACCESS_DENIED;
    }
    g_ClientPort = ClientPort;
    InterlockedExchange64(&g_LastPolicySequence, 0);
    if (ConnectionPortCookie != NULL) {
        *ConnectionPortCookie = KERNLOCK_COOKIE_PRODUCTION;
    }

    /* The daemon's mode is authoritative once authenticated; persist
     * it so the next boot starts in the same mode. A persist failure
     * is logged and leaves Strict on if it was on (see
     * KernLockApplyStrictMode); the connection itself is accepted
     * because the daemon is present and can retry via policy update,
     * which reports the error to user mode. */
    (VOID)KernLockApplyStrictMode(ctx->StrictMode != 0 ? 1 : 0);
    return STATUS_SUCCESS;
}

NTSTATUS
KernLockPortMessageNotify (
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferSize) PVOID InputBuffer,
    _In_ ULONG InputBufferSize,
    _Out_writes_bytes_to_opt_(OutputBufferSize, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferSize,
    _Out_ PULONG ReturnOutputBufferLength
    )
{
    PKERNLOCK_POLICY_UPDATE_MSG msg;
    LONG64 lastSequence;

    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferSize);
    if (ReturnOutputBufferLength != NULL) {
        *ReturnOutputBufferLength = 0;
    }

    /* Only the authenticated production connection may change policy.
     * Probe connections (and anything without the production cookie)
     * are rejected here even though they passed authentication. */
    if (PortCookie != KERNLOCK_COOKIE_PRODUCTION) {
        return STATUS_ACCESS_DENIED;
    }
    if (InputBuffer == NULL ||
        InputBufferSize != (ULONG)sizeof(KERNLOCK_POLICY_UPDATE_MSG)) {
        return STATUS_INVALID_PARAMETER;
    }
    msg = (PKERNLOCK_POLICY_UPDATE_MSG)InputBuffer;
    if (msg->Version != KERNLOCK_MESSAGE_PROTOCOL_VERSION ||
        msg->MessageType != KERNLOCK_MSG_POLICY_UPDATE ||
        msg->StrictMode > 1 ||
        msg->Reserved != 0 ||
        msg->Sequence == 0 ||
        msg->Sequence > 0x7FFFFFFFFFFFFFFFULL) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Freshness: sequence must strictly increase within this
     * connection, so a replayed update (e.g. an old "clear Strict")
     * is rejected. Claim it atomically. */
    for (;;) {
        lastSequence = g_LastPolicySequence;
        if ((LONG64)msg->Sequence <= lastSequence) {
            return STATUS_INVALID_PARAMETER;
        }
        if (InterlockedCompareExchange64(&g_LastPolicySequence,
                                         (LONG64)msg->Sequence,
                                         lastSequence) == lastSequence) {
            break;
        }
    }

    return KernLockApplyStrictMode(msg->StrictMode != 0 ? 1 : 0);
}

VOID
KernLockPortDisconnectNotify (
    _In_opt_ PVOID ConnectionCookie
    )
{
    /* Probe connections never owned g_ClientPort; ignoring their
     * disconnect prevents a probe from clearing the production
     * client. */
    if (ConnectionCookie != KERNLOCK_COOKIE_PRODUCTION) {
        return;
    }
    if (g_ClientPort != NULL) {
        FltCloseClientPort(g_FilterHandle, &g_ClientPort);
        g_ClientPort = NULL;
    }
    InterlockedExchange64(&g_LastPolicySequence, 0);
    InterlockedExchange(&g_ProductionConnected, 0);
    /* g_StrictMode is intentionally left unchanged on disconnect so a
     * disconnected Strict-mode driver still fails closed, and the
     * persisted value keeps the next boot fail-closed too. */
}

/* ------------------------------------------------------------------ */
/* Pre-operation execution interception                                */
/* ------------------------------------------------------------------ */

/* Validate a verdict reply against the request that was sent.
 * Returns TRUE only for a well-formed Allow/Audit; Block and every
 * invalid/stale/mismatched reply return FALSE (deny). Invalid
 * replies deny in Protection mode too: they indicate tampering or a
 * broken client, not a benign scanner error. */
static BOOLEAN
KernLockVerdictAllows (
    _In_ PEXECUTION_REQUEST_MSG Request,
    _In_ PEXECUTION_RESPONSE_MSG Response,
    _In_ ULONG ReplyLength
    )
{
    if (ReplyLength != (ULONG)sizeof(EXECUTION_RESPONSE_MSG) ||
        Response->Version != KERNLOCK_MESSAGE_PROTOCOL_VERSION ||
        Response->MessageId != Request->Header.MessageId ||
        Response->Sequence != Request->Header.Sequence ||
        Response->Nonce != Request->Header.Nonce ||
        Response->Reserved != 0) {
        DbgPrint("KernLock: invalid/stale verdict reply, denying\n");
        return FALSE;
    }
    if (Response->Verdict == VerdictBlock) {
        return FALSE;
    }
    if (Response->Verdict == VerdictAllow || Response->Verdict == VerdictAudit) {
        if (Response->NtStatus != (unsigned long)STATUS_SUCCESS) {
            DbgPrint("KernLock: Allow verdict with inconsistent NtStatus, denying\n");
            return FALSE;
        }
        return TRUE;
    }
    DbgPrint("KernLock: unknown verdict %lu, denying\n",
             (ULONG)Response->Verdict);
    return FALSE;
}

/* Ask the daemon for a verdict. Returns TRUE to block the operation.
 * Fail-closed in Strict mode on: no client, name/identity failure,
 * timeout, communication error. Invalid replies block in all modes.
 * In Protection mode a timeout/communication error fails open to
 * keep the system usable; that residual is documented. */
static BOOLEAN
KernLockShouldBlockExecution (
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG DesiredAccess
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    EXECUTION_REQUEST_MSG requestMsg;
    EXECUTION_RESPONSE_MSG responseMsg;
    ULONG replyLength = (ULONG)sizeof(EXECUTION_RESPONSE_MSG);
    LARGE_INTEGER timeout;
    LARGE_INTEGER now;
    LONG64 sequence;

    if (g_ClientPort == NULL) {
        return g_StrictMode != 0 ? TRUE : FALSE;
    }

    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED |
                                           FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);
    if (!NT_SUCCESS(status)) {
        return g_StrictMode != 0 ? TRUE : FALSE;
    }
    FltParseFileNameInformation(nameInfo);

    /* A name that does not fit cannot be scanned by path; never send
     * a truncated/empty path and let the daemon guess. */
    if (nameInfo->Name.Length == 0 ||
        (ULONG)nameInfo->Name.Length >= (ULONG)sizeof(requestMsg.FilePath)) {
        FltReleaseFileNameInformation(nameInfo);
        return g_StrictMode != 0 ? TRUE : FALSE;
    }

    RtlZeroMemory(&requestMsg, sizeof(requestMsg));
    sequence = InterlockedIncrement64(&g_MessageCounter);
    KeQuerySystemTime(&now);
    requestMsg.Header.MessageId = (unsigned __int64)sequence;
    requestMsg.Header.Sequence = (unsigned __int64)sequence;
    requestMsg.Header.ProcessId = (unsigned long)(ULONG_PTR)PsGetCurrentProcessId();
    requestMsg.Header.ThreadId = (unsigned long)(ULONG_PTR)PsGetCurrentThreadId();
    requestMsg.Header.Timestamp = (unsigned __int64)now.QuadPart;
    requestMsg.Header.Version = KERNLOCK_MESSAGE_PROTOCOL_VERSION;
    requestMsg.Header.MessageType = KERNLOCK_MSG_EXECUTION_REQUEST;
    /* Freshness binding (not a secret): unique per request because
     * the sequence is monotonic; mixed with the performance counter
     * so it is not predictable from the sequence alone. */
    requestMsg.Header.Nonce =
        (unsigned __int64)KeQueryPerformanceCounter(NULL).QuadPart ^
        ((unsigned __int64)sequence * 0x9E3779B97F4A7C15ULL) ^
        (unsigned __int64)now.QuadPart;
    if (requestMsg.Header.Nonce == 0) {
        requestMsg.Header.Nonce = (unsigned __int64)sequence;
    }
    requestMsg.DesiredAccess = DesiredAccess;
    /* ParentProcessId stays 0: not reliably available in pre-op
     * without querying the process, and no verdict depends on it. */

    /* File identity, best effort. In IRP_MJ_CREATE pre-op the file
     * object may not be fully opened yet, so queries can fail and
     * leave zeros; the daemon denies zero identity in Strict mode
     * and verifies what is present in Protection mode. In
     * ACQUIRE_FOR_SECTION_SYNCHRONIZATION the file is open. */
    if (FltObjects->FileObject != NULL && FltObjects->Instance != NULL) {
        FILE_INTERNAL_INFORMATION internalInfo;
        /* Volume label is variable-length; provide slack so the
         * query does not fail with STATUS_BUFFER_OVERFLOW. */
        union {
            FILE_FS_VOLUME_INFORMATION Info;
            UCHAR Buffer[512];
        } volInfo;
        FILE_BASIC_INFORMATION basicInfo;
        FILE_STANDARD_INFORMATION standardInfo;
        FILE_ATTRIBUTE_TAG_INFORMATION tagInfo;

        RtlZeroMemory(&internalInfo, (ULONG)sizeof(internalInfo));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                                               FltObjects->FileObject,
                                               &internalInfo,
                                               (ULONG)sizeof(internalInfo),
                                               FileInternalInformation,
                                               NULL))) {
            requestMsg.FileId = (unsigned __int64)internalInfo.IndexNumber.QuadPart;
        }

        RtlZeroMemory(&volInfo, (ULONG)sizeof(volInfo));
        if (NT_SUCCESS(FltQueryVolumeInformationFile(FltObjects->Instance,
                                                     FltObjects->FileObject,
                                                     &volInfo.Info,
                                                     (ULONG)sizeof(volInfo),
                                                     FileFsVolumeInformation,
                                                     NULL))) {
            requestMsg.VolumeSerialNumber = volInfo.Info.VolumeSerialNumber;
        }

        RtlZeroMemory(&basicInfo, (ULONG)sizeof(basicInfo));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                                               FltObjects->FileObject,
                                               &basicInfo,
                                               (ULONG)sizeof(basicInfo),
                                               FileBasicInformation,
                                               NULL))) {
            requestMsg.FileAttributes = basicInfo.FileAttributes;
            requestMsg.LastWriteTime =
                (unsigned __int64)basicInfo.LastWriteTime.QuadPart;
        }

        RtlZeroMemory(&standardInfo, (ULONG)sizeof(standardInfo));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                                               FltObjects->FileObject,
                                               &standardInfo,
                                               (ULONG)sizeof(standardInfo),
                                               FileStandardInformation,
                                               NULL))) {
            if (standardInfo.EndOfFile.QuadPart > 0) {
                requestMsg.FileSize =
                    (unsigned __int64)standardInfo.EndOfFile.QuadPart;
            }
        }

        /* Reparse tag, when the target is a reparse point. The daemon
         * refuses to vouch for reparse points instead of following
         * the link to a target that may differ from the intercepted
         * execution. */
        RtlZeroMemory(&tagInfo, (ULONG)sizeof(tagInfo));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                                               FltObjects->FileObject,
                                               &tagInfo,
                                               (ULONG)sizeof(tagInfo),
                                               FileAttributeTagInformation,
                                               NULL))) {
            requestMsg.FileAttributes |= tagInfo.FileAttributes;
            requestMsg.ReparseTag = tagInfo.ReparseTag;
        }
    }

    RtlCopyMemory(requestMsg.FilePath, nameInfo->Name.Buffer,
                  nameInfo->Name.Length);
    FltReleaseFileNameInformation(nameInfo);

    /* 500ms timeout for verdict evaluation. The daemon scans and
     * re-hashes within this budget; a timeout denies in Strict. */
    timeout.QuadPart = -5000000; /* 500ms in 100ns units */
    RtlZeroMemory(&responseMsg, sizeof(responseMsg));
    replyLength = (ULONG)sizeof(EXECUTION_RESPONSE_MSG);

    status = FltSendMessage(g_FilterHandle,
                            &g_ClientPort,
                            &requestMsg,
                            (ULONG)sizeof(EXECUTION_REQUEST_MSG),
                            &responseMsg,
                            &replyLength,
                            &timeout);

    /* CRITICAL: STATUS_TIMEOUT (0x00000102) is a success-class
     * NTSTATUS (>= 0). Testing NT_SUCCESS(status) would be TRUE on
     * timeout and read an unwritten reply. Check STATUS_SUCCESS
     * exactly. */
    if (status == STATUS_SUCCESS) {
        return KernLockVerdictAllows(&requestMsg, &responseMsg, replyLength) ? FALSE : TRUE;
    }
    /* Timeout or communication error: fail closed in Strict mode,
     * fail open in Protection/Audit mode. */
    return g_StrictMode != 0 ? TRUE : FALSE;
}

FLT_PREOP_CALLBACK_STATUS
KernLockPreCreate (
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    ACCESS_MASK desiredAccess;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->Parameters.Create.SecurityContext == NULL) {
        if (g_StrictMode != 0) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (!(desiredAccess & (FILE_EXECUTE | GENERIC_EXECUTE))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (KernLockShouldBlockExecution(Data, FltObjects, desiredAccess)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
KernLockPreAcquireForSectionSynchronization (
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    ULONG pageProtection;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType !=
        SyncTypeCreateSection) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    pageProtection =
        Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
    if (!(pageProtection & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (KernLockShouldBlockExecution(Data, FltObjects, pageProtection)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

NTSTATUS
KernLockFilterUnload (
    _In_ FLT_FILTER_UNLOAD_FLAGS Flags
    )
{
    UNREFERENCED_PARAMETER(Flags);

    if (g_ServerPort != NULL) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
    }
    if (g_FilterHandle != NULL) {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
    }
    if (g_DaemonServiceSid != NULL) {
        ExFreePoolWithTag(g_DaemonServiceSid, KERNLOCK_POOL_TAG);
        g_DaemonServiceSid = NULL;
    }
    if (g_SystemSid != NULL) {
        ExFreePoolWithTag(g_SystemSid, KERNLOCK_POOL_TAG);
        g_SystemSid = NULL;
    }
    if (g_AdminsSid != NULL) {
        ExFreePoolWithTag(g_AdminsSid, KERNLOCK_POOL_TAG);
        g_AdminsSid = NULL;
    }
    /* Persisted StrictMode is deliberately retained across unload so
     * a reload/reboot starts in the same mode. */
    return STATUS_SUCCESS;
}

NTSTATUS
DriverEntry (
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL acl = NULL;

    /* Load persisted configuration first: if Strict was persisted,
     * the driver is fail-closed from the moment filtering starts,
     * before any daemon connects. Malformed identity configuration
     * fails the load rather than widening authentication. */
    status = KernLockBuildWellKnownSids();
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = KernLockLoadConfig(RegistryPath);
    if (!NT_SUCCESS(status)) {
        DbgPrint("KernLock: configuration load failed (0x%08lx), not loading\n",
                 (ULONG)status);
        ExFreePoolWithTag(g_SystemSid, KERNLOCK_POOL_TAG);
        g_SystemSid = NULL;
        ExFreePoolWithTag(g_AdminsSid, KERNLOCK_POOL_TAG);
        g_AdminsSid = NULL;
        if (g_DaemonServiceSid != NULL) {
            ExFreePoolWithTag(g_DaemonServiceSid, KERNLOCK_POOL_TAG);
            g_DaemonServiceSid = NULL;
        }
        return status;
    }

    status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Explicit DACL: SYSTEM + Administrators + configured daemon
     * service SID only, default deny for everyone else. */
    status = KernLockBuildPortSecurityDescriptor(&sd, &acl);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
        return status;
    }

    RtlInitUnicodeString(&portName, KERNLOCK_FILTER_PORT_NAME);
    InitializeObjectAttributes(&oa,
                               &portName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL,
                               sd);

    /* MaxConnections > 1 so an authenticated probe can connect while
     * the single production client is connected; the driver itself
     * enforces exactly one production client. */
    status = FltCreateCommunicationPort(g_FilterHandle,
                                        &g_ServerPort,
                                        &oa,
                                        NULL,
                                        KernLockPortConnectNotify,
                                        KernLockPortDisconnectNotify,
                                        KernLockPortMessageNotify,
                                        4);

    /* The object manager captured its own copy of the descriptor. */
    ExFreePoolWithTag(sd, KERNLOCK_POOL_TAG);
    ExFreePoolWithTag(acl, KERNLOCK_POOL_TAG);

    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
        return status;
    }

    status = FltStartFiltering(g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
    }
    return status;
}
