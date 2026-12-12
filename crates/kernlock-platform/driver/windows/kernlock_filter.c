/**
 * KernLock Security - Windows Filesystem Minifilter Driver (FLTMGR)
 * Implementation: Pre-operation execution interception and user-mode verdict communication.
 *
 * Compilation with Windows Driver Kit (WDK):
 *   1. Install Windows Driver Kit (WDK) 10/11 and Visual Studio Build Tools.
 *   2. Build driver using MSBuild:
 *      msbuild kernlock_filter.vcxproj /p:Configuration=Release /p:Platform=x64
 *   3. Driver Altitude:
 *      Altitude 325000 belongs to the Microsoft Filter Manager load order band
 *      "FSFilter Anti-Virus" (320000 - 329999).
 *      For testing: bcdedit /set testsigning on, then sign with a test certificate.
 *      For production: request assigned altitude from Microsoft (fsfilt@microsoft.com)
 *      and sign via Microsoft Partner Center WHQL attestation.
 */

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>
#include "kernlock_filter.h"

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers")

PFLT_FILTER g_FilterHandle = NULL;
PFLT_PORT g_ServerPort = NULL;
PFLT_PORT g_ClientPort = NULL;
static volatile LONG g_MessageCounter = 0;
static volatile LONG g_StrictMode = 0;

// Forward declarations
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
    sizeof(FLT_REGISTRATION),         //  Size
    FLT_REGISTRATION_VERSION,         //  Version
    0,                                //  Flags
    NULL,                             //  Context
    Callbacks,                        //  Operation callbacks
    KernLockFilterUnload,             //  FilterUnload
    NULL,                             //  InstanceSetup
    NULL,                             //  InstanceQueryTeardown
    NULL,                             //  InstanceTeardownStart
    NULL,                             //  InstanceTeardownComplete
    NULL,                             //  GenerateFileName
    NULL,                             //  NormalizeNameComponent
    NULL                              //  NormalizeContextCleanup
};

NTSTATUS
KernLockPortConnectNotify (
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie
    )
{
    UNREFERENCED_PARAMETER(ServerPortCookie);

    /* Reject NULL/short/invalid contexts WITHOUT touching g_StrictMode.
     * Previously every such case reset Strict mode to 0 (fail-open) and
     * a health probe (StrictMode=0) reset a live Strict connection. */
    if (ConnectionContext == NULL || SizeOfContext < sizeof(KERNLOCK_PORT_CONTEXT)) {
        return STATUS_INVALID_PARAMETER;
    }
    {
        PKERNLOCK_PORT_CONTEXT ctx = (PKERNLOCK_PORT_CONTEXT)ConnectionContext;
        if (ctx->Version == KERNLOCK_PORT_CONTEXT_VERSION) {
            if (ctx->ConnectionKind == KERNLOCK_CONNECTION_PROBE) {
                /* Probe: observe only. Do not replace g_ClientPort, do
                 * not change g_StrictMode. Mark the connection so
                 * DisconnectNotify can ignore it. */
                if (ConnectionPortCookie != NULL) {
                    *ConnectionPortCookie = (PVOID)(ULONG_PTR)KERNLOCK_CONNECTION_PROBE;
                }
                return STATUS_SUCCESS;
            }
            if (ctx->ConnectionKind != KERNLOCK_CONNECTION_PRODUCTION) {
                return STATUS_INVALID_PARAMETER;
            }
            g_StrictMode = (ctx->StrictMode != 0) ? 1 : 0;
            if (ConnectionPortCookie != NULL) {
                *ConnectionPortCookie = (PVOID)(ULONG_PTR)KERNLOCK_CONNECTION_PRODUCTION;
            }
        } else if (ctx->Version == KERNLOCK_PORT_CONTEXT_VERSION_LEGACY) {
            /* Legacy v1 production connection (no kind field). */
            g_StrictMode = (ctx->StrictMode != 0) ? 1 : 0;
            if (ConnectionPortCookie != NULL) {
                *ConnectionPortCookie = (PVOID)(ULONG_PTR)KERNLOCK_CONNECTION_PRODUCTION;
            }
        } else {
            return STATUS_INVALID_PARAMETER;
        }
    }

    g_ClientPort = ClientPort;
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
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferSize);
    if (ReturnOutputBufferLength != NULL) {
        *ReturnOutputBufferLength = 0;
    }

    if (InputBuffer != NULL && InputBufferSize >= sizeof(KERNLOCK_POLICY_UPDATE_MSG)) {
        PKERNLOCK_POLICY_UPDATE_MSG msg = (PKERNLOCK_POLICY_UPDATE_MSG)InputBuffer;
        if (msg->MessageType == 1) {
            g_StrictMode = (msg->StrictMode != 0) ? 1 : 0;
            return STATUS_SUCCESS;
        }
    }
    return STATUS_INVALID_PARAMETER;
}

VOID
KernLockPortDisconnectNotify (
    _In_opt_ PVOID ConnectionCookie
    )
{
    /* Probe connections never owned g_ClientPort; ignoring their
     * disconnect prevents a probe from clearing the production client
     * (previously the probe overwrote g_ClientPort, then its disconnect
     * closed it, leaving the driver believing no client was connected
     * while the production daemon was still waiting for messages). */
    if (ConnectionCookie == (PVOID)(ULONG_PTR)KERNLOCK_CONNECTION_PROBE) {
        return;
    }
    if (g_ClientPort != NULL) {
        FltCloseClientPort(g_FilterHandle, &g_ClientPort);
        g_ClientPort = NULL;
    }
    /* g_StrictMode is intentionally left unchanged on disconnect so a
     * disconnected Strict-mode driver still fails closed (see the
     * g_ClientPort == NULL checks in the pre-operation callbacks). */
}

FLT_PREOP_CALLBACK_STATUS
KernLockPreCreate (
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    EXECUTION_REQUEST_MSG requestMsg;
    EXECUTION_RESPONSE_MSG responseMsg;
    ULONG replyLength = sizeof(EXECUTION_RESPONSE_MSG);
    LARGE_INTEGER timeout;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    // Only intercept user-mode execution requests
    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Check if execution access was requested (FILE_EXECUTE or GENERIC_EXECUTE)
    ACCESS_MASK desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (!(desiredAccess & (FILE_EXECUTE | GENERIC_EXECUTE))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // If no client (daemon) is connected to our communication port:
    // In Strict mode, fail-closed (STATUS_ACCESS_DENIED) to prevent unmonitored execution.
    // In Protection/Audit mode, allow (fail-open) to maintain system responsiveness.
    if (g_ClientPort == NULL) {
        if (g_StrictMode) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);
    if (!NT_SUCCESS(status)) {
        if (g_StrictMode) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    FltParseFileNameInformation(nameInfo);

    // Populate request message
    RtlZeroMemory(&requestMsg, sizeof(EXECUTION_REQUEST_MSG));
    requestMsg.Header.MessageId = (unsigned __int64)InterlockedIncrement(&g_MessageCounter);
    requestMsg.Header.ProcessId = (unsigned long)(ULONG_PTR)PsGetCurrentProcessId();
    requestMsg.Header.ThreadId = (unsigned long)(ULONG_PTR)PsGetCurrentThreadId();
    requestMsg.DesiredAccess = desiredAccess;

    // Secure File ID & Volume identity extraction to eliminate user-mode TOCTOU races
    if (FltObjects->FileObject != NULL && FltObjects->Instance != NULL) {
        FILE_INTERNAL_INFORMATION internalInfo;
        RtlZeroMemory(&internalInfo, sizeof(FILE_INTERNAL_INFORMATION));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                                               FltObjects->FileObject,
                                               &internalInfo,
                                               sizeof(FILE_INTERNAL_INFORMATION),
                                               FileInternalInformation,
                                               NULL))) {
            requestMsg.FileId = (unsigned __int64)internalInfo.IndexNumber.QuadPart;
        }

        FILE_FS_VOLUME_INFORMATION volInfo;
        RtlZeroMemory(&volInfo, sizeof(FILE_FS_VOLUME_INFORMATION));
        if (NT_SUCCESS(FltQueryVolumeInformationFile(FltObjects->Instance,
                                                     FltObjects->FileObject,
                                                     &volInfo,
                                                     sizeof(FILE_FS_VOLUME_INFORMATION),
                                                     FileFsVolumeInformation,
                                                     NULL))) {
            requestMsg.VolumeSerialNumber = volInfo.VolumeSerialNumber;
        }
    }

    if (nameInfo->Name.Length < sizeof(requestMsg.FilePath)) {
        RtlCopyMemory(requestMsg.FilePath, nameInfo->Name.Buffer, nameInfo->Name.Length);
    }
    FltReleaseFileNameInformation(nameInfo);

    // 500ms timeout for verdict evaluation
    timeout.QuadPart = -5000000; // 500ms in 100ns units

    status = FltSendMessage(g_FilterHandle,
                            &g_ClientPort,
                            &requestMsg,
                            sizeof(EXECUTION_REQUEST_MSG),
                            &responseMsg,
                            &replyLength,
                            &timeout);

    // CRITICAL: STATUS_TIMEOUT (0x00000102) is a success-class NTSTATUS (>= 0).
    // Testing with NT_SUCCESS(status) would evaluate to TRUE on timeout, reading
    // uninitialized responseMsg memory! We must explicitly check status == STATUS_SUCCESS.
    if (status == STATUS_SUCCESS) {
        if (replyLength >= sizeof(EXECUTION_RESPONSE_MSG) &&
            responseMsg.MessageId == requestMsg.Header.MessageId) {
            if (responseMsg.Verdict == VerdictBlock) {
                // Block execution attempt with ACCESS_DENIED
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_PREOP_COMPLETE;
            } else if (responseMsg.Verdict == VerdictAllow || responseMsg.Verdict == VerdictAudit) {
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            } else {
                // Unrecognized or invalid verdict: reject in Strict mode
                if (g_StrictMode) {
                    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                    Data->IoStatus.Information = 0;
                    return FLT_PREOP_COMPLETE;
                }
            }
        } else {
            // Short reply or MessageId mismatch: reject in Strict mode
            if (g_StrictMode) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_PREOP_COMPLETE;
            }
        }
    } else if (status == STATUS_TIMEOUT || !NT_SUCCESS(status)) {
        // In Strict mode: fail-closed on timeout, daemon error or packet failure.
        // In Protection mode: fail-open to avoid system hang.
        if (g_StrictMode) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
    }

    // Default to allow on clean verdict or fail-open in Protection mode
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
KernLockPreAcquireForSectionSynchronization (
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    EXECUTION_REQUEST_MSG requestMsg;
    EXECUTION_RESPONSE_MSG responseMsg;
    ULONG replyLength = sizeof(EXECUTION_RESPONSE_MSG);
    LARGE_INTEGER timeout;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    // Only intercept user-mode requests
    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Intercept section creation for executable mapping (SyncTypeCreateSection)
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType != SyncTypeCreateSection) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Verify if executable memory protection was requested
    ULONG pageProtection = Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
    if (!(pageProtection & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // If no client (daemon) is connected to our communication port:
    // In Strict mode, fail-closed (STATUS_ACCESS_DENIED) to prevent unmonitored executable mapping.
    // In Protection/Audit mode, allow (fail-open) to maintain system responsiveness.
    if (g_ClientPort == NULL) {
        if (g_StrictMode) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(Data,
                                       FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                       &nameInfo);
    if (!NT_SUCCESS(status)) {
        if (g_StrictMode) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    FltParseFileNameInformation(nameInfo);

    RtlZeroMemory(&requestMsg, sizeof(EXECUTION_REQUEST_MSG));
    requestMsg.Header.MessageId = (unsigned __int64)InterlockedIncrement(&g_MessageCounter);
    requestMsg.Header.ProcessId = (unsigned long)(ULONG_PTR)PsGetCurrentProcessId();
    requestMsg.Header.ThreadId = (unsigned long)(ULONG_PTR)PsGetCurrentThreadId();
    requestMsg.DesiredAccess = pageProtection;

    // Secure File ID & Volume identity extraction for section synchronization
    if (FltObjects->FileObject != NULL && FltObjects->Instance != NULL) {
        FILE_INTERNAL_INFORMATION internalInfo;
        RtlZeroMemory(&internalInfo, sizeof(FILE_INTERNAL_INFORMATION));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                                               FltObjects->FileObject,
                                               &internalInfo,
                                               sizeof(FILE_INTERNAL_INFORMATION),
                                               FileInternalInformation,
                                               NULL))) {
            requestMsg.FileId = (unsigned __int64)internalInfo.IndexNumber.QuadPart;
        }

        FILE_FS_VOLUME_INFORMATION volInfo;
        RtlZeroMemory(&volInfo, sizeof(FILE_FS_VOLUME_INFORMATION));
        if (NT_SUCCESS(FltQueryVolumeInformationFile(FltObjects->Instance,
                                                     FltObjects->FileObject,
                                                     &volInfo,
                                                     sizeof(FILE_FS_VOLUME_INFORMATION),
                                                     FileFsVolumeInformation,
                                                     NULL))) {
            requestMsg.VolumeSerialNumber = volInfo.VolumeSerialNumber;
        }
    }

    if (nameInfo->Name.Length < sizeof(requestMsg.FilePath)) {
        RtlCopyMemory(requestMsg.FilePath, nameInfo->Name.Buffer, nameInfo->Name.Length);
    }
    FltReleaseFileNameInformation(nameInfo);

    // 500ms timeout for verdict evaluation
    timeout.QuadPart = -5000000; // 500ms in 100ns units

    status = FltSendMessage(g_FilterHandle,
                            &g_ClientPort,
                            &requestMsg,
                            sizeof(EXECUTION_REQUEST_MSG),
                            &responseMsg,
                            &replyLength,
                            &timeout);

    if (status == STATUS_SUCCESS) {
        if (replyLength >= sizeof(EXECUTION_RESPONSE_MSG) &&
            responseMsg.MessageId == requestMsg.Header.MessageId) {
            if (responseMsg.Verdict == VerdictBlock) {
                // Block executable section creation with ACCESS_DENIED
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_PREOP_COMPLETE;
            } else if (responseMsg.Verdict == VerdictAllow || responseMsg.Verdict == VerdictAudit) {
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            } else {
                // Unrecognized or invalid verdict: reject in Strict mode
                if (g_StrictMode) {
                    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                    Data->IoStatus.Information = 0;
                    return FLT_PREOP_COMPLETE;
                }
            }
        } else {
            // Short reply or MessageId mismatch: reject in Strict mode
            if (g_StrictMode) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_PREOP_COMPLETE;
            }
        }
    } else if (status == STATUS_TIMEOUT || !NT_SUCCESS(status)) {
        // In Strict mode: fail-closed on timeout, daemon error or packet failure.
        if (g_StrictMode) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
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

    UNREFERENCED_PARAMETER(RegistryPath);

    status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&portName, KERNLOCK_FILTER_PORT_NAME);
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_FilterHandle);
        return status;
    }

    InitializeObjectAttributes(&oa,
                               &portName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL,
                               sd);

    status = FltCreateCommunicationPort(g_FilterHandle,
                                        &g_ServerPort,
                                        &oa,
                                        NULL,
                                        KernLockPortConnectNotify,
                                        KernLockPortDisconnectNotify,
                                        KernLockPortMessageNotify,
                                        1);

    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_FilterHandle);
        return status;
    }

    status = FltStartFiltering(g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(g_ServerPort);
        FltUnregisterFilter(g_FilterHandle);
    }

    return status;
}
