/*
 * AEGIRN Minifilter 文件系统过滤驱动（WDK / FltMgr）。
 *
 * 职责边界：
 *  - 仅在内核态做必要的文件事件抓取与执行前阻断决策执行；
 *  - 复杂检测（YARA、哈希、信誉、情报）全部在用户态服务完成；
 *  - 通过 FltCreateCommunicationPort 建立受保护的通信端口，用户态通过
 *    FilterConnectCommunicationPort / FilterSendMessage 交互。
 *
 * 安全与稳定性约束：
 *  - 用户态不可用（未连接/超时）时默认放行（fail-open），避免系统不可用；
 *    用户态服务启动后可下发阻断策略并记录放行降级事件；
 *  - 所有回调不做阻塞式文件读取，不分配分页内存以外的大块内存；
 *  - 发送通知使用 0 超时，队列/端口繁忙时直接丢弃，不阻塞文件系统；
 *  - 卸载时先断开并删除通信端口，再注销过滤器，确保无残留回调。
 *
 * 编译：见 drivers/aegirn-minifilter/build.ps1（需要 Windows Driver Kit）。
 * 部署与测试签名步骤见 docs/V2-API与部署.md。
 */

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>

#include "protocol.h"

#define AEGIRN_TAG 'RNGA' /* pool tag: AEGN reversed */
#define AEGIRN_EXEC_QUERY_TIMEOUT_100NS (5 * 1000 * 1000) /* 500ms，单位 100ns */
#define AEGIRN_EXEC_EXTENSIONS L".exe.dll.scr.com.bat.cmd.ps1.vbs.js.hta.msi.sys"

typedef struct _AEGIRN_GLOBAL_DATA {
    PFLT_FILTER FilterHandle;
    PFLT_PORT   ServerPort;
    PFLT_PORT   ClientPort;
    volatile LONG Connected;
} AEGIRN_GLOBAL_DATA;

AEGIRN_GLOBAL_DATA g_AegirnData;

/* ---------- 辅助：判断扩展名是否可执行/脚本 ---------- */
static BOOLEAN
AegirnEndsWithInsensitive(_In_ PCUNICODE_STRING Name, _In_ PCWSTR Extension)
{
    UNICODE_STRING ext;
    UNICODE_STRING tail;
    RtlInitUnicodeString(&ext, Extension);
    if (Name == NULL || Name->Length < ext.Length || Name->Buffer == NULL) {
        return FALSE;
    }
    tail.Length = ext.Length;
    tail.MaximumLength = ext.Length;
    tail.Buffer = Name->Buffer + (Name->Length - ext.Length) / sizeof(WCHAR);
    return RtlEqualUnicodeString(&tail, &ext, TRUE);
}

static BOOLEAN
AegirnIsExecutableName(_In_ PUNICODE_STRING Name)
{
    static const PCWSTR kExtensions[] = {
        L".exe", L".dll", L".scr", L".com", L".bat", L".cmd",
        L".ps1", L".vbs", L".js", L".hta", L".msi", L".sys"
    };
    ULONG i;
    for (i = 0; i < ARRAYSIZE(kExtensions); i++) {
        if (AegirnEndsWithInsensitive(Name, kExtensions[i])) {
            return TRUE;
        }
    }
    return FALSE;
}

/* ---------- 辅助：获取规范化路径并发送消息 ---------- */
static NTSTATUS
AegirnBuildMessage(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG MessageType,
    _Out_ PAEGIRN_MESSAGE Message
)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    RtlZeroMemory(Message, sizeof(AEGIRN_MESSAGE));
    Message->Magic = AEGIRN_PROTOCOL_MAGIC;
    Message->Version = AEGIRN_PROTOCOL_VERSION;
    Message->MessageType = MessageType;
    Message->ProcessId = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    FltParseFileNameInformation(nameInfo);

    {
        ULONG chars = nameInfo->Name.Length / sizeof(WCHAR);
        if (chars >= AEGIRN_MAX_PATH_CHARS) {
            chars = AEGIRN_MAX_PATH_CHARS - 1;
        }
        if (chars > 0) {
            RtlCopyMemory(Message->Path, nameInfo->Name.Buffer, chars * sizeof(WCHAR));
        }
        Message->Path[chars] = L'\0';
        Message->PathLength = (USHORT)chars;
    }
    FltReleaseFileNameInformation(nameInfo);
    return STATUS_SUCCESS;
}

/* ---------- 通知型消息：0 超时不等待回复 ---------- */
static VOID
AegirnNotify(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ ULONG MessageType
)
{
    AEGIRN_MESSAGE message;
    LARGE_INTEGER timeout;
    NTSTATUS status;

    if (InterlockedCompareExchange(&g_AegirnData.Connected, 0, 0) == 0 ||
        g_AegirnData.ClientPort == NULL) {
        return;
    }
    if (!NT_SUCCESS(AegirnBuildMessage(Data, FltObjects, MessageType, &message))) {
        return;
    }
    timeout.QuadPart = 0; /* 非阻塞：端口繁忙立即返回超时并丢弃通知 */
    status = FltSendMessage(
        g_AegirnData.FilterHandle,
        &g_AegirnData.ClientPort,
        &message,
        sizeof(message),
        NULL,
        NULL,
        &timeout);
    if (!NT_SUCCESS(status) && status != STATUS_TIMEOUT) {
        /* 仅计数语义由用户态日志体现，这里不记录以避免日志风暴 */
    }
}

/* ---------- 执行前审查：向用户态请求放行/阻断 ---------- */
static BOOLEAN
AegirnQueryExecBlock(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
)
{
    AEGIRN_MESSAGE message;
    AEGIRN_REPLY reply;
    ULONG replyLength = sizeof(reply);
    LARGE_INTEGER timeout;
    NTSTATUS status;

    if (InterlockedCompareExchange(&g_AegirnData.Connected, 0, 0) == 0 ||
        g_AegirnData.ClientPort == NULL) {
        return FALSE; /* fail-open：用户态未连接 */
    }
    if (!NT_SUCCESS(AegirnBuildMessage(Data, FltObjects, AEGIRN_MSG_PRE_CREATE, &message))) {
        return FALSE;
    }
    RtlZeroMemory(&reply, sizeof(reply));
    timeout.QuadPart = -AEGIRN_EXEC_QUERY_TIMEOUT_100NS;
    status = FltSendMessage(
        g_AegirnData.FilterHandle,
        &g_AegirnData.ClientPort,
        &message,
        sizeof(message),
        &reply,
        &replyLength,
        &timeout);
    if (!NT_SUCCESS(status) || replyLength < sizeof(reply) ||
        reply.Magic != AEGIRN_PROTOCOL_MAGIC ||
        reply.Version != AEGIRN_PROTOCOL_VERSION) {
        return FALSE; /* 超时/格式错误：fail-open，用户态记录降级 */
    }
    return reply.Action == AEGIRN_ACTION_BLOCK;
}

/* ---------- 回调：文件创建 / 打开（含执行） ---------- */
FLT_PREOP_CALLBACK_STATUS
AegirnPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    ACCESS_MASK desiredAccess;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN isExec = FALSE;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (!FlagOn(desiredAccess, FILE_EXECUTE)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (NT_SUCCESS(FltGetFileNameInformation(
            Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &nameInfo))) {
        FltParseFileNameInformation(nameInfo);
        isExec = AegirnIsExecutableName(&nameInfo->FinalComponent);
        FltReleaseFileNameInformation(nameInfo);
    }
    if (!isExec) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (AegirnQueryExecBlock(Data, FltObjects)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---------- 回调：写入通知 ---------- */
FLT_PREOP_CALLBACK_STATUS
AegirnPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    UNREFERENCED_PARAMETER(CompletionContext);
    AegirnNotify(Data, FltObjects, AEGIRN_MSG_PRE_WRITE);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---------- 回调：重命名 / 删除通知 ---------- */
FLT_PREOP_CALLBACK_STATUS
AegirnPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    FILE_INFORMATION_CLASS infoClass;
    UNREFERENCED_PARAMETER(CompletionContext);

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass == FileRenameInformation ||
        infoClass == FileRenameInformationEx ||
        infoClass == FileDispositionInformation ||
        infoClass == FileDispositionInformationEx) {
        AegirnNotify(Data, FltObjects, AEGIRN_MSG_PRE_SET_INFO);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---------- 通信端口回调 ---------- */
NTSTATUS
AegirnConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie
)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionPortCookie = NULL;
    if (InterlockedExchange(&g_AegirnData.Connected, 1) != 0) {
        /* 只允许单一用户态服务连接，拒绝重复接入 */
        return STATUS_ACCESS_DENIED;
    }
    g_AegirnData.ClientPort = ClientPort;
    return STATUS_SUCCESS;
}

VOID
AegirnDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    InterlockedExchange(&g_AegirnData.Connected, 0);
    g_AegirnData.ClientPort = NULL;
}

NTSTATUS
AegirnMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
)
{
    AEGIRN_REPLY reply;
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferLength);
    *ReturnOutputBufferLength = 0;
    if (OutputBuffer == NULL || OutputBufferLength < sizeof(AEGIRN_REPLY)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    /* 心跳/能力探测：返回当前协议版本，不改变阻断策略 */
    RtlZeroMemory(&reply, sizeof(reply));
    reply.Magic = AEGIRN_PROTOCOL_MAGIC;
    reply.Version = AEGIRN_PROTOCOL_VERSION;
    reply.Action = AEGIRN_ACTION_ALLOW;
    RtlCopyMemory(OutputBuffer, &reply, sizeof(reply));
    *ReturnOutputBufferLength = sizeof(reply);
    return STATUS_SUCCESS;
}

/* ---------- 实例回调 ---------- */
NTSTATUS
AegirnInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    /* 只挂载磁盘文件系统，跳过网络/虚拟文件系统 */
    if (VolumeFilesystemType == FLT_FSTYPE_NETWORK || VolumeFilesystemType == FLT_FSTYPE_RAW) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    return STATUS_SUCCESS;
}

NTSTATUS
AegirnInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

VOID
AegirnInstanceTeardownStart(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
}

VOID
AegirnInstanceTeardownComplete(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
}

CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE, 0, AegirnPreCreate, NULL },
    { IRP_MJ_WRITE, 0, AegirnPreWrite, NULL },
    { IRP_MJ_SET_INFORMATION, 0, AegirnPreSetInformation, NULL },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    Callbacks,
    NULL,
    NULL,
    NULL,
    AegirnInstanceSetup,
    AegirnInstanceQueryTeardown,
    AegirnInstanceTeardownStart,
    AegirnInstanceTeardownComplete,
    NULL,
    NULL,
    NULL
};

/* ---------- 驱动入口与卸载 ---------- */
VOID AegirnUnload(_In_ PDRIVER_OBJECT DriverObject);

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES objectAttributes;
    PSECURITY_DESCRIPTOR securityDescriptor = NULL;

    RtlZeroMemory(&g_AegirnData, sizeof(g_AegirnData));
    DriverObject->DriverUnload = AegirnUnload;

    status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_AegirnData.FilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* 仅允许 SYSTEM / Administrators 连接通信端口 */
    status = FltBuildDefaultSecurityDescriptor(&securityDescriptor, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        RtlInitUnicodeString(&portName, AEGIRN_PORT_NAME);
        InitializeObjectAttributes(
            &objectAttributes,
            &portName,
            OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
            NULL,
            securityDescriptor);
        status = FltCreateCommunicationPort(
            g_AegirnData.FilterHandle,
            &g_AegirnData.ServerPort,
            &objectAttributes,
            NULL,
            AegirnConnect,
            AegirnDisconnect,
            AegirnMessage,
            1);
        FltFreeSecurityDescriptor(securityDescriptor);
        if (!NT_SUCCESS(status)) {
            FltUnregisterFilter(g_AegirnData.FilterHandle);
            g_AegirnData.FilterHandle = NULL;
            return status;
        }
    } else {
        FltUnregisterFilter(g_AegirnData.FilterHandle);
        g_AegirnData.FilterHandle = NULL;
        return status;
    }

    status = FltStartFiltering(g_AegirnData.FilterHandle);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(g_AegirnData.ServerPort);
        FltUnregisterFilter(g_AegirnData.FilterHandle);
        g_AegirnData.ServerPort = NULL;
        g_AegirnData.FilterHandle = NULL;
    }
    UNREFERENCED_PARAMETER(RegistryPath);
    return status;
}

VOID
AegirnUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    InterlockedExchange(&g_AegirnData.Connected, 0);
    if (g_AegirnData.ServerPort != NULL) {
        FltCloseCommunicationPort(g_AegirnData.ServerPort);
        g_AegirnData.ServerPort = NULL;
    }
    if (g_AegirnData.FilterHandle != NULL) {
        FltUnregisterFilter(g_AegirnData.FilterHandle);
        g_AegirnData.FilterHandle = NULL;
    }
    g_AegirnData.ClientPort = NULL;
}
