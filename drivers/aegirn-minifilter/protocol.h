/*
 * AEGIRN Minifilter 共享通信协议（内核态 / 用户态一致）。
 *
 * 仅包含定长 POD 结构，不依赖任何用户态或内核态头文件。
 */
#ifndef AEGIRN_MINIFILTER_PROTOCOL_H
#define AEGIRN_MINIFILTER_PROTOCOL_H

#define AEGIRN_PROTOCOL_MAGIC   0x41454749u /* 'AEGI' */
#define AEGIRN_PROTOCOL_VERSION 1u
#define AEGIRN_PORT_NAME        L"\\AegirnFilterPort"
#define AEGIRN_MAX_PATH_CHARS   520

/* 消息类型：内核 -> 用户态 */
#define AEGIRN_MSG_PRE_CREATE    1u /* 需要用户态返回是否放行（执行前审查） */
#define AEGIRN_MSG_PRE_WRITE     2u /* 仅通知（不等待回复） */
#define AEGIRN_MSG_PRE_SET_INFO  3u /* 重命名/删除通知（不等待回复） */

/* 回复动作：用户态 -> 内核 */
#define AEGIRN_ACTION_ALLOW 0u
#define AEGIRN_ACTION_BLOCK 1u

#pragma pack(push, 1)
typedef struct _AEGIRN_MESSAGE {
    unsigned int  Magic;
    unsigned int  Version;
    unsigned int  MessageType;
    unsigned int  ProcessId;
    unsigned int  DesiredAccess;
    unsigned int  CreateDisposition;
    unsigned long long FileSize;
    unsigned short PathLength; /* 字符数，不含结尾 NUL */
    unsigned short Reserved;
    wchar_t       Path[AEGIRN_MAX_PATH_CHARS];
} AEGIRN_MESSAGE;

typedef struct _AEGIRN_REPLY {
    unsigned int  Magic;
    unsigned int  Version;
    unsigned int  Action; /* AEGIRN_ACTION_* */
    unsigned int  ReasonCode;
} AEGIRN_REPLY;
#pragma pack(pop)

#endif /* AEGIRN_MINIFILTER_PROTOCOL_H */
