#ifndef LAB_H
#define LAB_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"user32.lib")

typedef struct { DWORD pid; ULONG64 va; WORD len; } REC_HDR;   /* 14 bytes */

/* ---- vault ---------------------------------------------------------- */
BOOL  VaultOpen(void);
BOOL  VaultPutRecord(DWORD pid, ULONG64 va, const BYTE* p, WORD len);
BOOL  VaultPutText(DWORD pid, const char* tag, const char* txt);
void  VaultWipe(void);                 /* zero + delete, ~3 passes */
ULONG64 VaultBytes(void);
ULONG64 VaultRecords(void);
int   VaultPreview(wchar_t* out, int max);

/* ---- logging to GUI ------------------------------------------------ */
void  LabLog(const wchar_t* fmt, ...);
void  LabLogA(const char* s);
int   LabDrainLog(wchar_t* out, int max);

/* ---- engine -------------------------------------------------------- */
typedef struct ScanEngine ScanEngine;
ScanEngine* EngineCompile(const char* pattern);
void        EngineFree(ScanEngine*);
BOOL        EngineMatch(ScanEngine*, const BYTE* buf, SIZE_T n, SIZE_T at, SIZE_T* matchLen);
extern volatile LONG g_Stop;
extern int g_headless;

/* ---- modes --------------------------------------------------------- */
typedef struct {
    int  mode;            /* see MODE_* */
    int  hotTargets;      /* include lsass/csrss family */
    char pattern[512];
    DWORD onlyPid;
    DWORD budgetMB;
    DWORD fileCap;
    DWORD timeLimit;
    wchar_t rootDir[MAX_PATH];
    wchar_t walkOut[MAX_PATH];
    int keepFlag;
    wchar_t walkOutDir[MAX_PATH];
} LabJob;
void LabRunJob(const LabJob* j);

#define MODE_ENUM      0
#define MODE_ACCESS    1
#define MODE_TOKEN     2
#define MODE_MEMORY    3
#define MODE_FILEWALK  4
#define MODE_SYNTH     5
#define MODE_PROBE     6
#endif









