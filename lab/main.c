#include "lab.h"
#include <stdio.h>
#include <commctrl.h>
#pragma comment(lib,"comctl32.lib")

#define ID_LOG      1001
#define ID_PAT      1002
#define ID_RUN      1003
#define ID_STOP     1004
#define ID_WIPE     1005
#define ID_HOT      1006
#define ID_PID      1007
#define ID_STAT     1008
#define ID_PREVIEW  1009
#define ID_ROOT     1011
#define ID_MODE0    1010

static HWND g_hLog,g_hPat,g_hHot,g_hPid,g_hStat,g_hPreview,g_hRoot;
static HWND g_hMode[7];
static HANDLE g_thread;
static volatile LONG g_running;

#define LOGBUF 65536
static wchar_t g_ring[LOGBUF]; static volatile LONG g_head,g_tail; static CRITICAL_SECTION g_lcs;
static void WriteUtf8Std(const wchar_t* w){
    HANDLE h=GetStdHandle(STD_OUTPUT_HANDLE);
    if(h==INVALID_HANDLE_VALUE||!h) return;
    char buf[4096]; int n=WideCharToMultiByte(CP_UTF8,0,w,-1,buf,sizeof(buf)-2,NULL,NULL);
    if(n<=0) return;
    DWORD w2=0; WriteFile(h,buf,(DWORD)(n-1),&w2,NULL);
    WriteFile(h,"\r\n",2,&w2,NULL);
}
void LabLog(const wchar_t* fmt,...){
    if(!g_lcs.DebugInfo) InitializeCriticalSection(&g_lcs);
    wchar_t tmp[1024]; va_list ap; va_start(ap,fmt); _vsnwprintf_s(tmp,1024,_TRUNCATE,fmt,ap); va_end(ap);
    if(g_headless){ WriteUtf8Std(tmp); }
    int len=(int)wcslen(tmp);
    EnterCriticalSection(&g_lcs);
    for(int i=0;i<len;i++){ long nt=(g_tail+1)%LOGBUF; if(nt==g_head) g_head=(g_head+1)%LOGBUF; g_ring[g_tail]=tmp[i]; g_tail=nt; }
    long nt=(g_tail+1)%LOGBUF; if(nt==g_head) g_head=(g_head+1)%LOGBUF; g_ring[g_tail]=L'\n'; g_tail=nt;
    LeaveCriticalSection(&g_lcs);
}
void LabLogA(const char* s){ wchar_t w[1024]; MultiByteToWideChar(CP_UTF8,0,s,-1,w,1024); LabLog(L"%s",w); }
int LabDrainLog(wchar_t* out,int max){
    int n=0; EnterCriticalSection(&g_lcs);
    while(g_head!=g_tail && n<max-1){ out[n++]=g_ring[g_head]; g_head=(g_head+1)%LOGBUF; }
    LeaveCriticalSection(&g_lcs); out[n]=0; return n;
}

static void AppendLog(void){
    wchar_t buf[8192]; int n=LabDrainLog(buf,8192);
    if(!n) return;
    wchar_t* p=buf; wchar_t item[1024];
    while(*p){
        wchar_t* e=p; while(*e && *e!=L'\n') e++;
        int len=(int)(e-p); if(len>1023) len=1023;
        wcsncpy_s(item,1024,p,len);
        SendMessageW(g_hLog,LB_ADDSTRING,0,(LPARAM)item);
        if(*e==L'\n') e++;
        p=e;
    }
    int cnt=(int)SendMessageW(g_hLog,LB_GETCOUNT,0,0);
    if(cnt>3000) SendMessageW(g_hLog,LB_DELETESTRING,0,0);
    SendMessageW(g_hLog,LB_SETTOPINDEX,cnt-1,0);
}

static void UpdateStatus(void){
    wchar_t s[256];
    swprintf_s(s,256,L"vault: %llu bytes / %llu records  |  network: DISABLED (no socket/winsock)  |  %s",
        VaultBytes(),VaultRecords(), g_running?L"RUNNING":L"idle");
    SetWindowTextW(g_hStat,s);
}

/* watchdog: forces a hard exit if a bounded job blows through its deadline.
   filter drivers can wedge on any file handle; the harness must not be
   held hostage by one. */
static DWORD g_hardDeadlineSec = 0;

static DWORD WINAPI HardExitThread(LPVOID p){
    DWORD ms=(DWORD)(ULONG_PTR)p;
    Sleep(ms);
    fflush(stdout);
    ExitProcess(3);
    return 0;
}
static HANDLE g_wdEvent;
void ArmHardDeadline(DWORD secs){
    g_hardDeadlineSec=secs;
    if(!g_wdEvent) g_wdEvent=CreateEventW(NULL,TRUE,FALSE,NULL); else ResetEvent(g_wdEvent);
    if(g_wdEvent) SetEvent(g_wdEvent);
}
static DWORD WINAPI WatchdogThread(LPVOID){
    DWORD secs=g_hardDeadlineSec;
    if(!g_wdEvent) g_wdEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
    /* arm: measure from now */
    if(g_wdEvent){ ResetEvent(g_wdEvent); }
    DWORD start=GetTickCount();
    while(GetTickCount()-start < secs*1000){
        Sleep(100);
        if(InterlockedCompareExchange(&g_running,1,1)==0) return 0;
    }
    g_Stop=1;
    LabLog(L"[watchdog] hard deadline %lu s exceeded - forcing exit",secs);
    Sleep(1500);
    fflush(stdout);
    if(g_headless) ExitProcess(3);
    InterlockedExchange(&g_running,0);
    return 0;
}

static DWORD WINAPI RunThread(LPVOID){
    LabJob j={0};
    for(int i=0;i<7;i++) if(SendMessageW(g_hMode[i],BM_GETCHECK,0,0)==BST_CHECKED) j.mode=i;
    wchar_t wpat[512]; GetWindowTextW(g_hPat,wpat,512);
    WideCharToMultiByte(CP_UTF8,0,wpat,-1,j.pattern,sizeof(j.pattern),NULL,NULL);
    j.hotTargets=(SendMessageW(g_hHot,BM_GETCHECK,0,0)==BST_CHECKED);
    wchar_t wpid[32]; GetWindowTextW(g_hPid,wpid,32);
    j.onlyPid=(DWORD)_wtoi(wpid);
    if(g_hRoot) GetWindowTextW(g_hRoot,j.rootDir,MAX_PATH);
    j.budgetMB=512; j.fileCap=2000; j.timeLimit=60;
    g_Stop=0;
    LabLog(L"=== job start mode=%d pattern=\"%hs\" hot=%d pid=%lu ===",j.mode,j.pattern,j.hotTargets,j.onlyPid);
    if(!VaultOpen()){ LabLog(L"[vault] open FAILED"); InterlockedExchange(&g_running,0); return 0; }
    LabRunJob(&j);
    LabLog(L"=== job end: %llu bytes / %llu records, local AES-GCM vault only ===",VaultBytes(),VaultRecords());
    InterlockedExchange(&g_running,0);
    return 0;
}

static void KillThread(void){
    g_Stop=1;
    if(g_thread){ WaitForSingleObject(g_thread,8000); CloseHandle(g_thread); g_thread=NULL; }
}

static LRESULT CALLBACK WndProc(HWND h,UINT msg,WPARAM wp,LPARAM lp){
    switch(msg){
    case WM_CREATE:{
        HFONT f=(HFONT)GetStockObject(DEFAULT_GUI_FONT);
        CreateWindowW(L"STATIC",L"Mode:",WS_CHILD|WS_VISIBLE,12,12,60,20,h,0,0,0);
        const wchar_t* names[]={L"0 enumerate processes",L"1 OpenProcess fan-out",L"2 SeDebug token",L"3 memory sweep + regex",L"4 file/content walk",L"5 synthetic (safe corpus)",L"6 AV/EDR driver probe"};
        for(int i=0;i<7;i++){
            g_hMode[i]=CreateWindowW(L"BUTTON",names[i],WS_CHILD|WS_VISIBLE|BS_RADIOBUTTON,12,32+i*24,200,22,h,(HMENU)(UINT_PTR)(ID_MODE0+i),0,0);
            SendMessageW(g_hMode[i],WM_SETFONT,(WPARAM)f,TRUE);
        }
        SendMessageW(g_hMode[0],BM_SETCHECK,BST_CHECKED,0);
        CreateWindowW(L"STATIC",L"Pattern:",WS_CHILD|WS_VISIBLE,226,12,120,20,h,0,0,0);
        g_hPat=CreateWindowW(L"EDIT",L"~pass(word)?\\s*[:=]",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_AUTOHSCROLL,226,32,400,24,h,(HMENU)ID_PAT,0,0);
        SendMessageW(g_hPat,WM_SETFONT,(WPARAM)f,TRUE);
        g_hHot=CreateWindowW(L"BUTTON",L"include hot targets (lsass/csrss family)",WS_CHILD|WS_VISIBLE|BS_AUTOCHECKBOX,226,66,400,22,h,(HMENU)ID_HOT,0,0);
        SendMessageW(g_hHot,WM_SETFONT,(WPARAM)f,TRUE);
        CreateWindowW(L"STATIC",L"Only PID (0=all):",WS_CHILD|WS_VISIBLE,226,96,110,20,h,0,0,0);
        g_hPid=CreateWindowW(L"EDIT",L"0",WS_CHILD|WS_VISIBLE|WS_BORDER,340,94,80,22,h,(HMENU)ID_PID,0,0);
        SendMessageW(g_hPid,WM_SETFONT,(WPARAM)f,TRUE);
        CreateWindowW(L"BUTTON",L"RUN",WS_CHILD|WS_VISIBLE|BS_PUSHBUTTON,430,92,58,26,h,(HMENU)ID_RUN,0,0);
        CreateWindowW(L"BUTTON",L"STOP",WS_CHILD|WS_VISIBLE|BS_PUSHBUTTON,494,92,58,26,h,(HMENU)ID_STOP,0,0);
        CreateWindowW(L"BUTTON",L"WIPE DATA + KEY",WS_CHILD|WS_VISIBLE|BS_PUSHBUTTON,558,92,120,26,h,(HMENU)ID_WIPE,0,0);
        CreateWindowW(L"STATIC",L"Walk root (mode 4; blank = user profile):",WS_CHILD|WS_VISIBLE,12,124,240,18,h,0,0,0);
        g_hRoot=CreateWindowW(L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_AUTOHSCROLL,256,122,456,22,h,(HMENU)ID_ROOT,0,0);
        SendMessageW(g_hRoot,WM_SETFONT,(WPARAM)f,TRUE);
        g_hLog=CreateWindowW(L"LISTBOX",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|WS_VSCROLL|LBS_NOINTEGRALHEIGHT,12,152,700,230,h,(HMENU)ID_LOG,0,0);
        SendMessageW(g_hLog,WM_SETFONT,(WPARAM)f,TRUE);
        CreateWindowW(L"STATIC",L"Captured match preview (decrypted from vault, memory only):",WS_CHILD|WS_VISIBLE,12,388,700,18,h,0,0,0);
        g_hPreview=CreateWindowW(L"EDIT",L"",WS_CHILD|WS_VISIBLE|WS_BORDER|ES_MULTILINE|ES_AUTOVSCROLL|WS_VSCROLL|ES_READONLY,12,408,700,92,h,(HMENU)ID_PREVIEW,0,0);
        SendMessageW(g_hPreview,WM_SETFONT,(WPARAM)f,TRUE);
        g_hStat=CreateWindowW(L"STATIC",L"vault: 0",WS_CHILD|WS_VISIBLE,12,508,700,20,h,(HMENU)ID_STAT,0,0);
        SendMessageW(g_hStat,WM_SETFONT,(WPARAM)f,TRUE);
        SetTimer(h,1,300,NULL);
        return 0;
    }
    case WM_TIMER:{
        UpdateStatus(); AppendLog();
        wchar_t pv[4096];
        if(VaultPreview(pv,4096)>0) SetWindowTextW(g_hPreview,pv);
        return 0;
    }
    case WM_COMMAND:
        switch(LOWORD(wp)){
        case ID_RUN:
            if(InterlockedCompareExchange(&g_running,1,0)!=0){ LabLog(L"[!] job already running"); break; }
            KillThread(); SetWindowTextW(g_hLog,L"");
            g_thread=CreateThread(NULL,0,RunThread,NULL,0,NULL);
            g_hardDeadlineSec=120; CreateThread(NULL,0,WatchdogThread,NULL,0,NULL);
            break;
        case ID_STOP: g_Stop=1; LabLog(L"[!] stop requested"); break;
        case ID_WIPE:
            KillThread();
            VaultWipe();
            SetWindowTextW(g_hPreview,L"[[ vault destroyed ]]");
            LabLog(L"[vault] WIPED: key zeroed, ciphertext overwritten x3, file deleted, dir removed");
            break;
        }
        return 0;
    case WM_DESTROY:
        g_Stop=1; KillThread();
        VaultWipe();
        PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h,msg,wp,lp);
}

static int Headless(int argc,wchar_t** argv){
    setvbuf(stdout,NULL,_IONBF,0);
    g_headless=1;
    LabJob j={0}; j.pattern[0]=0; strcpy_s(j.pattern,sizeof(j.pattern),"~pass(word)?\\s*[:=]");
    j.budgetMB=512; j.fileCap=2000; j.timeLimit=30;
    for(int i=1;i<argc;i++){
        if(!wcscmp(argv[i],L"--mode")&&i+1<argc) j.mode=_wtoi(argv[++i]);
        else if(!wcscmp(argv[i],L"--child-walk")) continue;
        else if(!wcscmp(argv[i],L"--keep")) j.keepFlag=1;
        else if(!wcscmp(argv[i],L"--pattern")&&i+1<argc){ WideCharToMultiByte(CP_UTF8,0,argv[++i],-1,j.pattern,sizeof(j.pattern),NULL,NULL); }
        else if(!wcscmp(argv[i],L"--pid")&&i+1<argc) j.onlyPid=(DWORD)_wtoi(argv[++i]);
        else if(!wcscmp(argv[i],L"--hot")) j.hotTargets=1;
        else if(!wcscmp(argv[i],L"--budget")&&i+1<argc) j.budgetMB=(DWORD)_wtoi(argv[++i]);
        else if(!wcscmp(argv[i],L"--files")&&i+1<argc) j.fileCap=(DWORD)_wtoi(argv[++i]);
        else if(!wcscmp(argv[i],L"--timeout")&&i+1<argc) j.timeLimit=(DWORD)_wtoi(argv[++i]);
        else if(!wcscmp(argv[i],L"--root")&&i+1<argc) wcsncpy_s(j.rootDir,MAX_PATH,argv[++i],_TRUNCATE);
        else if(!wcscmp(argv[i],L"--hits")&&i+1<argc) wcsncpy_s(j.walkOut,MAX_PATH,argv[++i],_TRUNCATE);
    }
    /* hard absolute ceiling so a wedged filter driver can never hang the run */
    ULONG_PTR ceilingMs=(ULONG_PTR)(j.timeLimit? (j.timeLimit+45)*1000 : 600000);
    CreateThread(NULL,0,HardExitThread,(LPVOID)ceilingMs,0,NULL);

    if(j.mode!=41){
        if(!VaultOpen()){ wprintf(L"vault open failed\n"); return 2; }
    }
    LabRunJob(&j);
    wprintf(L"\n-- vault: %llu bytes / %llu records (local AES-GCM) --\n",VaultBytes(),VaultRecords());
    WCHAR keep[8]; if(!j.keepFlag && GetEnvironmentVariableW(L"ARCHLAB_KEEP",keep,8)==0) VaultWipe();
    if(j.mode==41){ if(j.walkOut[0]==0) wprintf(L"[child] WARNING no --hits path\n"); return 0; }   /* child: stay quiet, parent replays the log */
    return 0;
}

int WINAPI wWinMain(HINSTANCE hi,HINSTANCE,LPWSTR lpCmdLine,int argc){
    if(argc>1) return Headless(argc,__wargv);
    INITCOMMONCONTROLSEX ic={sizeof(ic),ICC_STANDARD_CLASSES}; InitCommonControlsEx(&ic);
    WNDCLASSW wc={0}; wc.lpfnWndProc=WndProc; wc.hInstance=hi; wc.lpszClassName=L"ArchLabWnd";
    wc.hCursor=LoadCursor(NULL,IDC_ARROW); wc.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);
    RegisterClassW(&wc);
    HWND h=CreateWindowW(L"ArchLabWnd",L"Archimedes Detection Lab - local-only AV/EDR test harness",WS_OVERLAPPEDWINDOW^WS_THICKFRAME,
        CW_USEDEFAULT,CW_USEDEFAULT,736,580,NULL,NULL,hi,NULL);
    ShowWindow(h,SW_SHOW); UpdateWindow(h);
    MSG m; while(GetMessageW(&m,0,0,0)>0){ TranslateMessage(&m); DispatchMessageW(&m); }
    return 0;
}



#ifdef ARCHLAB_CONSOLE
int wmain(int argc,wchar_t** argv){
    if(argc>1) return Headless(argc,argv);
    return Headless(argc,argv);
}
#endif





















