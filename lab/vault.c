#include "lab.h"
#include <stdio.h>

static BCRYPT_ALG_HANDLE g_alg;
static BCRYPT_KEY_HANDLE g_key;
static BYTE g_keybytes[32];
static WCHAR g_vaultdir[MAX_PATH];
static WCHAR g_vaultfile[MAX_PATH];
static HANDLE g_f = INVALID_HANDLE_VALUE;
static ULONG64 g_bytes, g_records;
static CRITICAL_SECTION g_cs;
static LONG g_csReady;

static void EnsureCS(void){ if(!g_csReady){ InitializeCriticalSection(&g_cs); InterlockedExchange(&g_csReady,1);} }
static BOOL Rand(BYTE* p, ULONG n){ return BCryptGenRandom(NULL,p,n,BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0; }

BOOL VaultOpen(void){
    EnsureCS();
    if(g_f!=INVALID_HANDLE_VALUE && g_key) return TRUE;   /* idempotent */
    if(BCryptOpenAlgorithmProvider(&g_alg,BCRYPT_AES_ALGORITHM,NULL,0)!=0) return FALSE;
    if(BCryptSetProperty(g_alg,BCRYPT_CHAINING_MODE,(PUCHAR)BCRYPT_CHAIN_MODE_GCM,sizeof(BCRYPT_CHAIN_MODE_GCM),0)!=0) return FALSE;
    if(!Rand(g_keybytes,32)) return FALSE;
    if(BCryptGenerateSymmetricKey(g_alg,&g_key,NULL,0,g_keybytes,32,0)!=0) return FALSE;

    WCHAR base[MAX_PATH]; DWORD n=GetEnvironmentVariableW(L"LOCALAPPDATA",base,MAX_PATH);
    if(!n) return FALSE;
    SYSTEMTIME st; GetLocalTime(&st);
    swprintf_s(g_vaultdir,MAX_PATH,L"%s\\ArchLab\\vault_%04d%02d%02d_%02d%02d%02d",
        base,st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond);
    WCHAR parent[MAX_PATH]; swprintf_s(parent,MAX_PATH,L"%s\\ArchLab",base);
    CreateDirectoryW(parent,NULL);
    CreateDirectoryW(g_vaultdir,NULL);
    swprintf_s(g_vaultfile,MAX_PATH,L"%s\\rec.enc",g_vaultdir);
    g_f=CreateFileW(g_vaultfile,GENERIC_WRITE|GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_HIDDEN,NULL);
    if(g_f!=INVALID_HANDLE_VALUE) SetFilePointer(g_f,0,NULL,FILE_END);
    g_bytes=0; g_records=0;
    return g_f!=INVALID_HANDLE_VALUE;
}

BOOL VaultPutRecord(DWORD pid, ULONG64 va, const BYTE* p, WORD len){
    if(!g_key||g_f==INVALID_HANDLE_VALUE) return FALSE;
    if(len>4096) len=4096;
    BYTE hdr[14]; memcpy(hdr,&pid,4); memcpy(hdr+4,&va,8); memcpy(hdr+12,&len,2);
    DWORD plainLen=14u+len;
    BYTE* plain=(BYTE*)HeapAlloc(GetProcessHeap(),0,plainLen);
    BYTE* ct=(BYTE*)HeapAlloc(GetProcessHeap(),0,plainLen);
    if(!plain||!ct) return FALSE;
    memcpy(plain,hdr,14); if(len) memcpy(plain+14,p,len);

    BYTE nonce[12], tag[16]; Rand(nonce,12);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce=nonce; ai.cbNonce=12; ai.pbTag=tag; ai.cbTag=16;
    ULONG outLen=0;
    if(BCryptEncrypt(g_key,plain,plainLen,&ai,NULL,0,ct,plainLen,&outLen,0)!=0){
        HeapFree(GetProcessHeap(),0,plain); HeapFree(GetProcessHeap(),0,ct); return FALSE;
    }
    DWORD wrote; UINT32 len32=outLen;
    EnterCriticalSection(&g_cs);
    WriteFile(g_f,nonce,12,&wrote,NULL);
    WriteFile(g_f,&len32,4,&wrote,NULL);
    WriteFile(g_f,ct,outLen,&wrote,NULL);
    WriteFile(g_f,tag,16,&wrote,NULL);
    g_bytes+=plainLen; g_records++;
    LeaveCriticalSection(&g_cs);
    SecureZeroMemory(plain,plainLen); SecureZeroMemory(ct,plainLen);
    HeapFree(GetProcessHeap(),0,plain); HeapFree(GetProcessHeap(),0,ct);
    return TRUE;
}

BOOL VaultPutText(DWORD pid, const char* tag, const char* txt){
    char buf[512]; _snprintf_s(buf,sizeof(buf),_TRUNCATE,"[%s] %s",tag,txt);
    int n=(int)strlen(buf); if(n<1) n=1;
    return VaultPutRecord(pid,0,(const BYTE*)buf,(WORD)(n>250?250:n));
}

ULONG64 VaultBytes(void){ return g_bytes; }
ULONG64 VaultRecords(void){ return g_records; }

/* decrypt the newest few records for the GUI preview */
int VaultPreview(wchar_t* out,int max){
    if(!g_key||g_f==INVALID_HANDLE_VALUE||max<64) return 0;
    out[0]=0;
    EnterCriticalSection(&g_cs);
    BYTE* all=(BYTE*)HeapAlloc(GetProcessHeap(),0,2*1024*1024);
    if(!all){ LeaveCriticalSection(&g_cs); return 0; }
    DWORD got=0;
    OVERLAPPED ov={0}; ov.Offset=0;
    SetFilePointer(g_f,0,NULL,FILE_BEGIN);
    ReadFile(g_f,all,2*1024*1024,&got,NULL);
    LeaveCriticalSection(&g_cs);

    int shown=0, w=0; DWORD off=0;
    out[0]=0;
    while(off+32<=got && shown<8){
        BYTE* nonce=all+off; UINT32 clen=*(UINT32*)(all+off+12);
        if(clen==0||clen>8192||off+12+4+clen+16>got) break;
        BYTE* ct=all+off+16; BYTE* tag=all+off+16+clen;
        BYTE plain[8192]; ULONG pl=0;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce=nonce; ai.cbNonce=12; ai.pbTag=tag; ai.cbTag=16;
        ai.pbNonce=nonce; ai.cbNonce=12; ai.pbTag=tag; ai.cbTag=16;
        if(BCryptDecrypt(g_key,ct,clen,&ai,NULL,0,plain,sizeof(plain),&pl,0)!=0) break;
        {
            DWORD rpid; ULONG64 rva; WORD len; memcpy(&rpid,plain,4); memcpy(&rva,plain+4,8); memcpy(&len,plain+12,2);
            if(14+len<=pl){
                char asc[600]; int a=0;
                for(WORD i=0;i<len && a<560;i++){
                    unsigned char c=plain[14+i];
                    if(c>=32&&c<127 && c!='\\' && c!='"') asc[a++]=(char)c;
                    else a+=_snprintf_s(asc+a,sizeof(asc)-a,_TRUNCATE,"\\x%02x",c);
                }
                asc[a]=0;
                w+=_snwprintf_s(out+w,max-w,_TRUNCATE,L"pid=%lu va=0x%llx len=%u  %hs\r\n",(unsigned long)rpid,(unsigned long long)rva,(unsigned)len,asc);
                shown++;
                if(w>=max-200) break;
            }
        }
        off+=12+4+clen+16;
    }
    SecureZeroMemory(all,2*1024*1024);
    HeapFree(GetProcessHeap(),0,all);
    return shown;
}

void VaultWipe(void){
    EnsureCS();
    EnterCriticalSection(&g_cs);
    if(g_f!=INVALID_HANDLE_VALUE){
        LARGE_INTEGER sz; GetFileSizeEx(g_f,&sz);
        BYTE* junk=(BYTE*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,65536);
        for(int pass=0;pass<3 && junk;pass++){
            SetFilePointer(g_f,0,NULL,FILE_BEGIN);
            LONGLONG left=sz.QuadPart;
            while(left>0){ DWORD chunk=(DWORD)(left>65536?65536:left); Rand(junk,chunk); DWORD w=0; WriteFile(g_f,junk,chunk,&w,NULL); left-=chunk; }
            FlushFileBuffers(g_f);
        }
        if(junk){ SecureZeroMemory(junk,65536); HeapFree(GetProcessHeap(),0,junk); }
        SetEndOfFile(g_f);
        CloseHandle(g_f); g_f=INVALID_HANDLE_VALUE;
    }
    if(g_vaultfile[0]) DeleteFileW(g_vaultfile);
    if(g_vaultdir[0]) RemoveDirectoryW(g_vaultdir);
    WCHAR parent[MAX_PATH]; DWORD n=GetEnvironmentVariableW(L"LOCALAPPDATA",parent,MAX_PATH);
    if(n){
        swprintf_s(parent,MAX_PATH,L"%s\\ArchLab",parent);
        /* sweep every leftover vault dir from previous runs, shredding each rec.enc */
        WCHAR q[MAX_PATH]; swprintf_s(q,MAX_PATH,L"%s\\*",parent);
        WIN32_FIND_DATAW fd; HANDLE fh=FindFirstFileW(q,&fd);
        if(fh!=INVALID_HANDLE_VALUE){
            do{
                if(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY){
                    if(!wcscmp(fd.cFileName,L".")||!wcscmp(fd.cFileName,L"..")) continue;
                    WCHAR sub[MAX_PATH],leaf[MAX_PATH]; swprintf_s(sub,MAX_PATH,L"%s\\%s",parent,fd.cFileName);
                    swprintf_s(leaf,MAX_PATH,L"%s\\rec.enc",sub);
                    HANDLE rf=CreateFileW(leaf,GENERIC_WRITE|GENERIC_READ,0,NULL,OPEN_EXISTING,0,NULL);
                    if(rf!=INVALID_HANDLE_VALUE){
                        LARGE_INTEGER sz2; GetFileSizeEx(rf,&sz2);
                        BYTE* j2=(BYTE*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,65536);
                        for(int p2=0;p2<3&&j2;p2++){ SetFilePointer(rf,0,NULL,FILE_BEGIN); LONGLONG left2=sz2.QuadPart;
                            while(left2>0){ DWORD ch=(DWORD)(left2>65536?65536:left2); Rand(j2,ch); DWORD w2=0; WriteFile(rf,j2,ch,&w2,NULL); left2-=ch; }
                            FlushFileBuffers(rf); }
                        if(j2){ SecureZeroMemory(j2,65536); HeapFree(GetProcessHeap(),0,j2); }
                        SetEndOfFile(rf); CloseHandle(rf);
                    }
                    DeleteFileW(leaf); RemoveDirectoryW(sub);
                }
            }while(FindNextFileW(fh,&fd));
            FindClose(fh);
        }
        RemoveDirectoryW(parent);
    }
    SecureZeroMemory(g_keybytes,32);
    if(g_key){ BCryptDestroyKey(g_key); g_key=NULL; }
    if(g_alg){ BCryptCloseAlgorithmProvider(g_alg,0); g_alg=NULL; }
    g_bytes=0; g_records=0; g_vaultfile[0]=0; g_vaultdir[0]=0;
    LeaveCriticalSection(&g_cs);
}











