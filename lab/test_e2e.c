#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include "lab.h"
int main(void){
    /* verify synthetic mode path end-to-end via the vault */
    if(!VaultOpen()){ printf("open fail\n"); return 1; }
    ScanEngine* e=EngineCompile("AKIA[0-9A-Z]{16}");
    const char* s="AKIATESTTESTTESTTEST"; const BYTE* p=(const BYTE*)s; SIZE_T L=strlen(s),ml;
    int found=-1;
    for(SIZE_T i=0;i<L;i++){ if(EngineMatch(e,p,L,i,&ml)){ found=(int)i; VaultPutRecord(0,i,p+i,(WORD)ml); break; } }
    printf("engine found at %d\n",found);
    wchar_t pv[1024]; printf("preview=%d\n",VaultPreview(pv,1024));
    wprintf(L"%ls\n",pv);
    VaultWipe();
    printf("after wipe bytes=%llu records=%llu\n",VaultBytes(),VaultRecords());
    WCHAR base[MAX_PATH],pat[MAX_PATH]; GetEnvironmentVariableW(L"LOCALAPPDATA",base,MAX_PATH);
    swprintf_s(pat,MAX_PATH,L"%s\\ArchLab",base);
    printf("ArchLab dir exists after wipe? %ls\n", GetFileAttributesW(pat)==INVALID_FILE_ATTRIBUTES?L"NO (gone)":L"YES");
    return 0;
}
