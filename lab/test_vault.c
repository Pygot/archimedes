#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include "lab.h"
int main(void){
    if(!VaultOpen()){ printf("open fail\n"); return 1; }
    VaultPutText(101,"test","password=hunter2");
    WCHAR base[MAX_PATH],p[MAX_PATH]; GetEnvironmentVariableW(L"LOCALAPPDATA",base,MAX_PATH);
    /* find newest vault dir */
    WCHAR pat[MAX_PATH]; swprintf_s(pat,MAX_PATH,L"%s\\ArchLab\\*",base);
    WIN32_FIND_DATAW fd; HANDLE h=FindFirstFileW(pat,&fd); WCHAR newest[MAX_PATH]={0};
    if(h!=INVALID_HANDLE_VALUE){ do{ if(fd.cFileName[0]==L'.')continue; swprintf_s(newest,MAX_PATH,L"%s\\ArchLab\\%s",base,fd.cFileName);}while(FindNextFileW(h,&fd)); FindClose(h);} 
    swprintf_s(p,MAX_PATH,L"%s\\rec.enc",newest);
    HANDLE f=CreateFileW(p,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
    if(f==INVALID_HANDLE_VALUE){printf("file open fail %lu\n",GetLastError());return 1;}
    BYTE b[512]; DWORD got=0; ReadFile(f,b,sizeof(b),&got,NULL); CloseHandle(f);
    printf("got=%lu bytes\nhex=",got); for(DWORD i=0;i<got;i++) printf("%02x",b[i]); printf("\n");
    wchar_t pv[4096]; printf("preview n=%d\n",VaultPreview(pv,4096));
    return 0;
}
