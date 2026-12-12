#include "lab.h"
#include <stdio.h>
#include <string.h>
static int find(ScanEngine* e,const char* hay){
    const BYTE* p=(const BYTE*)hay; SIZE_T n=strlen(hay), ml=0;
    for(SIZE_T k=0;k<n;k++){ if(EngineMatch(e,p,n,k,&ml)){ printf("    hit@%llu len=%llu\n",(unsigned long long)k,(unsigned long long)ml); return 1; } }
    return 0;
}
int main(void){
    struct { const char* pat; const char* hay; int want; } t[] = {
        {"~pass(word)?\\s*[:=]","x password = 1",1},
        {"~pass(word)?\\s*[:=]","PASSWORD: abc",1},
        {"~pass(word)?\\s*[:=]","nothinghere",0},
        {"AKIA[0-9A-Z]{16}","foo AKIATESTTESTTESTTEST bar",1},
        {"sk_live_[0-9a-zA-Z]{20,}","sk_live_TESTTESTTESTTESTTEST",1},
        {"-----BEGIN [A-Z ]+PRIVATE KEY-----","--- -----BEGIN RSA PRIVATE KEY----- x",1},
        {"discord\\.com/api/webhooks/[0-9]+/[A-Za-z0-9]+","https://discord.com/api/webhooks/123/abc",1},
        {"eyJ[a-zA-Z0-9_-]{10,}\\.[a-zA-Z0-9_-]{10,}","Bearer eyJTESTTESTTESTTEST.eyJTESTTESTTESTTEST",1},
        {"(AKIA[0-9A-Z]{16})|(~pass(word)?\\s*[:=])","xx AKIATESTTESTTESTTEST",1},
        {"(AKIA[0-9A-Z]{16})|(~pass(word)?\\s*[:=])","xx Password = zz",1},
        {"(AKIA[0-9A-Z]{16})|(~pass(word)?\\s*[:=])","xx nothing here",0},
        {"^AKIA[0-9A-Z]{16}$","AKIATESTTESTTESTTEST",1},
        {"^AKIA[0-9A-Z]{16}$","junk AKIATESTTESTTESTTEST",0},
        {"[a-z]{2,4}\\d{3}","ab1234567",1},
        {"[^a-z]{3}","123abc",1},
        {"\\x41\\x4b\\x49\\x41","xxAKIAyy",1},
        
        {"a?b","b",1},
        {"a?b","ab",1},
        {"a+?b","aab",1},
    };
    int fail=0;
    for(unsigned i=0;i<sizeof(t)/sizeof(t[0]);i++){
        ScanEngine* e=EngineCompile(t[i].pat);
        printf("%s pat=%-45s want=%d\n", "TEST", t[i].pat, t[i].want);
        int got=find(e,t[i].hay);
        if(got!=t[i].want){ printf("  FAIL got=%d\n",got); fail++; }
        EngineFree(e);
    }
    printf("failures=%d\n",fail);
    return fail?1:0;
}

