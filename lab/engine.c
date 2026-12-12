#include "lab.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define INF 0xFFFF
#define MAXROOT 64

/* token kinds:
     0 = literal byte
     1 = any (.)
     2 = character class
     3 = group (sub-list index in val)          */
typedef struct { char kind; unsigned char val; unsigned char clsIdx; WORD mn,mx; } Tok;
typedef struct { Tok* t; int nt; } TokList;

struct ScanEngine {
    TokList* lists; int nlists;
    int roots[MAXROOT]; int nroots;   /* top-level alternatives */
    unsigned char cls[64][32]; int ncls;
    unsigned char first[256]; int has_first;
    int fold;
    int anchorStart[MAXROOT];
    int anchorEnd[MAXROOT];
};

static TokList* L(ScanEngine* e,int i){ return &e->lists[i]; }
static int newList(ScanEngine* e){
    if(e->nlists>=256) return -1;
    e->lists[e->nlists].t=(Tok*)calloc(512,sizeof(Tok));
    e->lists[e->nlists].nt=0;
    return e->nlists++;
}
static void tokNew(TokList* l,int kind,int val,int clsIdx,int mn,int mx){
    if(l->nt>=512) return;
    l->t[l->nt++]=(Tok){(char)kind,(unsigned char)(val&0xFF),(unsigned char)clsIdx,(WORD)mn,(WORD)mx};
}
static int newClass(ScanEngine* e){ int i=e->ncls%64; memset(e->cls[i],0,32); e->ncls++; return i; }
static void clsSet(ScanEngine* e,int ci,unsigned char c){ e->cls[ci][c>>3]|=(unsigned char)(1u<<(c&7)); }
static void clsRange(ScanEngine* e,int ci,unsigned char lo,unsigned char hi){ for(int c=lo;c<=hi;c++) clsSet(e,ci,(unsigned char)c); }
static void clsOrRaw(ScanEngine* e,int ci,const unsigned char* t,int neg){ for(int i=0;i<32;i++) e->cls[ci][i] |= neg?(unsigned char)~t[i]:t[i]; }

static const unsigned char D_[32]={0,0,0,0,0,0,0xFF,0x03,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
static const unsigned char W_[32]={0,0,0,0,0,0,0xFF,0x03,0xFE,0xFF,0xFF,0x87,0xFE,0xFF,0xFF,0x07,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
static const unsigned char S_[32]={0,0x3E,0,0,0x01,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};

static void foldClass(ScanEngine* e,int ci){
    for(int c='A';c<='Z';c++){
        int lo=(e->cls[ci][c>>3]>>(c&7))&1, up=(e->cls[ci][(c+32)>>3]>>((c+32)&7))&1;
        if(lo||up){ clsSet(e,ci,(unsigned char)c); clsSet(e,ci,(unsigned char)(c+32)); }
    }
}
static void shorthand(ScanEngine* e,int ci,char ch){
    int upper = (ch>='A'&&ch<='Z');
    char c=(char)tolower((unsigned char)ch);
    const unsigned char* t=(c=='d')?D_:(c=='w')?W_:S_;
    clsOrRaw(e,ci,t,upper);
}
static unsigned char escByte(char c){
    switch(c){ case 'n':return 10; case 'r':return 13; case 't':return 9; case '0':return 0; default:return (unsigned char)c; }
}

static const char* parseClass(ScanEngine* e,const char* p){
    int neg=0;
    if(*p=='[') p++;
    if(*p=='^'){ neg=1; p++; }
    int ci=newClass(e);
    while(*p && *p!=']'){
        if(*p=='\\' && p[1]){
            char s=(char)tolower((unsigned char)p[1]);
            if(s=='d'||s=='w'||s=='s'){ shorthand(e,ci,p[1]); p+=2; continue; }
            unsigned char lo; char c=p[1];
            if(c=='x' && isxdigit((unsigned char)p[2]) && isxdigit((unsigned char)p[3])){
                char h[3]={p[2],p[3],0}; lo=(unsigned char)strtol(h,NULL,16); p+=4;
            } else { lo=escByte(c); p+=2; }
            unsigned char hi=lo;
            if(*p=='-' && p[1] && p[1]!=']'){
                p++;
                if(*p=='\\'&&p[1]){ hi=escByte(p[1]); p+=2; } else hi=(unsigned char)*p++;
            }
            clsRange(e,ci,lo,hi);
            continue;
        }
        unsigned char lo=(unsigned char)*p++;
        unsigned char hi=lo;
        if(*p=='-' && p[1] && p[1]!=']'){
            p++;
            if(*p=='\\'&&p[1]){ hi=escByte(p[1]); p+=2; } else hi=(unsigned char)*p++;
        }
        clsRange(e,ci,lo,hi);
    }
    if(*p==']') p++;
    if(e->fold) foldClass(e,ci);
    if(neg) for(int i=0;i<32;i++) e->cls[ci][i]=(unsigned char)~e->cls[ci][i];
    return p;
}

static const char* parseBranch(ScanEngine* e,const char* p,int listIdx);

/* one atom; sets kind/val/ci, returns advanced pointer */
static const char* parseAtom(ScanEngine* e,const char* p,int* kind,int* val,int* ci){
    *kind=0; *val=0; *ci=-1;
    char ch=*p;
    if(ch=='.'){ *kind=1; return p+1; }
    if(ch=='['){ *kind=2; p=parseClass(e,p); *ci=(e->ncls-1)%64; return p; }
    if(ch=='('){
        int nb=0, branches[16];
        p++;
        for(;;){
            int b=newList(e);
            if(b<0) break;
            p=parseBranch(e,p,b);
            if(nb<16) branches[nb++]=b;
            if(*p=='|'){ p++; continue; }
            break;
        }
        if(*p==')') p++;
        if(nb==1){ *kind=3; *val=branches[0]; }
        else if(nb==0){ *kind=3; *val=0; }
        else {
            /* multi-branch group: build a kind-4 alternation list */
            int alt=newList(e);
            if(alt>=0){
                TokList* al=L(e,alt);
                for(int i=0;i<nb && al->nt<510;i++)
                    al->t[al->nt++]=(Tok){4,(unsigned char)branches[i],0,1,1};
                *kind=3; *val=alt;
            } else { *kind=3; *val=branches[0]; }
        }
        return p;
    }
    if(ch=='\\' && p[1]){
        char s=(char)tolower((unsigned char)p[1]);
        if(s=='d'||s=='w'||s=='s'){ *kind=2; *ci=newClass(e); shorthand(e,*ci,p[1]); return p+2; }
        if(p[1]=='x' && isxdigit((unsigned char)p[2]) && isxdigit((unsigned char)p[3])){
            char h[3]={p[2],p[3],0}; *val=(int)strtol(h,NULL,16); return p+4;
        }
        *val=escByte(p[1]); return p+2;
    }
    *val=(unsigned char)ch; return p+1;
}

/* parse one branch into list listIdx, stop at '|' ')' or NUL */
/* '$' is an anchor only when it terminates the branch */
static int isEndAnchor(const char* p){
    if(*p!='$') return 0;
    const char* q=p+1;
    return (*q==0 || *q=='|' || *q==')');
}

static const char* parseBranch(ScanEngine* e,const char* p,int listIdx){
    TokList* l=L(e,listIdx);
    while(*p && *p!='|' && *p!=')'){
        if(isEndAnchor(p)) break;
        if(*p=='~'){ e->fold=1; p++; continue; }
        if(*p=='*'||*p=='+'||*p=='?'||*p=='{'){
            if(l->nt>0){
                Tok* last=&l->t[l->nt-1];
                if(*p=='*'){ last->mn=0; last->mx=INF; p++; continue; }
                if(*p=='+'){ last->mn=1; last->mx=INF; p++; continue; }
                if(*p=='?'){ last->mn=0; last->mx=1;  p++; continue; }
                p++;
                int a=0,b=-1;
                while(*p>='0'&&*p<='9'){ a=a*10+(*p-'0'); p++; }
                if(*p==','){ p++; if(*p=='}') b=INF; else { b=0; while(*p>='0'&&*p<='9'){ b=b*10+(*p-'0'); p++; } } }
                else b=a;
                if(*p=='}') p++;
                if(b<0) b=a;
                last->mn=(WORD)(a>INF?INF:a); last->mx=(WORD)(b>INF?INF:b);
            } else p++;
            continue;
        }
        int kind,val,ci;
        p=parseAtom(e,p,&kind,&val,&ci);
        if(kind==0 && e->fold && isalpha(val)){
            int c2=newClass(e);
            clsSet(e,c2,(unsigned char)tolower(val));
            clsSet(e,c2,(unsigned char)toupper(val));
            kind=2; ci=c2;
        }
        tokNew(l,kind,val,ci,1,1);
    }
    return p;
}
ScanEngine* EngineCompile(const char* pattern){
    ScanEngine* e=(ScanEngine*)calloc(1,sizeof(ScanEngine));
    e->lists=(TokList*)calloc(256,sizeof(TokList));
    const char* p=pattern;
    /* top-level: '|' separates independent root branches */
    for(;;){
        int idx=newList(e);
        if(idx<0) break;
        int as=0, ae=0;
        if(*p=='^'){ as=1; p++; }
        p=parseBranch(e,p,idx);
        if(*p=='$'){ ae=1; p++; }
        if(e->nroots<MAXROOT){
            e->roots[e->nroots]=idx;
            e->anchorStart[e->nroots]=as;
            e->anchorEnd[e->nroots]=ae;
            e->nroots++;
        }
        if(*p==')') p++;
        if(*p=='|'){ p++; continue; }
        break;
    }
    return e;
}
void EngineFree(ScanEngine* e){ if(!e) return; for(int i=0;i<e->nlists;i++) free(e->lists[i].t); free(e->lists); free(e); }

static int tokTest(ScanEngine* e,Tok* t,const BYTE* buf,SIZE_T lim,SIZE_T at){
    if(at>=lim) return 0;
    unsigned char c=buf[at];
    if(t->kind==0) return c==t->val;
    if(t->kind==1) return 1;
    if(t->kind==2) return (e->cls[t->clsIdx][c>>3]>>(c&7))&1;
    return 0;
}

static long long matchList(ScanEngine* e,int listIdx,int k,const BYTE* buf,SIZE_T lim,SIZE_T pos,int depth);

static long long matchSeq(ScanEngine* e,int listIdx,int k,const BYTE* buf,SIZE_T lim,SIZE_T pos,int depth){
    if(depth>256) return -1;
    TokList* l=L(e,listIdx);
    if(k>=l->nt) return (long long)pos;
    Tok* t=&l->t[k];

    /* kind 4 inside a group list = alternate: try each branch, greedy */
    if(t->kind==4){
        /* collect branch end positions, then try from the longest */
        SIZE_T ends[32]; int ne=0;
        for(int i=k;i<l->nt && ne<32;i++){
            if(l->t[i].kind!=4) break;
            long long r=matchList(e,l->t[i].val,0,buf,lim,pos,depth+1);
            if(r!=-1) ends[ne++]=(SIZE_T)r;
        }
        for(int i=0;i<ne;i++){
            for(int j=i+1;j<ne;j++) if(ends[j]>ends[i]){ SIZE_T tmp=ends[i]; ends[i]=ends[j]; ends[j]=tmp; }
        }
        int skip=0; for(int i=k;i<l->nt && l->t[i].kind==4;i++) skip++;
        for(int i=0;i<ne;i++){
            long long r=matchSeq(e,listIdx,k+skip,buf,lim,ends[i],depth);
            if(r!=-1) return r;
        }
        return -1;
    }

    int mx=(t->mx==INF)?0x7fffffff:t->mx;
    int mn=t->mn;
    if(t->kind==3){
        SIZE_T ends[64]; int ne=0; SIZE_T p=pos;
        ends[ne++]=pos;
        while(ne<64){
            long long r=matchList(e,t->val,0,buf,lim,p,depth+1);
            if(r==-1 || (SIZE_T)r<=p) break;
            p=(SIZE_T)r; ends[ne++]=p;
        }
        int start=(ne-1<mx)?ne-1:mx;
        for(int n=start;n>=mn;n--){
            long long r=matchSeq(e,listIdx,k+1,buf,lim,ends[n],depth);
            if(r!=-1) return r;
        }
        return -1;
    }
    SIZE_T cnt=0;
    while((int)cnt<mx && tokTest(e,t,buf,lim,pos+cnt)) cnt++;
    for(long long n=(long long)cnt;n>=mn;n--){
        long long r=matchSeq(e,listIdx,k+1,buf,lim,pos+(SIZE_T)n,depth);
        if(r!=-1) return r;
    }
    return -1;
}
static long long matchList(ScanEngine* e,int listIdx,int k,const BYTE* buf,SIZE_T lim,SIZE_T pos,int depth){
    return matchSeq(e,listIdx,k,buf,lim,pos,depth);
}

BOOL EngineMatch(ScanEngine* e,const BYTE* buf,SIZE_T n,SIZE_T at,SIZE_T* matchLen){
    if(at>=n || !e || e->nroots<1) return FALSE;
    for(int r=0;r<e->nroots;r++){
        if(e->anchorStart[r] && at!=0) continue;
        long long end=matchList(e,e->roots[r],0,buf,n,at,0);
        if(end==-1 || (SIZE_T)end<=at) continue;
        if(e->anchorEnd[r] && (SIZE_T)end!=n) continue;
        *matchLen=(SIZE_T)end-at;
        return TRUE;
    }
    return FALSE;
}

