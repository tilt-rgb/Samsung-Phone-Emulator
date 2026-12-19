/* LD_PRELOAD crash reporter + sigaction interposer for guest
 * app_process. Nostdlib, raw syscalls only: no libc layout
 * assumptions (glibc struct sigaction is 152B, bionic 32B --
 * that mismatch smashed the caller stack in fix32).
 * fix34: dump all regs, insns around pc, stack qwords and
 * /proc/self/maps lines covering pc/lr, so pc resolves to
 * library+offset from one device log. */
#define SIGSEGV 11
#define SIGBUS 7
#define SIGABRT 6
#define SA_SIGINFO 4

static long sys3(long n, long a, long b, long c) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1),
                     "r"(x2) : "memory");
    return x0;
}
static long sys4(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1),
                     "r"(x2), "r"(x3) : "memory");
    return x0;
}
/* aarch64: write=64 read=63 openat=56 close=57 getpid=172
 * kill=129 exit_group=94 rt_sigaction=134 */
static unsigned slen(const char *s){unsigned n=0;while(s[n])n++;return n;}
static void put(const char *s){sys3(64,2,(long)s,slen(s));}
static void puthex(unsigned long v){
    char buf[19];buf[0]='0';buf[1]='x';
    for(int i=0;i<16;i++){int d=(v>>(60-4*i))&0xf;
        buf[2+i]=d<10?'0'+d:'a'+d-10;}
    buf[18]='\n';sys3(64,2,(long)buf,19);
}
static void kv(const char *k, unsigned long v){put(k);puthex(v);}
void *memset(void *d,int c,unsigned long n){
    unsigned char *p=d;while(n--)*p++=(unsigned char)c;return d;}
unsigned long strlen(const char *s){return slen(s);}

struct uctx {
    unsigned long uc_flags; void *uc_link;
    char uc_stack[24]; char uc_sigmask[128];
    /* mcontext: fault_address, regs[31], sp, pc, pstate */
    unsigned long fault_address;
    unsigned long regs[31];
    unsigned long sp, pc, pstate;
};
struct siginfo_ { int si_signo, si_errno, si_code; char _pad[116];
                  void *si_addr; };

static unsigned long parse_hex(const char *s, unsigned n){
    unsigned long v=0;
    for(unsigned i=0;i<n;i++){char c=s[i];int d;
        if(c>='0'&&c<='9')d=c-'0';
        else if(c>='a'&&c<='f')d=c-'a'+10;
        else if(c>='A'&&c<='F')d=c-'A'+10;
        else break;
        v=(v<<4)|d;}
    return v;
}
/* print maps lines whose [start,end) covers pc or lr */
static void dump_maps(unsigned long pc, unsigned long lr){
    long fd=sys4(56,-100,(long)"/proc/self/maps",0,0);
    if(fd<0){put("SKERNEL-CRASH maps-open-fail\n");return;}
    static char buf[65536]; long total=0, r;
    while(total<(long)sizeof(buf)-1 &&
          (r=sys3(63,fd,(long)buf+total,sizeof(buf)-1-total))>0)
        total+=r;
    sys3(57,fd,0,0);
    buf[total]=0;
    long i=0;
    while(i<total){
        long j=i; while(j<total&&buf[j]!='\n')j++;
        /* line: start-end perms offset dev inode path */
        unsigned n1=0; while(i+n1<j&&buf[i+n1]!='-')n1++;
        unsigned long start=parse_hex(buf+i,n1);
        unsigned n2=0; while(i+n1+1+n2<j&&buf[i+n1+1+n2]!=' ')n2++;
        unsigned long end=parse_hex(buf+i+n1+1,n2);
        if((pc>=start&&pc<end)||(lr>=start&&lr<end)){
            put("SKERNEL-CRASH map ");
            sys3(64,2,(long)buf+i,j-i); put("\n");
            if(pc>=start&&pc<end) kv("SKERNEL-CRASH pc-off=",pc-start);
            if(lr>=start&&lr<end) kv("SKERNEL-CRASH lr-off=",lr-start);
        }
        i=j+1;
    }
}
static void handler(int sig, struct siginfo_ *si, void *uc_){
    struct uctx *uc=uc_;
    kv("SKERNEL-CRASH sig=",(unsigned long)sig);
    kv("SKERNEL-CRASH fault=",(unsigned long)si->si_addr);
    kv("SKERNEL-CRASH pc=",uc->pc);
    kv("SKERNEL-CRASH lr=",uc->regs[30]);
    kv("SKERNEL-CRASH sp=",uc->sp);
    for(int i=0;i<31;i++){
        char k[24]="SKERNEL-CRASH x00=";
        k[15]='0'+i/10; k[16]='0'+i%10;
        kv(k,uc->regs[i]);
    }
    /* insns pc-16..pc+12 (text is readable) */
    volatile unsigned *ip=(volatile unsigned *)(uc->pc-16);
    for(int i=0;i<8;i++)
        kv(i==4?"SKERNEL-CRASH insn@pc=":"SKERNEL-CRASH insn=",
           ip[i]);
    volatile unsigned long *st=(volatile unsigned long *)uc->sp;
    for(int i=0;i<16;i++) kv("SKERNEL-CRASH stack=",st[i]);
    dump_maps(uc->pc,uc->regs[30]);
    /* restore default + re-raise */
    struct { void *h; unsigned long f; void *r; unsigned long m[2]; }
        kact={0,0,0,{0,0}};
    sys4(134,sig,(long)&kact,0,8);
    sys3(129,sys3(172,0,0,0),sig,0);
    sys3(94,128+sig,0,0);
}

/* Bionic struct sigaction: 32B, flags@0 handler@8 mask@16
 * restorer@24 (guest libc disasm). Kernel: handler, flags,
 * restorer, mask[2]. */
struct bionic_sigaction{int flags;int _pad;void *handler;
    unsigned long mask;void *restorer;};
struct kernel_sigaction{void *handler;unsigned long flags;
    void *restorer;unsigned long mask[2];};

int sigaction(int sig,const void *act_,void *old_){
    const struct bionic_sigaction *act=act_;
    struct bionic_sigaction *old=old_;
    if(sig==34){
        if(old)memset(old,0,sizeof(*old));
        put("SKERNEL-CRASH sigaction(34) faked fix34\n");
        return 0;
    }
    kv("SKERNEL-CRASH sigaction sig=",(unsigned long)sig);
    if(act){kv("SKERNEL-CRASH sigaction flags=",
               (unsigned long)(unsigned)act->flags);
            kv("SKERNEL-CRASH sigaction handler=",
               (unsigned long)act->handler);}
    struct kernel_sigaction kact,kold;
    memset(&kact,0,sizeof(kact));memset(&kold,0,sizeof(kold));
    if(act){kact.handler=act->handler;kact.flags=act->flags;
            kact.mask[0]=act->mask;}
    long r=sys4(134,sig,act?(long)&kact:0,old?(long)&kold:0,8);
    if(r<0)return -1;
    if(old){memset(old,0,sizeof(*old));
        old->handler=kold.handler;old->flags=(int)kold.flags;
        old->mask=kold.mask[0];}
    return 0;
}
__attribute__((constructor)) static void init(void){
    struct bionic_sigaction sa;memset(&sa,0,sizeof(sa));
    sa.handler=(void *)handler;sa.flags=SA_SIGINFO;
    sigaction(SIGSEGV,&sa,0);
    sigaction(SIGBUS,&sa,0);
    sigaction(SIGABRT,&sa,0);
    put("SKERNEL-CRASH handler installed fix34\n");
}
