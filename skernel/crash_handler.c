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
static long sys5(long n, long a, long b, long c, long d, long e) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1),
                     "r"(x2), "r"(x3), "r"(x4) : "memory");
    return x0;
}
/* aarch64: write=64 read=63 openat=56 close=57 getpid=172
 * kill=129 exit_group=94 rt_sigaction=134 prctl=167 */
static unsigned slen(const char *s){unsigned n=0;while(s[n])n++;return n;}
static void put(const char *s){sys3(64,2,(long)s,slen(s));}
static void puthex(unsigned long v){
    char buf[19];buf[0]='0';buf[1]='x';
    for(int i=0;i<16;i++){int d=(v>>(60-4*i))&0xf;
        buf[2+i]=d<10?'0'+d:'a'+d-10;}
    buf[18]='\n';sys3(64,2,(long)buf,19);
}
static void kv(const char *k, unsigned long v){put(k);puthex(v);}
/* fix69 REGRESSION: fix68 preload was rebuilt with GCC (fix67
 * was clang/LLD). GCC loop-idiom recognition turned this
 * memset loop into a call to memset@plt -- i.e. itself, since
 * the preload interposes memset for the whole guest. First
 * guest memset after the constructor recursed until stack
 * overflow: SIGSEGV, handler on the exhausted stack could not
 * dump, bytes=479 deterministic, no preload/fork. Proven in
 * disasm (fix68 memset: bl memset@plt; fix67 clang: inlined
 * vector loop). Volatile stores defeat idiom recognition on
 * any toolchain; build also uses clang + -fno-builtin and the
 * disasm is checked for a self-call before delivery. */
void *memset(void *d,int c,unsigned long n){
    volatile unsigned char *p=d;
    while(n--)*p++=(unsigned char)c;
    return d;}
unsigned long strlen(const char *s){return slen(s);}

/* Kernel aarch64 ucontext (asm/ucontext.h + asm/sigcontext.h):
 * uc_flags@0 uc_link@8 uc_stack@16(24B) uc_sigmask@40(128B),
 * then uc_mcontext is 16B-aligned (sigcontext.__reserved[4096]
 * is __aligned__(16)), so mcontext starts at 176, NOT 168.
 * fix34 omitted the alignment pad and read every field 8B
 * early: printed pc was real sp, printed sp was real x30.
 * Verified: glibc aarch64 offsetof(uc_mcontext)=176,
 * regs=184 sp=432 pc=440; fix33 (glibc ucontext.h) pc was
 * correct, fix34 manual struct shifted by one qword. */
struct uctx {
    unsigned long uc_flags; void *uc_link;
    char uc_stack[24]; char uc_sigmask[128];
    char _align_pad[8];
    /* mcontext@176: fault_address, regs[31], sp, pc, pstate */
    unsigned long fault_address;
    unsigned long regs[31];
    unsigned long sp, pc, pstate;
};
/* kernel siginfo: signo@0 errno@4 code@8, _sifields@16,
 * _sigfault.si_addr@16 (fix34 read @128, past the struct) */
struct siginfo_ { int si_signo, si_errno, si_code; int _pad;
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
/* print maps lines whose [start,end) covers pc or lr.
 * Streamed line by line: guest maps is far over 64K and the
 * interesting high mappings sit past any fixed buffer (fix34
 * printed no map lines at all). */
static void dump_maps(unsigned long pc, unsigned long lr){
    long fd=sys4(56,-100,(long)"/proc/self/maps",0,0);
    if(fd<0){kv("SKERNEL-CRASH maps-open-fail errno=",
                (unsigned long)-fd);return;}
    static char chunk[4096], line[1024];
    long total=0, matched=0; unsigned llen=0; long r;
    while((r=sys3(63,fd,(long)chunk,sizeof(chunk)))>0){
        total+=r;
        for(long k=0;k<r;k++){
            char c=chunk[k];
            if(c!='\n'){
                if(llen<sizeof(line)-1)line[llen++]=c;
                continue;
            }
            line[llen]=0;
            unsigned n1=0; while(n1<llen&&line[n1]!='-')n1++;
            unsigned long start=parse_hex(line,n1);
            unsigned n2=0;
            while(n1+1+n2<llen&&line[n1+1+n2]!=' ')n2++;
            unsigned long end=parse_hex(line+n1+1,n2);
            if((pc>=start&&pc<end)||(lr>=start&&lr<end)){
                matched++;
                put("SKERNEL-CRASH map ");
                sys3(64,2,(long)line,llen); put("\n");
                if(pc>=start&&pc<end)
                    kv("SKERNEL-CRASH pc-off=",pc-start);
                if(lr>=start&&lr<end)
                    kv("SKERNEL-CRASH lr-off=",lr-start);
            }
            llen=0;
        }
    }
    sys3(57,fd,0,0);
    kv("SKERNEL-CRASH maps-bytes=",(unsigned long)total);
    kv("SKERNEL-CRASH maps-matched=",(unsigned long)matched);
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
        put("SKERNEL-CRASH sigaction(34) faked fix85\n");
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
/* fix52: host app seccomp ERRNOs mount() before the supervisor
 * seccomp-notify ever sees it (same as rt_sigaction(34) in
 * fix31/32; fake unshare in supervisor worked fix51, then
 * mount MS_SLAVE fatal at Zygote.cpp:2229). Interpose the
 * namespace family in the preload lib and fake success: the
 * guest namespace is already virtual via supervisor path
 * translation, untrusted_app cannot create real namespaces.
 * Bionic signatures from sys/mount.h / unistd.h / sched.h. */
static void putsafe(const char *s){put(s?s:"(null)");}
int mount(const char *src,const char *tgt,const char *fstype,
          unsigned long flags,const void *data){
    (void)data;
    put("SKERNEL-CRASH mount faked fix85 src=");putsafe(src);
    put(" tgt=");putsafe(tgt);
    put(" fstype=");putsafe(fstype);
    kv(" flags=",flags);
    return 0;
}
int umount2(const char *tgt,int flags){
    put("SKERNEL-CRASH umount2 faked fix85 tgt=");putsafe(tgt);
    kv(" flags=",(unsigned long)(unsigned)flags);
    return 0;
}
int umount(const char *tgt){
    put("SKERNEL-CRASH umount faked fix85 tgt=");putsafe(tgt);
    put("\n");
    return 0;
}
int setns(int fd,int nstype){
    kv("SKERNEL-CRASH setns faked fix85 fd=",(unsigned long)fd);
    kv("SKERNEL-CRASH setns nstype=",(unsigned long)nstype);
    return 0;
}
int chroot(const char *path){
    put("SKERNEL-CRASH chroot faked fix85 path=");putsafe(path);
    put("\n");
    return 0;
}
/* fix65: forkSystemServer child died prctl(PR_CAPBSET_DROP,0)
 * EPERM (Zygote.cpp:706): app has no CAP_SETPCAP, so the real
 * drop can never succeed. Guest SpecializeCommon loops
 * PR_CAPBSET_READ(23)/PR_CAPBSET_DROP(24) and ends when READ
 * fails, so READ stays real (passthrough below, incl. its
 * -EINVAL past the last cap) and only DROP is faked. Bionic
 * prctl is variadic; on aarch64 integer args arrive in
 * x1..x4 either way, fixed signature is equivalent here.
 * Supervisor fakes the same in handle_identity as defense
 * for direct-syscall callers. */
int prctl(int option,unsigned long a,unsigned long b,
          unsigned long c,unsigned long d){
    if(option==24/*PR_CAPBSET_DROP*/){
        static int logged;
        if(!logged){logged=1;
            kv("SKERNEL-CRASH prctl CAPBSET_DROP faked fix85 cap=",a);}
        return 0;
    }
    if(option==22/*PR_SET_SECCOMP*/){
        /* fix66: SpecializeCommon installs the system seccomp
         * filter (set_system_seccomp_filter -> prctl) right
         * after setresgid. A real guest filter would stack on
         * the host+supervisor filters and errno/trap syscalls
         * the supervisor must notify-intercept, so fake it:
         * guest seccomp is virtual like its namespace. */
        static int logged;
        if(!logged){logged=1;
            kv("SKERNEL-CRASH prctl PR_SET_SECCOMP faked fix85 mode=",a);}
        return 0;
    }
    long r=sys5(167,option,(long)a,(long)b,(long)c,(long)d);
    if(r<0&&r>-4096)return -1;
    return (int)r;
}
/* fix66: forkSystemServer child died setgroups ENOSYS
 * (Zygote.cpp:573, gids.size=28). Supervisor handle_identity
 * already fakes setgroups/setresuid/setresgid/capset, but
 * ENOSYS proves the host untrusted_app seccomp errnos them
 * before the supervisor notify ever fires (same proven
 * pattern as rt_sigaction(34) fix32, mount fix52). Guest
 * libandroid_runtime SpecializeCommon disasm sequence:
 * setgroups -> setresgid -> set_system_seccomp_filter
 * (prctl, faked above) -> createProcessGroup/cpuset (warn
 * only) -> setresuid -> prctl -> setrlimit -> capset ->
 * selinux_android_setcontext/setcon. Interpose the identity
 * family here, store the fake identity per-process (fork
 * child only; zygote parent untouched), and answer
 * getuid/getgid/getgroups/getresuid/getresgid from it once
 * set; before that, raw-syscall passthrough so the
 * supervisor identity lie (uid/gid 0) still answers.
 * capset/setrlimit faked too: same host-seccomp class,
 * raising caps/rlimits as app can never succeed for real.
 * aarch64: setgid=144 setuid=146 setresuid=147
 * getresuid=148 setresgid=149 getresgid=150 setfsuid=151
 * setfsgid=152 getgroups=158 setgroups=159 setrlimit=164
 * getuid=174 geteuid=175 getgid=176 getegid=177 capset=91 */
static int id_uid=-1,id_euid=-1,id_gid=-1,id_egid=-1;
static unsigned id_groups[64];
static int id_ngroups=-1;
static unsigned id_logged;
static void id_log(unsigned bit,const char *what,unsigned long v){
    if(id_logged&bit)return;
    id_logged|=bit;
    kv(what,v);
}
int setgroups(unsigned long size,const unsigned *list){
    unsigned long n=size>64?64:size;
    for(unsigned long i=0;i<n;i++)id_groups[i]=list?list[i]:0;
    id_ngroups=(int)n;
    id_log(1,"SKERNEL-CRASH setgroups faked fix85 n=",size);
    return 0;
}
int getgroups(int size,unsigned *list){
    if(id_ngroups<0){
        long r=sys3(158,size,(long)list,0);
        if(r<0&&r>-4096)return -1;
        return (int)r;
    }
    if(size==0)return id_ngroups;
    if(size<id_ngroups)return -1;
    for(int i=0;i<id_ngroups;i++)list[i]=id_groups[i];
    return id_ngroups;
}
int setresgid(unsigned r,unsigned e,unsigned s){
    (void)s;
    if(r!=0xffffffffU)id_gid=(int)r;
    if(e!=0xffffffffU)id_egid=(int)e;
    id_log(2,"SKERNEL-CRASH setresgid faked fix85 gid=",e);
    return 0;
}
int setresuid(unsigned r,unsigned e,unsigned s){
    (void)s;
    if(r!=0xffffffffU)id_uid=(int)r;
    if(e!=0xffffffffU)id_euid=(int)e;
    id_log(4,"SKERNEL-CRASH setresuid faked fix85 uid=",e);
    return 0;
}
int setgid(unsigned g){
    id_gid=id_egid=(int)g;
    id_log(8,"SKERNEL-CRASH setgid faked fix85 gid=",g);
    return 0;
}
int setuid(unsigned u){
    id_uid=id_euid=(int)u;
    id_log(16,"SKERNEL-CRASH setuid faked fix85 uid=",u);
    return 0;
}
int setregid(unsigned r,unsigned e){
    if(r!=0xffffffffU)id_gid=(int)r;
    if(e!=0xffffffffU)id_egid=(int)e;
    id_log(32,"SKERNEL-CRASH setregid faked fix85 gid=",e);
    return 0;
}
int setreuid(unsigned r,unsigned e){
    if(r!=0xffffffffU)id_uid=(int)r;
    if(e!=0xffffffffU)id_euid=(int)e;
    id_log(64,"SKERNEL-CRASH setreuid faked fix85 uid=",e);
    return 0;
}
int setfsgid(unsigned g){
    int prev=id_egid<0?0:id_egid;
    id_log(128,"SKERNEL-CRASH setfsgid faked fix85 gid=",g);
    return prev;
}
int setfsuid(unsigned u){
    int prev=id_euid<0?0:id_euid;
    id_log(256,"SKERNEL-CRASH setfsuid faked fix85 uid=",u);
    return prev;
}
unsigned getuid(void){
    if(id_uid>=0)return (unsigned)id_uid;
    return (unsigned)sys3(174,0,0,0);
}
unsigned geteuid(void){
    if(id_euid>=0)return (unsigned)id_euid;
    return (unsigned)sys3(175,0,0,0);
}
unsigned getgid(void){
    if(id_gid>=0)return (unsigned)id_gid;
    return (unsigned)sys3(176,0,0,0);
}
unsigned getegid(void){
    if(id_egid>=0)return (unsigned)id_egid;
    return (unsigned)sys3(177,0,0,0);
}
int getresuid(unsigned *r,unsigned *e,unsigned *s){
    if(id_uid<0&&id_euid<0){
        long v=sys3(148,(long)r,(long)e,(long)s);
        if(v<0&&v>-4096)return -1;
        return (int)v;
    }
    if(r)*r=(unsigned)(id_uid<0?id_euid:id_uid);
    if(e)*e=(unsigned)(id_euid<0?id_uid:id_euid);
    if(s)*s=(unsigned)(id_euid<0?id_uid:id_euid);
    return 0;
}
int getresgid(unsigned *r,unsigned *e,unsigned *s){
    if(id_gid<0&&id_egid<0){
        long v=sys3(150,(long)r,(long)e,(long)s);
        if(v<0&&v>-4096)return -1;
        return (int)v;
    }
    if(r)*r=(unsigned)(id_gid<0?id_egid:id_gid);
    if(e)*e=(unsigned)(id_egid<0?id_gid:id_egid);
    if(s)*s=(unsigned)(id_egid<0?id_gid:id_egid);
    return 0;
}
int capset(void *hdr,void *data){
    (void)hdr;(void)data;
    id_log(512,"SKERNEL-CRASH capset faked fix85 hdr=",
           (unsigned long)hdr);
    return 0;
}
int setrlimit(int resource,const void *rlim){
    (void)rlim;
    id_log(1024,"SKERNEL-CRASH setrlimit faked fix85 resource=",
           (unsigned long)resource);
    return 0;
}

/* fix67: forkSystemServer child died set_sched_policy(0,-1)
 * EPERM (Zygote.cpp:768), after identity passed whole
 * (setgroups/setresgid/PR_SET_SECCOMP faked fix66, fork
 * child 3227). set_sched_policy is libprocessgroup (guest
 * nm: T in libprocessgroup.so, U in libandroid_runtime.so),
 * not libcutils; policy -1 = SP_DEFAULT (disasm maps -1 to
 * profile index 0). Real call applies a task profile by
 * writing the pid into host cgroup tasks files under
 * /dev/cpuset et al.; supervisor classify() passes /dev/ paths
 * through to the host, and untrusted_app cannot write host
 * cgroups -> EPERM, fatal for system_server (w22 gate in
 * SpecializeCommon disasm; set_cpuset_policy just before it
 * is skipped only because cpusets_enabled() is false with
 * no /dev/cgroup_info/cgroup.rc). Guest cgroups are virtual
 * like its namespace/seccomp: interpose the sched/cpuset
 * policy family, store the policy per-process and answer
 * get_* from it. Supervisor defense: fake_file_content
 * serves empty memfds for /dev/{cpuset,cpuctl,stune,blkio,
 * memcg,freezer}/... so direct cgroup writes succeed too.
 * Rest of SpecializeCommon after this (disasm): setresuid
 * (faked fix66), prctl (warn), get/setrlimit (faked),
 * mallopt, capset (faked), selinux_android_setcontext/
 * setcon (attr/current + /sys/fs/selinux already virtual
 * in supervisor, seapp_contexts seeded fix66). */
static int sched_policy_val=-1,cpuset_policy_val=-1;
static unsigned sched_logged;
static void sched_log(unsigned bit,const char *what,long v){
    if(sched_logged&bit)return;
    sched_logged|=bit;
    kv(what,(unsigned long)v);
}
int set_sched_policy(int tid,int policy){
    (void)tid;
    sched_policy_val=policy;
    sched_log(1,"SKERNEL-CRASH set_sched_policy faked fix85 policy=",
              policy);
    return 0;
}
int get_sched_policy(int tid,int *policy){
    (void)tid;
    if(policy)*policy=sched_policy_val;
    sched_log(2,"SKERNEL-CRASH get_sched_policy faked fix85 policy=",
              sched_policy_val);
    return 0;
}
int set_cpuset_policy(int tid,int policy){
    (void)tid;
    cpuset_policy_val=policy;
    sched_log(4,"SKERNEL-CRASH set_cpuset_policy faked fix85 policy=",
              policy);
    return 0;
}
int get_cpuset_policy(int tid,int *policy){
    (void)tid;
    if(policy)*policy=cpuset_policy_val;
    sched_log(8,"SKERNEL-CRASH get_cpuset_policy faked fix85 policy=",
              cpuset_policy_val);
    return 0;
}
/* fix85: android.ui thread died SecurityException "No
 * permission to modify given thread" at Process.setThreadGroup
 * (UiThread.java:47) right after StartWatchdog, preceded by
 * libprocessgroup "Failed to find SCHED_SP_TOP_APP task
 * profile". Chain (guest dynsyms/strings): Process.setThreadGroup
 * JNI in libandroid_runtime.so calls libprocessgroup
 * SetTaskProfiles(tid, initializer_list<string_view>, bool)
 * with the profile name from get_sched_policy_profile_name();
 * rootfs has no /system/etc/task_profiles.json/cgroups.json
 * (guest etc has both, not seeded), so TaskProfiles is empty,
 * SetTaskProfiles returns false, JNI throws SecurityException.
 * Seeding the JSONs would make the real code write host
 * cgroup tasks files (supervisor memfd covers /dev/cpuset et
 * al., fix67) but also flips cpusets_enabled()/controller
 * probing; guest cgroups are virtual, so interpose the
 * profile setters like fix67 sched policy: return true,
 * touch nothing. All return bool (C wrappers + C++ overloads
 * referenced by libandroid_runtime/libbinder/libinputflinger_
 * base/libartpalette-system in rootfs). createProcessGroup/
 * killProcessGroup/sendSignalToProcessGroup keep real
 * semantics (AMS kill path) -- not interposed. */
static unsigned profile_logged;
static int profile_ok(unsigned bit,const char *what,long id){
    if(!(profile_logged&bit)){profile_logged|=bit;kv(what,(unsigned long)id);}
    return 1;
}
int SetTaskProfiles(long tid,long a,long b,long c){
    (void)a;(void)b;(void)c;
    return profile_ok(1,"SKERNEL-CRASH SetTaskProfiles faked fix85 tid=",tid);
}
int _Z15SetTaskProfilesiSt16initializer_listINSt3__117basic_string_viewIcNS0_11char_traitsIcEEEEEb(long tid,long a,long b,long c){
    (void)a;(void)b;(void)c;
    return profile_ok(2,"SKERNEL-CRASH SetTaskProfiles(list) faked fix85 tid=",tid);
}
int _Z15SetTaskProfilesiNSt3__14spanIKNS_17basic_string_viewIcNS_11char_traitsIcEEEELln1EEEb(long tid,long a,long b,long c){
    (void)a;(void)b;(void)c;
    return profile_ok(4,"SKERNEL-CRASH SetTaskProfiles(span) faked fix85 tid=",tid);
}
int SetProcessProfiles(long uid,long pid,long a,long b){
    (void)a;(void)b;
    return profile_ok(8,"SKERNEL-CRASH SetProcessProfiles faked fix85 pid=",pid);
}
int SetProcessProfilesCached(long uid,long pid,long a,long b){
    (void)a;(void)b;
    return profile_ok(16,"SKERNEL-CRASH SetProcessProfilesCached faked fix85 pid=",pid);
}
int _Z18SetProcessProfilesjiSt16initializer_listINSt3__117basic_string_viewIcNS0_11char_traitsIcEEEEE(long uid,long pid,long a,long b){
    (void)a;(void)b;
    return profile_ok(32,"SKERNEL-CRASH SetProcessProfiles(list) faked fix85 pid=",pid);
}
int _Z18SetProcessProfilesjiNSt3__14spanIKNS_17basic_string_viewIcNS_11char_traitsIcEEEELln1EEE(long uid,long pid,long a,long b){
    (void)a;(void)b;
    return profile_ok(64,"SKERNEL-CRASH SetProcessProfiles(span) faked fix85 pid=",pid);
}
int SetUserProfiles(long uid,long a,long b,long c){
    (void)a;(void)b;(void)c;
    return profile_ok(128,"SKERNEL-CRASH SetUserProfiles faked fix85 uid=",uid);
}
__attribute__((constructor)) static void init(void){
    struct bionic_sigaction sa;memset(&sa,0,sizeof(sa));
    sa.handler=(void *)handler;sa.flags=SA_SIGINFO;
    sigaction(SIGSEGV,&sa,0);
    sigaction(SIGBUS,&sa,0);
    sigaction(SIGABRT,&sa,0);
    put("SKERNEL-CRASH handler installed fix85\n");
}
