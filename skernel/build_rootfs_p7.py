import os, shutil, subprocess, collections, re
SD=os.path.expanduser("~/workspace/samsung-phone-emulator-android/super_dump")
SYS=f"{SD}/system/system"
OUT="/tmp/p7/rootfs7"
if os.path.exists(OUT): shutil.rmtree(OUT)
shutil.copytree("/tmp/p7/rootfs", OUT, symlinks=True)
def cp(src,dst):
    os.makedirs(os.path.dirname(dst),exist_ok=True)
    if os.path.islink(src):
        if os.path.lexists(dst): os.remove(dst)
        os.symlink(os.readlink(src),dst)
    else: shutil.copy2(src,dst)
# ART apex subset
for f in ["dalvikvm64","dex2oat64"]:
    cp(f"/tmp/p7/art/bin/{f}", f"{OUT}/apex/com.android.art/bin/{f}")
os.makedirs(f"{OUT}/apex/com.android.art/lib64",exist_ok=True)
skip_art={"libart-disassembler.so","libartservice.so","libarttools.so","libdt_fd_forward.so","libdt_socket.so","libadbconnection.so","libperfetto_hprof.so","libopenjdkjvmti.so","libjdwp.so"}
for f in os.listdir("/tmp/p7/art/lib64"):
    if f in skip_art: continue
    cp(f"/tmp/p7/art/lib64/{f}", f"{OUT}/apex/com.android.art/lib64/{f}")
for f in os.listdir("/tmp/p7/art/javalib"):
    if f.endswith(".jar"): cp(f"/tmp/p7/art/javalib/{f}", f"{OUT}/apex/com.android.art/javalib/{f}")
if os.path.isdir("/tmp/p7/art/etc"):
    shutil.copytree("/tmp/p7/art/etc", f"{OUT}/apex/com.android.art/etc", dirs_exist_ok=True)
# app_process + runtime
cp(f"{SYS}/bin/app_process64", f"{OUT}/system/bin/app_process64")
cp(f"{SYS}/lib64/libandroid_runtime.so", f"{OUT}/system/lib64/libandroid_runtime.so")
# framework jars (bootclasspath minimal + framework for RuntimeInit)
os.makedirs(f"{OUT}/system/framework",exist_ok=True)
for j in ["framework.jar","ext.jar"]:
    p=f"{SYS}/framework/{j}"
    if os.path.exists(p): cp(p,f"{OUT}/system/framework/{j}"); print("jar",j,os.path.getsize(p)//1048576,"MB")
# linker config: add art apex
lc=f"{OUT}/linkerconfig/ld.config.txt"
s=open(lc).read()
s=s.replace("/apex/com.android.runtime/${LIB}\n","/apex/com.android.runtime/${LIB}:/apex/com.android.art/${LIB}\n")
open(lc,"w").write(s)
print(open(lc).read())

def versioned_undef(f):
    # returns dict sym->versionname
    out=subprocess.run(["readelf","--dyn-syms","-W",f],capture_output=True,text=True).stdout
    d={}
    for l in out.splitlines():
        p=l.split()
        if len(p)>=8 and p[6]=="UND" and "@" in p[7]:
            sym,ver=p[7].split("@",1); d[sym]=ver.rstrip(")")
    return d
def version_files(f):
    # versionname -> filename
    out=subprocess.run(["readelf","-V",f],capture_output=True,text=True).stdout
    d={}; cur=None
    for l in out.splitlines():
        if "File:" in l and "Version:" in l:
            cur=l.split("File:")[1].split()[0]
        elif "Name:" in l and cur:
            name=l.split("Name:")[1].split()[0]; d[name]=cur
    return d
# --- stub generation ---
search=[f"{OUT}/system/lib64",f"{OUT}/apex/com.android.art/lib64",f"{OUT}/apex/com.android.runtime/lib64",f"{OUT}/apex/com.android.runtime/lib64/bionic",f"{OUT}/vendor/lib64",f"{OUT}/system_ext/lib64",f"{OUT}/product/lib64",f"{OUT}/odm/lib64"]
def find_root(name):
    for d in search:
        f=os.path.join(d,name)
        if os.path.exists(f): return f
    return None
def find_guest(name):
    for d in [f"{SYS}/lib64",f"{SD}/system_ext/lib64",f"{SD}/product/lib64",f"{SD}/vendor/lib64",f"{SD}/odm/lib64"]:
        f=os.path.join(d,name)
        if os.path.exists(f): return f
    return None
def needed(f):
    out=subprocess.run(["readelf","-d",f],capture_output=True,text=True).stdout
    return [l.split("[")[1].rstrip("]") for l in out.splitlines() if "NEEDED" in l]
def undef(f):
    out=subprocess.run(["readelf","--dyn-syms","-W",f],capture_output=True,text=True).stdout
    s=set()
    for l in out.splitlines():
        p=l.split()
        if len(p)>=8 and p[6]=="UND" and p[7]!="0":
            s.add(p[7].split("@")[0])
    return s
def defined(f):
    out=subprocess.run(["readelf","--dyn-syms","-W",f],capture_output=True,text=True).stdout
    d={}
    for l in out.splitlines():
        p=l.split()
        if len(p)>=8 and p[6]!="UND":
            d[p[7].split("@")[0]]=p[3]  # type FUNC/OBJECT
    return d
# real libs to pull in if small
roots=[f"{OUT}/system/bin/app_process64",f"{OUT}/apex/com.android.art/bin/dalvikvm64",f"{OUT}/apex/com.android.art/lib64/libart.so"]
real=set(roots); missing=set(); q=collections.deque(roots)
STUB_FORCE={"libhwui.so","libmedia.so","libandroidfw.so","libpdfium.so","libvulkan.so","libGLESv2.so","libGLESv3.so","libsqlite.so","libminikin.so","libharfbuzz_ng.so","libicu.so","libandroidicu.so","libcamera_client.so","libaudioclient.so","libstagefright.so","libinput.so","libsensor.so","libmediandk.so","libusbhost.so","libwilhelm.so"}
while q:
    f=q.popleft()
    for n in needed(f):
        g=find_root(n)
        if g and n not in STUB_FORCE:
            if g not in real: real.add(g); q.append(g)
        elif g and os.path.getsize(g)<20000:
            pass # existing P6 stub, keep; but may need more symbols -> regenerate below
            missing.add(n)
        else:
            # try pull real small lib
            gg=find_guest(n)
            if gg and n not in STUB_FORCE and os.path.getsize(gg)<700000:
                dst=f"{OUT}/system/lib64/{n}"; cp(gg,dst); real.add(dst); q.append(dst); print("real+",n,os.path.getsize(gg)//1024,"KB")
            else:
                missing.add(n)
print("missing/stub libs:",len(missing),sorted(missing))
all_undef=set()
for f in real: all_undef|=undef(f)
real_defined=set()
for f in real: real_defined|=set(defined(f))
# existing small stubs in rootfs also count as missing to regenerate
for n in list(missing):
    pass
for n in sorted(missing):
    gg=find_guest(n)
    defs=defined(gg) if gg else {}
    importers=[f for f in real if n in needed(f)]
    imp_undef=set()
    for f in importers: imp_undef|=undef(f)
    syms=sorted((imp_undef & set(defs)) | ((imp_undef-real_defined) if not defs else set()))
    # if guest lib exists but importer undef not in it (versioned/other), still add unresolved
    syms=sorted(set(syms) | ((imp_undef-real_defined) & set(defs) if defs else set()))
    for f in importers:
        vf=version_files(f)
        for sym,ver in versioned_undef(f).items():
            if vf.get(ver)==n: syms=sorted(set(syms)|{sym})
    # also symbols only in this lib that others might dlopen: skip
    asm=[f'\t.text']
    for sym in syms:
        if defs.get(sym)=="OBJECT":
            asm.append(f'\t.globl {sym}\n\t.type {sym},%object\n\t.data\n\t.balign 8\n{sym}:\n\t.zero 128\n\t.size {sym},128\n\t.text')
        else:
            asm.append(f'\t.globl {sym}\n\t.type {sym},%function\n{sym}:\n\tmov x0,#0\n\tret\n\t.size {sym},.-{sym}')
    src=f"/tmp/p7/stub_{n}.s"; open(src,"w").write("\n".join(asm)+"\n")
    dst=f"{OUT}/system/lib64/{n}"
    # version script for versioned symbols belonging to this lib
    vers={}
    for f in importers:
        vf=version_files(f)
        for sym,ver in versioned_undef(f).items():
            if vf.get(ver)==n and sym in syms: vers.setdefault(ver,[]).append(sym)
    extra=[]
    if vers and n in ('libstatspull.so','libstatssocket.so'):
        vs=f"/tmp/p7/stub_{n}.ver"
        with open(vs,"w") as fh:
            first=True
            for ver,ss in vers.items():
                allss=syms if first else sorted(set(ss)); first=False
                fh.write(f"{ver} {{ global: "+"; ".join(allss)+"; };\n")
        extra=[f"-Wl,--version-script={vs}"]
    r=subprocess.run(["aarch64-linux-gnu-gcc","-nostdlib","-shared","-fPIC",f"-Wl,-soname,{n}"]+extra+["-o",dst,src],capture_output=True,text=True)
    print("stub",n,"syms",len(syms),"rc",r.returncode, r.stderr[:200])
for f in os.listdir(f"{OUT}/apex/com.android.art/lib64"):
    dst=f"{OUT}/system/lib64/{f}"
    if not os.path.exists(dst):
        os.link(f"{OUT}/apex/com.android.art/lib64/{f}", dst)

# P7 extras: palette system lib, public libraries, namespace config, test script, hello
for lib in ["libartpalette-system.so","libtombstoned_client.so"]:
    src=f"{SD}/system/system/lib64/{lib}"
    if os.path.exists(src): shutil.copy(src,f"{OUT}/system/lib64/{lib}")
pub=f"{SD}/system/system/etc/public.libraries.txt"
if os.path.exists(pub): shutil.copy(pub,f"{OUT}/system/etc/public.libraries.txt")
shutil.copy("/tmp/p7/p7-test",f"{OUT}/system/bin/p7-test"); os.chmod(f"{OUT}/system/bin/p7-test",0o755)
shutil.copy("/tmp/p7/hello/hello.jar",f"{OUT}/system/framework/skernel-hello.jar")
cfg=open(f"{OUT}/linkerconfig/ld.config.txt").read()
if "additional.namespaces" not in cfg:
    cfg=cfg.replace("dir.system = /system/xbin/","dir.system = /system/xbin/\ndir.system = /apex/com.android.art/bin/")
    cfg=cfg.replace("[system]","[system]\nadditional.namespaces = system")
    cfg+="""
namespace.system.isolated = false
namespace.system.search.paths = /system/${LIB}:/apex/com.android.art/${LIB}:/apex/com.android.runtime/${LIB}
namespace.system.permitted.paths = /system/${LIB}:/apex/com.android.art/${LIB}:/apex/com.android.runtime/${LIB}
namespace.system.visible = true
namespace.default.visible = true
namespace.default.links = system
namespace.default.link.system.shared_libs = libandroid.so:libaaudio.so:libamidi.so:libbinder_ndk.so:libc.so:libcamera2ndk.so:libdl.so:libEGL.so:libGLESv1_CM.so:libGLESv2.so:libGLESv3.so:libicu.so:libicui18n.so:libicuuc.so:libjnigraphics.so:liblog.so:libmediandk.so:libm.so:libnativehelper.so:libnativewindow.so:libOpenMAXAL.so:libOpenSLES.so:libRS.so:libstdc++.so:libsync.so:libvulkan.so:libz.so
"""
    open(f"{OUT}/linkerconfig/ld.config.txt","w").write(cfg)
open(f"{OUT}/system/etc/skernel-rootfs-version","w").write("p7-app-process-art")
print("rootfs MB",sum(os.path.getsize(os.path.join(d,f)) for d,_,fs in os.walk(OUT) for f in fs if not os.path.islink(os.path.join(d,f)))//1048576)
