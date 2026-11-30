#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
// bcachefs inode numbers overflow the 32-bit `stat` and `readdir`
#define _FILE_OFFSET_BITS 64

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "reload.h"

// newer than the build's kernel headers:
// https://github.com/torvalds/linux/blob/8d3ae59288f1e7d58d76558a6ee96d533bc5019f/include/uapi/linux/landlock.h#L196-L199
#define LANDLOCK_RESTRICT_SELF_TSYNC (1U << 3)
// https://github.com/torvalds/linux/blob/8d3ae59288f1e7d58d76558a6ee96d533bc5019f/include/uapi/linux/landlock.h#L402-L418
#define LANDLOCK_ACCESS_FS_RESOLVE_UNIX (1ULL << 16)

enum {
  ACCESS_HANDLED = (LANDLOCK_ACCESS_FS_RESOLVE_UNIX << 1) - 1,

  ACCESS_FILE = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
                LANDLOCK_ACCESS_FS_IOCTL_DEV | LANDLOCK_ACCESS_FS_RESOLVE_UNIX,

  ACCESS_READ = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR,

  ACCESS_WRITE = ACCESS_READ | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
                 LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR |
                 LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
                 LANDLOCK_ACCESS_FS_REFER,

  ACCESS_DEVICE = ACCESS_READ | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV,

  // chromium keeps its singleton lock as a symlink and talks over unix sockets
  ACCESS_BROWSER = ACCESS_WRITE | LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                   LANDLOCK_ACCESS_FS_RESOLVE_UNIX,

  NAMESPACE_FLAGS = CLONE_NEWCGROUP | CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID |
                    CLONE_NEWUSER | CLONE_NEWUTS,
};

static const char* const EXCLUDED_ROOT_ENTRIES[] = {"dev",  "home", "media", "mnt",
                                                    "root", "run",  "tmp",   NULL};
static const char* const EXCLUDED_RUN_ENTRIES[] = {"credentials", "keys", "secrets", "user", NULL};
static const char* const EXCLUDED_STEAM_ENTRIES[] = {"config", "local.vdf", "userdata", NULL};

static const int DENIED_SYSCALLS[] = {
    // keep-sorted start
    __NR_add_key,
    __NR_bpf,
    __NR_delete_module,
    __NR_finit_module,
    __NR_fsconfig,
    __NR_fsmount,
    __NR_fsopen,
    __NR_fspick,
    __NR_init_module,
    __NR_io_uring_enter,
    __NR_io_uring_register,
    __NR_io_uring_setup,
    __NR_kexec_load,
    __NR_keyctl,
    __NR_modify_ldt,
    __NR_mount,
    __NR_mount_setattr,
    __NR_move_mount,
    __NR_open_by_handle_at,
    __NR_open_tree,
    __NR_perf_event_open,
    __NR_pidfd_send_signal,
    __NR_pivot_root,
    __NR_process_vm_readv,
    __NR_process_vm_writev,
    __NR_ptrace,
    __NR_request_key,
    __NR_setns,
    __NR_tkill,
    __NR_umount2,
    __NR_unshare,
    __NR_userfaultfd,
    __NR_vm86,
    __NR_vm86old,
    // keep-sorted end
};

static void AllowPath(int iRuleset, const char* pszPath, __u64 access) {
  int iFd = open(pszPath, O_PATH | O_CLOEXEC);
  // fonts, icon themes, shader caches and gpu devices differ between hosts
  if (iFd < 0 && errno == ENOENT)
    return;

  if (iFd < 0)
    __builtin_trap();

  struct stat status;
  if (fstat(iFd, &status) != 0)
    __builtin_trap();

  // landlock rejects directory rights on a file
  struct landlock_path_beneath_attr rule = {
      .allowed_access = S_ISDIR(status.st_mode) ? access : access & ACCESS_FILE,
      .parent_fd = iFd,
  };
  if (syscall(__NR_landlock_add_rule, iRuleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) != 0)
    __builtin_trap();

  close(iFd);
}

static void AllowEntries(int iRuleset, const char* pszDirectory, __u64 access,
                         const char* const* ppszExcluded) {
  DIR* pEntries = opendir(pszDirectory);
  if (!pEntries)
    __builtin_trap();

  for (struct dirent* entry; (entry = readdir(pEntries));) {
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
      continue;

    // prefixes, so `secrets` covers `secrets.d` and `secrets-for-users` too
    const char* const* ppszExclusion = ppszExcluded;
    while (*ppszExclusion && strncmp(entry->d_name, *ppszExclusion, strlen(*ppszExclusion)) != 0)
      ppszExclusion++;

    if (*ppszExclusion)
      continue;

    char szPath[PATH_MAX];
    (void)snprintf(szPath, sizeof(szPath), "%s/%s",
                   strcmp(pszDirectory, "/") == 0 ? "" : pszDirectory, entry->d_name);
    AllowPath(iRuleset, szPath, access);
  }

  closedir(pEntries);
}

static void AllowHomePath(int iRuleset, const char* pszHome, const char* pszPath, __u64 access) {
  char szFullPath[PATH_MAX];
  (void)snprintf(szFullPath, sizeof(szFullPath), "%s/%s", pszHome, pszPath);
  AllowPath(iRuleset, szFullPath, access);
}

static void AllowGameDirectory(int iRuleset, const char* pszGame) {
  // the game's root holds `hl.sh` and the libraries steam starts before the sandbox exists
  AllowPath(iRuleset, pszGame, ACCESS_READ);

  DIR* pEntries = opendir(pszGame);
  if (!pEntries)
    __builtin_trap();

  for (struct dirent* entry; (entry = readdir(pEntries));) {
    if (entry->d_type != DT_DIR || strcmp(entry->d_name, ".") == 0 ||
        strcmp(entry->d_name, "..") == 0)
      continue;

    char szPath[PATH_MAX];
    (void)snprintf(szPath, sizeof(szPath), "%s/%s", pszGame, entry->d_name);
    AllowPath(iRuleset, szPath, ACCESS_BROWSER);
  }

  closedir(pEntries);

  static const char* const rgpszWrittenFiles[] = {"hl.conf", "qconsole.log"};
  for (size_t i = 0; i < sizeof(rgpszWrittenFiles) / sizeof(rgpszWrittenFiles[0]); i++) {
    char szPath[PATH_MAX];
    (void)snprintf(szPath, sizeof(szPath), "%s/%s", pszGame, rgpszWrittenFiles[i]);
    AllowPath(iRuleset, szPath,
              ACCESS_READ | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE);
  }

  char szShaderCache[PATH_MAX];
  (void)snprintf(szShaderCache, sizeof(szShaderCache), "%s/../../shadercache/10", pszGame);
  AllowPath(iRuleset, szShaderCache, ACCESS_WRITE);
}

static void AllowDevices(int iRuleset) {
  static const char* const rgpszStreams[] = {"/dev/full", "/dev/null", "/dev/random",
                                             "/dev/urandom", "/dev/zero"};
  for (size_t i = 0; i < sizeof(rgpszStreams) / sizeof(rgpszStreams[0]); i++)
    AllowPath(iRuleset, rgpszStreams[i], ACCESS_READ | LANDLOCK_ACCESS_FS_WRITE_FILE);

  AllowPath(iRuleset, "/dev/shm", ACCESS_WRITE);
  AllowPath(iRuleset, "/dev/dri", ACCESS_DEVICE);

  DIR* pEntries = opendir("/dev");
  if (!pEntries)
    __builtin_trap();

  for (struct dirent* entry; (entry = readdir(pEntries));) {
    if (strncmp(entry->d_name, "nvidia", strlen("nvidia")) != 0)
      continue;

    char szPath[PATH_MAX];
    (void)snprintf(szPath, sizeof(szPath), "/dev/%s", entry->d_name);
    AllowPath(iRuleset, szPath, ACCESS_DEVICE);
  }

  closedir(pEntries);
}

// the name lookups of glibc's `nss` modules; both services only answer queries
static void AllowNameResolution(int iRuleset) {
  AllowPath(iRuleset, "/run/nscd/socket", LANDLOCK_ACCESS_FS_RESOLVE_UNIX);
  AllowPath(iRuleset, "/run/systemd/resolve/io.systemd.Resolve", LANDLOCK_ACCESS_FS_RESOLVE_UNIX);
}

// only the audio sockets of the session: its bus can start any program outside the sandbox through
// systemd
static void AllowSession(int iRuleset) {
  const char* pszRuntime = getenv("XDG_RUNTIME_DIR");

  char szPath[PATH_MAX];
  (void)snprintf(szPath, sizeof(szPath), "%s/pulse/native", pszRuntime);
  AllowPath(iRuleset, szPath, LANDLOCK_ACCESS_FS_RESOLVE_UNIX);

  (void)snprintf(szPath, sizeof(szPath), "%s/pipewire-0", pszRuntime);
  AllowPath(iRuleset, szPath, LANDLOCK_ACCESS_FS_RESOLVE_UNIX);

  AllowPath(iRuleset, getenv("XAUTHORITY"), ACCESS_READ);

  // the steam overlay and x11 sockets; steam's runtime gives the game a `/tmp` of its own
  AllowPath(iRuleset, "/tmp", ACCESS_BROWSER);
}

static void AllowHome(int iRuleset) {
  const char* pszHome = getenv("HOME");

  // keep-sorted start
  AllowHomePath(iRuleset, pszHome, ".cache/fontconfig", ACCESS_WRITE);
  AllowHomePath(iRuleset, pszHome, ".cache/mesa_shader_cache", ACCESS_WRITE);
  AllowHomePath(iRuleset, pszHome, ".cache/nvidia", ACCESS_WRITE);
  AllowHomePath(iRuleset, pszHome, ".config/MangoHud", ACCESS_READ);
  AllowHomePath(iRuleset, pszHome, ".config/fontconfig", ACCESS_READ);
  AllowHomePath(iRuleset, pszHome, ".icons", ACCESS_READ);
  AllowHomePath(iRuleset, pszHome, ".local/share/fonts", ACCESS_READ);
  AllowHomePath(iRuleset, pszHome, ".local/share/icons", ACCESS_READ);
  AllowHomePath(iRuleset, pszHome, ".nv", ACCESS_WRITE);
  // keep-sorted end

  // `registry.vdf` and the ipc pipe of the steam client
  AllowHomePath(iRuleset, pszHome, ".steam", ACCESS_WRITE);

  char szSteamLink[PATH_MAX];
  (void)snprintf(szSteamLink, sizeof(szSteamLink), "%s/.steam/steam", pszHome);

  char szSteam[PATH_MAX];
  if (!realpath(szSteamLink, szSteam))
    __builtin_trap();

  // the login tokens and the account data of the steam client
  AllowEntries(iRuleset, szSteam, ACCESS_READ, EXCLUDED_STEAM_ENTRIES);
}

static void RestrictFilesystem(const char* pszGame) {
  struct landlock_ruleset_attr attributes = {
      .handled_access_fs = ACCESS_HANDLED,
      // nothing in the game listens on tcp
      .handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP,
  };
  int iRuleset = (int)syscall(__NR_landlock_create_ruleset, &attributes, sizeof(attributes), 0);
  if (iRuleset < 0)
    __builtin_trap();

  AllowEntries(iRuleset, "/", ACCESS_READ, EXCLUDED_ROOT_ENTRIES);
  AllowEntries(iRuleset, "/run", ACCESS_READ, EXCLUDED_RUN_ENTRIES);
  AllowDevices(iRuleset);
  AllowNameResolution(iRuleset);
  AllowSession(iRuleset);
  AllowHome(iRuleset);
  AllowGameDirectory(iRuleset, pszGame);

  // log denials in the processes chromium starts as well
  if (syscall(__NR_landlock_restrict_self, iRuleset,
              LANDLOCK_RESTRICT_SELF_TSYNC | LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON) != 0)
    __builtin_trap();

  close(iRuleset);
}

static void RestrictSyscalls(void) {
  enum {
    HEADER_LENGTH = 22,
    FILTER_LENGTH = HEADER_LENGTH + 2 * sizeof(DENIED_SYSCALLS) / sizeof(DENIED_SYSCALLS[0]) + 1,
  };

  struct sock_filter rgFilter[FILTER_LENGTH] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
      // x86-64 syscalls from a far jump into a 64-bit code segment would skip every check below
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_I386, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      // `clone3` passes its flags in memory, which seccomp can't read; glibc falls back to `clone`
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 4),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
      BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, NAMESPACE_FLAGS, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      // steam's api checks that the steam client is alive with `kill(pid, 0)`, so only real signals
      // stay within the game
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kill, 0, 2),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, 4),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_tgkill, 3, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigqueueinfo, 2, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_tgsigqueueinfo, 1, 0),
      BPF_JUMP(BPF_JMP | BPF_JA | BPF_K, 4, 0, 0),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (__u32)getpid(), 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
  };

  size_t nLength = HEADER_LENGTH;
  for (size_t i = 0; i < sizeof(DENIED_SYSCALLS) / sizeof(DENIED_SYSCALLS[0]); i++) {
    rgFilter[nLength++] =
        (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, DENIED_SYSCALLS[i], 0, 1);
    // the core dump of a violation reaches the desktop's crash reporter
    rgFilter[nLength++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
  }

  rgFilter[nLength++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

  struct sock_fprog program = {.len = nLength, .filter = rgFilter};
  if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
              SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG, &program) != 0)
    __builtin_trap();
}

// runs after the other preloaded libraries, gamemode's registration included, and before the
// game loads anything it could have downloaded
__attribute__((constructor)) static void Sandbox_Initialize(void) {
  // a rebuilt copy runs in the sandbox the first one set up
  if (!Reload_IsFirstCopy())
    return;

  char szExecutable[PATH_MAX];
  if (!realpath("/proc/self/exe", szExecutable))
    __builtin_trap();

  // steam's `reaper` is 32-bit too and preloads the library before it starts the game
  char* pszName = strrchr(szExecutable, '/') + 1;
  if (strcmp(pszName, "hl_linux") != 0)
    return;

  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    __builtin_trap();

  RestrictFilesystem(dirname(szExecutable));
  RestrictSyscalls();
}
