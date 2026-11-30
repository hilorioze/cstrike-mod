#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <libgen.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

#include "loader.h"

enum {
  DIRECTORY_BUCKETS = 1024,
  LEGACY_STAT_VERSION = 3,
  WATCHED_EVENTS =
      IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF,
};

typedef struct directory_s {
  struct directory_s* next;
  char* pszPath;
  char** ppszNames;
  int iCount;
} directory_t;

// the engine's `struct stat` is the 32-bit layout of the legacy `__xstat`, the same one
// `filesystem_stdio.so` calls
int LegacyStat(int iVersion, const char* pszPath, struct stat* status);
__asm__(".symver LegacyStat,__xstat@GLIBC_2.0");

// NOLINTBEGIN(readability-identifier-naming)
static FILE* (*g_pfnFS_fopenOriginal)(void* this, const char* filename, const char* options,
                                      bool fromCache);
// NOLINTEND(readability-identifier-naming)

// the CD audio thread of `hw.so` looks up mp3 tracks through the filesystem too
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_szSteamPath[PATH_MAX + 1];
static size_t g_nSteamPathLength;
static char g_szGamePath[PATH_MAX + 1];
static size_t g_nGamePathLength;
static int g_iNotify;
static directory_t* g_rgpDirectories[DIRECTORY_BUCKETS];

static uint32_t HashPath(const char* pszPath) {
  uint32_t unHash = 2166136261U;
  for (; *pszPath; pszPath++)
    unHash = (unHash ^ (uint8_t)*pszPath) * 16777619U;

  return unHash % DIRECTORY_BUCKETS;
}

static void ForgetDirectories(void) {
  for (int i = 0; i < DIRECTORY_BUCKETS; i++) {
    while (g_rgpDirectories[i]) {
      directory_t* pDirectory = g_rgpDirectories[i];
      g_rgpDirectories[i] = pDirectory->next;

      for (int iName = 0; iName < pDirectory->iCount; iName++)
        free(pDirectory->ppszNames[iName]);
      free(pDirectory->ppszNames);
      free(pDirectory->pszPath);
      free(pDirectory);
    }
  }
}

static void ForgetChangedDirectories(void) {
  char szEvents[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
  if (read(g_iNotify, szEvents, sizeof(szEvents)) <= 0)
    return;

  // drop every listing, not just the changed one: a renamed or replaced directory also stales the
  // listings cached under its old path
  ForgetDirectories();
  close(g_iNotify);
  g_iNotify = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
}

static directory_t* ListDirectory(const char* pszPath) {
  directory_t* pDirectory = calloc(1, sizeof(*pDirectory));
  pDirectory->pszPath = strdup(pszPath);

  const char* pszDirectoryPath = *pszPath ? pszPath : ".";
  int iCapacity = 0;

  // watch before reading so a change during `readdir` still drops the listing
  inotify_add_watch(g_iNotify, pszDirectoryPath, WATCHED_EVENTS);

  // components that turn out to be files are listed as empty directories
  DIR* pDir = opendir(pszDirectoryPath);
  if (pDir) {
    for (struct dirent* entry = readdir(pDir); entry; entry = readdir(pDir)) {
      if (pDirectory->iCount == iCapacity) {
        iCapacity = iCapacity ? iCapacity * 2 : 16;
        pDirectory->ppszNames =
            realloc(pDirectory->ppszNames, iCapacity * sizeof(*pDirectory->ppszNames));
      }

      pDirectory->ppszNames[pDirectory->iCount++] = strdup(entry->d_name);
    }

    closedir(pDir);
  }

  return pDirectory;
}

static directory_t* GetDirectory(char* pszPath, size_t nLength) {
  char cNext = pszPath[nLength];
  pszPath[nLength] = '\0';

  uint32_t unBucket = HashPath(pszPath);
  directory_t* pDirectory = g_rgpDirectories[unBucket];
  while (pDirectory && strcmp(pDirectory->pszPath, pszPath) != 0)
    pDirectory = pDirectory->next;

  if (!pDirectory) {
    pDirectory = ListDirectory(pszPath);
    pDirectory->next = g_rgpDirectories[unBucket];
    g_rgpDirectories[unBucket] = pDirectory;
  }

  pszPath[nLength] = cNext;

  return pDirectory;
}

static bool HasName(const directory_t* pDirectory, const char* pszName, size_t nLength) {
  for (int i = 0; i < pDirectory->iCount; i++) {
    if (strlen(pDirectory->ppszNames[i]) == nLength &&
        memcmp(pDirectory->ppszNames[i], pszName, nLength) == 0)
      return true;
  }

  return false;
}

// the engine's `Descend` over cached listings: keep the current spelling of a component if it
// exists, otherwise try its other spellings in `readdir` order and backtrack when the rest of the
// path doesn't resolve under one
static bool ResolveComponent(char* pszPath, size_t nBegin) {
  if (!pszPath[nBegin])
    return true;

  size_t nEnd = nBegin + strcspn(pszPath + nBegin, "/");
  size_t nLength = nEnd - nBegin;
  bool bLast = !pszPath[nEnd];
  directory_t* pDirectory = GetDirectory(pszPath, nBegin);

  if ((nLength == 0 || HasName(pDirectory, pszPath + nBegin, nLength)) &&
      (bLast || ResolveComponent(pszPath, nEnd + 1)))
    return true;

  for (int i = 0; i < pDirectory->iCount; i++) {
    const char* pszName = pDirectory->ppszNames[i];
    if (strlen(pszName) != nLength || strncasecmp(pszName, pszPath + nBegin, nLength) != 0 ||
        memcmp(pszName, pszPath + nBegin, nLength) == 0)
      continue;

    memcpy(pszPath + nBegin, pszName, nLength);
    if (bLast || ResolveComponent(pszPath, nEnd + 1))
      return true;
  }

  return false;
}

// the engine's `pathmatch`: keep the spelling of the steam path, lowercase the rest, then find the
// existing spelling of every component; the game directory keeps its spelling too, since the
// sandbox hides the listings above it from a game outside the steam path
static bool ResolveCase(const char* pszPath, char* pszResolved) {
  pthread_mutex_lock(&g_lock);

  if (!g_nSteamPathLength) {
    char szSteamLink[PATH_MAX];
    // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
    (void)snprintf(szSteamLink, sizeof(szSteamLink), "%s/.steam/steam", getenv("HOME"));
    char* pszSteamPath = realpath(szSteamLink, NULL);
    g_nSteamPathLength = snprintf(g_szSteamPath, sizeof(g_szSteamPath), "%s/", pszSteamPath);
    free(pszSteamPath);

    char* pszExecutable = realpath("/proc/self/exe", NULL);
    g_nGamePathLength = snprintf(g_szGamePath, sizeof(g_szGamePath), "%s/", dirname(pszExecutable));
    free(pszExecutable);

    g_iNotify = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
  }

  ForgetChangedDirectories();

  strcpy(pszResolved, pszPath);

  size_t nBegin = pszResolved[0] == '/';
  if (strncasecmp(pszResolved, g_szGamePath, g_nGamePathLength) == 0) {
    memcpy(pszResolved, g_szGamePath, g_nGamePathLength);
    nBegin = g_nGamePathLength;
  } else if (strncasecmp(pszResolved, g_szSteamPath, g_nSteamPathLength) == 0) {
    memcpy(pszResolved, g_szSteamPath, g_nSteamPathLength);
    nBegin = g_nSteamPathLength;
  }

  for (char* c = pszResolved + nBegin; *c; c++)
    *c = tolower(*c);

  bool bFound = ResolveComponent(pszResolved, nBegin);

  pthread_mutex_unlock(&g_lock);

  return bFound;
}

// `filesystem_stdio.so` resolves the case of every missing path by scanning each directory on it
// with `opendir`, twice per miss, and the engine probes many missing paths while connecting
// NOLINTBEGIN(readability-identifier-naming)
__attribute__((visibility("default"))) FILE* FS_fopen(
    void* this, const char* filename, const char* options,
    bool fromCache) __asm__("_ZN17CFileSystem_Stdio8FS_fopenEPKcS1_b");
// NOLINTEND(readability-identifier-naming)

// NOLINTNEXTLINE(readability-identifier-naming)
FILE* FS_fopen(void* this, const char* filename, const char* options, bool fromCache) {
  // writes keep the engine's own choice of the parent directory and the new file's spelling
  if (strpbrk(options, "wa+")) {
    if (!g_pfnFS_fopenOriginal) {
      Dl_info info;
      dladdr(*(void**)this, &info);
      void* pLibrary = dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD);
      g_pfnFS_fopenOriginal = RealDlsym(pLibrary, "_ZN17CFileSystem_Stdio8FS_fopenEPKcS1_b");
    }

    return g_pfnFS_fopenOriginal(this, filename, options, fromCache);
  }

  FILE* pFile = fopen(filename, options);
  if (pFile)
    return pFile;

  char szResolved[strlen(filename) + 1];
  if (!ResolveCase(filename, szResolved))
    return NULL;

  return fopen(szResolved, options);
}

// NOLINTBEGIN(readability-identifier-naming)
__attribute__((visibility("default"))) int FS_stat(
    void* this, const char* path,
    struct stat* status) __asm__("_ZN17CFileSystem_Stdio7FS_statEPKcP4stat");
// NOLINTEND(readability-identifier-naming)

// NOLINTNEXTLINE(misc-unused-parameters,readability-identifier-naming)
int FS_stat(void* this, const char* path, struct stat* status) {
  if (LegacyStat(LEGACY_STAT_VERSION, path, status) == 0)
    return 0;

  char szResolved[strlen(path) + 1];
  if (!ResolveCase(path, szResolved))
    return -1;

  return LegacyStat(LEGACY_STAT_VERSION, szResolved, status);
}
