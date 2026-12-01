#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <elf.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "globals.h"
#include "reload.h"

enum {
  JUMP_SIZE = 5,  // `jmp rel32`
  JUMP_OPCODE = 0xe9,
};

// seconds between looks at the watched library
static const double POLL_INTERVAL = 1.0;

// locks other threads take inside the library: they're held while the state moves over, so no
// thread is halfway through what they guard
static const struct {
  const char* pszFile;
  const char* pszName;
} HELD_LOCKS[] = {
    {"filesystem.c", "g_lock"},
};

// a function or variable of one copy of the library; file-local ones are told apart by their
// source file and by which one of the same name in it they are
typedef struct {
  const char* pszFile;
  const char* pszName;
  int iOccurrence;
  uintptr_t unAddress;
  size_t nSize;
  bool bFunction;
} copy_symbol_t;

typedef struct {
  char* pData;  // the library file, the names point into it
  copy_symbol_t* pSymbols;
  int iCount;
  uintptr_t unTextStart;
  uintptr_t unTextEnd;
  uintptr_t unDataStart;  // `.data` and `.bss`
  uintptr_t unDataEnd;
} copy_image_t;

static double g_flNextPoll;

// the build the watched path led to when last polled: each one is tried once, when it gets linked
static char g_szLinked[PATH_MAX];

// exported so the game's lookup finds it in the first copy: a rebuilt copy is loaded locally, and
// its own calls to exported functions bind to the first copy's as well
__attribute__((visibility("default"))) void Reload_Marker(void) {
}

bool Reload_IsFirstCopy(void) {
  Dl_info first;
  Dl_info self;
  dladdr(dlsym(RTLD_DEFAULT, "Reload_Marker"), &first);
  dladdr((void*)Reload_Poll, &self);

  return first.dli_fbase == self.dli_fbase;
}

static char* ReadFile(const char* pszPath) {
  FILE* pFile = fopen(pszPath, "rbe");
  if (!pFile)
    return NULL;

  (void)fseek(pFile, 0, SEEK_END);
  long lLength = ftell(pFile);
  (void)fseek(pFile, 0, SEEK_SET);

  char* pData = malloc(lLength);
  size_t nRead = fread(pData, 1, lLength, pFile);
  (void)fclose(pFile);
  if (nRead != (size_t)lLength) {
    free(pData);

    return NULL;
  }

  return pData;
}

static void AddSymbol(copy_image_t* pImage, const copy_symbol_t* pSymbol) {
  copy_symbol_t* pAdded = &pImage->pSymbols[pImage->iCount++];
  *pAdded = *pSymbol;

  for (int i = 0; i < pImage->iCount - 1; i++) {
    const copy_symbol_t* pOther = &pImage->pSymbols[i];
    if (pOther->bFunction == pAdded->bFunction && strcmp(pOther->pszFile, pAdded->pszFile) == 0 &&
        strcmp(pOther->pszName, pAdded->pszName) == 0)
      pAdded->iOccurrence++;
  }
}

// the functions in `.text` and the variables in `.data` and `.bss` from the symbol table the build
// keeps, at the addresses of the copy loaded at the base; false without a symbol table
static bool ReadImage(const char* pszPath, uintptr_t unBase, copy_image_t* pImage) {
  memset(pImage, 0, sizeof(*pImage));
  pImage->pData = ReadFile(pszPath);
  if (!pImage->pData)
    return false;

  const Elf32_Ehdr* pHeader = (const Elf32_Ehdr*)pImage->pData;
  const Elf32_Shdr* pSections = (const Elf32_Shdr*)(pImage->pData + pHeader->e_shoff);
  const char* pszSectionNames = pImage->pData + pSections[pHeader->e_shstrndx].sh_offset;

  int iText = -1;
  int iData = -1;
  int iBss = -1;
  const Elf32_Shdr* pSymbolTable = NULL;
  for (int i = 0; i < pHeader->e_shnum; i++) {
    const char* pszName = pszSectionNames + pSections[i].sh_name;
    if (strcmp(pszName, ".text") == 0)
      iText = i;
    else if (strcmp(pszName, ".data") == 0)
      iData = i;
    else if (strcmp(pszName, ".bss") == 0)
      iBss = i;
    else if (pSections[i].sh_type == SHT_SYMTAB)
      pSymbolTable = &pSections[i];
  }

  if (!pSymbolTable)
    return false;

  pImage->unTextStart = unBase + pSections[iText].sh_addr;
  pImage->unTextEnd = pImage->unTextStart + pSections[iText].sh_size;
  pImage->unDataStart = unBase + pSections[iData].sh_addr;
  pImage->unDataEnd = unBase + pSections[iBss].sh_addr + pSections[iBss].sh_size;

  const Elf32_Sym* pSymbols = (const Elf32_Sym*)(pImage->pData + pSymbolTable->sh_offset);
  int iSymbolCount = (int)(pSymbolTable->sh_size / sizeof(Elf32_Sym));
  const char* pszNames = pImage->pData + pSections[pSymbolTable->sh_link].sh_offset;
  pImage->pSymbols = calloc(iSymbolCount, sizeof(copy_symbol_t));

  // the file symbol comes before the file-local symbols of that file
  const char* pszFile = "";
  for (int i = 0; i < iSymbolCount; i++) {
    const Elf32_Sym* pSymbol = &pSymbols[i];
    const char* pszName = pszNames + pSymbol->st_name;
    int iType = ELF32_ST_TYPE(pSymbol->st_info);
    if (iType == STT_FILE) {
      pszFile = pszName;

      continue;
    }

    bool bLocal = ELF32_ST_BIND(pSymbol->st_info) == STB_LOCAL;
    copy_symbol_t symbol = {
        .pszFile = bLocal ? pszFile : "",
        .pszName = pszName,
        .unAddress = unBase + pSymbol->st_value,
        .nSize = pSymbol->st_size,
    };

    // compiler helpers and the split-off cold parts of functions are no entry points, and the
    // smallest functions have no room for a jump
    if (iType == STT_FUNC && pSymbol->st_shndx == iText && pSymbol->st_size >= JUMP_SIZE &&
        strncmp(pszName, "__", 2) != 0 && !strstr(pszName, ".cold")) {
      symbol.bFunction = true;
      AddSymbol(pImage, &symbol);
    } else if (iType == STT_OBJECT && (pSymbol->st_shndx == iData || pSymbol->st_shndx == iBss) &&
               pSymbol->st_size > 0) {
      AddSymbol(pImage, &symbol);
    }
  }

  return true;
}

static void FreeImage(copy_image_t* pImage) {
  free(pImage->pSymbols);
  free(pImage->pData);
}

static const copy_symbol_t* FindSymbol(const copy_image_t* pImage, const copy_symbol_t* pLike) {
  for (int i = 0; i < pImage->iCount; i++) {
    const copy_symbol_t* pSymbol = &pImage->pSymbols[i];
    if (pSymbol->bFunction == pLike->bFunction && pSymbol->iOccurrence == pLike->iOccurrence &&
        strcmp(pSymbol->pszName, pLike->pszName) == 0 &&
        strcmp(pSymbol->pszFile, pLike->pszFile) == 0)
      return pSymbol;
  }

  return NULL;
}

// the lock in this copy, or `NULL` when the copy has none by that name
static pthread_mutex_t* FindLock(const copy_image_t* pImage, int iLock) {
  copy_symbol_t like = {.pszFile = HELD_LOCKS[iLock].pszFile, .pszName = HELD_LOCKS[iLock].pszName};
  const copy_symbol_t* pSymbol = FindSymbol(pImage, &like);

  return pSymbol ? (pthread_mutex_t*)pSymbol->unAddress : NULL;
}

// where an address inside a variable of the old copy lies in the new one, or the address itself
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static uintptr_t MoveAddress(const copy_image_t* pOld, const copy_image_t* pNew,
                             uintptr_t unAddress) {
  if (unAddress < pOld->unDataStart || unAddress >= pOld->unDataEnd)
    return unAddress;

  for (int i = 0; i < pOld->iCount; i++) {
    const copy_symbol_t* pSymbol = &pOld->pSymbols[i];
    if (pSymbol->bFunction || unAddress < pSymbol->unAddress ||
        unAddress >= pSymbol->unAddress + pSymbol->nSize)
      continue;

    const copy_symbol_t* pMoved = FindSymbol(pNew, pSymbol);
    if (!pMoved || unAddress - pSymbol->unAddress >= pMoved->nSize)
      return unAddress;

    return pMoved->unAddress + (unAddress - pSymbol->unAddress);
  }

  return unAddress;
}

// copy every variable the new copy still has, as much of it as both have room for, then point what
// pointed into the old copy's variables at the new ones
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void MoveState(const copy_image_t* pOld, const copy_image_t* pNew) {
  for (int i = 0; i < pNew->iCount; i++) {
    const copy_symbol_t* pSymbol = &pNew->pSymbols[i];
    const copy_symbol_t* pOldSymbol = pSymbol->bFunction ? NULL : FindSymbol(pOld, pSymbol);
    if (!pOldSymbol)
      continue;

    size_t nSize = pSymbol->nSize < pOldSymbol->nSize ? pSymbol->nSize : pOldSymbol->nSize;
    memcpy((void*)pSymbol->unAddress, (const void*)pOldSymbol->unAddress, nSize);
  }

  for (int i = 0; i < pNew->iCount; i++) {
    const copy_symbol_t* pSymbol = &pNew->pSymbols[i];
    if (pSymbol->bFunction || !FindSymbol(pOld, pSymbol))
      continue;

    uintptr_t unWord = (pSymbol->unAddress + sizeof(uintptr_t) - 1) & ~(sizeof(uintptr_t) - 1);
    for (; unWord + sizeof(uintptr_t) <= pSymbol->unAddress + pSymbol->nSize;
         unWord += sizeof(uintptr_t))
      *(uintptr_t*)unWord = MoveAddress(pOld, pNew, *(uintptr_t*)unWord);
  }
}

// start every function of the old copy with a jump to the same function of the new one, so every
// pointer the game, the hooks and the old code hold leads to the new code
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void RedirectFunctions(const copy_image_t* pOld, const copy_image_t* pNew) {
  long lPageSize = sysconf(_SC_PAGESIZE);
  uintptr_t unStart = pOld->unTextStart & ~(uintptr_t)(lPageSize - 1);
  size_t nLength = pOld->unTextEnd - unStart;
  // the old code stays executable while it's rewritten: this very function runs from it
  // NOLINTNEXTLINE(clang-analyzer-security.MmapWriteExec)
  mprotect((void*)unStart, nLength, PROT_READ | PROT_WRITE | PROT_EXEC);

  for (int i = 0; i < pOld->iCount; i++) {
    const copy_symbol_t* pSymbol = &pOld->pSymbols[i];
    const copy_symbol_t* pTarget = pSymbol->bFunction ? FindSymbol(pNew, pSymbol) : NULL;
    if (!pTarget)
      continue;

    uint8_t rgubJump[JUMP_SIZE] = {JUMP_OPCODE};
    int32_t nOffset = (int32_t)(pTarget->unAddress - (pSymbol->unAddress + JUMP_SIZE));
    memcpy(&rgubJump[1], &nOffset, sizeof(nOffset));
    memcpy((void*)pSymbol->unAddress, rgubJump, sizeof(rgubJump));
  }

  mprotect((void*)unStart, nLength, PROT_READ | PROT_EXEC);
}

// what the new copy starts without: variables it added or resized, and functions it dropped that
// old pointers still lead to
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void ReportChanges(const copy_image_t* pOld, const copy_image_t* pNew) {
  for (int i = 0; i < pNew->iCount; i++) {
    const copy_symbol_t* pSymbol = &pNew->pSymbols[i];
    const copy_symbol_t* pOldSymbol = pSymbol->bFunction ? NULL : FindSymbol(pOld, pSymbol);
    if (!pSymbol->bFunction && (!pOldSymbol || pOldSymbol->nSize != pSymbol->nSize))
      g_enginefuncs.Con_Printf("reload: %s%s%s starts %s\n", pSymbol->pszFile,
                               *pSymbol->pszFile ? " " : "", pSymbol->pszName,
                               pOldSymbol ? "resized" : "empty");
  }

  for (int i = 0; i < pOld->iCount; i++) {
    const copy_symbol_t* pSymbol = &pOld->pSymbols[i];
    if (pSymbol->bFunction && !FindSymbol(pNew, pSymbol))
      g_enginefuncs.Con_Printf("reload: %s%s%s stays old\n", pSymbol->pszFile,
                               *pSymbol->pszFile ? " " : "", pSymbol->pszName);
  }
}

static bool TakeOver(const char* pszCurrent, uintptr_t unCurrentBase, const char* pszPath) {
  copy_image_t oldImage = {0};
  copy_image_t newImage = {0};
  if (!ReadImage(pszCurrent, unCurrentBase, &oldImage) || !ReadImage(pszPath, 0, &newImage)) {
    g_enginefuncs.Con_Printf("reload: %s has no symbol table\n", pszPath);
    FreeImage(&oldImage);
    FreeImage(&newImage);

    return false;
  }

  // the copy stays loaded for good: the game keeps strings and pointers of every copy
  void* pHandle = dlopen(pszPath, RTLD_NOW | RTLD_LOCAL);
  if (!pHandle) {
    g_enginefuncs.Con_Printf("reload: %s\n", dlerror());
    FreeImage(&oldImage);
    FreeImage(&newImage);

    return false;
  }

  struct link_map* pMap = NULL;
  dlinfo(pHandle, RTLD_DI_LINKMAP, &pMap);
  FreeImage(&newImage);
  ReadImage(pszPath, pMap->l_addr, &newImage);

  // a lock only one of the copies has isn't held
  enum {
    LOCK_COUNT = sizeof(HELD_LOCKS) / sizeof(HELD_LOCKS[0])
  };
  pthread_mutex_t* rgpOldLocks[LOCK_COUNT];
  pthread_mutex_t* rgpNewLocks[LOCK_COUNT];
  for (int i = 0; i < LOCK_COUNT; i++) {
    rgpOldLocks[i] = FindLock(&oldImage, i);
    rgpNewLocks[i] = FindLock(&newImage, i);
    if (rgpOldLocks[i] && rgpNewLocks[i])
      pthread_mutex_lock(rgpOldLocks[i]);
  }

  MoveState(&oldImage, &newImage);
  RedirectFunctions(&oldImage, &newImage);

  // the moved lock came over held as well
  for (int i = 0; i < LOCK_COUNT; i++) {
    if (!rgpOldLocks[i] || !rgpNewLocks[i])
      continue;

    pthread_mutex_unlock(rgpNewLocks[i]);
    pthread_mutex_unlock(rgpOldLocks[i]);
  }

  ReportChanges(&oldImage, &newImage);
  g_enginefuncs.Con_Printf("reload: running %s\n", pszPath);
  FreeImage(&oldImage);
  FreeImage(&newImage);

  return true;
}

bool Reload_Poll(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  double flNow = (double)now.tv_sec + ((double)now.tv_nsec / 1e9);
  if (flNow < g_flNextPoll)
    return false;

  bool bFirstPoll = g_flNextPoll == 0;
  g_flNextPoll = flNow + POLL_INTERVAL;

  const char* pszWatched = getenv("CSTRIKE_MOD_RELOAD_PATH");
  if (!pszWatched)
    return false;

  char szPath[PATH_MAX];
  // `realpath` leaves the part it resolved when the path leads nowhere
  if (!realpath(pszWatched, szPath))
    szPath[0] = '\0';

  if (strcmp(szPath, g_szLinked) == 0)
    return false;

  (void)snprintf(g_szLinked, sizeof(g_szLinked), "%s", szPath);
  // the build linked before the game started may be older than the preloaded one
  if (bFirstPoll || !szPath[0])
    return false;

  // `dlopen` hands back a build loaded before, by its path or the hard link the store makes to an
  // identical one; redirecting onto it would loop, as an earlier copy's functions already jump to
  // the later ones
  void* pLoaded = dlopen(szPath, RTLD_NOW | RTLD_NOLOAD);
  if (pLoaded) {
    dlclose(pLoaded);
    g_enginefuncs.Con_Printf("reload: %s is loaded already\n", szPath);

    return false;
  }

  Dl_info self;
  dladdr((void*)Reload_Poll, &self);

  return TakeOver(self.dli_fname, (uintptr_t)self.dli_fbase, szPath);
}
