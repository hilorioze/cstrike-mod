#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <X11/X.h>
#include <dlfcn.h>
#include <dobby.h>
#include <elf.h>
#include <link.h>
#include <stdint.h>
#include <string.h>

#include "codepatch.h"
#include "features/mouse_wheel.h"
#include "loader.h"

// NOLINTBEGIN(readability-identifier-naming)
static int (*g_pfnSendMouseButtonOriginal)(void* window, uint32_t mouseID, uint8_t state,
                                           uint8_t button);
static int (*g_pfnSendMouseWheel)(void* window, uint32_t mouseID, int x, int y);
// NOLINTEND(readability-identifier-naming)

// bundled sdl takes x11 buttons 4/5 for a wheel step only when the next queued event is their
// release with the same timestamp, otherwise it sends them as mouse buttons 4/5 instead of
// `MWHEELUP`/`MWHEELDOWN`
// NOLINTNEXTLINE(readability-identifier-naming)
static int SendMouseButton(void* window, uint32_t mouseID, uint8_t state, uint8_t button) {
  if (button != Button4 && button != Button5)
    return g_pfnSendMouseButtonOriginal(window, mouseID, state, button);

  return state ? g_pfnSendMouseWheel(window, mouseID, 0, button == Button4 ? 1 : -1) : 0;
}

static void* FindCallTarget(uint8_t* pubCode, size_t nCodeSize, const uint8_t* pubCall,
                            size_t nCallSize) {
  uint8_t* pubNext = CodePatch_FindPattern(pubCode, nCodeSize, pubCall, nCallSize) + nCallSize;
  int32_t nDisplacement = 0;
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(&nDisplacement, pubNext - sizeof(nDisplacement), sizeof(nDisplacement));

  return pubNext + nDisplacement;
}

static void HookMouseButtons(uint8_t* pubCode, size_t nCodeSize) {
  // `SDL_SendMouseButton` and `SDL_SendMouseWheel` aren't exported; take them from the calls in the
  // x11 button press handler
  static const uint8_t rgubButtonCall[] = {0xc7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, 0xc7,
                                           0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x07,
                                           0x89, 0x04, 0x24, 0xe8, 0xef, 0x77, 0xf9, 0xff};
  static const uint8_t rgubWheelCall[] = {0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00, 0xc7,
                                          0x44, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x07,
                                          0x89, 0x04, 0x24, 0xe8, 0xae, 0x72, 0xf9, 0xff};

  void* pSendMouseButton =
      FindCallTarget(pubCode, nCodeSize, rgubButtonCall, sizeof(rgubButtonCall));
  g_pfnSendMouseWheel = FindCallTarget(pubCode, nCodeSize, rgubWheelCall, sizeof(rgubWheelCall));

  if (DobbyHook(pSendMouseButton, SendMouseButton, (void**)&g_pfnSendMouseButtonOriginal) != 0)
    __builtin_trap();
}

void MouseWheel_Initialize(void) {
  // an earlier copy of the library put the hooks in, they lead to this copy's functions
  if (g_pfnSendMouseButtonOriginal)
    return;

  void* pModule = dlopen("libSDL2-2.0.so.0", RTLD_NOW | RTLD_NOLOAD);
  void (*pfnGetVersion)(void*) = RealDlsym(pModule, "SDL_GetVersion");
  dlclose(pModule);

  uint8_t rgubVersion[3];
  pfnGetVersion(rgubVersion);
  // sdl2-compat and newer sdl take x11 buttons 4/5 for wheel steps without this check
  if (rgubVersion[0] != 2 || rgubVersion[1] != 0 || rgubVersion[2] != 0)
    return;

  Dl_info info;
  dladdr((void*)pfnGetVersion, &info);

  const ElfW(Ehdr)* header = info.dli_fbase;
  const ElfW(Phdr)* segments = (const void*)((const uint8_t*)info.dli_fbase + header->e_phoff);
  for (int i = 0; i < header->e_phnum; i++) {
    if (segments[i].p_type == PT_LOAD && (segments[i].p_flags & PF_X)) {
      HookMouseButtons((uint8_t*)info.dli_fbase + segments[i].p_vaddr, segments[i].p_memsz);

      break;
    }
  }
}
