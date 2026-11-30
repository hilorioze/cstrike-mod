#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <link.h>
#include <stddef.h>
#include <stdint.h>

#include "codepatch.h"
#include "features/health_warning.h"
#include "loader.h"

enum {
  // raised from the defaults: 25 turns the health red, 15 draws it at full brightness
  LOW_HEALTH = 100,
};

static void SetThresholds(void* pClientModule, const char* pszName, int iCount,
                          const uint8_t* pubComparison, size_t nComparisonSize) {
  uint8_t* pubFunction = RealDlsym(pClientModule, pszName);
  Dl_info info;
  const ElfW(Sym)* symbol = NULL;
  if (!dladdr1(pubFunction, &info, (void**)&symbol, RTLD_DL_SYMENT) || !symbol)
    __builtin_trap();

  uint8_t ubThreshold = LOW_HEALTH;
  // a patched check no longer matches, so each search finds the next one
  for (int i = 0; i < iCount; i++) {
    uint8_t* pubCheck =
        CodePatch_FindPattern(pubFunction, symbol->st_size, pubComparison, nComparisonSize);
    CodePatch_Apply(pubCheck + nComparisonSize - 1, &ubThreshold, sizeof(ubThreshold));
  }
}

void HealthWarning_Initialize(void* pClientModule) {
  // `cmp` of `m_iHealth` with 25 and 15: `Draw` inlines the color check and checks the brightness
  // on both its fading and steady paths, `DrawPain` inlines the color check once per damage
  // direction
  static const uint8_t rgubPainColorComparison[] = {0x83, 0x7b, 0x14, 0x19};
  static const uint8_t rgubDrawColorComparison[] = {0x83, 0xf8, 0x19};
  static const uint8_t rgubBrightnessComparison[] = {0x83, 0xf8, 0x0f};

  SetThresholds(pClientModule, "_ZN10CHudHealth12GetPainColorERiS0_S0_", 1, rgubPainColorComparison,
                sizeof(rgubPainColorComparison));
  SetThresholds(pClientModule, "_ZN10CHudHealth4DrawEf", 1, rgubDrawColorComparison,
                sizeof(rgubDrawColorComparison));
  SetThresholds(pClientModule, "_ZN10CHudHealth4DrawEf", 2, rgubBrightnessComparison,
                sizeof(rgubBrightnessComparison));
  SetThresholds(pClientModule, "_ZN10CHudHealth8DrawPainEf", 4, rgubPainColorComparison,
                sizeof(rgubPainColorComparison));
}
