#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <link.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "codepatch.h"
#include "features/health_warning.h"
#include "loader.h"

enum {
  // raised from the defaults: 25 turns the health red, 15 draws it at full brightness
  LOW_HEALTH = 100,
};

static uint8_t* FindFunction(void* pClientModule, const char* pszName, size_t* pnSize) {
  uint8_t* pubFunction = RealDlsym(pClientModule, pszName);
  Dl_info info;
  const ElfW(Sym)* symbol = NULL;
  if (!dladdr1(pubFunction, &info, (void**)&symbol, RTLD_DL_SYMENT) || !symbol)
    __builtin_trap();

  *pnSize = symbol->st_size;

  return pubFunction;
}

static void SetThresholds(void* pClientModule, const char* pszName, int iCount,
                          const uint8_t* pubComparison, size_t nComparisonSize) {
  size_t nFunctionSize = 0;
  uint8_t* pubFunction = FindFunction(pClientModule, pszName, &nFunctionSize);

  uint8_t ubThreshold = LOW_HEALTH;
  // a patched check no longer matches, so each search finds the next one
  for (int i = 0; i < iCount; i++) {
    uint8_t* pubCheck =
        CodePatch_FindPattern(pubFunction, nFunctionSize, pubComparison, nComparisonSize);
    CodePatch_Apply(pubCheck + nComparisonSize - 1, &ubThreshold, sizeof(ubThreshold));
  }
}

// whether an earlier copy of the library already raised the threshold of a check in the function
static bool IsThresholdSet(void* pClientModule, const char* pszName, const uint8_t* pubComparison,
                           size_t nComparisonSize) {
  size_t nFunctionSize = 0;
  uint8_t* pubFunction = FindFunction(pClientModule, pszName, &nFunctionSize);

  uint8_t rgubPatched[nComparisonSize];
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(rgubPatched, pubComparison, nComparisonSize);
  rgubPatched[nComparisonSize - 1] = LOW_HEALTH;

  return memmem(pubFunction, nFunctionSize, rgubPatched, nComparisonSize) != NULL;
}

void HealthWarning_Initialize(void* pClientModule) {
  // `cmp` of `m_iHealth` with 25 and 15: `Draw` inlines the color check and checks the brightness
  // on both its fading and steady paths, `DrawPain` inlines the color check once per damage
  // direction
  static const uint8_t rgubPainColorComparison[] = {0x83, 0x7b, 0x14, 0x19};
  static const uint8_t rgubDrawColorComparison[] = {0x83, 0xf8, 0x19};
  static const uint8_t rgubBrightnessComparison[] = {0x83, 0xf8, 0x0f};
  if (IsThresholdSet(pClientModule, "_ZN10CHudHealth12GetPainColorERiS0_S0_",
                     rgubPainColorComparison, sizeof(rgubPainColorComparison)))
    return;

  SetThresholds(pClientModule, "_ZN10CHudHealth12GetPainColorERiS0_S0_", 1, rgubPainColorComparison,
                sizeof(rgubPainColorComparison));
  SetThresholds(pClientModule, "_ZN10CHudHealth4DrawEf", 1, rgubDrawColorComparison,
                sizeof(rgubDrawColorComparison));
  SetThresholds(pClientModule, "_ZN10CHudHealth4DrawEf", 2, rgubBrightnessComparison,
                sizeof(rgubBrightnessComparison));
  SetThresholds(pClientModule, "_ZN10CHudHealth8DrawPainEf", 4, rgubPainColorComparison,
                sizeof(rgubPainColorComparison));
}
