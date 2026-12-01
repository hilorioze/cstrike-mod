#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <dobby.h>
#include <link.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "codepatch.h"
#include "cstrike/abi.h"
#include "features/crosshair.h"
#include "loader.h"

// NOLINTNEXTLINE(readability-identifier-naming)
typedef void (*calculate_crosshair_size_t)(CHudAmmo* this);

static calculate_crosshair_size_t g_pfnOriginalCalculateCrosshairSize;

// NOLINTNEXTLINE(readability-identifier-naming)
static void CalculateCrosshairSize(CHudAmmo* this) {
  g_pfnOriginalCalculateCrosshairSize(this);

  this->m_iCrosshairScaleBase = 1400;
}

enum CrosshairCheckState {
  CROSSHAIR_CHECK_INVALID = -1,
  CROSSHAIR_CHECK_ORIGINAL,
  CROSSHAIR_CHECK_PATCHED,
};

enum {
  // the four sniper checks are patched as a unit; a mix of patched and original ones is rejected
  SNIPER_CHECK_COUNT = 4,
};

// offsets of the four `je` opcodes in `rgubPattern`; each patch replaces a complete two-byte branch
static const size_t SNIPER_CHECK_OFFSETS[SNIPER_CHECK_COUNT] = {9, 14, 19, 26};

// original `client_orig.so` displacements for the four `je rel8` branches
static const uint8_t BRANCH_DISPLACEMENTS[SNIPER_CHECK_COUNT] = {0x3f, 0x3a, 0x35, 0x2e};

static enum CrosshairCheckState GetCrosshairCheckState(const uint8_t* pubCheck,
                                                       uint8_t ubDisplacement) {
  if (pubCheck[0] == 0x90 && pubCheck[1] == 0x90)
    return CROSSHAIR_CHECK_PATCHED;

  if (pubCheck[0] == 0x74 && pubCheck[1] == ubDisplacement)
    return CROSSHAIR_CHECK_ORIGINAL;

  return CROSSHAIR_CHECK_INVALID;
}

static uint8_t* FindSniperWeaponChecks(uint8_t* pubCode, size_t nCodeSize) {
  // match `CHudAmmo::Draw`'s four `m_pWeapon->iId` checks:
  // `mov eax, [m_pWeapon + 0x9c]`; `cmp eax, weaponid`; `je rel8`
  static const uint8_t rgubPattern[] = {
      0x8b, 0x87, 0x9c, 0x00, 0x00, 0x00,  // `mov eax, [m_pWeapon + 0x9c]`
      0x83, 0xf8, 0x18, 0x74, 0x00,        // `cmp eax, WEAPON_G3SG1 (0x18); je rel8`
      0x83, 0xf8, 0x12, 0x74, 0x00,        // `cmp eax, WEAPON_AWP (0x12); je rel8`
      0x83, 0xf8, 0x03, 0x74, 0x00,        // `cmp eax, WEAPON_SCOUT (0x03); je rel8`
      0x83, 0xf8, 0x0d,                    // `cmp eax, WEAPON_SG550 (0x0d)`
      0x66, 0x90,                          // compiler alignment
      0x74, 0x00,                          // `je rel8`
  };

  // wildcard the four `je rel8` pairs; their exact state is checked below
  static const char szMask[] = "xxxxxxxxx??xxx??xxx??xxxxx??";

  if (nCodeSize < sizeof(rgubPattern))
    __builtin_trap();

  for (size_t i = 0; i <= nCodeSize - sizeof(rgubPattern); i++) {
    bool bMatch = true;

    for (size_t j = 0; j < sizeof(rgubPattern); j++) {
      if (szMask[j] == 'x' && pubCode[i + j] != rgubPattern[j]) {
        bMatch = false;
        break;
      }
    }

    if (bMatch) {
      enum CrosshairCheckState iState =
          GetCrosshairCheckState(pubCode + i + SNIPER_CHECK_OFFSETS[0], BRANCH_DISPLACEMENTS[0]);
      if (iState == CROSSHAIR_CHECK_INVALID)
        continue;

      for (size_t j = 1; j < SNIPER_CHECK_COUNT; j++) {
        if (GetCrosshairCheckState(pubCode + i + SNIPER_CHECK_OFFSETS[j],
                                   BRANCH_DISPLACEMENTS[j]) != iState) {
          bMatch = false;
          break;
        }
      }

      if (bMatch)
        return pubCode + i;
    }
  }

  __builtin_trap();
}

void Crosshair_Initialize(void* pClientModule) {
  // an earlier copy of the library put the hooks in, they lead to this copy's functions
  if (g_pfnOriginalCalculateCrosshairSize)
    return;

  void* pHudAmmoDraw = RealDlsym(pClientModule, "_ZN8CHudAmmo4DrawEf");
  void* pCalculateCrosshairSize =
      RealDlsym(pClientModule, "_ZN8CHudAmmo22CalculateCrosshairSizeEv");
  if (!pHudAmmoDraw || !pCalculateCrosshairSize)
    __builtin_trap();

  if (DobbyHook(pCalculateCrosshairSize, CalculateCrosshairSize,
                (void**)&g_pfnOriginalCalculateCrosshairSize) != 0)
    __builtin_trap();

  Dl_info drawInfo;
  const ElfW(Sym)* drawSymbol = NULL;
  if (!dladdr1(pHudAmmoDraw, &drawInfo, (void**)&drawSymbol, RTLD_DL_SYMENT) || !drawSymbol)
    __builtin_trap();

  uint8_t* pubSniperWeaponChecks =
      FindSniperWeaponChecks((uint8_t*)pHudAmmoDraw, drawSymbol->st_size);

  // replace each `je rel8` with two `nop`s to keep the instruction length
  static uint8_t rgubNops[] = {0x90, 0x90};
  enum CrosshairCheckState checkState = GetCrosshairCheckState(
      pubSniperWeaponChecks + SNIPER_CHECK_OFFSETS[0], BRANCH_DISPLACEMENTS[0]);

  if (checkState == CROSSHAIR_CHECK_ORIGINAL) {
    for (size_t i = 0; i < SNIPER_CHECK_COUNT; i++) {
      uint8_t* pubCheck = pubSniperWeaponChecks + SNIPER_CHECK_OFFSETS[i];
      CodePatch_Apply(pubCheck, rgubNops, sizeof(rgubNops));
    }
  }
}
