#include <dobby.h>
#include <string.h>

#include "cstrike/abi.h"
#include "features/nvg.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "loader.h"

static bool g_bServerHasNightVision;
static CHud* g_pHud;
// NOLINTBEGIN(readability-identifier-naming)
static void (*g_pfnResetOriginal)(CHudNightVision* this);
static int (*g_pfnToggleOriginal)(CHudNightVision* this, const char* pszName, int iSize,
                                  void* pbuf);
// NOLINTEND(readability-identifier-naming)

enum {
  // bumped from the default `Com_RandomLong(750, 800)`
  NVG_RADIUS = 1600,
  // `NVG` in ascii
  NVG_LIGHT_KEY = 0x4e5647,
};

// only night vision calls `EV_HLDM_CreateLight`, once per frame; each call adds an anonymous light
// that lives 0.1s, so a varying number of them overlap and flicker: reuse one keyed light instead
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters,misc-unused-parameters,readability-identifier-naming)
static void CreateLight(float* origin, float radius, int r, int g, int b, float time) {
  dlight_t* pLight = g_enginefuncs.pEfxAPI->CL_AllocDlight(NVG_LIGHT_KEY);
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(pLight->origin, origin, sizeof(pLight->origin));
  pLight->radius = NVG_RADIUS;
  pLight->color.r = 255;
  pLight->color.g = 255;
  pLight->color.b = 255;
  pLight->die = g_enginefuncs.GetClientTime() + time;
}

// NOLINTNEXTLINE(readability-identifier-naming)
static void Reset(CHudNightVision* this) {
  int iEnabled = this->m_fOn;

  g_pfnResetOriginal(this);

  // the server's `ResetHUD` on every spawn turns night vision off; keep the client toggle and reset
  // only the alpha
  if (!g_bServerHasNightVision)
    this->m_fOn = iEnabled;
}

// server toggle messages only apply to server night vision
// NOLINTNEXTLINE(readability-identifier-naming)
static int Toggle(CHudNightVision* this, const char* pszName, int iSize, void* pbuf) {
  if (!g_bServerHasNightVision)
    return 1;

  return g_pfnToggleOriginal(this, pszName, iSize, pbuf);
}

void Nvg_Initialize(void* pClientModule) {
  // an earlier copy of the library put the hooks in, they lead to this copy's functions
  if (g_pfnResetOriginal)
    return;

  g_bServerHasNightVision = false;
  g_pHud = RealDlsym(pClientModule, "gHUD");

  void* pCreateLight = RealDlsym(pClientModule, "_Z19EV_HLDM_CreateLightPffiiif");
  if (DobbyHook(pCreateLight, CreateLight, NULL) != 0)
    __builtin_trap();

  void* pReset = RealDlsym(pClientModule, "_ZN15CHudNightVision5ResetEv");
  if (DobbyHook(pReset, Reset, (void**)&g_pfnResetOriginal) != 0)
    __builtin_trap();

  void* pToggle = RealDlsym(pClientModule, "_ZN15CHudNightVision17MsgFunc_NVGToggleEPKciPv");
  if (DobbyHook(pToggle, Toggle, (void**)&g_pfnToggleOriginal) != 0)
    __builtin_trap();
}

void Nvg_OnItemStatus(int iItemStatus) {
  bool bServerHasNightVision = (iItemStatus & 1) != 0;  // NOLINT(hicpp-signed-bitwise)

  if (bServerHasNightVision && !g_bServerHasNightVision)
    g_pHud->m_NightVision.m_fOn = 0;

  g_bServerHasNightVision = bServerHasNightVision;
}

int Nvg_HandleKeyEvent(int iDown, const char* pszCurrentBinding) {
  if (g_bServerHasNightVision || !pszCurrentBinding ||
      strcmp(pszCurrentBinding, "nightvision") != 0)
    return 0;

  if (iDown)
    g_pHud->m_NightVision.m_fOn = !g_pHud->m_NightVision.m_fOn;

  return 1;
}

int Nvg_ShouldSuppressOverlay(int x, int y, int w, int h, int r, int g, int b, int a) {
  SCREENINFO_t screenInfo = {0};

  screenInfo.iSize = sizeof(screenInfo);

  g_enginefuncs.pfnGetScreenInfo(&screenInfo);

  return g_pHud->m_NightVision.m_fOn && x == 0 && y == 0 && w == screenInfo.iWidth &&
         h == screenInfo.iHeight && r == 50 && g == 225 && b == 50 &&
         a == g_pHud->m_NightVision.m_iAlpha;
}
