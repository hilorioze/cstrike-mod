#include "features/screen_fade.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "server.h"

void ScreenFade_Apply(void) {
  if (!Server_IsFeatureEnabled(FEATURE_SCREEN_FADE_TRANSPARENCY))
    return;

  screenfade_t fade;
  g_enginefuncs.pfnGetScreenFade(&fade);

  // keep the fades already translucent
  if (fade.fadealpha != 255)
    return;

  // the engine caps the drawn fade at the alpha
  fade.fadealpha = 204;  // 80% of opaque
  g_enginefuncs.pfnSetScreenFade(&fade);
}
