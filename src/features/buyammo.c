#include "features/buyammo.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "server.h"

void BuyAmmo_OnMoney(int iDollars) {
  if (iDollars < 5000 || !Server_IsFeatureEnabled(FEATURE_BUY_AMMO))
    return;

  g_enginefuncs.pfnClientCmd("say /buyammo");
}
