#include <math.h>
#include <stdbool.h>

#include "console.h"
#include "features/freecam.h"
#include "globals.h"
#include "goldsrc/abi.h"

static bool g_bEnabled;
static bool g_bHaveView;
static vec3_t g_vecOrigin;
static vec3_t g_vecAngles;
static vec3_t g_vecPlayerAngles;
static cvar_t* g_pSpeed;

void Freecam_Reset(void) {
  g_bEnabled = false;
  g_bHaveView = false;
}

bool Freecam_IsEnabled(void) {
  return g_bEnabled;
}

static void Toggle(void) {
  if (g_bEnabled) {
    g_bEnabled = false;
    g_enginefuncs.pfnConsolePrint("freecam: off\n");

    return;
  }

  net_status_t status;
  g_enginefuncs.pNetAPI->Status(&status);
  if (!status.connected || !g_bHaveView) {
    g_enginefuncs.pfnConsolePrint("freecam: not in game\n");

    return;
  }

  g_vecAngles[2] = 0;
  g_bEnabled = true;
  g_enginefuncs.pfnConsolePrint("freecam: on\n");
}

void Freecam_Initialize(void) {
  g_pSpeed = Console_RegisterVariable("cl_freecam_speed", "400", FCVAR_ARCHIVE);
  Console_AddCommand("freecam", Toggle);
}

void Freecam_BeforeCreateMove(void) {
  if (!g_bEnabled)
    return;

  // let the client's input code turn the camera without leaving its angles in the player's state
  g_enginefuncs.GetViewAngles(g_vecPlayerAngles);
  g_enginefuncs.SetViewAngles(g_vecAngles);
}

void Freecam_CreateMove(float flFrametime, usercmd_t* pCmd, int iActive) {
  if (!g_bEnabled)
    return;

  g_enginefuncs.GetViewAngles(g_vecAngles);
  g_enginefuncs.SetViewAngles(g_vecPlayerAngles);

  if (iActive) {
    vec3_t vecForward;
    vec3_t vecRight;
    vec3_t vecUp;
    g_enginefuncs.pfnAngleVectors(g_vecAngles, vecForward, vecRight, vecUp);

    float flForwardMove = (pCmd->forwardmove > 0) - (pCmd->forwardmove < 0);
    float flSideMove = (pCmd->sidemove > 0) - (pCmd->sidemove < 0);
    // NOLINTBEGIN(hicpp-signed-bitwise)
    float flUpMove = ((pCmd->buttons & IN_JUMP) != 0) - ((pCmd->buttons & IN_DUCK) != 0);
    // NOLINTEND(hicpp-signed-bitwise)
    flUpMove += (pCmd->upmove > 0) - (pCmd->upmove < 0);

    vec3_t vecDirection;
    float flLengthSquared = 0;
    for (int i = 0; i < 3; i++) {
      vecDirection[i] = (vecForward[i] * flForwardMove) + (vecRight[i] * flSideMove);
      if (i == 2)
        vecDirection[i] += flUpMove;

      flLengthSquared += vecDirection[i] * vecDirection[i];
    }

    if (flLengthSquared > 0) {
      float flDistance = g_pSpeed->value * flFrametime / sqrtf(flLengthSquared);
      for (int i = 0; i < 3; i++)
        g_vecOrigin[i] += vecDirection[i] * flDistance;
    }
  }

  for (int i = 0; i < 3; i++)
    pCmd->viewangles[i] = g_vecPlayerAngles[i];

  pCmd->forwardmove = 0;
  pCmd->sidemove = 0;
  pCmd->upmove = 0;
  pCmd->buttons &= IN_SCORE;  // NOLINT(hicpp-signed-bitwise)
  pCmd->impulse = 0;
  pCmd->weaponselect = 0;
}

void Freecam_CalcRefdef(ref_params_t* params) {
  if (!g_bEnabled) {
    for (int i = 0; i < 3; i++) {
      g_vecOrigin[i] = params->vieworg[i];
      g_vecAngles[i] = params->viewangles[i];
    }

    g_bHaveView = true;

    return;
  }

  g_enginefuncs.GetViewAngles(params->cl_viewangles);
  for (int i = 0; i < 3; i++) {
    params->vieworg[i] = g_vecOrigin[i];
    params->viewangles[i] = g_vecAngles[i];
  }

  g_enginefuncs.pfnAngleVectors(params->viewangles, params->forward, params->right, params->up);
  params->nextView = 0;
  params->onlyClientDraw = 0;
}
