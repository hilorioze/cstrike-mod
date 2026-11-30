#include <stdbool.h>

#include "cstrike/player_state.h"
#include "cstrike/use_target.h"
#include "features/use_assist.h"
#include "goldsrc/abi.h"
#include "goldsrc/view_assist.h"
#include "server.h"

static const float MAX_ASSIST_ANGLE = 25.0F;

static bool g_bAlive;

static clientdata_t g_client;

static view_follow_t g_follow;

void UseAssist_OnPostRunCmd(const local_state_t* pTo) {
  g_bAlive = PlayerState_IsAlive(pTo);
  g_client = pTo->client;
}

void UseAssist_CreateMove(float flFrametime, usercmd_t* pCmd) {
  // NOLINTNEXTLINE(hicpp-signed-bitwise)
  if (!g_bAlive || !(pCmd->buttons & IN_USE) || !Server_IsFeatureEnabled(FEATURE_USE_ASSIST)) {
    ViewAssist_Release(&g_follow);

    return;
  }

  clientdata_t end;
  PlayerState_PredictCommandEnd(&g_client, flFrametime, &end);

  float vecPoint[3];
  int iTarget = UseTarget_FindAssistPoint(&end, pCmd->viewangles, MAX_ASSIST_ANGLE, vecPoint);
  if (iTarget == 0) {
    ViewAssist_Release(&g_follow);

    return;
  }

  float vecEye[3];
  for (int i = 0; i < 3; i++)
    vecEye[i] = end.origin[i] + end.view_ofs[i];

  // every command holding use can press it, so each one aims right at the target
  float rgflAngles[2];
  ViewAssist_AnglesTo(vecEye, vecPoint, rgflAngles);
  ViewAssist_Apply(&g_follow, iTarget, flFrametime, pCmd, rgflAngles, true);
}
