#include <string.h>

#include "cstrike/abi.h"
#include "cstrike/player_state.h"
#include "globals.h"
#include "goldsrc/abi.h"

static short g_rgsPlayerTeam[MAX_PLAYERS + 1];

int PlayerState_GetTeam(int iPlayer) {
  return g_rgsPlayerTeam[iPlayer];
}

static void PlayerState_SetTeam(int iPlayer, int iTeam) {
  g_rgsPlayerTeam[iPlayer] = iTeam;
}

void PlayerState_SetTeamFromName(int iPlayer, const char* pszTeamName) {
  if (iPlayer <= 0 || iPlayer > MAX_PLAYERS)
    return;

  if (strcmp(pszTeamName, "TERRORIST") == 0)
    PlayerState_SetTeam(iPlayer, TEAM_TERRORIST);
  else if (strcmp(pszTeamName, "CT") == 0)
    PlayerState_SetTeam(iPlayer, TEAM_CT);
  else if (strcmp(pszTeamName, "SPECTATOR") == 0 || strcmp(pszTeamName, "UNASSIGNED") == 0)
    PlayerState_SetTeam(iPlayer, TEAM_SPECTATOR);
  else
    PlayerState_SetTeam(iPlayer, TEAM_UNASSIGNED);
}

bool PlayerState_IsAlive(const local_state_t* pState) {
  return pState->client.health > 0 && pState->client.iuser1 == OBS_NONE;
}

bool PlayerState_IsWeaponPredicted(const local_state_t* pState) {
  // the client predicts weapons only for a living, non-spectating local player with `cl_lw` on
  return PlayerState_IsAlive(pState) && g_enginefuncs.pfnGetCvarFloat("cl_lw") != 0;
}

void PlayerState_PredictCommandEnd(const clientdata_t* pClient, float flFrametime,
                                   clientdata_t* pEnd) {
  *pEnd = *pClient;

  // the server uses and fires after moving the player through the command
  for (int iAxis = 0; iAxis < 3; iAxis++)
    pEnd->origin[iAxis] += pClient->velocity[iAxis] * flFrametime;
}

void PlayerState_GetAttackLine(const clientdata_t* pClient, float flFrametime,
                               const usercmd_t* pCmd,
                               float* vecEye,  // NOLINT(bugprone-easily-swappable-parameters)
                               float* vecForward) {
  // the attack leaves from where the command ends
  clientdata_t end;
  PlayerState_PredictCommandEnd(pClient, flFrametime, &end);
  for (int iAxis = 0; iAxis < 3; iAxis++)
    vecEye[iAxis] = end.origin[iAxis] + end.view_ofs[iAxis];

  // the crosshair is drawn along the view angles plus the punch
  float vecCrosshairAngles[3];
  for (int iAxis = 0; iAxis < 3; iAxis++)
    vecCrosshairAngles[iAxis] = pCmd->viewangles[iAxis] + pClient->punchangle[iAxis];

  g_enginefuncs.pfnAngleVectors(vecCrosshairAngles, vecForward, NULL, NULL);
}
