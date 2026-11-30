#include "cstrike/player_state.h"
#include "features/bhop.h"
#include "goldsrc/abi.h"
#include "server.h"

static bool g_bReleaseJump;
static bool g_bJumpUpInAir;

void Bhop_OnPostRunCmd(const local_state_t* pTo) {
  bool bOnGround = pTo->client.flags & FL_ONGROUND;  // NOLINT(hicpp-signed-bitwise)

  // swimming and ladders need jump held, so only airborne walking releases it
  g_bReleaseJump = PlayerState_IsAlive(pTo) && !bOnGround && pTo->client.waterlevel < 2 &&
                   pTo->playerstate.movetype == MOVETYPE_WALK;
}

void Bhop_CreateMove(usercmd_t* pCmd) {
  if (!g_bReleaseJump || !Server_IsFeatureEnabled(FEATURE_BHOP)) {
    g_bJumpUpInAir = false;

    return;
  }

  bool bJump = pCmd->buttons & IN_JUMP;  // NOLINT(hicpp-signed-bitwise)
  if (!bJump) {
    g_bJumpUpInAir = true;

    return;
  }

  // let one command of a jump pressed again in the air through for server double jumps
  if (g_bJumpUpInAir) {
    g_bJumpUpInAir = false;

    return;
  }

  // a jump only starts when the previous command had jump released, so releasing it in the air
  // lets a held jump fire again on landing
  pCmd->buttons &= ~IN_JUMP;  // NOLINT(hicpp-signed-bitwise)
}
