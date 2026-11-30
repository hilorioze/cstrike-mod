#include <stdbool.h>

#include "cstrike/player_pose.h"
#include "features/player_render.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "hooks/studio.h"

// NOLINTNEXTLINE(readability-identifier-naming)
static int (*g_pfnStudioDrawPlayerOriginal)(int flags, entity_state_t* pplayer);
static model_t* (*g_pfnGetModelByIndexOriginal)(int index);

// the player whose body the renderer is drawing, while its whole skeleton can still be captured
static const entity_state_t* g_pDrawnPlayer;

// NOLINTNEXTLINE(readability-identifier-naming)
static model_t* Hook_StudioSetupPlayerModel(int playerindex) {
  return PlayerRender_SetupPlayerModel(playerindex);
}

static model_t* Hook_GetModelByIndex(int index) {
  // the renderer asks for the weapon model right before merging the weapon bones over the first
  // player bones
  if (g_pDrawnPlayer && index == g_pDrawnPlayer->weaponmodel) {
    // the capture looks the weapon model up too
    const entity_state_t* player = g_pDrawnPlayer;
    g_pDrawnPlayer = NULL;
    PlayerPose_Capture(player);
  }

  return g_pfnGetModelByIndexOriginal(index);
}

static int DrawPlayerModel(int iFlags, entity_state_t* pPlayer, int iPlayer, model_t* pModel,
                           int iRenderMode,      // NOLINT(bugprone-easily-swappable-parameters)
                           int iRenderAmount) {  // NOLINT(bugprone-easily-swappable-parameters)
  cl_entity_t* pCurrentEntity = g_engineStudio.GetCurrentEntity();

  PlayerRender_BeginModelOverride(iPlayer, pModel);

  int iOverride = PlayerRender_ShouldOverrideRender(pCurrentEntity);
  int iSavedRenderMode = 0;
  int iSavedRenderAmount = 0;

  if (iOverride) {
    iSavedRenderMode = pCurrentEntity->curstate.rendermode;
    iSavedRenderAmount = pCurrentEntity->curstate.renderamt;

    pCurrentEntity->curstate.rendermode = iRenderMode;
    g_engineStudio.StudioSetRenderamt(iRenderAmount);
  }

  int iResult = g_pfnStudioDrawPlayerOriginal(iFlags, pPlayer);

  PlayerRender_EndModelOverride();

  if (iOverride) {
    pCurrentEntity->curstate.rendermode = iSavedRenderMode;
    g_engineStudio.StudioSetRenderamt(iSavedRenderAmount);
  }

  return iResult;
}

static int DrawPlayer(int iFlags, entity_state_t* pPlayer) {
  if (!(iFlags & STUDIO_RENDER))  // NOLINT(hicpp-signed-bitwise)
    return g_pfnStudioDrawPlayerOriginal(iFlags, pPlayer);

  cl_entity_t* pCurrentEntity = g_engineStudio.GetCurrentEntity();
  if (!pCurrentEntity->player || pCurrentEntity->index != pPlayer->number ||
      pCurrentEntity->curstate.renderfx == kRenderFxDeadPlayer)
    return g_pfnStudioDrawPlayerOriginal(iFlags, pPlayer);

  model_t* pUserModel = NULL;
  model_t* pModelIndex = NULL;

  if (!PlayerRender_ShouldRenderModelPair(pPlayer, &pUserModel, &pModelIndex))
    return g_pfnStudioDrawPlayerOriginal(iFlags, pPlayer);

  int iPlayer = pPlayer->number - 1;
  entity_state_t savedPlayerState = *pPlayer;

  int iRenderMode = 0;
  int iRenderAmount = 0;
  PlayerRender_GetModelIndexRender(pCurrentEntity, &iRenderMode, &iRenderAmount);

  // draw the server-selected `modelindex` model first
  // NOLINTNEXTLINE(hicpp-signed-bitwise)
  int iResult = DrawPlayerModel(iFlags & ~STUDIO_EVENTS, pPlayer, iPlayer, pModelIndex, iRenderMode,
                                iRenderAmount);

  *pPlayer = savedPlayerState;

  // draw the model from the `model` userinfo key on top with reduced opacity
  int iUserModelRenderMode = 0;
  int iUserModelRenderAmount = 0;
  PlayerRender_GetUserModelRender(&iUserModelRenderMode, &iUserModelRenderAmount);

  int iUserModelResult = DrawPlayerModel(iFlags, pPlayer, iPlayer, pUserModel, iUserModelRenderMode,
                                         iUserModelRenderAmount);

  return iResult ? iResult : iUserModelResult;
}

// NOLINTNEXTLINE(readability-identifier-naming)
static int Hook_StudioDrawPlayer(int flags, entity_state_t* pplayer) {
  cl_entity_t* pCurrentEntity = g_engineStudio.GetCurrentEntity();
  // NOLINTNEXTLINE(hicpp-signed-bitwise)
  bool bLivePlayer = flags & STUDIO_RENDER && pCurrentEntity->player &&
                     pCurrentEntity->index == pplayer->number &&
                     pCurrentEntity->curstate.renderfx != kRenderFxDeadPlayer;
  if (bLivePlayer)
    g_pDrawnPlayer = pplayer;

  int iResult = DrawPlayer(flags, pplayer);

  g_pDrawnPlayer = NULL;

  // a zero result means the view culled the player before its bones were set up
  if (bLivePlayer && iResult && !pplayer->weaponmodel)
    PlayerPose_Capture(pplayer);

  return iResult;
}

// NOLINTNEXTLINE(readability-identifier-naming)
int HUD_GetStudioModelInterface(int version, void** ppinterface, engine_studio_api_t* pstudio) {
  if (version != STUDIO_INTERFACE_VERSION)
    return g_clientOrigFuncs.pfnHUD_GetStudioModelInterface(version, ppinterface, pstudio);

  if (pstudio->SetupPlayerModel != Hook_StudioSetupPlayerModel) {
    PlayerRender_Initialize(pstudio->SetupPlayerModel);
    pstudio->SetupPlayerModel = Hook_StudioSetupPlayerModel;
  }

  if (pstudio->GetModelByIndex != Hook_GetModelByIndex) {
    g_pfnGetModelByIndexOriginal = pstudio->GetModelByIndex;
    pstudio->GetModelByIndex = Hook_GetModelByIndex;
  }

  int iResult = g_clientOrigFuncs.pfnHUD_GetStudioModelInterface(version, ppinterface, pstudio);

  g_engineStudio = *pstudio;

  r_studio_interface_t* pStudioInterface = (r_studio_interface_t*)*ppinterface;
  if (pStudioInterface->StudioDrawPlayer != Hook_StudioDrawPlayer) {
    g_pfnStudioDrawPlayerOriginal = pStudioInterface->StudioDrawPlayer;
    pStudioInterface->StudioDrawPlayer = Hook_StudioDrawPlayer;
  }

  return iResult;
}
