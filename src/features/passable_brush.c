#include "features/passable_brush.h"
#include "goldsrc/abi.h"
#include "server.h"

void PassableBrush_ApplyEntity(cl_entity_t* pEnt) {
  if (!Server_IsFeatureEnabled(FEATURE_PASSABLE_BRUSH_TRANSPARENCY))
    return;

  // `func_illusionary` reaches the client only as a non-solid brush
  if (pEnt->model->type != mod_brush || pEnt->curstate.solid != SOLID_NOT)
    return;

  // keep the map's own translucency
  if (pEnt->curstate.rendermode != kRenderNormal)
    return;

  pEnt->curstate.rendermode = kRenderTransTexture;
  pEnt->curstate.renderamt = 180;
}
